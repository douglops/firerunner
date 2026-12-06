package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/douglops/firerunner/internal/engine"
	"github.com/douglops/firerunner/internal/live"
	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newTestCmd() *cobra.Command {
	var flags testFlags
	cmd := &cobra.Command{
		Use:   "test <file-or-directory>...",
		Short: "Evaluate test suites against their rulesets",
		Long: `Evaluate each case through the phase pipeline.

Exit 0 when every case passed. Exit 1 when a case failed or was inconclusive. Exit 2 on a usage error. Warnings, including a rate-limit result that would change under the other window or a >= threshold, go to stderr and do not by themselves fail the run.

--live is off unless you pass it. It also requires --zone, --hostname, --scope, and --confirm-live. The API token is read from CLOUDFLARE_API_TOKEN and is not a flag. --dry-run prints the plan and sends nothing. Exit 2 when a guardrail refuses the run. Exit 1 when a live case fails its expectation, diverges from the offline verdict, is inconclusive, or the zone cannot be restored.`,
		Example: `  firerunner test examples
  firerunner test examples --junit junit.xml
  firerunner test examples --live --dry-run --zone 0123456789abcdef0123456789abcdef --hostname waf-test.example.com --scope scope.yaml`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if flags.live {
				return runLive(cmd, args, flags)
			}
			if liveFlagsSet(cmd) {
				return &ExitError{Code: 2, Message: "firerunner test: live flags require --live"}
			}
			return runTest(cmd.OutOrStdout(), cmd.ErrOrStderr(), args, flags.junitPath, noColor(cmd))
		},
	}
	cmd.Flags().StringVar(&flags.junitPath, "junit", "", "write JUnit XML to this path")
	cmd.Flags().BoolVar(&flags.live, "live", false, "compare offline verdicts with a Cloudflare zone (off by default)")
	cmd.Flags().BoolVar(&flags.dryRun, "dry-run", false, "print the live plan and send nothing")
	cmd.Flags().BoolVar(&flags.confirm, "confirm-live", false, "required with --live; deploy and replay against the named zone")
	cmd.Flags().StringVar(&flags.zone, "zone", "", "Cloudflare zone id (32 hex characters)")
	cmd.Flags().StringVar(&flags.hostname, "hostname", "", "hostname on that zone to send test requests to")
	cmd.Flags().StringVar(&flags.scope, "scope", "", "scope file listing allowed zone ids and hostnames")
	cmd.Flags().StringVar(&flags.ruleset, "ruleset", "", "ruleset name when more than one is loaded")
	cmd.Flags().BoolVar(&flags.override, "override-existing", false, "replace entry points that already have rules, and restore them afterwards")
	cmd.Flags().BoolVar(&flags.skipUnsupported, "skip-unsupported", false, "if Cloudflare refuses a phase update, drop the refused rules and mark cases decided by those rules inconclusive")
	cmd.Flags().IntVar(&flags.rps, "rps", live.DefaultRPS, "maximum test requests per second to the hostname (1 to 5)")
	cmd.Flags().IntVar(&flags.maxRequests, "max-requests", live.DefaultMaxRequests, "maximum test requests to the hostname (1 to 100)")
	cmd.Flags().DurationVar(&flags.eventWait, "event-wait", live.DefaultEventWait, "how long to poll security events for each request")
	return cmd
}

type testFlags struct {
	junitPath       string
	live            bool
	dryRun          bool
	confirm         bool
	zone            string
	hostname        string
	scope           string
	ruleset         string
	override        bool
	skipUnsupported bool
	rps             int
	maxRequests     int
	eventWait       time.Duration
}

func liveFlagsSet(cmd *cobra.Command) bool {
	for _, name := range []string{"dry-run", "confirm-live", "zone", "hostname", "scope", "ruleset", "override-existing", "skip-unsupported", "rps", "max-requests", "event-wait"} {
		if cmd.Flags().Changed(name) {
			return true
		}
	}
	return false
}

func runTest(stdout, stderr io.Writer, paths []string, junitPath string, disableColor bool) error {
	result, err := loadTestInputs(stderr, paths)
	if err != nil {
		return err
	}
	if len(result.Suites) == 0 {
		return &ExitError{Code: 2, Message: "firerunner test: no test suites in the given paths"}
	}
	report := engine.Run(result.Rulesets, result.Suites)
	if junitPath != "" {
		if err := engine.WriteJUnitFile(junitPath, report); err != nil {
			return &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
		}
	}
	_, _ = fmt.Fprint(stdout, colorizeReport(engine.Format(report), useColor(stdout, disableColor)))
	for _, warning := range engine.Warnings(report) {
		_, _ = fmt.Fprintln(stderr, paintWarning("warning: "+warning, useColor(stderr, disableColor)))
	}
	if report.Failed > 0 || report.Inconclusive > 0 {
		return &ExitError{Code: 1}
	}
	return nil
}

func runLive(cmd *cobra.Command, paths []string, flags testFlags) error {
	stdout, stderr := cmd.OutOrStdout(), cmd.ErrOrStderr()
	loaded, err := loadTestInputs(stderr, paths)
	if err != nil {
		return err
	}
	rs, err := chooseRuleset(loaded.Rulesets, flags.ruleset)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
	}
	suites, err := chooseSuites(loaded.Suites, rs.Metadata.Name)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rep, runErr := live.Run(ctx, live.Options{
		Ruleset:          rs,
		Suites:           suites,
		ZoneID:           flags.zone,
		Hostname:         flags.hostname,
		ScopePath:        flags.scope,
		Confirm:          flags.confirm,
		DryRun:           flags.dryRun,
		OverrideExisting: flags.override,
		SkipUnsupported:  flags.skipUnsupported,
		RPS:              flags.rps,
		MaxRequests:      flags.maxRequests,
		EventWait:        flags.eventWait,
		Version:          Version,
		Stdout:           stdout,
		Stderr:           stderr,
	})
	if len(rep.Cases) > 0 {
		_, _ = fmt.Fprint(stdout, colorizeReport(live.Format(rep), useColor(stdout, noColor(cmd))))
		for _, warning := range live.Warnings(rep) {
			_, _ = fmt.Fprintln(stderr, paintWarning("warning: "+warning, useColor(stderr, noColor(cmd))))
		}
		if flags.junitPath != "" {
			if err := live.WriteJUnitFile(flags.junitPath, rep); err != nil {
				return &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
			}
		}
	}
	if runErr != nil {
		var exit *live.Exit
		if errors.As(runErr, &exit) {
			return &ExitError{Code: exit.Code, Message: exit.Message}
		}
		return &ExitError{Code: 1, Message: "firerunner test: " + runErr.Error()}
	}
	if !rep.OK() {
		return &ExitError{Code: 1}
	}
	return nil
}

func loadTestInputs(stderr io.Writer, paths []string) (load.Result, error) {
	yamlPaths, tfPaths, err := splitConfigPaths(paths)
	if err != nil {
		return load.Result{}, &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
	}
	var result load.Result
	if len(yamlPaths) > 0 {
		result, err = load.ValidatePaths(yamlPaths)
		if err != nil && strings.Contains(err.Error(), "no YAML") && len(tfPaths) > 0 {
			err = nil
		}
		if err != nil {
			return load.Result{}, &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
		}
	}
	for _, diag := range result.Diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	imported, err := tfimport.ImportPaths(tfPaths, tfimport.Options{})
	if err != nil {
		return load.Result{}, &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
	}
	for _, diag := range imported.Diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	result.Rulesets = append(result.Rulesets, imported.Rulesets...)
	result.Diags = append(result.Diags, imported.Diags...)
	if model.HasErrors(result.Diags) {
		return load.Result{}, &ExitError{Code: 1}
	}
	return result, nil
}

func chooseRuleset(all []*model.Ruleset, name string) (*model.Ruleset, error) {
	if name != "" {
		for _, rs := range all {
			if rs != nil && rs.Metadata.Name == name {
				return rs, nil
			}
		}
		return nil, fmt.Errorf("ruleset %q was not loaded", name)
	}
	var found *model.Ruleset
	for _, rs := range all {
		if rs == nil || rs.Metadata.Name == "" {
			continue
		}
		if found != nil {
			return nil, fmt.Errorf("pass --ruleset; more than one ruleset was loaded")
		}
		found = rs
	}
	if found == nil {
		return nil, fmt.Errorf("no ruleset in the given paths")
	}
	return found, nil
}

func chooseSuites(all []*model.TestSuite, ruleset string) ([]*model.TestSuite, error) {
	var matched []*model.TestSuite
	for _, suite := range all {
		if suite == nil {
			continue
		}
		if suite.Spec.Ruleset != ruleset {
			return nil, fmt.Errorf("suite %s references ruleset %s, not %s", suite.Metadata.Name, suite.Spec.Ruleset, ruleset)
		}
		matched = append(matched, suite)
	}
	if len(matched) == 0 {
		return nil, fmt.Errorf("no test suites for ruleset %s", ruleset)
	}
	return matched, nil
}

func splitConfigPaths(paths []string) (yamlPaths, tfPaths []string, err error) {
	for _, path := range paths {
		info, statErr := os.Stat(path)
		if statErr != nil {
			return nil, nil, statErr
		}
		if info.IsDir() {
			yamlPaths = append(yamlPaths, path)
			tfPaths = append(tfPaths, path)
			continue
		}
		switch strings.ToLower(filepath.Ext(path)) {
		case ".tf":
			tfPaths = append(tfPaths, path)
		default:
			yamlPaths = append(yamlPaths, path)
		}
	}
	return yamlPaths, tfPaths, nil
}
