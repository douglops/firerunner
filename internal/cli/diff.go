package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/douglops/firerunner/internal/diff"
	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newDiffCmd() *cobra.Command {
	var flags diffFlags
	cmd := &cobra.Command{
		Use:   "diff [paths...]",
		Short: "Compare rules and verdicts between two rulesets",
		Long: `Compare a base ruleset to a head ruleset and run the same test traffic on both.

--base and --head are each a filesystem path, a git revision, or revision:path. A path that exists is read from disk. A bare revision needs one or more repository paths after the flags; those paths are read from that revision with git show. YAML and Terraform are both loaded. The command does not call Cloudflare.

Rule changes are additions, removals, and edits to the expression, the action, whether the rule is enabled, the rate-limit parameters, the phase, or the order among rules that exist on both sides. Inserting a rule does not mark every later rule as reordered. Lint findings for shadowed or unreachable rules that are new on the head are listed. Those checks are the existing lint analysis.

Test suites found on either side, plus any extra suite paths, are played on both rulesets. A case is listed when its final action or deciding rule changes, including when one side is inconclusive. --trace adds the offline traces. --probes also plays the cases firerunner init --from would write, except skipped TODO placeholders.

--format is text, markdown, or json. Markdown is a compact comment with the verdict table visible and the rule list in a collapsible section. --junit writes a suite whose failures are verdict changes. --sarif writes rule changes, verdict changes, and new shadowed or dead rules in the same SARIF shape as lint.

Exit 0 when no verdict changed, including when rules changed but the traffic did not. Exit 3 when a verdict changed and --fail-on-change is set. Exit 1 when a document is invalid. Exit 2 on usage.`,
		Example: `  firerunner diff --base main --head HEAD examples
  firerunner diff --base base-rules --head head-rules tests.yaml
  firerunner diff --base main:examples --head HEAD:examples --format markdown --fail-on-change
  firerunner diff --base ruleset.yaml --head ruleset.yaml --probes`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDiff(cmd.OutOrStdout(), cmd.ErrOrStderr(), args, flags)
		},
	}
	cmd.Flags().StringVar(&flags.base, "base", "", "base ruleset: a path, a git revision, or revision:path")
	cmd.Flags().StringVar(&flags.head, "head", "", "head ruleset: a path, a git revision, or revision:path")
	if err := cmd.MarkFlagRequired("base"); err != nil {
		panic(err)
	}
	if err := cmd.MarkFlagRequired("head"); err != nil {
		panic(err)
	}
	cmd.Flags().StringVar(&flags.format, "format", "text", "text, markdown, or json")
	cmd.Flags().StringVar(&flags.junit, "junit", "", "write JUnit XML; failures are verdict changes")
	cmd.Flags().StringVar(&flags.sarif, "sarif", "", "write SARIF for rule changes, verdict changes, and new lint findings")
	cmd.Flags().BoolVar(&flags.fail, "fail-on-change", false, "exit 3 when a final action or deciding rule changed")
	cmd.Flags().BoolVar(&flags.trace, "trace", false, "include offline traces for verdict changes")
	cmd.Flags().BoolVar(&flags.probes, "probes", false, "also replay init --from probes, skipping TODO cases")
	return cmd
}

type diffFlags struct {
	base   string
	head   string
	format string
	junit  string
	sarif  string
	fail   bool
	trace  bool
	probes bool
}

func runDiff(stdout, stderr io.Writer, args []string, flags diffFlags) error {
	switch flags.format {
	case "text", "markdown", "json":
	default:
		return &ExitError{Code: 2, Message: fmt.Sprintf("firerunner diff: unknown format %q", flags.format)}
	}
	repo := ""
	if missingPath(flags.base) || missingPath(flags.head) {
		root, err := diff.GitRoot(".")
		if err != nil {
			return &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
		}
		repo = root
	}
	baseSpec, err := diff.Classify(repo, flags.base)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	headSpec, err := diff.Classify(repo, flags.head)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	var revPaths, suitePaths []string
	if baseSpec.Kind == "rev" || headSpec.Kind == "rev" {
		revPaths = args
	} else {
		suitePaths = args
	}
	baseTree, err := diff.Open(repo, flags.base, revPaths)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	defer baseTree.Cleanup()
	headTree, err := diff.Open(repo, flags.head, revPaths)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	defer headTree.Cleanup()

	baseSnap, err := loadSnapshot(stderr, baseTree.Paths)
	if err != nil {
		return err
	}
	headSnap, err := loadSnapshot(stderr, headTree.Paths)
	if err != nil {
		return err
	}
	diff.Relativize(baseTree.Root, baseSnap.Rulesets, baseSnap.Suites)
	diff.Relativize(headTree.Root, headSnap.Rulesets, headSnap.Suites)
	if len(baseSnap.Rulesets) == 0 {
		return &ExitError{Code: 2, Message: "firerunner diff: no ruleset in base " + flags.base}
	}
	if len(headSnap.Rulesets) == 0 {
		return &ExitError{Code: 2, Message: "firerunner diff: no ruleset in head " + flags.head}
	}
	var extra []*model.TestSuite
	if len(suitePaths) > 0 {
		extra, err = loadExtraSuites(stderr, baseSnap.Rulesets, headSnap.Rulesets, suitePaths)
		if err != nil {
			return err
		}
	}
	rep := diff.Compare(
		diff.Snapshot{Label: flags.base, Rulesets: baseSnap.Rulesets, Suites: baseSnap.Suites},
		diff.Snapshot{Label: flags.head, Rulesets: headSnap.Rulesets, Suites: headSnap.Suites},
		extra,
		diff.Options{Trace: flags.trace, Probes: flags.probes},
	)
	if flags.junit != "" {
		if err := diff.WriteJUnitFile(flags.junit, rep); err != nil {
			return &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
		}
	}
	if flags.sarif != "" {
		if err := diff.WriteSARIFFile(flags.sarif, rep); err != nil {
			return &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
		}
	}
	text, err := diff.Format(rep, flags.format)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	_, _ = fmt.Fprint(stdout, text)
	if flags.fail && rep.BehaviorChanged {
		return &ExitError{Code: diff.ExitChanged}
	}
	return nil
}

func missingPath(path string) bool {
	_, err := os.Stat(path)
	return err != nil
}

func loadSnapshot(stderr io.Writer, paths []string) (diff.Snapshot, error) {
	yamlPaths, tfPaths, err := splitConfigPaths(paths)
	if err != nil {
		return diff.Snapshot{}, &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	var snap diff.Snapshot
	var diags []model.Diagnostic
	if len(yamlPaths) > 0 {
		result, err := load.ValidatePaths(yamlPaths)
		if err != nil && (!strings.Contains(err.Error(), "no YAML") || len(tfPaths) == 0) {
			return diff.Snapshot{}, &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
		}
		if err == nil {
			snap.Rulesets = append(snap.Rulesets, result.Rulesets...)
			snap.Suites = append(snap.Suites, result.Suites...)
			diags = append(diags, result.Diags...)
		}
	}
	if len(tfPaths) > 0 {
		imported, err := tfimport.ImportPaths(tfPaths, tfimport.Options{})
		if err != nil {
			return diff.Snapshot{}, &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
		}
		snap.Rulesets = append(snap.Rulesets, imported.Rulesets...)
		diags = append(diags, imported.Diags...)
	}
	for _, diag := range diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	if model.HasErrors(diags) {
		return diff.Snapshot{}, &ExitError{Code: 1}
	}
	return snap, nil
}

func loadExtraSuites(stderr io.Writer, base, head []*model.Ruleset, paths []string) ([]*model.TestSuite, error) {
	dir, err := os.MkdirTemp("", "firerunner-diff-suites-")
	if err != nil {
		return nil, &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	defer func() { _ = os.RemoveAll(dir) }()
	raw, err := tfimport.Marshal(unionRulesets(base, head))
	if err != nil {
		return nil, &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	rulesetFile := filepath.Join(dir, "rulesets.yaml")
	if err := os.WriteFile(rulesetFile, raw, 0o644); err != nil {
		return nil, &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	result, err := load.ValidatePaths(append([]string{rulesetFile}, paths...))
	if err != nil {
		return nil, &ExitError{Code: 2, Message: "firerunner diff: " + err.Error()}
	}
	for _, diag := range result.Diags {
		if diag.File == rulesetFile && diag.Severity != model.SevError {
			continue
		}
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	if model.HasErrors(result.Diags) {
		return nil, &ExitError{Code: 1}
	}
	return result.Suites, nil
}

func unionRulesets(base, head []*model.Ruleset) []*model.Ruleset {
	seen := map[string]bool{}
	var out []*model.Ruleset
	for _, rs := range head {
		if rs == nil {
			continue
		}
		out = append(out, rs)
		seen[rs.Metadata.Name] = true
	}
	for _, rs := range base {
		if rs == nil || seen[rs.Metadata.Name] {
			continue
		}
		out = append(out, rs)
	}
	return out
}
