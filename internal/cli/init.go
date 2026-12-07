package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/plan"
	"github.com/douglops/firerunner/internal/scaffold"
	"github.com/douglops/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newInitCmd() *cobra.Command {
	var force, free bool
	var from, zone, name string
	cmd := &cobra.Command{
		Use:   "init [directory]",
		Short: "Write a starter project or draft tests from existing rules",
		Long: `Write a ruleset, a test suite, a live-mode scope template, and a GitHub Actions workflow.

With no --from, the ruleset blocks a scanner user agent, skips office health checks, and rate-limits login posts. firerunner test on that directory exits 0. --free-plan uses a rate-limit period of 10 and the same rules otherwise, avoiding the features a Cloudflare Free plan refuses.

--from reads a firerunner/v1 ruleset, a Terraform file or directory, or a cf-terraforming export through the existing loaders. For each rule it writes a request that should match and, when it can, a near miss. A request it cannot synthesize is a skipped case with a TODO, not a guess. Skipped cases do not fail firerunner test.

Existing files are left in place unless --force is set. The workflow pins douglops/firerunner@v0.2.0, does not run live mode, and does not contain a token. scope.yaml is not a ruleset; validate and test skip that filename.`,
		Example: `  firerunner init .
  firerunner init waf --free-plan
  firerunner init --from ruleset.yaml .
  firerunner init --from ./terraform --zone shop.example.com waf
  firerunner test waf`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			return runInit(cmd.OutOrStdout(), cmd.ErrOrStderr(), dir, initOpts{
				force: force, free: free, from: from, zone: zone, name: name,
			})
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite files init would write")
	cmd.Flags().BoolVar(&free, "free-plan", false, "avoid features a Cloudflare Free plan refuses")
	cmd.Flags().StringVar(&from, "from", "", "ruleset YAML, Terraform file, or directory to draft tests from")
	cmd.Flags().StringVar(&zone, "zone", "", "spec.zone.name when importing HCL (HCL has a zone id, not a hostname)")
	cmd.Flags().StringVar(&name, "name", "", "metadata.name when one ruleset is imported")
	return cmd
}

type initOpts struct {
	force bool
	free  bool
	from  string
	zone  string
	name  string
}

func runInit(stdout, stderr io.Writer, dir string, opt initOpts) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	if opt.from == "" {
		return writeBlank(stdout, dir, opt)
	}
	return writeFrom(stdout, stderr, dir, opt)
}

func writeBlank(stdout io.Writer, dir string, opt initOpts) error {
	name := opt.name
	if name == "" {
		name = "starter"
	}
	zone := opt.zone
	if zone == "" {
		zone = "example.com"
	}
	files, err := scaffold.Blank(name, zone, opt.free)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	return writeFiles(stdout, dir, files, opt.force)
}

func writeFrom(stdout, stderr io.Writer, dir string, opt initOpts) error {
	inside, err := sourceInside(dir, opt.from)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	zone, name := opt.zone, opt.name
	if inside && (zone != "" || name != "") {
		_, _ = fmt.Fprintln(stderr, "firerunner init: --zone and --name were not applied because the source is already in the destination")
		zone, name = "", ""
	}
	rulesets, diags, err := loadInitSource(opt.from, zone, name)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	for _, diag := range diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	if model.HasErrors(diags) {
		return &ExitError{Code: 1, Message: "firerunner init: the source has errors; no files were written"}
	}
	if len(rulesets) == 0 {
		return &ExitError{Code: 2, Message: "firerunner init: no ruleset found in " + opt.from}
	}
	var files []scaffold.File
	if !inside {
		raw, err := tfimport.Marshal(rulesets)
		if err != nil {
			return &ExitError{Code: 1, Message: "firerunner init: " + err.Error()}
		}
		header := "# Normalized by firerunner init --from " + oneLine(opt.from) + ".\n# Edit the zone if it is still a zone id, then run firerunner test .\n"
		files = append(files, scaffold.File{RelPath: "ruleset.yaml", Body: append([]byte(header), raw...)})
	}
	tests, stats, err := scaffold.TestsFor(rulesets, opt.from)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	files = append(files, scaffold.File{RelPath: "tests.yaml", Body: []byte(tests)})
	extra, err := scaffold.Blank(blankName(rulesets, opt.name), blankZone(rulesets, opt.zone), opt.free)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	for _, f := range extra {
		if f.RelPath != "scope.yaml" && f.RelPath != ".github/workflows/firerunner.yml" {
			continue
		}
		if inside && f.RelPath == ".github/workflows/firerunner.yml" {
			f.Body = []byte(strings.ReplaceAll(string(f.Body), "paths: ruleset.yaml tests.yaml", "paths: ."))
		}
		files = append(files, f)
	}
	if opt.free {
		for _, issue := range plan.Check(rulesets) {
			_, _ = fmt.Fprintf(stderr, "warning: %s\n", issue.Message)
		}
		_, _ = fmt.Fprintln(stderr, "warning: --free-plan does not rewrite rules read with --from; firerunner lint --plan free reports the same refusals")
	}
	if err := writeFiles(stdout, dir, files, opt.force); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "generated %d %s, %d skipped\n", stats.Cases, plural(stats.Cases, "case", "cases"), stats.Skipped)
	return nil
}

func loadInitSource(from, zone, name string) ([]*model.Ruleset, []model.Diagnostic, error) {
	if _, err := os.Stat(from); err != nil {
		return nil, nil, err
	}
	yamlPaths, tfPaths, err := splitConfigPaths([]string{from})
	if err != nil {
		return nil, nil, err
	}
	var rulesets []*model.Ruleset
	var diags []model.Diagnostic
	if len(yamlPaths) > 0 {
		result, err := load.ValidatePaths(yamlPaths)
		if err != nil && (!strings.Contains(err.Error(), "no YAML") || len(tfPaths) == 0) {
			return nil, nil, err
		}
		if err == nil {
			rulesets = append(rulesets, result.Rulesets...)
			diags = append(diags, result.Diags...)
		}
	}
	if len(tfPaths) > 0 {
		imported, err := tfimport.ImportPaths(tfPaths, tfimport.Options{Name: name, ZoneName: zone})
		if err != nil {
			return nil, nil, err
		}
		rulesets = append(rulesets, imported.Rulesets...)
		diags = append(diags, imported.Diags...)
	}
	if err := applyInitIdentity(rulesets, zone, name, len(tfPaths) > 0); err != nil {
		return nil, nil, err
	}
	diags = appendUniqueDiags(diags, model.ValidateBundle(rulesets, nil))
	return rulesets, diags, nil
}

func appendUniqueDiags(dst, src []model.Diagnostic) []model.Diagnostic {
	seen := map[string]bool{}
	for _, d := range dst {
		seen[d.String()] = true
	}
	for _, d := range src {
		if seen[d.String()] {
			continue
		}
		seen[d.String()] = true
		dst = append(dst, d)
	}
	return dst
}

func applyInitIdentity(rulesets []*model.Ruleset, zone, name string, fromTF bool) error {
	if name != "" && !fromTF {
		if len(rulesets) != 1 {
			return fmt.Errorf("--name applies to one ruleset, found %d", len(rulesets))
		}
		rulesets[0].Metadata.Name = name
	}
	if zone == "" || fromTF {
		return nil
	}
	for _, rs := range rulesets {
		if rs == nil {
			continue
		}
		if looksLikeZoneID(rs.Spec.Zone.Name) && rs.Spec.Zone.ID == "" {
			rs.Spec.Zone.ID = rs.Spec.Zone.Name
		}
		rs.Spec.Zone.Name = zone
	}
	return nil
}

func looksLikeZoneID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

func sourceInside(dir, from string) (bool, error) {
	dest, err := filepath.Abs(dir)
	if err != nil {
		return false, err
	}
	src, err := filepath.Abs(from)
	if err != nil {
		return false, err
	}
	rel, err := filepath.Rel(dest, src)
	if err != nil {
		return false, err
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

func blankName(rulesets []*model.Ruleset, name string) string {
	if name != "" && len(rulesets) == 1 {
		return rulesets[0].Metadata.Name
	}
	if len(rulesets) == 1 && rulesets[0].Metadata.Name != "" {
		return rulesets[0].Metadata.Name
	}
	return "starter"
}

func blankZone(rulesets []*model.Ruleset, zone string) string {
	if zone != "" && len(rulesets) > 0 {
		return rulesets[0].Spec.Zone.Name
	}
	if len(rulesets) > 0 && rulesets[0].Spec.Zone.Name != "" && !looksLikeZoneID(rulesets[0].Spec.Zone.Name) {
		return rulesets[0].Spec.Zone.Name
	}
	return "example.com"
}

func writeFiles(stdout io.Writer, dir string, files []scaffold.File, force bool) error {
	var paths []string
	for _, f := range files {
		paths = append(paths, filepath.Join(dir, f.RelPath))
	}
	if !force {
		for _, path := range paths {
			if _, err := os.Stat(path); err == nil {
				return &ExitError{Code: 2, Message: "firerunner init: " + path + " already exists (use --force to overwrite)"}
			} else if err != nil && !os.IsNotExist(err) {
				return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
			}
		}
	}
	for i, f := range files {
		path := paths[i]
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
		}
		if err := os.WriteFile(path, f.Body, 0o644); err != nil {
			return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
		}
		_, _ = fmt.Fprintf(stdout, "wrote %s\n", path)
	}
	return nil
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return strings.TrimSpace(s)
}
