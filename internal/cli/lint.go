package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/nullniverse/firerunner/internal/lint"
	"github.com/nullniverse/firerunner/internal/load"
	"github.com/nullniverse/firerunner/internal/model"
	"github.com/nullniverse/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newLintCmd() *cobra.Command {
	var sarifPath string
	cmd := &cobra.Command{
		Use:   "lint <file-or-directory>...",
		Short: "Report shadowed rules, overlaps, and over-broad skips",
		Long: `Report unreachable, shadowed, overlapping, and over-broad rules.

Each finding is proven or heuristic. The SARIF rule id is "<label>/<id>". Exit 1 when there is at least one finding. Exit 0 prints "no findings".`,
		Example: `  firerunner lint examples
  firerunner lint examples --sarif firerunner.sarif`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runLint(cmd.OutOrStdout(), cmd.ErrOrStderr(), args, sarifPath)
		},
	}
	cmd.Flags().StringVar(&sarifPath, "sarif", "", "write SARIF to this path")
	return cmd
}

func runLint(stdout, stderr io.Writer, paths []string, sarifPath string) error {
	rulesets, diags, err := loadRulesets(paths)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner lint: " + err.Error()}
	}
	for _, diag := range diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	if model.HasErrors(diags) {
		return &ExitError{Code: 1}
	}
	findings := lint.Lint(rulesets)
	if sarifPath != "" {
		if err := lint.WriteSARIFFile(sarifPath, findings); err != nil {
			return &ExitError{Code: 2, Message: "firerunner lint: " + err.Error()}
		}
	}
	for _, f := range findings {
		_, _ = fmt.Fprintln(stdout, f.String())
	}
	if len(findings) == 0 {
		_, _ = fmt.Fprintln(stdout, "no findings")
		return nil
	}
	return &ExitError{Code: 1}
}

func loadRulesets(paths []string) ([]*model.Ruleset, []model.Diagnostic, error) {
	yamlPaths, tfPaths, err := splitConfigPaths(paths)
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
		imported, err := tfimport.ImportPaths(tfPaths, tfimport.Options{})
		if err != nil {
			return nil, nil, err
		}
		rulesets = append(rulesets, imported.Rulesets...)
		diags = append(diags, imported.Diags...)
	}
	return rulesets, diags, nil
}
