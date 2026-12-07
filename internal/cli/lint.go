package cli

import (
	"fmt"
	"io"

	"github.com/douglops/firerunner/internal/lint"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/plan"
	"github.com/douglops/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newLintCmd() *cobra.Command {
	var sarifPath, planName string
	cmd := &cobra.Command{
		Use:   "lint <file-or-directory>...",
		Short: "Report shadowed rules, overlaps, and over-broad skips",
		Long: `Report unreachable, shadowed, overlapping, and over-broad rules.

Each finding is proven or heuristic. The SARIF rule id is "<label>/<id>". Exit 1 when there is at least one finding. Exit 0 prints "no findings".

--plan free adds heuristic findings for features a Cloudflare Free plan refuses: the log action, cf.bot_management.score, a rate-limit period other than 10, and executing or skipping the Cloudflare Managed Ruleset efb7b8c949ac4650a09736fc376e9aee. That list is not a complete plan matrix.`,
		Example: `  firerunner lint examples
  firerunner lint examples --sarif firerunner.sarif
  firerunner lint examples --plan free`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if planName != "" && planName != plan.Free {
				return &ExitError{Code: 2, Message: "firerunner lint: --plan must be free"}
			}
			return runLint(cmd.OutOrStdout(), cmd.ErrOrStderr(), args, sarifPath, planName)
		},
	}
	cmd.Flags().StringVar(&sarifPath, "sarif", "", "write SARIF to this path")
	cmd.Flags().StringVar(&planName, "plan", "", "add plan refusals (free)")
	return cmd
}

func runLint(stdout, stderr io.Writer, paths []string, sarifPath, planName string) error {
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
	if planName == plan.Free {
		findings = append(findings, planFindings(rulesets)...)
	}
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

func planFindings(rulesets []*model.Ruleset) []lint.Finding {
	var out []lint.Finding
	for _, issue := range plan.Check(rulesets) {
		out = append(out, lint.Finding{
			ID:      issue.ID,
			Label:   lint.LabelHeuristic,
			RuleRef: issue.RuleRef,
			File:    issue.File,
			Line:    issue.Line,
			Column:  issue.Column,
			Message: issue.Message,
		})
	}
	return out
}

func loadRulesets(paths []string) ([]*model.Ruleset, []model.Diagnostic, error) {
	result, err := loadConfig(paths, tfimport.Options{}, "")
	if err != nil {
		return nil, nil, err
	}
	return result.Rulesets, result.Diags, nil
}
