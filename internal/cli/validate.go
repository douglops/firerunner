package cli

import (
	"fmt"
	"io"

	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/plan"
	"github.com/douglops/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newValidateCmd() *cobra.Command {
	var planName string
	cmd := &cobra.Command{
		Use:   "validate <file-or-directory>...",
		Short: "Load firerunner/v1 YAML and report schema and semantic errors",
		Long: `Check YAML against the generated JSON Schema and the semantic rules, and parse every Rules language expression. Terraform files are imported and included before a TestSuite is checked against ruleset names.

A schema error names the file, line, column, and JSON pointer. Warnings are printed and still exit 0. Errors exit 1. A suite that names no loaded ruleset is bound to the only loaded ruleset, and that bind is a warning.

--plan free warns about features a Cloudflare Free plan refuses. The warnings do not change the exit code. The same checks are heuristic lint findings under "firerunner lint --plan free".`,
		Example: `  firerunner validate examples
  firerunner validate examples --plan free
  firerunner validate testdata/invalid/missing-action.yaml`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if planName != "" && planName != plan.Free {
				return &ExitError{Code: 2, Message: "firerunner validate: --plan must be free"}
			}
			return validate(cmd.OutOrStdout(), cmd.ErrOrStderr(), args, planName)
		},
	}
	cmd.Flags().StringVar(&planName, "plan", "", "warn about plan refusals (free)")
	return cmd
}

func validate(stdout, stderr io.Writer, paths []string, planName string) error {
	result, err := loadConfig(paths, tfimport.Options{}, "")
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner validate: " + err.Error()}
	}
	if planName == plan.Free {
		for _, issue := range plan.Check(result.Rulesets) {
			result.Diags = append(result.Diags, model.Diagnostic{
				Severity: model.SevWarning,
				File:     issue.File,
				Line:     issue.Line,
				Column:   issue.Column,
				Message:  issue.Message,
			})
		}
	}
	for _, diag := range result.Diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	if model.HasErrors(result.Diags) {
		return &ExitError{Code: 1}
	}
	_, _ = fmt.Fprintf(stdout, "validated %d %s in %d %s\n",
		result.Documents, plural(result.Documents, "document", "documents"),
		result.Files, plural(result.Files, "file", "files"))
	return nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
