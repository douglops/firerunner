package cli

import (
	"fmt"
	"io"

	"github.com/nullniverse/firerunner/internal/load"
	"github.com/nullniverse/firerunner/internal/model"
	"github.com/spf13/cobra"
)

func newValidateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "validate <file-or-directory>...",
		Short: "Load firerunner/v1 YAML and report schema and semantic errors",
		Long: `Check YAML against the generated JSON Schema and the semantic rules, and parse every Rules language expression.

A schema error names the file, line, column, and JSON pointer. Warnings are printed and still exit 0. Errors exit 1.`,
		Example: `  firerunner validate examples
  firerunner validate testdata/invalid/missing-action.yaml`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return validate(cmd.OutOrStdout(), cmd.ErrOrStderr(), args)
		},
	}
	return cmd
}

func validate(stdout, stderr io.Writer, paths []string) error {
	result, err := load.ValidatePaths(paths)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner validate: " + err.Error()}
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
