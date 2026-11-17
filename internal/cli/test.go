package cli

import (
	"fmt"
	"io"

	"github.com/nullniverse/firerunner/internal/engine"
	"github.com/nullniverse/firerunner/internal/load"
	"github.com/nullniverse/firerunner/internal/model"
	"github.com/spf13/cobra"
)

func newTestCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "test <file-or-directory>...",
		Short: "Evaluate test suites against their rulesets",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTest(cmd.OutOrStdout(), cmd.ErrOrStderr(), args)
		},
	}
}

func runTest(stdout, stderr io.Writer, paths []string) error {
	result, err := load.ValidatePaths(paths)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
	}
	for _, diag := range result.Diags {
		fmt.Fprintln(stderr, diag.String())
	}
	if model.HasErrors(result.Diags) {
		return &ExitError{Code: 1}
	}
	if len(result.Suites) == 0 {
		return &ExitError{Code: 2, Message: "firerunner test: no test suites in the given paths"}
	}
	report := engine.Run(result.Rulesets, result.Suites)
	fmt.Fprint(stdout, engine.Format(report))
	for _, warning := range engine.Warnings(report) {
		fmt.Fprintln(stderr, "warning: "+warning)
	}
	if report.Failed > 0 || report.Inconclusive > 0 {
		return &ExitError{Code: 1}
	}
	return nil
}
