package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/nullniverse/firerunner/internal/engine"
	"github.com/nullniverse/firerunner/internal/load"
	"github.com/nullniverse/firerunner/internal/model"
	"github.com/nullniverse/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newTestCmd() *cobra.Command {
	var junitPath string
	cmd := &cobra.Command{
		Use:   "test <file-or-directory>...",
		Short: "Evaluate test suites against their rulesets",
		Long: `Evaluate each case through the phase pipeline.

Exit 0 when every case passed. Exit 1 when a case failed or was inconclusive. Exit 2 on a usage error. Warnings, including a rate-limit result that would change under the other window or a >= threshold, go to stderr and do not by themselves fail the run.`,
		Example: `  firerunner test examples
  firerunner test examples --junit junit.xml`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runTest(cmd.OutOrStdout(), cmd.ErrOrStderr(), args, junitPath, noColor(cmd))
		},
	}
	cmd.Flags().StringVar(&junitPath, "junit", "", "write JUnit XML to this path")
	return cmd
}

func runTest(stdout, stderr io.Writer, paths []string, junitPath string, disableColor bool) error {
	yamlPaths, tfPaths, err := splitConfigPaths(paths)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
	}
	var result load.Result
	if len(yamlPaths) > 0 {
		result, err = load.ValidatePaths(yamlPaths)
		if err != nil && strings.Contains(err.Error(), "no YAML") && len(tfPaths) > 0 {
			err = nil
		}
		if err != nil {
			return &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
		}
	}
	for _, diag := range result.Diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	imported, err := tfimport.ImportPaths(tfPaths, tfimport.Options{})
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner test: " + err.Error()}
	}
	for _, diag := range imported.Diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	result.Rulesets = append(result.Rulesets, imported.Rulesets...)
	result.Diags = append(result.Diags, imported.Diags...)
	if model.HasErrors(result.Diags) {
		return &ExitError{Code: 1}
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
