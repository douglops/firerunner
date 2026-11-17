// Package cli is the firerunner command line.
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

// Main runs firerunner and returns the process exit code.
func Main(args []string) int {
	cmd := NewRoot()
	cmd.SetArgs(args)
	cmd.SetOut(os.Stdout)
	cmd.SetErr(os.Stderr)
	return run(cmd, os.Stdout, os.Stderr)
}

func run(cmd *cobra.Command, stdout, stderr io.Writer) int {
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)
	cmd.SilenceErrors = true
	cmd.SilenceUsage = true
	err := cmd.Execute()
	if err == nil {
		return 0
	}
	var exit *ExitError
	if errors.As(err, &exit) {
		if exit.Message != "" {
			fmt.Fprintln(stderr, exit.Message)
		}
		return exit.Code
	}
	fmt.Fprintln(stderr, err.Error())
	return 2
}

// ExitError is a command failure with a process exit code.
type ExitError struct {
	Code    int
	Message string
}

func (e *ExitError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("exit %d", e.Code)
}

// NewRoot builds the cobra command tree.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:   "firerunner",
		Short: "Offline tests for stacked Cloudflare WAF configuration",
		Long: "Firerunner validates and, in later milestones, evaluates stacked " +
			"Cloudflare WAF rules without calling the Cloudflare API.",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newValidateCmd(), newTestCmd(), newImportCmd(), newLintCmd())
	return root
}

func notImplemented(name, milestone, summary string) *cobra.Command {
	return &cobra.Command{
		Use:   name,
		Short: summary,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return &ExitError{
				Code:    2,
				Message: fmt.Sprintf("firerunner %s: not implemented (%s)", name, milestone),
			}
		},
	}
}
