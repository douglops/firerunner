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
			_, _ = fmt.Fprintln(stderr, exit.Message)
		}
		return exit.Code
	}
	_, _ = fmt.Fprintf(stderr, "firerunner: %s\n", err.Error())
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

// Version is the release version. GoReleaser overrides it; local builds stay "dev".
var Version = "dev"

// NewRoot builds the cobra command tree.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:   "firerunner",
		Short: "Offline tests for stacked Cloudflare WAF configuration",
		Long: `Firerunner evaluates stacked Cloudflare WAF configuration offline.

It reads firerunner/v1 YAML and Terraform HCL, walks Cloudflare's phase order, and tells you what a request would do. It does not call the Cloudflare API, read a dotenv file, or take a token unless you opt in with firerunner test --live. Live mode stays off without --confirm-live, a zone id, a hostname, and a scope file.

  firerunner validate examples
  firerunner test examples
  firerunner lint examples
  firerunner import --zone shop.example.com rules.tf
  firerunner init .
  firerunner init --from ruleset.yaml .
  firerunner diff --base base-rules --head head-rules

Exit codes: 0 success, 1 a failed or inconclusive test, a lint finding, or a schema error, 2 usage. firerunner diff exits 3 when a verdict changed and --fail-on-change is set.`,
		SilenceUsage:      true,
		SilenceErrors:     true,
		Version:           Version,
		DisableAutoGenTag: true,
	}
	root.SetVersionTemplate("firerunner {{.Version}}\n")
	root.PersistentFlags().Bool("no-color", false, "do not colorize output (NO_COLOR is also honored)")
	root.AddCommand(newValidateCmd(), newTestCmd(), newImportCmd(), newLintCmd(), newInitCmd(), newDiffCmd(), newVersionCmd())
	return root
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the firerunner version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "firerunner %s\n", Version)
			return nil
		},
	}
}

func noColor(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	v, err := cmd.Flags().GetBool("no-color")
	return err == nil && v
}
