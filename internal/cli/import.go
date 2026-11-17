package cli

import (
	"fmt"
	"io"

	"github.com/nullniverse/firerunner/internal/model"
	"github.com/nullniverse/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newImportCmd() *cobra.Command {
	var name, zone string
	cmd := &cobra.Command{
		Use:   "import <file-or-directory>...",
		Short: "Import Terraform HCL into firerunner/v1 YAML",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runImport(cmd.OutOrStdout(), cmd.ErrOrStderr(), args, tfimport.Options{Name: name, ZoneName: zone})
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "metadata.name for the imported ruleset")
	cmd.Flags().StringVar(&zone, "zone", "", "spec.zone.name (HCL has a zone id, not a hostname)")
	return cmd
}

func runImport(stdout, stderr io.Writer, paths []string, opt tfimport.Options) error {
	result, err := tfimport.ImportPaths(paths, opt)
	if err != nil {
		return &ExitError{Code: 2, Message: "firerunner import: " + err.Error()}
	}
	for _, diag := range result.Diags {
		fmt.Fprintln(stderr, diag.String())
	}
	if len(result.Rulesets) == 0 {
		return &ExitError{Code: 2, Message: "firerunner import: no cloudflare_ruleset, firewall, or rate_limit resources found"}
	}
	raw, err := tfimport.Marshal(result.Rulesets)
	if err != nil {
		return &ExitError{Code: 1, Message: err.Error()}
	}
	fmt.Fprint(stdout, string(raw))
	if model.HasErrors(result.Diags) {
		return &ExitError{Code: 1}
	}
	return nil
}
