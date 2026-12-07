package cli

import (
	"fmt"
	"io"

	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/tfimport"
	"github.com/spf13/cobra"
)

func newImportCmd() *cobra.Command {
	var name, zone string
	cmd := &cobra.Command{
		Use:   "import <file-or-directory>...",
		Short: "Import Terraform HCL into firerunner/v1 YAML",
		Long: `Read provider v4 and v5 HCL and write firerunner/v1 YAML to stdout.

HCL carries a zone id, not a hostname, so pass --zone when spec.zone.name should be the hostname. A value that cannot be reduced is kept and marked unknown. The command does not run Terraform and does not call Cloudflare.

The normalized YAML is checked against the schema and the semantic rules before it is written. Validation errors are printed and the command exits 1 without writing the document. Warnings are printed and the document is still written. Exit 2 is usage, including a path that contains no ruleset.`,
		Example: `  firerunner import --zone shop.example.com testdata/terraform/shop.v5.tf`,
		Args:    cobra.MinimumNArgs(1),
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
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	if len(result.Rulesets) == 0 {
		return &ExitError{Code: 2, Message: "firerunner import: no cloudflare_ruleset, firewall, or rate_limit resources found"}
	}
	raw, err := tfimport.Marshal(result.Rulesets)
	if err != nil {
		return &ExitError{Code: 1, Message: err.Error()}
	}
	checked, err := load.ValidateYAML("imported.yaml", raw)
	if err != nil {
		return &ExitError{Code: 1, Message: "firerunner import: " + err.Error()}
	}
	for _, diag := range checked.Diags {
		_, _ = fmt.Fprintln(stderr, diag.String())
	}
	if model.HasErrors(checked.Diags) {
		return &ExitError{Code: 1, Message: "firerunner import: normalized YAML failed validation"}
	}
	_, _ = fmt.Fprint(stdout, string(raw))
	if model.HasErrors(result.Diags) {
		return &ExitError{Code: 1}
	}
	return nil
}
