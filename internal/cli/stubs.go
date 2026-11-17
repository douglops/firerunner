package cli

import "github.com/spf13/cobra"

func newImportCmd() *cobra.Command {
	return notImplemented("import", "milestone M2, using hashicorp/hcl/v2", "Import Terraform into the v1 model")
}

func newLintCmd() *cobra.Command {
	return notImplemented("lint", "milestone M3", "Report shadowed rules, overlaps, and over-broad skips")
}
