package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

func newInitCmd() *cobra.Command {
	var force bool
	cmd := &cobra.Command{
		Use:   "init [directory]",
		Short: "Write a starter ruleset and test suite",
		Long: `Write ruleset.yaml and tests.yaml.

The starter blocks a scanner user agent and includes one request that is blocked and one that is allowed. firerunner test on that directory exits 0. Existing files are left in place unless --force is set.`,
		Example: `  firerunner init .
  firerunner init waf --force
  firerunner test waf`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			return runInit(cmd.OutOrStdout(), dir, force)
		},
	}
	cmd.Flags().BoolVar(&force, "force", false, "overwrite ruleset.yaml and tests.yaml")
	return cmd
}

func runInit(stdout io.Writer, dir string, force bool) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	ruleset := filepath.Join(dir, "ruleset.yaml")
	tests := filepath.Join(dir, "tests.yaml")
	for _, path := range []string{ruleset, tests} {
		if _, err := os.Stat(path); err == nil && !force {
			return &ExitError{Code: 2, Message: "firerunner init: " + path + " already exists (use --force to overwrite)"}
		} else if err != nil && !os.IsNotExist(err) {
			return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
		}
	}
	if err := os.WriteFile(ruleset, []byte(starterRuleset), 0o644); err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	if err := os.WriteFile(tests, []byte(starterTests), 0o644); err != nil {
		return &ExitError{Code: 2, Message: "firerunner init: " + err.Error()}
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s\nwrote %s\n", ruleset, tests)
	return nil
}

const starterRuleset = `# Starter ruleset from firerunner init.
# Edit the zone and the expression, then run: firerunner test .
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: starter
spec:
  zone:
    name: example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          name: Zone custom rules
          scope: zone
          kind: zone
          rules:
            - ref: block-scanners
              description: Block a scanner user agent and keep evaluating nothing after it.
              expression: 'http.user_agent contains "sqlmap"'
              action: block
`

const starterTests = `# Cases for ruleset.yaml.
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: starter-tests
spec:
  ruleset: starter
  cases:
    - name: scanner is blocked
      request:
        method: GET
        url: https://example.com/
        headers:
          user-agent: sqlmap/1.8
      expect:
        action: block
        rule: block-scanners
        matched:
          - block-scanners
    - name: browser is allowed
      request:
        method: GET
        url: https://example.com/
        headers:
          user-agent: Mozilla/5.0
      expect:
        action: allow
`
