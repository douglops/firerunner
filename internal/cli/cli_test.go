package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateExamples(t *testing.T) {
	code, stdout, stderr := exec(t, "validate", filepath.Join(root(t), "examples"))
	if code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if stderr != "" {
		t.Fatalf("stderr:\n%s", stderr)
	}
	if !strings.Contains(stdout, "validated 2 documents in 2 files") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestValidateBrokenExample(t *testing.T) {
	code, _, stderr := exec(t, "validate", filepath.Join(root(t), "testdata", "invalid", "missing-action.yaml"))
	if code != 1 {
		t.Fatalf("exit %d\nstderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "action") || !strings.Contains(stderr, "missing-action.yaml:") {
		t.Fatalf("stderr:\n%s", stderr)
	}
}

func TestTestExamples(t *testing.T) {
	code, stdout, stderr := exec(t, "test", filepath.Join(root(t), "examples"))
	if code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "7 passed, 0 failed, 0 inconclusive") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	if !strings.Contains(stdout, "PASS  sixth login POST in a minute is rate limited") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	if !strings.Contains(stderr, "count >= requests_per_period") {
		t.Fatalf("stderr:\n%s", stderr)
	}
}

func TestTestWrongExpectation(t *testing.T) {
	dir := t.TempDir()
	body := `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: tiny
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: block-admin
              expression: 'http.request.uri.path eq "/admin"'
              action: block
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: tiny-tests
spec:
  ruleset: tiny
  cases:
    - name: expects a block
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: block
        rule: block-admin
`
	path := filepath.Join(dir, "tiny.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := exec(t, "test", path)
	if code != 1 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "expected action block, got allow") || !strings.Contains(stdout, "trace:") || !strings.Contains(stdout, "block-admin") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestJUnitAndSARIF(t *testing.T) {
	dir := t.TempDir()
	body := `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: tiny
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: block-admin
              expression: 'http.request.uri.path eq "/admin"'
              action: block
            - ref: off
              expression: "true"
              action: log
              enabled: false
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: tiny-tests
spec:
  ruleset: tiny
  cases:
    - name: homepage is not admin
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: block
        rule: block-admin
`
	path := filepath.Join(dir, "tiny.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	junitPath := filepath.Join(dir, "out.xml")
	code, _, _ := exec(t, "test", "--junit", junitPath, path)
	if code != 1 {
		t.Fatalf("test exit %d", code)
	}
	junit, err := os.ReadFile(junitPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(junit), `name="homepage is not admin"`) {
		t.Fatalf("junit:\n%s", junit)
	}
	sarifPath := filepath.Join(dir, "out.sarif")
	code, _, _ = exec(t, "lint", "--sarif", sarifPath, path)
	if code != 1 {
		t.Fatalf("lint exit %d", code)
	}
	sarif, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(sarif)
	if !strings.Contains(text, "proven/unreachable-disabled") || !strings.Contains(text, "startLine") {
		t.Fatalf("sarif:\n%s", text)
	}
}

func TestLintExamplesRuns(t *testing.T) {
	code, stdout, stderr := exec(t, "lint", filepath.Join(root(t), "examples"))
	if code == 2 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	if strings.Contains(stdout, "skip-healthz") && strings.Contains(stdout, "overbroad") {
		t.Fatalf("skip-healthz was flagged over-broad:\n%s", stdout)
	}
}

func exec(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	cmd := NewRoot()
	cmd.SetArgs(args)
	code := run(cmd, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func root(t *testing.T) string {
	t.Helper()
	return filepath.Clean(filepath.Join("..", ".."))
}
