package load

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/model"
)

func TestDesignEmbedsExamples(t *testing.T) {
	root := repoRoot(t)
	design, err := os.ReadFile(filepath.Join(root, "docs", "DESIGN.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"examples/shop.ruleset.yaml",
		"examples/shop.tests.yaml",
	} {
		body, err := os.ReadFile(filepath.Join(root, name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(design, body) {
			t.Errorf("docs/DESIGN.md does not contain %s verbatim", name)
		}
	}
}

func TestExampleValidates(t *testing.T) {
	root := repoRoot(t)
	result, err := ValidatePaths([]string{filepath.Join(root, "examples")})
	if err != nil {
		t.Fatal(err)
	}
	if model.HasErrors(result.Diags) || len(result.Diags) != 0 {
		for _, d := range result.Diags {
			t.Error(d.String())
		}
		t.Fatalf("example produced %d diagnostics", len(result.Diags))
	}
	if result.Documents != 2 || result.Files != 2 {
		t.Fatalf("documents=%d files=%d", result.Documents, result.Files)
	}
}

func TestExampleRecordsSource(t *testing.T) {
	root := repoRoot(t)
	path := filepath.Join(root, "examples", "shop.ruleset.yaml")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	docs, diags := parseDocuments(path, data)
	if model.HasErrors(diags) {
		t.Fatalf("schema errors: %v", diags)
	}
	rs := docs[0].(*model.Ruleset)
	rule := rs.Spec.Phases[0].Entrypoints[0].Rules[0]
	if rule.Source.File != path || rule.Source.Line == 0 {
		t.Fatalf("source not filled: %+v", rule.Source)
	}
	execute := rs.Spec.Phases[2].Entrypoints[0].Rules[1]
	if execute.Ref != "execute-cloudflare-managed" {
		t.Fatalf("unexpected rule %s", execute.Ref)
	}
	if execute.Source.Terraform == "" || execute.Source.File != path || execute.Source.Line == 0 {
		t.Fatalf("execute source = %+v", execute.Source)
	}
}

func TestMissingActionNamesTheField(t *testing.T) {
	root := repoRoot(t)
	path := filepath.Join(root, "testdata", "invalid", "missing-action.yaml")
	result, err := ValidatePaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if !model.HasErrors(result.Diags) {
		t.Fatal("expected errors")
	}
	text := join(result.Diags)
	if !strings.Contains(text, "action") || !strings.Contains(text, "missing-action.yaml:") {
		t.Fatalf("unclear diagnostic:\n%s", text)
	}
}

func TestPhaseOrder(t *testing.T) {
	root := repoRoot(t)
	result, err := ValidatePaths([]string{filepath.Join(root, "testdata", "invalid", "phase-order.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	text := join(result.Diags)
	if !strings.Contains(text, "out of Cloudflare order") {
		t.Fatalf("diagnostic:\n%s", text)
	}
}

func TestRateLimitRequiresColo(t *testing.T) {
	path := writeTemp(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: colo
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_ratelimit
      entrypoints:
        - ref: zone-rl
          scope: zone
          kind: zone
          rules:
            - ref: login
              expression: "true"
              action: block
              ratelimit:
                characteristics:
                  - ip.src
                period: 60
                requests_per_period: 5
                mitigation_timeout: 60
`)
	result, err := ValidatePaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	text := join(result.Diags)
	if !strings.Contains(text, "cf.colo.id") {
		t.Fatalf("diagnostic:\n%s", text)
	}
}

func TestRateLimitWindowAndSkipFlag(t *testing.T) {
	path := writeTemp(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: shop
spec:
  zone:
    name: shop.example.com
  skip:
    account_phases_propagate_to_zone: false
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: log-all
              expression: "true"
              action: log
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: shop-tests
spec:
  ruleset: shop
  rate_limit:
    window: fixed
  cases:
    - name: sliding override
      rate_limit:
        window: sliding
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: allow
`)
	result, err := ValidatePaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if model.HasErrors(result.Diags) || len(result.Diags) != 0 {
		t.Fatalf("diagnostics:\n%s", join(result.Diags))
	}

	bad := writeTemp(t, `
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: bad-window
spec:
  ruleset: shop
  cases:
    - name: nope
      rate_limit:
        window: rolling
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: allow
`)
	result, err = ValidatePaths([]string{bad})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(join(result.Diags), "window") {
		t.Fatalf("diagnostic:\n%s", join(result.Diags))
	}
}

func TestUnorderedPhaseWarns(t *testing.T) {
	path := writeTemp(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: cache
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_response_cache_settings
      entrypoints:
        - ref: cache
          scope: zone
          kind: zone
          rules:
            - ref: note
              expression: "true"
              action: log
`)
	result, err := ValidatePaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if model.HasErrors(result.Diags) {
		t.Fatalf("expected a warning only:\n%s", join(result.Diags))
	}
	if !strings.Contains(join(result.Diags), "does not give it an order") {
		t.Fatalf("diagnostic:\n%s", join(result.Diags))
	}
}

func TestExpressionParseError(t *testing.T) {
	path := writeTemp(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: bad-expr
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
            - ref: broken
              expression: 'http.request.uri.path eq'
              action: log
`)
	result, err := ValidatePaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	text := join(result.Diags)
	if !strings.Contains(text, "broken") || !strings.Contains(text, "expression") || !strings.Contains(text, ":") {
		t.Fatalf("diagnostic:\n%s", text)
	}
	if !model.HasErrors(result.Diags) {
		t.Fatal("expected a parse error")
	}
}

func TestRefusesEnvFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("TOKEN=secret-value\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := ValidatePaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	text := join(result.Diags)
	if !strings.Contains(text, "refusing to read .env") {
		t.Fatalf("diagnostic:\n%s", text)
	}
	if strings.Contains(text, "secret-value") {
		t.Fatal("diagnostic included the file contents")
	}
}

func writeTemp(t *testing.T, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "doc.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func join(diags []model.Diagnostic) string {
	var b strings.Builder
	for _, d := range diags {
		b.WriteString(d.String())
		b.WriteByte('\n')
	}
	return b.String()
}

func TestScopeFileIsNotARuleset(t *testing.T) {
	dir := t.TempDir()
	rules := []byte(`apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: tiny
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone
          scope: zone
          kind: zone
          rules:
            - ref: block
              expression: "true"
              action: block
`)
	if err := os.WriteFile(filepath.Join(dir, "ruleset.yaml"), rules, 0o644); err != nil {
		t.Fatal(err)
	}
	scope := []byte("zones:\n  - id: \"0123456789abcdef0123456789abcdef\"\n    hostnames:\n      - shop.example.com\n")
	if err := os.WriteFile(filepath.Join(dir, "scope.yaml"), scope, 0o644); err != nil {
		t.Fatal(err)
	}
	result, err := ValidatePaths([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if model.HasErrors(result.Diags) || result.Files != 1 || result.Documents != 1 {
		t.Fatalf("files=%d docs=%d diags=%v", result.Files, result.Documents, result.Diags)
	}
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
