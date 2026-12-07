package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/model"
	"github.com/santhosh-tekuri/jsonschema/v6"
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

func TestVersionInitAndColor(t *testing.T) {
	code, stdout, stderr := exec(t, "version")
	if code != 0 || stdout != "firerunner "+DisplayVersion()+"\n" {
		t.Fatalf("version %d %q %s", code, stdout, stderr)
	}
	dir := t.TempDir()
	code, stdout, stderr = exec(t, "init", dir)
	if code != 0 {
		t.Fatalf("init %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = exec(t, "test", dir)
	if code != 0 || !strings.Contains(stdout, "5 passed, 0 failed, 0 inconclusive") {
		t.Fatalf("starter test %d\n%s\n%s", code, stdout, stderr)
	}
	code, _, stderr = exec(t, "init", dir)
	if code != 2 || !strings.Contains(stderr, "already exists") {
		t.Fatalf("second init %d\n%s", code, stderr)
	}
	if colorizeReport("PASS  ok\n", false) != "PASS  ok\n" {
		t.Fatal("plain")
	}
	painted := colorizeReport("PASS  ok\nFAIL  no\n", true)
	if !strings.Contains(painted, colorGreen+"PASS") || !strings.Contains(painted, colorRed+"FAIL") {
		t.Fatal(painted)
	}
	if useColor(&bytes.Buffer{}, false) {
		t.Fatal("buffer is not a terminal")
	}
	t.Setenv("NO_COLOR", "1")
	if useColor(os.Stdout, false) {
		t.Fatal("NO_COLOR")
	}
}

func TestTerraformSuiteBindsToShopExample(t *testing.T) {
	root := root(t)
	tf := filepath.Join(root, "testdata", "terraform", "shop.v5.tf")
	suite := filepath.Join(root, "examples", "shop.tests.yaml")
	code, stdout, stderr := exec(t, "test", tf, suite)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "7 passed, 0 failed, 0 inconclusive") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	if !strings.Contains(stderr, "shop-example") || !strings.Contains(stderr, "shop.v5") || !strings.Contains(stderr, "bound") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	code, stdout, stderr = exec(t, "validate", tf, suite)
	if code != 0 || !strings.Contains(stdout, "validated") {
		t.Fatalf("validate %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "bound") {
		t.Fatalf("validate stderr:\n%s", stderr)
	}
	code, stdout, stderr = exec(t, "lint", tf, suite)
	if code != 0 || !strings.Contains(stdout, "no findings") {
		t.Fatalf("lint %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = exec(t, "diff", "--base", tf, "--head", tf, suite)
	if code != 0 {
		t.Fatalf("diff %d\n%s\n%s", code, stdout, stderr)
	}

	named := filepath.Join(t.TempDir(), "suite.yaml")
	raw, err := os.ReadFile(suite)
	if err != nil {
		t.Fatal(err)
	}
	body := strings.Replace(string(raw), "ruleset: shop-example", "ruleset: shop.v5", 1)
	if err := os.WriteFile(named, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = exec(t, "test", tf, named)
	if code != 0 || !strings.Contains(stdout, "7 passed, 0 failed, 0 inconclusive") {
		t.Fatalf("named suite %d\n%s\n%s", code, stdout, stderr)
	}
	if strings.Contains(stderr, "bound") {
		t.Fatalf("exact name should not bind\n%s", stderr)
	}

	code, stdout, stderr = exec(t, "test", tf, suite, "--ruleset", "shop.v5")
	if code != 0 || !strings.Contains(stderr, "binds the suite") {
		t.Fatalf("override %d\n%s\n%s", code, stdout, stderr)
	}
}

func TestUsageErrors(t *testing.T) {
	dir := t.TempDir()
	code, _, stderr := exec(t, "import", dir)
	if code != 2 || !strings.Contains(stderr, "no cloudflare_ruleset") {
		t.Fatalf("import empty %d\n%s", code, stderr)
	}
	missing := filepath.Join(dir, "missing")
	for _, cmd := range []string{"test", "lint", "validate", "import"} {
		code, _, stderr = exec(t, cmd, missing)
		if code != 2 {
			t.Fatalf("%s exit %d\n%s", cmd, code, stderr)
		}
	}
}

func TestImportCommand(t *testing.T) {
	path := filepath.Join(root(t), "testdata", "terraform", "shop.v5.tf")
	code, stdout, stderr := exec(t, "import", "--zone", "shop.example.com", "--name", "shop-example", path)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "skip-healthz") || !strings.Contains(stdout, "apiVersion") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	code, _, stderr = exec(t, "import", filepath.Join(t.TempDir(), "missing.tf"))
	if code != 2 || !strings.Contains(stderr, "firerunner import:") {
		t.Fatalf("exit %d\n%s", code, stderr)
	}
	badDir := t.TempDir()
	badPath := filepath.Join(badDir, "bad.tf")
	badHCL := `
resource "cloudflare_ruleset" "bad" {
  zone_id = "0123456789abcdef0123456789abcdef"
  name    = "bad"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    ref        = "nope"
    expression = "true"
    action     = "drop"
  }]
}
`
	if err := os.WriteFile(badPath, []byte(badHCL), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = exec(t, "import", "--zone", "shop.example.com", badPath)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "normalized YAML failed validation") || !strings.Contains(stderr, "drop") {
		t.Fatalf("invalid import %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	exposed := filepath.Join(root(t), "testdata", "terraform", "cf-terraforming", "exposed.v5.tf")
	code, stdout, stderr = exec(t, "import", "--zone", "shop.example.com", exposed)
	if code != 1 || stdout != "" || !strings.Contains(stderr, "/spec/phases") || !strings.Contains(stderr, "normalized YAML failed validation") {
		t.Fatalf("custom ruleset without phases %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	legacy := filepath.Join(root(t), "testdata", "terraform", "legacy.tf")
	code, stdout, stderr = exec(t, "import", "--zone", "shop.example.com", legacy)
	if code != 0 || !strings.Contains(stdout, "apiVersion: firerunner/v1") || !strings.Contains(stderr, "warning:") {
		t.Fatalf("legacy import %d\nstdout:\n%s\nstderr:\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = exec(t, "--help")
	if code != 0 || !strings.Contains(stdout, "firerunner init") || !strings.Contains(stdout, "does not call the Cloudflare API") {
		t.Fatalf("help %d\n%s\n%s", code, stdout, stderr)
	}
	code, _, stderr = exec(t, "test")
	if code != 2 || !strings.Contains(stderr, "firerunner:") {
		t.Fatalf("usage %d\n%s", code, stderr)
	}
}

func TestLiveGuardrails(t *testing.T) {
	examples := filepath.Join(root(t), "examples")
	code, _, stderr := exec(t, "test", examples, "--zone", "0123456789abcdef0123456789abcdef")
	if code != 2 || !strings.Contains(stderr, "require --live") {
		t.Fatalf("zone without live: %d\n%s", code, stderr)
	}
	code, _, stderr = exec(t, "test", examples, "--live")
	if code != 2 || !strings.Contains(stderr, "scope") {
		t.Fatalf("live without scope: %d\n%s", code, stderr)
	}
	scope := filepath.Join(t.TempDir(), "scope.yaml")
	body := "zones:\n  - id: \"0123456789abcdef0123456789abcdef\"\n    hostnames:\n      - shop.example.com\n"
	if err := os.WriteFile(scope, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLOUDFLARE_API_TOKEN", "super-secret-token-value")
	code, stdout, stderr := exec(t, "test", examples, "--live", "--dry-run",
		"--zone", "0123456789abcdef0123456789abcdef",
		"--hostname", "shop.example.com",
		"--scope", scope)
	if code != 0 {
		t.Fatalf("dry-run %d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{"dry-run: no request will be sent", "token: not read", "http_request_firewall_managed", "https://shop.example.com/"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "super-secret-token-value") || strings.Contains(stderr, "super-secret-token-value") {
		t.Fatal("token appeared in dry-run output")
	}
	code, _, stderr = exec(t, "test", examples, "--live",
		"--zone", "0123456789abcdef0123456789abcdef",
		"--hostname", "shop.example.com",
		"--scope", scope)
	if code != 2 || !strings.Contains(stderr, "confirm-live") {
		t.Fatalf("missing confirm %d\n%s", code, stderr)
	}
}

func TestLiveDryRunUsesInitScope(t *testing.T) {
	dir := t.TempDir()
	project := filepath.Join(dir, "starter")
	code, stdout, stderr := exec(t, "init", project)
	if code != 0 {
		t.Fatalf("init %d\n%s\n%s", code, stdout, stderr)
	}
	ruleset, err := os.ReadFile(filepath.Join(project, "ruleset.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	tests, err := os.ReadFile(filepath.Join(project, "tests.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	modeline := model.SchemaModeline() + "\n"
	if !strings.HasPrefix(string(ruleset), modeline) || !strings.HasPrefix(string(tests), modeline) {
		t.Fatal("init did not write the schema modeline on the firerunner documents")
	}
	scopeRaw, err := os.ReadFile(filepath.Join(project, "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	scope := string(scopeRaw)
	if !strings.Contains(scope, "0123456789abcdef0123456789abcdef") || !strings.Contains(scope, "example.com") {
		t.Fatalf("scope:\n%s", scope)
	}
	if strings.Contains(scope, "yaml-language-server") {
		t.Fatal("scope.yaml is not a firerunner document")
	}
	t.Setenv("CLOUDFLARE_API_TOKEN", "super-secret-token-value")
	code, stdout, stderr = exec(t, "test", project, "--live", "--dry-run",
		"--zone", "0123456789abcdef0123456789abcdef",
		"--hostname", "example.com",
		"--scope", filepath.Join(project, "scope.yaml"))
	if code != 0 {
		t.Fatalf("dry-run %d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{"dry-run: no request will be sent", "token: not read", "hostname: example.com"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "super-secret-token-value") || strings.Contains(stderr, "super-secret-token-value") {
		t.Fatal("token appeared in dry-run output")
	}
}

func TestActionUploadsOnFailureWithoutScriptInjection(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(root(t), "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"always() && (inputs.command == 'test' || inputs.command == 'diff') && inputs.junit != ''",
		"always() && (inputs.command == 'lint' || inputs.command == 'diff') && inputs.sarif != ''",
		"FR_BASE_REF: ${{ github.base_ref }}",
		"FR_COMMAND: ${{ inputs.command }}",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("action.yml missing %s", want)
		}
	}
	start := strings.Index(text, "      run: |\n")
	if start < 0 {
		t.Fatal("run script missing")
	}
	rest := text[start:]
	end := strings.Index(rest, "\n    - name:")
	if end < 0 {
		t.Fatal("run script has no following step")
	}
	script := rest[:end]
	if strings.Contains(script, "${{") {
		t.Fatalf("run script interpolates context:\n%s", script)
	}
	for _, want := range []string{`command="$FR_COMMAND"`, `paths="$FR_PATHS"`, `"$FR_BASE_REF"`, `"$FR_JUNIT"`, `"$FR_SARIF"`} {
		if !strings.Contains(script, want) {
			t.Fatalf("run script missing %s", want)
		}
	}
}

func TestActionAndCIStayOffline(t *testing.T) {
	for _, rel := range []string{"action.yml", ".github/workflows/ci.yml", ".github/workflows/action.yml", ".github/workflows/release.yml"} {
		raw, err := os.ReadFile(filepath.Join(root(t), rel))
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if strings.Contains(text, "--live") || strings.Contains(text, "CLOUDFLARE_API_TOKEN") || strings.Contains(text, "confirm-live") {
			t.Fatalf("%s mentions live mode", rel)
		}
	}
}

func TestExamplesGolden(t *testing.T) {
	examples := filepath.Join(root(t), "examples")
	code, stdout, stderr := exec(t, "test", examples)
	if code != 0 {
		t.Fatalf("test exit %d\n%s\n%s", code, stdout, stderr)
	}
	compareGolden(t, "examples-test.stdout", stdout)
	compareGolden(t, "examples-test.stderr", stderr)

	junitPath := filepath.Join(t.TempDir(), "examples.xml")
	code, _, stderr = exec(t, "test", "--junit", junitPath, examples)
	if code != 0 {
		t.Fatalf("junit exit %d\n%s", code, stderr)
	}
	junit, err := os.ReadFile(junitPath)
	if err != nil {
		t.Fatal(err)
	}
	compareGolden(t, "examples-test.junit.xml", string(junit))

	code, stdout, stderr = exec(t, "lint", examples)
	if code == 2 {
		t.Fatalf("lint exit %d\n%s\n%s", code, stdout, stderr)
	}
	compareGolden(t, "examples-lint.stdout", stdout)

	sarifPath := filepath.Join(t.TempDir(), "examples.sarif")
	code, _, stderr = exec(t, "lint", "--sarif", sarifPath, examples)
	if code == 2 {
		t.Fatalf("sarif exit %d\n%s", code, stderr)
	}
	raw, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	compareGolden(t, "examples-lint.sarif", string(raw))
	if err := validateSARIFFile(t, raw); err != nil {
		t.Fatal(err)
	}
}

func compareGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join(root(t), "testdata", "golden", name)
	if os.Getenv("UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Fatalf("golden %s mismatch\n--- got ---\n%s", name, got)
	}
}

func validateSARIFFile(t *testing.T, raw []byte) error {
	t.Helper()
	f, err := os.Open(filepath.Join(root(t), "testdata", "sarif", "sarif-2.1.0.json"))
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		return err
	}
	c := jsonschema.NewCompiler()
	const url = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	if err := c.AddResource(url, doc); err != nil {
		return err
	}
	sch, err := c.Compile(url)
	if err != nil {
		return err
	}
	var inst any
	if err := json.Unmarshal(raw, &inst); err != nil {
		return err
	}
	return sch.Validate(inst)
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

func TestInitFreePlanFromAndPlanFlag(t *testing.T) {
	dir := t.TempDir()
	code, stdout, stderr := exec(t, "init", "--free-plan", dir)
	if code != 0 {
		t.Fatalf("free init %d\n%s\n%s", code, stdout, stderr)
	}
	rules, err := os.ReadFile(filepath.Join(dir, "ruleset.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rules), "period: 10") || strings.Contains(string(rules), "period: 60") {
		t.Fatalf("ruleset:\n%s", rules)
	}
	code, stdout, stderr = exec(t, "test", dir)
	if code != 0 || !strings.Contains(stdout, "5 passed") {
		t.Fatalf("free test %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = exec(t, "lint", "--plan", "free", dir)
	if code != 0 || !strings.Contains(stdout, "no findings") {
		t.Fatalf("free lint %d\n%s\n%s", code, stdout, stderr)
	}
	code, _, stderr = exec(t, "lint", "--plan", "pro", dir)
	if code != 2 || !strings.Contains(stderr, "--plan must be free") {
		t.Fatalf("bad plan %d\n%s", code, stderr)
	}

	from := t.TempDir()
	code, stdout, stderr = exec(t, "init", "--from", filepath.Join(root(t), "examples", "shop.ruleset.yaml"), "--zone", "shop.example.com", from)
	if code != 0 {
		t.Fatalf("from %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "skipped") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	code, stdout, stderr = exec(t, "test", from)
	if code != 0 || !strings.Contains(stdout, "skipped") || strings.Contains(stdout, "FAIL") {
		t.Fatalf("from test %d\n%s\n%s", code, stdout, stderr)
	}
	code, _, stderr = exec(t, "validate", "--plan", "free", from)
	if code != 0 || !strings.Contains(stderr, "Free plan") {
		t.Fatalf("validate plan %d\n%s", code, stderr)
	}
	code, stdout, _ = exec(t, "lint", "--plan", "free", filepath.Join(root(t), "examples"))
	if code != 1 || !strings.Contains(stdout, "free-bot-score") || !strings.Contains(stdout, "free-managed-ruleset") {
		t.Fatalf("lint plan %d\n%s", code, stdout)
	}

	code, _, stderr = exec(t, "init", "--from", filepath.Join(root(t), "testdata", "terraform", "cf-terraforming"), "--zone", "shop.example.com", t.TempDir())
	if code != 1 || !strings.Contains(stderr, "duplicate rule ref") {
		t.Fatalf("mixed provider versions %d\n%s", code, stderr)
	}
	tf := t.TempDir()
	code, stdout, stderr = exec(t, "init", "--from", filepath.Join(root(t), "testdata", "terraform", "cf-terraforming", "custom.v5.tf"), "--zone", "shop.example.com", "--name", "exported", tf)
	if code != 0 {
		t.Fatalf("tf %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, stderr = exec(t, "test", tf)
	if code != 0 || strings.Contains(stdout, "FAIL") {
		t.Fatalf("tf test %d\n%s\n%s", code, stdout, stderr)
	}
	wf, err := os.ReadFile(filepath.Join(tf, ".github", "workflows", "firerunner.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(wf), "douglops/firerunner@v0.2.1") || !strings.Contains(string(wf), "secrets.CLOUDFLARE_API_TOKEN") {
		t.Fatalf("workflow:\n%s", wf)
	}
	for _, line := range strings.Split(string(wf), "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.Contains(trim, "CLOUDFLARE_API_TOKEN") || strings.Contains(trim, "--live") {
			t.Fatalf("workflow line %s", line)
		}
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
