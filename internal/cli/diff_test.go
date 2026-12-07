package cli

import (
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiffFixture(t *testing.T) {
	root := root(t)
	base := filepath.Join(root, "testdata", "diff", "base")
	head := filepath.Join(root, "testdata", "diff", "head")
	traffic := filepath.Join(root, "testdata", "diff", "traffic.yaml")
	dir := t.TempDir()
	junitPath := filepath.Join(dir, "diff.xml")
	sarifPath := filepath.Join(dir, "diff.sarif")
	code, stdout, stderr := exec(t, "diff", "--base", base, "--head", head, "--format", "markdown", "--junit", junitPath, "--sarif", sarifPath, "--trace", traffic)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	for _, want := range []string{"<!-- firerunner-diff -->", "nikto reaches the origin on the base", "block-scanners", "<details>", "Offline traces", "dead-admin"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("missing %q\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "sqlmap is blocked") && strings.Contains(stdout, "sqlmap is blocked |") {
		t.Fatal("unchanged sqlmap case was listed as a verdict change")
	}
	junit, err := os.ReadFile(junitPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(junit), "nikto reaches the origin on the base") || !strings.Contains(string(junit), "<failure") {
		t.Fatalf("junit:\n%s", junit)
	}
	if !strings.Contains(string(junit), "sqlmap is blocked") {
		t.Fatalf("junit missing unchanged case:\n%s", junit)
	}
	sarif, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(sarif)
	for _, want := range []string{"heuristic/behavior-changed", "heuristic/rule-modified", "heuristic/rule-added", "heuristic/rule-removed", "proven/shadowed-same-expression"} {
		if !strings.Contains(text, want) {
			t.Fatalf("sarif missing %s\n%s", want, text)
		}
	}
	if err := validateSARIFFile(t, sarif); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = exec(t, "diff", "--base", base, "--head", head, "--fail-on-change", "--format", "json", traffic)
	if code != 3 {
		t.Fatalf("fail-on-change exit %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, `"behavior_changed": true`) {
		t.Fatalf("json:\n%s", stdout)
	}
	code, _, stderr = exec(t, "diff", "--base", base, "--head", base, "--fail-on-change", traffic)
	if code != 0 {
		t.Fatalf("same tree exit %d\n%s", code, stderr)
	}
}

func TestDiffUsageAndProbes(t *testing.T) {
	code, _, stderr := exec(t, "diff", "--format", "xml", "--base", "a", "--head", "b")
	if code != 2 || !strings.Contains(stderr, "unknown format") {
		t.Fatalf("format %d\n%s", code, stderr)
	}
	code, _, stderr = exec(t, "diff")
	if code != 2 {
		t.Fatalf("missing flags %d\n%s", code, stderr)
	}
	dir := t.TempDir()
	broken := filepath.Join(dir, "broken.yaml")
	body := "apiVersion: firerunner/v1\nkind: Ruleset\nmetadata:\n  name: tiny\nspec:\n  zone:\n    name: shop.example.com\n  phases:\n    - name: http_request_firewall_custom\n      entrypoints:\n        - ref: zone-custom\n          scope: zone\n          kind: zone\n          rules:\n            - ref: block-admin\n              expression: 'true'\n"
	if err := os.WriteFile(broken, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "other.yaml")
	if err := os.WriteFile(other, []byte(strings.Replace(body, "expression: 'true'\n", "expression: 'true'\n              action: block\n", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = exec(t, "diff", "--base", broken, "--head", other)
	if code != 1 {
		t.Fatalf("invalid exit %d\n%s", code, stderr)
	}
	base := filepath.Join(root(t), "testdata", "diff", "base")
	head := filepath.Join(root(t), "testdata", "diff", "head")
	code, stdout, stderr := exec(t, "diff", "--base", base, "--head", head, "--probes")
	if code != 0 || !strings.Contains(stdout, "block-admin") {
		t.Fatalf("probes %d\n%s\n%s", code, stdout, stderr)
	}
	code, stdout, _ = exec(t, "--help")
	if code != 0 || !strings.Contains(stdout, "firerunner diff") {
		t.Fatalf("help %d\n%s", code, stdout)
	}
}

func TestDiffTerraform(t *testing.T) {
	base := t.TempDir()
	head := t.TempDir()
	tf := `resource "cloudflare_ruleset" "zone_custom" {
  zone_id = "zone-shop"
  name    = "Zone custom rules"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    ref        = "block-scanners"
    expression = "http.user_agent contains \"sqlmap\""
    action     = "block"
    enabled    = true
  }]
}
`
	if err := os.WriteFile(filepath.Join(base, "rules.tf"), []byte(tf), 0o644); err != nil {
		t.Fatal(err)
	}
	headTF := strings.Replace(tf, `contains \"sqlmap\"`, `contains \"sqlmap\" or http.user_agent contains \"nikto\"`, 1)
	if err := os.WriteFile(filepath.Join(head, "rules.tf"), []byte(headTF), 0o644); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := exec(t, "diff", "--base", base, "--head", head, "--fail-on-change")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "modified") || !strings.Contains(stdout, "block-scanners") || !strings.Contains(stdout, "expression") {
		t.Fatalf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	if !strings.Contains(stdout, "no behavior change") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestDiffGitRevision(t *testing.T) {
	repo := t.TempDir()
	gitCmd(t, repo, "init", "-b", "main")
	gitCmd(t, repo, "config", "user.email", "firerunner-test@example.com")
	gitCmd(t, repo, "config", "user.name", "firerunner-test")
	gitCmd(t, repo, "config", "commit.gpgsign", "false")
	body := func(action, expr string) string {
		return "apiVersion: firerunner/v1\nkind: Ruleset\nmetadata:\n  name: shop\nspec:\n  zone:\n    name: shop.example.com\n  phases:\n    - name: http_request_firewall_custom\n      entrypoints:\n        - ref: zone-custom\n          scope: zone\n          kind: zone\n          rules:\n            - ref: block-scanners\n              expression: '" + expr + "'\n              action: " + action + "\n"
	}
	if err := os.WriteFile(filepath.Join(repo, "ruleset.yaml"), []byte(body("block", `http.user_agent contains "sqlmap"`)), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "add", "ruleset.yaml")
	gitCmd(t, repo, "commit", "-m", "base")
	if err := os.WriteFile(filepath.Join(repo, "ruleset.yaml"), []byte(body("log", `http.user_agent contains "sqlmap"`)), 0o644); err != nil {
		t.Fatal(err)
	}
	gitCmd(t, repo, "add", "ruleset.yaml")
	gitCmd(t, repo, "commit", "-m", "head")
	t.Chdir(repo)
	code, stdout, stderr := exec(t, "diff", "--base", "HEAD~1", "--head", "HEAD", "--fail-on-change", "ruleset.yaml")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "modified") || !strings.Contains(stdout, "action") || !strings.Contains(stdout, "no behavior change") {
		t.Fatalf("stdout:\n%s\nstderr:\n%s", stdout, stderr)
	}
	code, _, stderr = exec(t, "diff", "--base", "not-a-real-revision", "--head", "HEAD", "ruleset.yaml")
	if code != 2 {
		t.Fatalf("bad rev %d\n%s", code, stderr)
	}
}

func TestActionPRSummaryContract(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(root(t), "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{"pr-summary", "GITHUB_STEP_SUMMARY", "firerunner-diff", "pull_request", "Fork pull request", "fail-on-change"} {
		if !strings.Contains(text, want) {
			t.Fatalf("action.yml missing %s", want)
		}
	}
	wf, err := os.ReadFile(filepath.Join(root(t), ".github", "workflows", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(wf)
	for _, want := range []string{"testdata/diff/base", "testdata/diff/head", "testdata/diff/traffic.yaml", "pull-requests: write", "pr-summary"} {
		if !strings.Contains(body, want) {
			t.Fatalf("workflow missing %s", want)
		}
	}
}

func gitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := osexec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}
