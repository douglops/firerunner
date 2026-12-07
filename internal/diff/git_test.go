package diff

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/model"
)

func TestGitShowAndWorktree(t *testing.T) {
	repo := newRepo(t)
	writeRules(t, repo, "ruleset.yaml", "block")
	git(t, repo, "add", "ruleset.yaml")
	git(t, repo, "commit", "-m", "base")
	base := strings.TrimSpace(gitOut(t, repo, "rev-parse", "HEAD"))
	writeRules(t, repo, "ruleset.yaml", "log")
	git(t, repo, "add", "ruleset.yaml")
	git(t, repo, "commit", "-m", "head")

	got, err := Open(repo, base+":ruleset.yaml", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Cleanup()
	body, err := os.ReadFile(got.Paths[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "action: block") {
		t.Fatalf("show:\n%s", body)
	}
	if _, err := Open(repo, base, nil); err == nil || !strings.Contains(err.Error(), "needs a path") {
		t.Fatalf("bare rev: %v", err)
	}
	tree, err := Open(repo, base, []string{"ruleset.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Cleanup()
	dest := t.TempDir()
	if err := exportWorktree(repo, "HEAD", "ruleset.yaml", dest); err != nil {
		t.Fatal(err)
	}
	headBody, err := os.ReadFile(filepath.Join(dest, "ruleset.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(headBody), "action: log") {
		t.Fatalf("worktree:\n%s", headBody)
	}
	listed := gitOut(t, repo, "worktree", "list")
	if strings.Contains(listed, dest) {
		t.Fatalf("worktree left behind:\n%s", listed)
	}
	if _, err := Classify(repo, "not-a-rev"); err == nil {
		t.Fatal("missing rev")
	}
	if _, err := Classify(repo, ""); err == nil {
		t.Fatal("empty spec")
	}
	if root, err := GitRoot(repo); err != nil || root == "" {
		t.Fatalf("root %s %v", root, err)
	}
	if _, err := GitRoot(""); err != nil {
		t.Fatal(err)
	}
	if _, err := GitRoot(t.TempDir()); err == nil {
		t.Fatal("non-repo")
	}
	if err := os.MkdirAll(filepath.Join(repo, "waf"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeRules(t, filepath.Join(repo, "waf"), "ruleset.yaml", "block")
	if err := os.WriteFile(filepath.Join(repo, "scope.yaml"), []byte("zones: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(t, repo, "add", "waf", "scope.yaml")
	git(t, repo, "commit", "-m", "dir")
	dirTree, err := Open(repo, "HEAD", []string{"waf"})
	if err != nil {
		t.Fatal(err)
	}
	defer dirTree.Cleanup()
	if _, err := os.Stat(filepath.Join(dirTree.Paths[0], "ruleset.yaml")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(repo, "HEAD", []string{"scope.yaml"}); err == nil {
		t.Fatal("scope file should not count as config")
	}
	outside := t.TempDir()
	rs := ruleset("shop", rule("block-scanners", "true", "block"))
	rs.Pos.File = filepath.Join(outside, "x.yaml")
	Relativize(repo, []*model.Ruleset{nil, rs}, []*model.TestSuite{{
		Pos: model.Position{File: filepath.Join(repo, "ruleset.yaml")},
		Spec: model.TestSuiteSpec{Cases: []model.Case{{
			Request: &model.Request{},
			Expect:  &model.Expectation{},
			Sequence: []model.Step{{
				Request: model.Request{},
				Expect:  model.Expectation{},
			}},
		}}},
	}})
	if rs.Pos.File != filepath.Join(outside, "x.yaml") {
		t.Fatalf("outside path rewritten: %s", rs.Pos.File)
	}
	if _, err := cleanRel("../secrets"); err == nil {
		t.Fatal("parent path")
	}
	pathSpec, err := Classify(repo, filepath.Join(repo, "ruleset.yaml"))
	if err != nil || pathSpec.Kind != "path" {
		t.Fatalf("path wins: %+v %v", pathSpec, err)
	}
}

func TestRelativize(t *testing.T) {
	root := t.TempDir()
	rs := ruleset("shop", rule("block-scanners", "true", "block"))
	rs.Spec.Phases[0].Entrypoints[0].Rules[0].Pos.File = filepath.Join(root, "ruleset.yaml")
	rs.Spec.Phases[0].Entrypoints[0].Rules[0].Source.File = filepath.Join(root, "ruleset.yaml")
	Relativize(root, []*model.Ruleset{rs}, nil)
	if rs.Spec.Phases[0].Entrypoints[0].Rules[0].Pos.File != "ruleset.yaml" || rs.Spec.Phases[0].Entrypoints[0].Rules[0].Source.File != "ruleset.yaml" {
		t.Fatalf("pos %s source %s", rs.Spec.Phases[0].Entrypoints[0].Rules[0].Pos.File, rs.Spec.Phases[0].Entrypoints[0].Rules[0].Source.File)
	}
}

func newRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	git(t, dir, "init", "-b", "main")
	git(t, dir, "config", "user.email", "firerunner-test@example.com")
	git(t, dir, "config", "user.name", "firerunner-test")
	git(t, dir, "config", "commit.gpgsign", "false")
	return dir
}

func writeRules(t *testing.T, dir, name, action string) {
	t.Helper()
	body := "apiVersion: firerunner/v1\nkind: Ruleset\nmetadata:\n  name: shop\nspec:\n  zone:\n    name: shop.example.com\n  phases:\n    - name: http_request_firewall_custom\n      entrypoints:\n        - ref: zone-custom\n          scope: zone\n          kind: zone\n          rules:\n            - ref: block-scanners\n              expression: 'http.user_agent contains \"sqlmap\"'\n              action: " + action + "\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	_ = gitOut(t, dir, args...)
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}
