package cli

import (
	"bytes"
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

func TestStubsExit2(t *testing.T) {
	for _, name := range []string{"test", "import", "lint"} {
		code, _, stderr := exec(t, name)
		if code != 2 {
			t.Fatalf("%s exit %d\n%s", name, code, stderr)
		}
		if !strings.Contains(stderr, "not implemented") {
			t.Fatalf("%s stderr:\n%s", name, stderr)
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
