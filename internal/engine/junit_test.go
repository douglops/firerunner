package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func failureBody(t *testing.T, doc, name string) string {
	t.Helper()
	needle := `name="` + name + `"`
	i := strings.Index(doc, needle)
	if i < 0 {
		t.Fatalf("missing case %s\n%s", name, doc)
	}
	rest := doc[i:]
	start := strings.Index(rest, "<failure")
	end := strings.Index(rest, "</failure>")
	if start < 0 || end < 0 || end < start {
		t.Fatalf("case %s has no failure body\n%s", name, rest)
	}
	return rest[start : end+len("</failure>")]
}

func TestWriteJUnit(t *testing.T) {
	rep := Report{Cases: []CaseResult{
		{Name: "ok", Suite: "s", Status: StatusPass},
		{Name: "bad", Suite: "s", Status: StatusFail, Failures: []string{"expected block"}},
		{Name: "maybe", Status: StatusInconclusive, Failures: []string{"unknown"}},
	}}
	var b strings.Builder
	if err := WriteJUnit(&b, rep); err != nil {
		t.Fatal(err)
	}
	text := b.String()
	for _, want := range []string{`name="bad"`, `name="maybe"`, "expected block", "testsuites"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
	bad := failureBody(t, text, "bad")
	if !strings.Contains(bad, "expected block") || !strings.Contains(bad, "0 passed, 1 failed, 0 inconclusive") {
		t.Fatalf("bad failure body:\n%s", bad)
	}
	if strings.Contains(bad, "0 passed, 0 failed, 0 inconclusive") {
		t.Fatalf("bad failure body still has zero counts:\n%s", bad)
	}
	maybe := failureBody(t, text, "maybe")
	if !strings.Contains(maybe, "unknown") || !strings.Contains(maybe, "0 passed, 0 failed, 1 inconclusive") {
		t.Fatalf("maybe failure body:\n%s", maybe)
	}
	path := filepath.Join(t.TempDir(), "out.xml")
	if err := WriteJUnitFile(path, rep); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "maybe") {
		t.Fatalf("file %v %s", err, raw)
	}
	if err := WriteJUnitFile("", rep); err == nil {
		t.Fatal("empty path")
	}
	if Warnings(rep) != nil {
		t.Fatal("no warnings")
	}
	rep.Cases[0].Warnings = []string{"careful"}
	if len(Warnings(rep)) != 1 {
		t.Fatal(Warnings(rep))
	}
}
