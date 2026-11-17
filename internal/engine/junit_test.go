package engine

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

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
