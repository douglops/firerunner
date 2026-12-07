package model

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestExampleModelines(t *testing.T) {
	root := repoRoot(t)
	want := []byte(SchemaModeline() + "\n")
	for _, rel := range []string{
		"examples/shop.ruleset.yaml",
		"examples/shop.tests.yaml",
	} {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasPrefix(raw, want) {
			t.Fatalf("%s does not start with the schema modeline", rel)
		}
	}
}

func TestSchemaIsStable(t *testing.T) {
	first, err := SchemaJSON()
	if err != nil {
		t.Fatal(err)
	}
	second, err := SchemaJSON()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("schema generator is not stable")
	}
}

func TestSchemaMatchesFile(t *testing.T) {
	got, err := SchemaJSON()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(repoRoot(t), "schema", "firerunner-v1.schema.json")
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("schema/firerunner-v1.schema.json is stale; run make schema")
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
