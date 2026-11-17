package lint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestWriteSARIFMatchesSchema(t *testing.T) {
	findings := []Finding{
		{ID: "unreachable-disabled", Label: LabelProven, RuleRef: "old", File: "rules.yaml", Line: 4, Column: 0, Message: "rule old is disabled"},
		{ID: "overlap", Label: LabelHeuristic, RuleRef: "b", File: "rules.yaml", Line: 9, Column: 3, Message: "overlap"},
		{ID: "note", Label: LabelHeuristic, Message: "no location"},
	}
	raw, err := WriteSARIF(findings)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "out.sarif")
	if err := WriteSARIFFile(path, findings); err != nil {
		t.Fatal(err)
	}
	if err := WriteSARIFFile("", findings); err == nil {
		t.Fatal("empty path")
	}
	if err := validateSARIF(t, raw); err != nil {
		t.Fatalf("schema: %v\n%s", err, raw)
	}
	if !strings.Contains(string(raw), "proven/unreachable-disabled") || !strings.Contains(string(raw), "heuristic/overlap") {
		t.Fatalf("%s", raw)
	}
	text := findings[0].String()
	if !strings.Contains(text, "rules.yaml:4:1") {
		t.Fatal(text)
	}
}

func validateSARIF(t *testing.T, raw []byte) error {
	t.Helper()
	schemaPath := filepath.Join(repoRoot(t), "testdata", "sarif", "sarif-2.1.0.json")
	f, err := os.Open(schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	doc, err := jsonschema.UnmarshalJSON(f)
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	const url = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	if err := c.AddResource(url, doc); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(url)
	if err != nil {
		t.Fatal(err)
	}
	var inst any
	if err := json.Unmarshal(raw, &inst); err != nil {
		t.Fatal(err)
	}
	return sch.Validate(inst)
}
