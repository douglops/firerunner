package model

import (
	"bytes"
	"encoding/json"

	"github.com/invopop/jsonschema"
)

// schemaCatalog exists so one reflection pass emits both document types.
type schemaCatalog struct {
	Ruleset   Ruleset   `json:"Ruleset"`
	TestSuite TestSuite `json:"TestSuite"`
}

// Schema builds the firerunner/v1 JSON Schema from the Go types.
func Schema() *jsonschema.Schema {
	r := &jsonschema.Reflector{
		Anonymous:                  true,
		ExpandedStruct:             true,
		RequiredFromJSONSchemaTags: true,
		AllowAdditionalProperties:  false,
	}
	reflected := r.Reflect(&schemaCatalog{})
	defs := reflected.Definitions
	delete(defs, "schemaCatalog")
	return &jsonschema.Schema{
		Version: jsonschema.Version,
		ID:      "https://github.com/nullniverse/firerunner/schema/firerunner-v1.schema.json",
		Title:   "Firerunner document",
		Description: "Firerunner v1 configuration. Generated from internal/model. " +
			"Do not edit schema/firerunner-v1.schema.json by hand; run make schema.",
		OneOf: []*jsonschema.Schema{
			{Ref: "#/$defs/Ruleset"},
			{Ref: "#/$defs/TestSuite"},
		},
		Definitions: defs,
	}
}

// SchemaJSON returns the canonical JSON Schema document.
func SchemaJSON() ([]byte, error) {
	raw, err := json.MarshalIndent(Schema(), "", "  ")
	if err != nil {
		return nil, err
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		raw = append(raw, '\n')
	}
	return raw, nil
}

func (PhaseName) JSONSchema() *jsonschema.Schema {
	return enumString(
		"Cloudflare ruleset phase. Ordered HTTP phases must appear in Cloudflare's order.",
		PhaseNames(),
	)
}

func enumString(desc string, values []string) *jsonschema.Schema {
	enum := make([]any, len(values))
	for i, v := range values {
		enum[i] = v
	}
	return &jsonschema.Schema{
		Type:        "string",
		Enum:        enum,
		Description: desc,
	}
}
