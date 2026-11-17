// Package schema publishes the generated firerunner/v1 JSON Schema.
package schema

import _ "embed"

// Document is schema/firerunner-v1.schema.json.
// Regenerate it with `make schema`.
//
//go:embed firerunner-v1.schema.json
var Document []byte
