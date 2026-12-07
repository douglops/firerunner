// Package load reads firerunner/v1 YAML, checks it against the generated JSON
// Schema, and runs the semantic checks in internal/model.
//
// scope.yaml and scope.yml are live-mode allowlists, not firerunner documents.
// The walker skips those names. Live mode reads them only through --scope.
package load

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/schema"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
	"gopkg.in/yaml.v3"
)

// SchemaURL is the canonical id of the published JSON Schema.
// It matches model.SchemaID, the document $id, so the compiler and the file agree.
const SchemaURL = model.SchemaID

// Result is the outcome of validating one or more paths.
type Result struct {
	Files     int
	Documents int
	Diags     []model.Diagnostic
	Rulesets  []*model.Ruleset
	Suites    []*model.TestSuite
}

// ValidatePaths validates every YAML file at the given files and directories,
// including which ruleset each TestSuite names.
func ValidatePaths(paths []string) (Result, error) {
	return readPaths(paths, true)
}

// ReadPaths loads YAML and checks the schema. It does not check that a
// TestSuite names a loaded ruleset. test, lint, diff, and validate call
// model.ValidateLoaded after Terraform rulesets have been merged in.
func ReadPaths(paths []string) (Result, error) {
	return readPaths(paths, false)
}

func readPaths(paths []string, checkSuites bool) (Result, error) {
	if len(paths) == 0 {
		return Result{}, errors.New("at least one file or directory is required")
	}
	var files []string
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			files = append(files, path)
			continue
		}
		found, err := yamlFiles(path)
		if err != nil {
			return Result{}, err
		}
		if len(found) == 0 {
			return Result{}, fmt.Errorf("no YAML files in %s", path)
		}
		files = append(files, found...)
	}
	sort.Strings(files)

	var result Result
	result.Files = len(files)
	var rulesets []*model.Ruleset
	var suites []*model.TestSuite
	for _, path := range files {
		docs, diags := loadFile(path)
		result.Diags = append(result.Diags, diags...)
		for _, doc := range docs {
			result.Documents++
			switch body := doc.(type) {
			case *model.Ruleset:
				rulesets = append(rulesets, body)
				result.Rulesets = append(result.Rulesets, body)
			case *model.TestSuite:
				suites = append(suites, body)
				result.Suites = append(result.Suites, body)
			}
		}
	}
	if checkSuites {
		result.Diags = append(result.Diags, model.ValidateBundle(rulesets, suites)...)
	}
	return result, nil
}

// ValidateYAML checks documents in data the way ValidatePaths checks a file.
// name is the path printed in diagnostics. Schema failures and semantic
// errors are both diagnostics. The caller decides whether warnings fail.
func ValidateYAML(name string, data []byte) (Result, error) {
	if strings.TrimSpace(name) == "" {
		name = "<input>"
	}
	docs, diags := parseDocuments(name, data)
	var result Result
	result.Files = 1
	result.Diags = append(result.Diags, diags...)
	var rulesets []*model.Ruleset
	var suites []*model.TestSuite
	for _, doc := range docs {
		result.Documents++
		switch body := doc.(type) {
		case *model.Ruleset:
			rulesets = append(rulesets, body)
			result.Rulesets = append(result.Rulesets, body)
		case *model.TestSuite:
			suites = append(suites, body)
			result.Suites = append(result.Suites, body)
		}
	}
	result.Diags = append(result.Diags, model.ValidateBundle(rulesets, suites)...)
	return result, nil
}

func yamlFiles(root string) ([]string, error) {
	var out []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			switch name {
			case "node_modules", "bin", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(name, ".") || isEnvFile(name) || isLiveScopeFile(name) {
			return nil
		}
		switch strings.ToLower(filepath.Ext(name)) {
		case ".yaml", ".yml":
			out = append(out, path)
		}
		return nil
	})
	return out, err
}

// isLiveScopeFile reports the conventional live-mode allowlist names.
// Those files are not firerunner/v1 documents. See docs/DESIGN.md.
func isLiveScopeFile(name string) bool {
	switch strings.ToLower(name) {
	case "scope.yaml", "scope.yml":
		return true
	default:
		return false
	}
}

func loadFile(path string) ([]any, []model.Diagnostic) {
	if isEnvFile(filepath.Base(path)) {
		return nil, []model.Diagnostic{{
			Severity: model.SevError,
			File:     path,
			Message:  "refusing to read .env",
		}}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, []model.Diagnostic{{
			Severity: model.SevError,
			File:     path,
			Message:  err.Error(),
		}}
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, []model.Diagnostic{{
			Severity: model.SevError,
			File:     path,
			Message:  err.Error(),
		}}
	}
	return parseDocuments(path, data)
}

func parseDocuments(path string, data []byte) ([]any, []model.Diagnostic) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var docs []any
	var diags []model.Diagnostic
	saw := false
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		saw = true
		if err != nil {
			diags = append(diags, model.Diagnostic{
				Severity: model.SevError,
				File:     path,
				Message:  strings.TrimPrefix(err.Error(), "yaml: "),
			})
			break
		}
		doc, docDiags := parseNode(path, &node)
		diags = append(diags, docDiags...)
		if doc != nil {
			docs = append(docs, doc)
		}
	}
	if !saw {
		diags = append(diags, model.Diagnostic{
			Severity: model.SevError,
			File:     path,
			Message:  "file is empty",
		})
	}
	return docs, diags
}

func parseNode(path string, node *yaml.Node) (any, []model.Diagnostic) {
	root := unwrap(node)
	if root == nil || root.Tag == "!!null" || root.Kind == 0 {
		return nil, []model.Diagnostic{{
			Severity: model.SevError,
			File:     path,
			Line:     lineOf(node),
			Column:   colOf(node),
			Message:  "empty document",
		}}
	}
	var diags []model.Diagnostic
	diags = append(diags, duplicateKeys(path, root)...)

	kindNode := mappingValue(root, "kind")
	kind := scalar(kindNode)
	defName := ""
	switch kind {
	case model.KindRuleset:
		defName = "Ruleset"
	case model.KindTestSuite:
		defName = "TestSuite"
	default:
		pos := at(path, kindNode)
		if kindNode == nil {
			pos = at(path, root)
		}
		msg := "kind must be Ruleset or TestSuite"
		if kind != "" {
			msg = fmt.Sprintf("kind %q must be Ruleset or TestSuite", kind)
		}
		return nil, append(diags, model.Diagnostic{
			Severity: model.SevError,
			File:     pos.File,
			Line:     pos.Line,
			Column:   pos.Column,
			Message:  msg,
		})
	}

	var generic any
	if err := root.Decode(&generic); err != nil {
		return nil, append(diags, model.Diagnostic{
			Severity: model.SevError,
			File:     path,
			Line:     root.Line,
			Column:   root.Column,
			Message:  err.Error(),
		})
	}
	locs := map[string]model.Position{}
	indexPositions(path, root, nil, locs)
	schemaDiags, err := validateSchema(defName, generic, path, locs)
	if err != nil {
		return nil, append(diags, model.Diagnostic{
			Severity: model.SevError,
			File:     path,
			Message:  err.Error(),
		})
	}
	diags = append(diags, schemaDiags...)
	if model.HasErrors(schemaDiags) {
		return nil, diags
	}

	switch kind {
	case model.KindRuleset:
		var rs model.Ruleset
		if err := root.Decode(&rs); err != nil {
			return nil, append(diags, decodeDiag(path, root, err))
		}
		annotateRuleset(path, root, &rs)
		return &rs, diags
	default:
		var ts model.TestSuite
		if err := root.Decode(&ts); err != nil {
			return nil, append(diags, decodeDiag(path, root, err))
		}
		annotateSuite(path, root, &ts)
		return &ts, diags
	}
}

func validateSchema(defName string, instance any, path string, locs map[string]model.Position) ([]model.Diagnostic, error) {
	sch, err := compile(defName)
	if err != nil {
		return nil, err
	}
	err = sch.Validate(instance)
	if err == nil {
		return nil, nil
	}
	var ve *jsonschema.ValidationError
	if !errors.As(err, &ve) {
		return []model.Diagnostic{{
			Severity: model.SevError,
			File:     path,
			Message:  err.Error(),
		}}, nil
	}
	printer := message.NewPrinter(language.English)
	var diags []model.Diagnostic
	seen := map[string]bool{}
	for _, leaf := range leaves(ve) {
		msg := leaf.ErrorKind.LocalizedString(printer)
		pos := lookupPos(path, locs, leaf.InstanceLocation)
		ptr := pointer(leaf.InstanceLocation)
		if ptr != "" {
			msg = ptr + ": " + msg
		}
		key := fmt.Sprintf("%s:%d:%d:%s", pos.File, pos.Line, pos.Column, msg)
		if seen[key] {
			continue
		}
		seen[key] = true
		diags = append(diags, model.Diagnostic{
			Severity: model.SevError,
			File:     pos.File,
			Line:     pos.Line,
			Column:   pos.Column,
			Message:  msg,
		})
	}
	if len(diags) == 0 {
		diags = append(diags, model.Diagnostic{
			Severity: model.SevError,
			File:     path,
			Message:  ve.Error(),
		})
	}
	return diags, nil
}

func compile(defName string) (*jsonschema.Schema, error) {
	var doc any
	if err := json.Unmarshal(schema.Document, &doc); err != nil {
		return nil, fmt.Errorf("embedded schema: %w", err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(SchemaURL, doc); err != nil {
		return nil, err
	}
	return c.Compile(SchemaURL + "#/$defs/" + defName)
}

func leaves(err *jsonschema.ValidationError) []*jsonschema.ValidationError {
	if len(err.Causes) == 0 {
		return []*jsonschema.ValidationError{err}
	}
	var out []*jsonschema.ValidationError
	for _, cause := range err.Causes {
		out = append(out, leaves(cause)...)
	}
	return out
}

func lookupPos(path string, locs map[string]model.Position, tokens []string) model.Position {
	for n := len(tokens); n >= 0; n-- {
		if pos, ok := locs[pathKey(tokens[:n])]; ok {
			return pos
		}
	}
	return model.Position{File: path}
}

func pointer(tokens []string) string {
	if len(tokens) == 0 {
		return ""
	}
	var b strings.Builder
	for _, token := range tokens {
		b.WriteByte('/')
		b.WriteString(strings.NewReplacer("~", "~0", "/", "~1").Replace(token))
	}
	return b.String()
}

func pathKey(tokens []string) string {
	return strings.Join(tokens, "\x1f")
}

func indexPositions(path string, node *yaml.Node, tokens []string, locs map[string]model.Position) {
	node = unwrap(node)
	if node == nil {
		return
	}
	locs[pathKey(tokens)] = at(path, node)
	switch node.Kind {
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i].Value
			indexPositions(path, node.Content[i+1], append(tokens, key), locs)
		}
	case yaml.SequenceNode:
		for i, child := range node.Content {
			indexPositions(path, child, append(tokens, fmt.Sprintf("%d", i)), locs)
		}
	}
}

func duplicateKeys(path string, node *yaml.Node) []model.Diagnostic {
	node = unwrap(node)
	if node == nil {
		return nil
	}
	var diags []model.Diagnostic
	switch node.Kind {
	case yaml.MappingNode:
		seen := map[string]model.Position{}
		for i := 0; i+1 < len(node.Content); i += 2 {
			key := node.Content[i]
			if prev, ok := seen[key.Value]; ok {
				diags = append(diags, model.Diagnostic{
					Severity: model.SevError,
					File:     path,
					Line:     key.Line,
					Column:   key.Column,
					Message:  fmt.Sprintf("duplicate key %q; first seen at %s", key.Value, location(prev)),
				})
			} else {
				seen[key.Value] = at(path, key)
			}
			diags = append(diags, duplicateKeys(path, node.Content[i+1])...)
		}
	case yaml.SequenceNode:
		for _, child := range node.Content {
			diags = append(diags, duplicateKeys(path, child)...)
		}
	}
	return diags
}

func decodeDiag(path string, node *yaml.Node, err error) model.Diagnostic {
	return model.Diagnostic{
		Severity: model.SevError,
		File:     path,
		Line:     lineOf(node),
		Column:   colOf(node),
		Message:  err.Error(),
	}
}

func isEnvFile(name string) bool {
	return name == ".env" || strings.HasPrefix(name, ".env.")
}

func location(pos model.Position) string {
	if pos.Line > 0 {
		return fmt.Sprintf("%s:%d:%d", pos.File, pos.Line, pos.Column)
	}
	return pos.File
}
