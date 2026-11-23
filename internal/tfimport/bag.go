package tfimport

import (
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/nullniverse/firerunner/internal/model"
	"github.com/zclconf/go-cty/cty"
)

type bag struct {
	attrs       map[string]*hclsyntax.Attribute
	blocks      map[string][]*hclsyntax.Body
	exprs       map[string]hcl.Expression
	unknownList bool
	origin      model.Position
}

func bagFromBody(body *hclsyntax.Body) *bag {
	b := &bag{
		attrs:  map[string]*hclsyntax.Attribute{},
		blocks: map[string][]*hclsyntax.Body{},
		exprs:  map[string]hcl.Expression{},
	}
	if body == nil {
		return b
	}
	b.origin = posOf(body.SrcRange)
	for name, attr := range body.Attributes {
		b.attrs[name] = attr
		b.exprs[name] = attr.Expr
	}
	for _, block := range body.Blocks {
		if block.Type == "dynamic" {
			continue
		}
		b.blocks[block.Type] = append(b.blocks[block.Type], block.Body)
	}
	return b
}

func bagFromExpr(expr hcl.Expression) (*bag, bool) {
	switch e := expr.(type) {
	case *hclsyntax.ObjectConsExpr:
		b := &bag{attrs: map[string]*hclsyntax.Attribute{}, blocks: map[string][]*hclsyntax.Body{}, exprs: map[string]hcl.Expression{}, origin: posOf(e.Range())}
		for _, item := range e.Items {
			key, ok := knownValue(item.KeyExpr)
			if !ok || key.Type() != cty.String {
				return b, true
			}
			b.exprs[key.AsString()] = item.ValueExpr
		}
		return b, false
	default:
		if v, ok := knownValue(expr); ok && v.Type().IsObjectType() {
			return bagFromValue(v), false
		}
		return &bag{origin: posOf(expr.Range())}, true
	}
}

func bagFromValue(v cty.Value) *bag {
	b := &bag{attrs: map[string]*hclsyntax.Attribute{}, blocks: map[string][]*hclsyntax.Body{}, exprs: map[string]hcl.Expression{}}
	if v.IsNull() || !v.IsWhollyKnown() || !v.Type().IsObjectType() {
		b.unknownList = true
		return b
	}
	for name, val := range v.AsValueMap() {
		b.exprs[name] = &literalExpr{v: val}
	}
	return b
}

type literalExpr struct {
	v cty.Value
	hcl.Expression
}

func (e *literalExpr) Value(*hcl.EvalContext) (cty.Value, hcl.Diagnostics) {
	return e.v, nil
}
func (e *literalExpr) Variables() []hcl.Traversal { return nil }
func (e *literalExpr) Range() hcl.Range           { return hcl.Range{} }
func (e *literalExpr) StartRange() hcl.Range      { return hcl.Range{} }

func (b *bag) present(name string) bool {
	_, ok := b.exprs[name]
	if ok {
		return true
	}
	_, ok = b.attrs[name]
	return ok
}

func (b *bag) known(name string) bool {
	expr := b.expr(name)
	if expr == nil {
		return false
	}
	_, ok := knownValue(expr)
	return ok
}

func (b *bag) expr(name string) hcl.Expression {
	if e, ok := b.exprs[name]; ok {
		return e
	}
	if a, ok := b.attrs[name]; ok {
		return a.Expr
	}
	return nil
}

func (b *bag) string(name string) string {
	expr := b.expr(name)
	if expr == nil {
		return ""
	}
	v, ok := knownValue(expr)
	if !ok || v.Type() != cty.String {
		return ""
	}
	return v.AsString()
}

func (b *bag) bool(name string) bool {
	v, ok := knownValue(b.expr(name))
	if !ok || v.Type() != cty.Bool {
		return false
	}
	return v.True()
}

func (b *bag) int(name string) int {
	v, ok := knownValue(b.expr(name))
	if !ok {
		return 0
	}
	n, _ := v.AsBigFloat().Int64()
	return int(n)
}

func (b *bag) strings(name string) ([]string, bool) {
	expr := b.expr(name)
	if expr == nil {
		return nil, false
	}
	v, ok := knownValue(expr)
	if !ok || (!v.Type().IsTupleType() && !v.Type().IsListType()) {
		return nil, false
	}
	var out []string
	for _, el := range v.AsValueSlice() {
		if el.Type() != cty.String {
			return nil, false
		}
		out = append(out, el.AsString())
	}
	return out, true
}

func (b *bag) stringMap(name string) (map[string][]string, bool) {
	expr := b.expr(name)
	if expr == nil {
		return nil, false
	}
	v, ok := knownValue(expr)
	if !ok || (!v.Type().IsObjectType() && !v.Type().IsMapType()) {
		return nil, false
	}
	out := map[string][]string{}
	for key, val := range v.AsValueMap() {
		if !val.Type().IsTupleType() && !val.Type().IsListType() {
			return nil, false
		}
		var items []string
		for _, el := range val.AsValueSlice() {
			if el.Type() != cty.String {
				return nil, false
			}
			items = append(items, el.AsString())
		}
		out[key] = items
	}
	return out, true
}

func (b *bag) objectList(name string) ([]*bag, bool) {
	expr := b.expr(name)
	if expr == nil {
		return nil, false
	}
	tuple, ok := expr.(*hclsyntax.TupleConsExpr)
	if !ok {
		return nil, false
	}
	var out []*bag
	for _, el := range tuple.Exprs {
		nb, unknown := bagFromExpr(el)
		if unknown {
			return nil, false
		}
		out = append(out, nb)
	}
	return out, true
}

func (b *bag) at(sev model.Severity, message string) model.Diagnostic {
	if b == nil {
		return model.Diagnostic{Severity: sev, Message: message}
	}
	return model.Diagnostic{
		Severity: sev,
		File:     b.origin.File,
		Line:     b.origin.Line,
		Column:   b.origin.Column,
		Message:  message,
	}
}

func (b *bag) warn(attr, message string) model.Diagnostic {
	expr := b.expr(attr)
	if expr == nil {
		return model.Diagnostic{Severity: model.SevWarning, Message: message}
	}
	return diag(model.SevWarning, expr.Range(), message)
}

func knownValue(expr hcl.Expression) (cty.Value, bool) {
	if expr == nil {
		return cty.NilVal, false
	}
	v, diags := expr.Value(nil)
	if diags.HasErrors() || v.IsNull() || !v.IsWhollyKnown() {
		return cty.NilVal, false
	}
	return v, true
}

func expressionText(src []byte, expr hcl.Expression) (string, []string) {
	if v, ok := knownValue(expr); ok && v.Type() == cty.String {
		return v.AsString(), nil
	}
	var refs []string
	for _, tr := range expr.Variables() {
		ref := traversalString(tr)
		if ref != "" {
			refs = append(refs, ref)
		}
	}
	text := sourceText(src, expr.Range())
	text = strings.TrimSpace(text)
	if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' && !strings.Contains(text[1:], "\"") {
		text = text[1 : len(text)-1]
	}
	return text, refs
}

func traversalString(tr hcl.Traversal) string {
	var b strings.Builder
	for i, step := range tr {
		switch s := step.(type) {
		case hcl.TraverseRoot:
			if i > 0 {
				b.WriteByte('.')
			}
			b.WriteString(s.Name)
		case hcl.TraverseAttr:
			b.WriteByte('.')
			b.WriteString(s.Name)
		}
	}
	return b.String()
}

func sourceText(src []byte, rng hcl.Range) string {
	if rng.Start.Byte < 0 || rng.End.Byte > len(src) || rng.End.Byte < rng.Start.Byte {
		return ""
	}
	return string(src[rng.Start.Byte:rng.End.Byte])
}

func posOf(rng hcl.Range) model.Position {
	return model.Position{File: rng.Filename, Line: rng.Start.Line, Column: rng.Start.Column}
}

func diag(sev model.Severity, rng hcl.Range, message string) model.Diagnostic {
	p := posOf(rng)
	return model.Diagnostic{Severity: sev, File: p.File, Line: p.Line, Column: p.Column, Message: message}
}

func hclDiags(diags hcl.Diagnostics) []model.Diagnostic {
	var out []model.Diagnostic
	for _, d := range diags {
		if d == nil {
			continue
		}
		sev := model.SevError
		if d.Severity == hcl.DiagWarning {
			sev = model.SevWarning
		}
		out = append(out, model.Diagnostic{
			Severity: sev,
			File:     d.Subject.Filename,
			Line:     d.Subject.Start.Line,
			Column:   d.Subject.Start.Column,
			Message:  d.Summary + ": " + d.Detail,
		})
	}
	return out
}

func asList(expr hcl.Expression) ([]cty.Value, bool) {
	v, ok := knownValue(expr)
	if !ok || !v.CanIterateElements() {
		return nil, false
	}
	return v.AsValueSlice(), true
}
