package rules

import (
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// RE2Note is recorded when the matches operator runs.
// Go's regexp package is RE2. Cloudflare's matches operator uses the Rust
// regex crate, and some patterns differ. firerunner test prints this once
// per run rather than on every evaluation.
const RE2Note = "matches uses Go RE2, not the Rust regex engine; patterns that differ between those engines are not detected"

// Eval evaluates a parsed expression. It does not panic on a well-formed tree.
func (p *Program) Eval(env Env) Value {
	if p == nil || p.Root == nil {
		return unknownVal()
	}
	if env.Tainted {
		return unknownVal()
	}
	for _, ref := range env.Unresolved {
		if ref != "" && strings.Contains(p.Src, ref) {
			return unknownVal()
		}
	}
	e := &ev{req: env.Request, notes: env.Notes}
	return e.eval(p.Root)
}

type ev struct {
	req   Request
	notes *[]string
}

func (e *ev) addNote(msg string) {
	if e == nil || e.notes == nil || msg == "" {
		return
	}
	for _, have := range *e.notes {
		if have == msg {
			return
		}
	}
	*e.notes = append(*e.notes, msg)
}

func (e *ev) eval(n Node) Value {
	if n == nil {
		return unknownVal()
	}
	switch n := n.(type) {
	case *Literal:
		return e.literal(n)
	case *Field:
		return e.field(n.Path)
	case *Index:
		return e.index(n)
	case *Call:
		return e.call(n)
	case *Unary:
		return e.unary(n)
	case *Binary:
		return e.binary(n)
	case *ListRef:
		return unknownVal()
	case *ListExpr:
		// Inline lists are only meaningful as the right operand of in.
		return unknownVal()
	default:
		return unknownVal()
	}
}

func (e *ev) literal(n *Literal) Value {
	switch n.Kind {
	case LitBool:
		return boolVal(n.Bool)
	case LitString:
		return strVal(n.Str)
	case LitInt:
		return intVal(n.Int)
	case LitIP:
		return ipVal(n.IP)
	case LitCIDR:
		// A bare prefix is not a scalar the comparison table accepts.
		return unknownVal()
	default:
		return unknownVal()
	}
}

func (e *ev) index(n *Index) Value {
	base := e.eval(n.Base)
	if base.Kind == KindUnknown {
		return unknownVal()
	}
	if n.Star {
		if base.Kind == KindNil {
			return nilVal()
		}
		if base.Kind != KindArray {
			return unknownVal()
		}
		return Value{Kind: KindArray, Elems: base.Elems, unpacked: true}
	}
	idx := e.eval(n.Index)
	if idx.Kind == KindUnknown {
		return unknownVal()
	}
	if base.Kind == KindNil || idx.Kind == KindNil {
		return nilVal()
	}
	switch base.Kind {
	case KindMap:
		if idx.Kind != KindString {
			return unknownVal()
		}
		key := idx.Str
		if base.HeaderKeys {
			key = strings.ToLower(key)
		}
		v, ok := base.Map[key]
		if !ok {
			return nilVal()
		}
		return v
	case KindArray:
		if idx.Kind != KindInt || idx.Int < 0 || idx.Int >= int64(len(base.Elems)) {
			if idx.Kind != KindInt {
				return unknownVal()
			}
			return nilVal()
		}
		return base.Elems[idx.Int]
	default:
		return unknownVal()
	}
}

func (e *ev) unary(n *Unary) Value {
	v := e.eval(n.Expr)
	if v.Kind == KindArray {
		out := make([]Value, len(v.Elems))
		for i, el := range v.Elems {
			out[i] = e.notOne(el)
		}
		return Value{Kind: KindArray, Elems: out}
	}
	return e.notOne(v)
}

func (e *ev) notOne(v Value) Value {
	switch v.Kind {
	case KindBool:
		return boolVal(!v.Bool)
	case KindUnknown:
		return unknownVal()
	case KindNil:
		// `not` applied directly to nil is not in the values table.
		e.addNote("not applied to nil is not in the values table; this evaluation returned nil")
		return nilVal()
	default:
		return unknownVal()
	}
}

func (e *ev) binary(n *Binary) Value {
	if n.Op == "in" {
		return e.evalIn(n.Left, n.Right)
	}
	left := e.eval(n.Left)
	right := e.eval(n.Right)
	if left.unpacked || right.unpacked {
		return broadcast(left, right, func(l, r Value) Value {
			return e.applyOp(n.Op, l, r)
		})
	}
	return e.applyOp(n.Op, left, right)
}

func broadcast(l, r Value, fn func(Value, Value) Value) Value {
	switch {
	case l.unpacked && r.unpacked:
		n := len(l.Elems)
		if len(r.Elems) < n {
			n = len(r.Elems)
		}
		out := make([]Value, n)
		for i := 0; i < n; i++ {
			out[i] = fn(clearUnpack(l.Elems[i]), clearUnpack(r.Elems[i]))
		}
		return Value{Kind: KindArray, Elems: out}
	case l.unpacked:
		out := make([]Value, len(l.Elems))
		for i, el := range l.Elems {
			out[i] = fn(clearUnpack(el), r)
		}
		return Value{Kind: KindArray, Elems: out}
	default:
		out := make([]Value, len(r.Elems))
		for i, el := range r.Elems {
			out[i] = fn(l, clearUnpack(el))
		}
		return Value{Kind: KindArray, Elems: out}
	}
}

func clearUnpack(v Value) Value {
	v.unpacked = false
	return v
}

func (e *ev) applyOp(op string, l, r Value) Value {
	switch op {
	case "and":
		return logicAnd(l, r)
	case "or":
		return logicOr(l, r)
	case "xor":
		return logicXor(l, r)
	case "contains":
		return e.contains(l, r)
	case "matches":
		return e.matches(l, r)
	case "wildcard":
		return e.wildcard(l, r, true)
	case "strictwildcard":
		return e.wildcard(l, r, false)
	default:
		return compare(op, l, r)
	}
}

func logicAnd(l, r Value) Value {
	if isFalse(l) || isFalse(r) {
		return boolVal(false)
	}
	if l.Kind == KindUnknown || r.Kind == KindUnknown {
		return unknownVal()
	}
	if l.Kind == KindNil || r.Kind == KindNil {
		return nilVal()
	}
	if l.Kind == KindBool && r.Kind == KindBool {
		return boolVal(true)
	}
	return unknownVal()
}

func logicOr(l, r Value) Value {
	if isTrue(l) || isTrue(r) {
		return boolVal(true)
	}
	if l.Kind == KindUnknown || r.Kind == KindUnknown {
		return unknownVal()
	}
	if l.Kind == KindNil || r.Kind == KindNil {
		return nilVal()
	}
	if l.Kind == KindBool && r.Kind == KindBool {
		return boolVal(false)
	}
	return unknownVal()
}

func logicXor(l, r Value) Value {
	if l.Kind != KindBool || r.Kind != KindBool {
		if l.Kind == KindUnknown || r.Kind == KindUnknown {
			return unknownVal()
		}
		if l.Kind == KindNil || r.Kind == KindNil {
			return nilVal()
		}
		return unknownVal()
	}
	return boolVal(l.Bool != r.Bool)
}

func isTrue(v Value) bool  { return v.Kind == KindBool && v.Bool }
func isFalse(v Value) bool { return v.Kind == KindBool && !v.Bool }

func (e *ev) contains(hay, needle Value) Value {
	if hay.Kind == KindUnknown || needle.Kind == KindUnknown {
		return unknownVal()
	}
	if hay.Kind == KindNil || needle.Kind == KindNil {
		// contains is not in the missing-value comparison table.
		e.addNote("contains, matches, and wildcard are not in the missing-value table; a nil operand evaluates as unknown")
		return unknownVal()
	}
	if hay.Kind != KindString || needle.Kind != KindString {
		return unknownVal()
	}
	return boolVal(strings.Contains(hay.Str, needle.Str))
}

func (e *ev) matches(hay, pattern Value) Value {
	if hay.Kind == KindUnknown || pattern.Kind == KindUnknown {
		return unknownVal()
	}
	if hay.Kind == KindNil || pattern.Kind == KindNil {
		e.addNote("contains, matches, and wildcard are not in the missing-value table; a nil operand evaluates as unknown")
		return unknownVal()
	}
	if hay.Kind != KindString || pattern.Kind != KindString {
		return unknownVal()
	}
	// Go's regexp is RE2. Cloudflare documents matches as a regular expression
	// and the implementation is the Rust regex crate. The two differ on some
	// patterns. The evaluator records RE2Note when the operator runs.
	// firerunner test prints that note once per run.
	e.addNote(RE2Note)
	re, err := regexp.Compile(pattern.Str)
	if err != nil {
		return unknownVal()
	}
	return boolVal(re.MatchString(hay.Str))
}

func (e *ev) wildcard(hay, pattern Value, fold bool) Value {
	if hay.Kind == KindUnknown || pattern.Kind == KindUnknown {
		return unknownVal()
	}
	if hay.Kind == KindNil || pattern.Kind == KindNil {
		e.addNote("contains, matches, and wildcard are not in the missing-value table; a nil operand evaluates as unknown")
		return unknownVal()
	}
	if hay.Kind != KindString || pattern.Kind != KindString {
		return unknownVal()
	}
	if fold && (hasNonASCIILetter(hay.Str) || hasNonASCIILetter(pattern.Str)) {
		e.addNote("wildcard case-folding is ASCII-only; the operator docs say case-insensitive and do not say ASCII")
	}
	ok, err := matchWildcard(pattern.Str, hay.Str, fold)
	if err != nil {
		return unknownVal()
	}
	return boolVal(ok)
}

func compare(op string, l, r Value) Value {
	if l.Kind == KindUnknown || r.Kind == KindUnknown {
		return unknownVal()
	}
	if l.Kind == KindNil || r.Kind == KindNil {
		both := l.Kind == KindNil && r.Kind == KindNil
		switch op {
		case "eq":
			return boolVal(both)
		case "ne":
			return boolVal(!both)
		case "lt", "gt":
			return boolVal(false)
		case "le", "ge":
			return boolVal(both)
		default:
			return unknownVal()
		}
	}
	if l.Kind != r.Kind {
		return unknownVal()
	}
	switch l.Kind {
	case KindString:
		return orderBool(op, strings.Compare(l.Str, r.Str))
	case KindInt:
		c := 0
		if l.Int < r.Int {
			c = -1
		} else if l.Int > r.Int {
			c = 1
		}
		return orderBool(op, c)
	case KindBool:
		if op != "eq" && op != "ne" {
			return unknownVal()
		}
		eq := l.Bool == r.Bool
		if op == "ne" {
			eq = !eq
		}
		return boolVal(eq)
	case KindIP:
		if op != "eq" && op != "ne" {
			return unknownVal()
		}
		eq := l.IP.Equal(r.IP)
		if op == "ne" {
			eq = !eq
		}
		return boolVal(eq)
	default:
		return unknownVal()
	}
}

func orderBool(op string, cmp int) Value {
	switch op {
	case "eq":
		return boolVal(cmp == 0)
	case "ne":
		return boolVal(cmp != 0)
	case "lt":
		return boolVal(cmp < 0)
	case "le":
		return boolVal(cmp <= 0)
	case "gt":
		return boolVal(cmp > 0)
	case "ge":
		return boolVal(cmp >= 0)
	default:
		return unknownVal()
	}
}

func (e *ev) evalIn(left, right Node) Value {
	lv := e.eval(left)
	if lv.unpacked {
		out := make([]Value, len(lv.Elems))
		for i, el := range lv.Elems {
			el.unpacked = false
			out[i] = e.inOne(el, right)
		}
		return Value{Kind: KindArray, Elems: out}
	}
	return e.inOne(lv, right)
}

func (e *ev) inOne(lv Value, right Node) Value {
	if lv.Kind == KindUnknown {
		return unknownVal()
	}
	switch r := right.(type) {
	case *ListExpr:
		if lv.Kind == KindNil {
			// A missing value is not equal to any literal, so it is not in the list.
			return boolVal(false)
		}
		return e.inList(lv, r)
	case *ListRef:
		return unknownVal()
	case *Literal:
		if r.Kind == LitCIDR {
			if lv.Kind == KindNil {
				return boolVal(false)
			}
			if lv.Kind != KindIP {
				return unknownVal()
			}
			return boolVal(cidrContains(r.CIDR, lv.IP))
		}
	}
	rv := e.eval(right)
	if rv.Kind == KindUnknown {
		return unknownVal()
	}
	if lv.Kind == KindNil {
		return boolVal(false)
	}
	if rv.Kind == KindArray {
		for _, el := range rv.Elems {
			if isTrue(compare("eq", lv, el)) {
				return boolVal(true)
			}
			if compare("eq", lv, el).Unknown() {
				return unknownVal()
			}
		}
		return boolVal(false)
	}
	// Parse rejects a bare value here. A constructed tree stays unknown
	// instead of comparing with eq.
	e.addNote(`the right side of "in" must be a set {...}, a list ($name), or a CIDR`)
	return unknownVal()
}

func (e *ev) inList(v Value, list *ListExpr) Value {
	if len(list.Elems) == 0 {
		return boolVal(false)
	}
	switch list.Kind {
	case ListString:
		if v.Kind != KindString {
			return unknownVal()
		}
		for _, el := range list.Elems {
			if v.Str == el.Str {
				return boolVal(true)
			}
		}
		return boolVal(false)
	case ListInt:
		if v.Kind != KindInt {
			return unknownVal()
		}
		for _, el := range list.Elems {
			if el.Range {
				if v.Int >= el.Int && v.Int <= el.IntEnd {
					if v.Int == el.Int || v.Int == el.IntEnd {
						e.addNote("inline integer and IP ranges are inclusive; this value is an endpoint and the list docs do not say")
					}
					return boolVal(true)
				}
				continue
			}
			if v.Int == el.Int {
				return boolVal(true)
			}
		}
		return boolVal(false)
	case ListIP:
		if v.Kind != KindIP {
			return unknownVal()
		}
		for _, el := range list.Elems {
			switch {
			case el.CIDR != nil:
				if cidrContains(el.CIDR, v.IP) {
					return boolVal(true)
				}
			case el.IPRange:
				if ipInRange(v.IP, el.IP, el.IPEnd) {
					if v.IP.Equal(el.IP) || v.IP.Equal(el.IPEnd) {
						e.addNote("inline integer and IP ranges are inclusive; this value is an endpoint and the list docs do not say")
					}
					return boolVal(true)
				}
			default:
				if v.IP.Equal(el.IP) {
					return boolVal(true)
				}
			}
		}
		return boolVal(false)
	default:
		return boolVal(false)
	}
}

func (e *ev) call(n *Call) Value {
	switch n.Name {
	case "lower", "upper", "len", "to_string", "substring", "starts_with", "ends_with":
		return e.mapCall(n)
	case "concat":
		return e.concat(n.Args)
	case "any":
		return e.quantify(n.Args[0], true)
	case "all":
		return e.quantify(n.Args[0], false)
	case "coalesce":
		return e.coalesce(n.Args)
	default:
		return unknownVal()
	}
}

func (e *ev) mapCall(n *Call) Value {
	if len(n.Args) == 0 {
		return unknownVal()
	}
	first := e.eval(n.Args[0])
	if first.unpacked && first.Kind == KindArray && mapsOverArray(n.Name) {
		out := make([]Value, len(first.Elems))
		for i, el := range first.Elems {
			el.unpacked = false
			out[i] = e.callScalar(n.Name, append([]Value{el}, e.evalArgs(n.Args[1:])...))
		}
		return Value{Kind: KindArray, Elems: out}
	}
	args := append([]Value{first}, e.evalArgs(n.Args[1:])...)
	return e.callScalar(n.Name, args)
}

func mapsOverArray(name string) bool {
	switch name {
	case "lower", "upper", "len", "to_string", "substring", "starts_with", "ends_with":
		return true
	default:
		return false
	}
}

func (e *ev) evalArgs(ns []Node) []Value {
	out := make([]Value, len(ns))
	for i, n := range ns {
		out[i] = e.eval(n)
	}
	return out
}

func (e *ev) callScalar(name string, args []Value) Value {
	switch name {
	case "lower":
		return mapString(args[0], asciiLower)
	case "upper":
		return mapString(args[0], asciiUpper)
	case "len":
		return length(args[0])
	case "to_string":
		return toString(args[0])
	case "starts_with":
		return hasAffix(args, true)
	case "ends_with":
		return hasAffix(args, false)
	case "substring":
		return e.substring(args)
	default:
		return unknownVal()
	}
}

func mapString(v Value, fn func(string) string) Value {
	switch v.Kind {
	case KindUnknown:
		return unknownVal()
	case KindNil:
		return nilVal()
	case KindString:
		return strVal(fn(v.Str))
	default:
		return unknownVal()
	}
}

func length(v Value) Value {
	switch v.Kind {
	case KindUnknown:
		return unknownVal()
	case KindNil:
		return nilVal()
	case KindString:
		return intVal(int64(len(v.Str)))
	case KindArray:
		return intVal(int64(len(v.Elems)))
	default:
		return unknownVal()
	}
}

func toString(v Value) Value {
	switch v.Kind {
	case KindUnknown:
		return unknownVal()
	case KindNil:
		return nilVal()
	case KindInt:
		return strVal(strconv.FormatInt(v.Int, 10))
	case KindBool:
		if v.Bool {
			return strVal("true")
		}
		return strVal("false")
	case KindIP:
		return strVal(v.IP.String())
	default:
		return unknownVal()
	}
}

func hasAffix(args []Value, prefix bool) Value {
	if len(args) != 2 {
		return unknownVal()
	}
	src, sub := args[0], args[1]
	if src.Kind == KindUnknown || sub.Kind == KindUnknown {
		return unknownVal()
	}
	if src.Kind == KindNil || sub.Kind == KindNil {
		return nilVal()
	}
	if src.Kind != KindString || sub.Kind != KindString {
		return unknownVal()
	}
	if prefix {
		return boolVal(strings.HasPrefix(src.Str, sub.Str))
	}
	return boolVal(strings.HasSuffix(src.Str, sub.Str))
}

func (e *ev) substring(args []Value) Value {
	if len(args) < 2 || len(args) > 3 {
		return unknownVal()
	}
	src := args[0]
	if src.Kind == KindUnknown || args[1].Kind == KindUnknown {
		return unknownVal()
	}
	if src.Kind == KindNil || args[1].Kind == KindNil {
		return nilVal()
	}
	if src.Kind != KindString || args[1].Kind != KindInt {
		return unknownVal()
	}
	n := len(src.Str)
	start := int(args[1].Int)
	end := n
	if len(args) == 3 {
		if args[2].Kind == KindUnknown {
			return unknownVal()
		}
		if args[2].Kind == KindNil {
			return nilVal()
		}
		if args[2].Kind != KindInt {
			return unknownVal()
		}
		end = int(args[2].Int)
	}
	if start < 0 {
		start = n + start
	}
	if end < 0 {
		end = n + end
	}
	// The function docs show negative indexes and do not say what happens when
	// the range falls outside the string. Nil is not the empty string: an
	// out-of-range substring compared with "" is false.
	if start < 0 || end > n || start > end {
		e.addNote("substring indexes outside the string are not specified; this evaluation returned nil")
		return nilVal()
	}
	return strVal(src.Str[start:end])
}

func (e *ev) concat(args []Node) Value {
	vals := e.evalArgs(args)
	if len(vals) == 0 {
		return unknownVal()
	}
	kind := KindUnknown
	for _, v := range vals {
		if v.Kind == KindUnknown {
			return unknownVal()
		}
		if v.Kind == KindNil {
			return nilVal()
		}
		if kind == KindUnknown {
			kind = v.Kind
			continue
		}
		if v.Kind != kind {
			return unknownVal()
		}
	}
	switch kind {
	case KindString:
		var b strings.Builder
		for _, v := range vals {
			b.WriteString(v.Str)
		}
		return strVal(b.String())
	case KindArray:
		var elems []Value
		for _, v := range vals {
			elems = append(elems, v.Elems...)
		}
		return Value{Kind: KindArray, Elems: elems}
	default:
		return unknownVal()
	}
}

func (e *ev) quantify(arg Node, any bool) Value {
	v := e.eval(arg)
	if v.Kind == KindUnknown {
		return unknownVal()
	}
	if v.Kind == KindNil {
		return nilVal()
	}
	if v.Kind != KindArray {
		return unknownVal()
	}
	sawUnknown := false
	sawNil := false
	for _, el := range v.Elems {
		switch el.Kind {
		case KindBool:
			if any && el.Bool {
				return boolVal(true)
			}
			if !any && !el.Bool {
				return boolVal(false)
			}
		case KindUnknown:
			sawUnknown = true
		case KindNil:
			sawNil = true
		default:
			return unknownVal()
		}
	}
	if sawUnknown {
		return unknownVal()
	}
	if sawNil {
		return nilVal()
	}
	return boolVal(!any)
}

func (e *ev) coalesce(args []Node) Value {
	vals := e.evalArgs(args)
	var first Value
	found := false
	for _, v := range vals {
		if v.Kind == KindNil {
			continue
		}
		if v.Kind == KindUnknown {
			if !found {
				return unknownVal()
			}
			continue
		}
		if !found {
			first = v
			found = true
			continue
		}
		if v.Kind != first.Kind {
			return unknownVal()
		}
	}
	if !found {
		return nilVal()
	}
	return first
}

func hasNonASCIILetter(s string) bool {
	for _, r := range s {
		if r > unicode.MaxASCII && unicode.IsLetter(r) {
			return true
		}
	}
	return false
}
