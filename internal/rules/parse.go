package rules

import (
	"fmt"
	"regexp"
)

// knownFuncArity is min and max argument counts for functions this package
// evaluates. Other calls parse and evaluate as unknown.
var knownFuncArity = map[string][2]int{
	"lower":       {1, 1},
	"upper":       {1, 1},
	"len":         {1, 1},
	"starts_with": {2, 2},
	"ends_with":   {2, 2},
	"any":         {1, 1},
	"all":         {1, 1},
	"concat":      {1, 16},
	"to_string":   {1, 1},
	"substring":   {2, 3},
	"coalesce":    {2, 16},
}

// Parse parses one Rules language expression.
// The grammar is a subset of the Cloudflare Rules language: comparisons
// (eq/ne/lt/le/gt/ge and == != < <= > >=), contains, matches / ~, wildcard,
// strict wildcard, in (a set {...}, a list $<name>, or a bare CIDR),
// not/!, and/&&, xor/^^, or/||, parentheses, calls, indexes, and [*].
// not binds tighter than and, which binds tighter than xor, which binds
// tighter than or. not's operand is a comparison, so `not a eq b` is
// `not (a eq b)`.
func Parse(src string) (*Program, error) {
	p := &parser{src: src, lx: &lexer{src: src}}
	root := p.parseOr()
	if p.lx.err != nil {
		return nil, p.lx.err
	}
	if p.err != nil {
		return nil, p.err
	}
	if p.lx.peek().kind != tokEOF {
		t := p.lx.peek()
		p.errorf(t.off, "unexpected %s", t.kind)
		return nil, p.err
	}
	if root == nil {
		return nil, &Error{Line: 1, Column: 1, Msg: "empty expression"}
	}
	return &Program{Src: src, Root: root}, nil
}

type parser struct {
	src  string
	lx   *lexer
	err  *Error
	last token
}

func (p *parser) parseOr() Node {
	left := p.parseXor()
	for p.err == nil && p.lx.err == nil && p.match(tokOr) {
		op := p.prevOff()
		right := p.parseXor()
		left = &Binary{node: node{op}, Op: "or", Left: left, Right: right}
	}
	return left
}

func (p *parser) parseXor() Node {
	left := p.parseAnd()
	for p.err == nil && p.lx.err == nil && p.match(tokXor) {
		op := p.prevOff()
		right := p.parseAnd()
		left = &Binary{node: node{op}, Op: "xor", Left: left, Right: right}
	}
	return left
}

func (p *parser) parseAnd() Node {
	left := p.parseNot()
	for p.err == nil && p.lx.err == nil && p.match(tokAnd) {
		op := p.prevOff()
		right := p.parseNot()
		left = &Binary{node: node{op}, Op: "and", Left: left, Right: right}
	}
	return left
}

func (p *parser) parseNot() Node {
	if p.bad() {
		return nil
	}
	t := p.lx.peek()
	if t.kind == tokNot {
		p.lx.next()
		expr := p.parseNot()
		return &Unary{node: node{t.off}, Op: "not", Expr: expr}
	}
	return p.parseComparison()
}

func (p *parser) parseComparison() Node {
	left := p.parsePrimary()
	if p.bad() {
		return left
	}
	t := p.lx.peek()
	op, ok := cmpOp(t.kind)
	if !ok {
		return left
	}
	p.lx.next()
	if op == "strict" {
		if !p.match(tokWildcard) {
			p.errorf(t.off, "expected wildcard after strict")
			return left
		}
		op = "strictwildcard"
	}
	var right Node
	if op == "in" {
		right = p.parseInRHS()
	} else {
		right = p.parsePrimary()
	}
	bin := &Binary{node: node{t.off}, Op: op, Left: left, Right: right}
	p.checkPattern(bin)
	return bin
}

func cmpOp(k tokKind) (string, bool) {
	switch k {
	case tokEq:
		return "eq", true
	case tokNe:
		return "ne", true
	case tokLt:
		return "lt", true
	case tokLe:
		return "le", true
	case tokGt:
		return "gt", true
	case tokGe:
		return "ge", true
	case tokContains:
		return "contains", true
	case tokMatches:
		return "matches", true
	case tokWildcard:
		return "wildcard", true
	case tokStrict:
		return "strict", true
	case tokIn:
		return "in", true
	default:
		return "", false
	}
}

func (p *parser) parseInRHS() Node {
	// Cloudflare's operator docs require a set or a list on the right of in.
	// A bare CIDR is also documented (ip.src in 203.0.113.0/24). A bare string
	// is not equality.
	// https://developers.cloudflare.com/ruleset-engine/rules-language/operators/
	switch p.lx.peek().kind {
	case tokLBrace:
		return p.parseList()
	case tokDollar:
		t := p.lx.next()
		name := p.expect(tokIdent)
		return &ListRef{node: node{t.off}, Name: name.lit}
	case tokCIDR:
		t := p.lx.next()
		return &Literal{node: node{t.off}, Kind: LitCIDR, IP: t.ip, CIDR: t.network}
	default:
		t := p.lx.peek()
		p.errorf(t.off, `the right side of "in" must be a set {...}, a list ($name), or a CIDR`)
		return nil
	}
}

func (p *parser) parsePrimary() Node {
	if p.bad() {
		return nil
	}
	t := p.lx.next()
	switch t.kind {
	case tokLParen:
		inner := p.parseOr()
		p.expect(tokRParen)
		return p.withIndexes(inner)
	case tokTrue:
		return &Literal{node: node{t.off}, Kind: LitBool, Bool: true}
	case tokFalse:
		return &Literal{node: node{t.off}, Kind: LitBool, Bool: false}
	case tokString:
		return &Literal{node: node{t.off}, Kind: LitString, Str: t.lit}
	case tokInt:
		return &Literal{node: node{t.off}, Kind: LitInt, Int: t.num}
	case tokMinus:
		n := p.lx.peek()
		if n.kind != tokInt {
			p.errorf(t.off, "expected integer after '-'")
			return nil
		}
		p.lx.next()
		return &Literal{node: node{t.off}, Kind: LitInt, Int: -n.num}
	case tokIP:
		return &Literal{node: node{t.off}, Kind: LitIP, IP: t.ip}
	case tokCIDR:
		return &Literal{node: node{t.off}, Kind: LitCIDR, IP: t.ip, CIDR: t.network}
	case tokDollar:
		name := p.expect(tokIdent)
		return &ListRef{node: node{t.off}, Name: name.lit}
	case tokIdent:
		if p.match(tokLParen) {
			call := &Call{node: node{t.off}, Name: t.lit}
			if !p.check(tokRParen) {
				for !p.bad() {
					call.Args = append(call.Args, p.parseOr())
					if p.match(tokComma) {
						if p.check(tokRParen) {
							p.errorf(p.lx.peek().off, "trailing comma in %s()", t.lit)
							break
						}
						continue
					}
					break
				}
			}
			p.expect(tokRParen)
			p.checkCall(call)
			return p.withIndexes(call)
		}
		parts := []string{t.lit}
		for p.match(tokDot) {
			id := p.expect(tokIdent)
			if p.err != nil {
				break
			}
			parts = append(parts, id.lit)
		}
		return p.withIndexes(&Field{node: node{t.off}, Path: parts})
	case tokEOF:
		p.errorf(t.off, "unexpected end of expression")
		return nil
	default:
		p.errorf(t.off, "unexpected %s", t.kind)
		return nil
	}
}

func (p *parser) withIndexes(cur Node) Node {
	for p.err == nil && p.lx.err == nil && p.match(tokLBrack) {
		br := p.prevOff()
		if p.match(tokStar) {
			p.expect(tokRBrack)
			cur = &Index{node: node{br}, Base: cur, Star: true}
			continue
		}
		idx := p.parseOr()
		p.expect(tokRBrack)
		cur = &Index{node: node{br}, Base: cur, Index: idx}
	}
	return cur
}

func (p *parser) parseList() Node {
	open := p.expect(tokLBrace)
	list := &ListExpr{node: node{open.off}}
	for p.err == nil && p.lx.err == nil && !p.check(tokRBrace) && !p.check(tokEOF) {
		el, kind := p.parseListElem()
		if p.err != nil {
			break
		}
		if list.Kind == ListEmpty {
			list.Kind = kind
		} else if kind != list.Kind {
			p.errorf(p.lx.peek().off, "inline list mixes %s and %s values", list.Kind, kind)
			break
		}
		list.Elems = append(list.Elems, el)
		if p.match(tokComma) && p.check(tokRBrace) {
			break
		}
	}
	p.expect(tokRBrace)
	return list
}

func (p *parser) parseListElem() (ListElem, ListKind) {
	t := p.lx.peek()
	switch t.kind {
	case tokString:
		p.lx.next()
		return ListElem{Str: t.lit}, ListString
	case tokMinus:
		p.lx.next()
		n := p.expect(tokInt)
		el := ListElem{Int: -n.num}
		if p.match(tokDotDot) {
			end := p.parseSignedInt()
			if end < el.Int {
				p.errorf(t.off, "integer range %d..%d is reversed", el.Int, end)
			}
			el.IntEnd = end
			el.Range = true
		}
		return el, ListInt
	case tokInt:
		p.lx.next()
		el := ListElem{Int: t.num}
		if p.match(tokDotDot) {
			end := p.parseSignedInt()
			if end < el.Int {
				p.errorf(t.off, "integer range %d..%d is reversed", el.Int, end)
			}
			el.IntEnd = end
			el.Range = true
		}
		return el, ListInt
	case tokIP:
		p.lx.next()
		el := ListElem{IP: t.ip}
		if p.match(tokDotDot) {
			end := p.lx.next()
			if end.kind != tokIP {
				p.errorf(end.off, "expected IP address after '..'")
				return ListElem{}, ListIP
			}
			el.IPEnd = end.ip
			el.IPRange = true
		}
		return el, ListIP
	case tokCIDR:
		p.lx.next()
		return ListElem{IP: t.ip, CIDR: t.network}, ListIP
	default:
		p.errorf(t.off, "expected list element, found %s", t.kind)
		return ListElem{}, ListEmpty
	}
}

func (p *parser) parseSignedInt() int64 {
	neg := p.match(tokMinus)
	t := p.expect(tokInt)
	if neg {
		return -t.num
	}
	return t.num
}

func (p *parser) checkCall(c *Call) {
	if bounds, ok := knownFuncArity[c.Name]; ok {
		n := len(c.Args)
		if n < bounds[0] || n > bounds[1] {
			p.errorf(c.off, "%s takes %s, found %d", c.Name, arityText(bounds), n)
		}
	}
	switch c.Name {
	case "starts_with", "ends_with":
		if len(c.Args) == 0 {
			return
		}
		if lit, ok := c.Args[0].(*Literal); ok && lit.Kind == LitString {
			p.errorf(lit.off, "%s source must be a field or a function, not a string literal", c.Name)
		}
	}
}

func arityText(bounds [2]int) string {
	if bounds[0] == bounds[1] {
		if bounds[0] == 1 {
			return "1 argument"
		}
		return fmt.Sprintf("%d arguments", bounds[0])
	}
	return fmt.Sprintf("%d to %d arguments", bounds[0], bounds[1])
}

func (p *parser) checkPattern(b *Binary) {
	lit, ok := b.Right.(*Literal)
	if !ok || lit.Kind != LitString {
		return
	}
	switch b.Op {
	case "matches":
		if _, err := regexp.Compile(lit.Str); err != nil {
			p.errorf(lit.off, "invalid regular expression: %s", err.Error())
		}
	case "wildcard", "strictwildcard":
		if err := validateWildcard(lit.Str); err != nil {
			p.errorf(lit.off, "%s", err.Error())
		}
	}
}

func (p *parser) match(k tokKind) bool {
	if p.bad() {
		return false
	}
	if p.lx.peek().kind == k {
		p.last = p.lx.next()
		return true
	}
	return false
}

func (p *parser) check(k tokKind) bool {
	return !p.bad() && p.lx.peek().kind == k
}

func (p *parser) expect(k tokKind) token {
	t := p.lx.peek()
	if t.kind != k {
		p.errorf(t.off, "expected %s, found %s", k, t.kind)
		return t
	}
	return p.lx.next()
}

func (p *parser) prevOff() int { return p.last.off }

func (p *parser) errorf(off int, format string, args ...any) {
	if p.err != nil {
		return
	}
	line, col := lineCol(p.src, off)
	p.err = &Error{Offset: off, Line: line, Column: col, Msg: fmt.Sprintf(format, args...)}
}

func (p *parser) bad() bool {
	return p.err != nil || p.lx.err != nil
}

func (k ListKind) String() string {
	switch k {
	case ListString:
		return "string"
	case ListInt:
		return "integer"
	case ListIP:
		return "IP"
	default:
		return "empty"
	}
}
