package rules

import (
	"fmt"
	"net"
	"strings"
	"unicode/utf8"
)

type tokKind int

const (
	tokEOF tokKind = iota
	tokIdent
	tokString
	tokInt
	tokIP
	tokCIDR
	tokTrue
	tokFalse
	tokLParen
	tokRParen
	tokLBrace
	tokRBrace
	tokLBrack
	tokRBrack
	tokComma
	tokDot
	tokDotDot
	tokDollar
	tokStar
	tokMinus
	tokEq
	tokNe
	tokLt
	tokLe
	tokGt
	tokGe
	tokContains
	tokMatches
	tokWildcard
	tokStrict
	tokIn
	tokAnd
	tokOr
	tokXor
	tokNot
)

func (k tokKind) String() string {
	names := map[tokKind]string{
		tokEOF: "end of expression", tokIdent: "identifier", tokString: "string",
		tokInt: "integer", tokIP: "IP", tokCIDR: "CIDR", tokTrue: "true", tokFalse: "false",
		tokLParen: "(", tokRParen: ")", tokLBrace: "{", tokRBrace: "}",
		tokLBrack: "[", tokRBrack: "]", tokComma: "comma", tokDot: ".", tokDotDot: "..",
		tokDollar: "$", tokStar: "*", tokMinus: "-",
		tokEq: "eq", tokNe: "ne", tokLt: "lt", tokLe: "le", tokGt: "gt", tokGe: "ge",
		tokContains: "contains", tokMatches: "matches", tokWildcard: "wildcard",
		tokStrict: "strict", tokIn: "in", tokAnd: "and", tokOr: "or", tokXor: "xor", tokNot: "not",
	}
	if s, ok := names[k]; ok {
		return s
	}
	return "token"
}

var keywords = map[string]tokKind{
	"true": tokTrue, "false": tokFalse,
	"eq": tokEq, "ne": tokNe, "lt": tokLt, "le": tokLe, "gt": tokGt, "ge": tokGe,
	"contains": tokContains, "matches": tokMatches, "wildcard": tokWildcard,
	"strict": tokStrict, "in": tokIn,
	"and": tokAnd, "or": tokOr, "xor": tokXor, "not": tokNot,
}

type token struct {
	kind    tokKind
	off     int
	lit     string
	num     int64
	ip      net.IP
	network *net.IPNet
}

// Error is a parse error at a 1-based line and column inside the expression.
type Error struct {
	Offset int
	Line   int
	Column int
	Msg    string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return fmt.Sprintf("%d:%d: %s", e.Line, e.Column, e.Msg)
}

type lexer struct {
	src     string
	i       int
	err     *Error
	peeked  token
	hasPeek bool
}

func (l *lexer) peek() token {
	if !l.hasPeek {
		l.peeked = l.scan()
		l.hasPeek = true
	}
	return l.peeked
}

func (l *lexer) next() token {
	t := l.peek()
	l.hasPeek = false
	return t
}

func (l *lexer) scan() token {
	if l.err != nil {
		return token{kind: tokEOF, off: l.i}
	}
	l.skipSpace()
	if l.i >= len(l.src) {
		return token{kind: tokEOF, off: l.i}
	}
	c := l.src[l.i]
	if c == 'r' && l.looksRaw() {
		return l.scanRaw()
	}
	if c == '"' {
		return l.scanQuoted()
	}
	if c == ':' || isDigit(c) {
		if t, ok := l.scanIP(); ok {
			return t
		}
	}
	if isDigit(c) {
		return l.scanInt()
	}
	if isIdentStart(c) {
		return l.scanIdent()
	}
	return l.scanPunct(c)
}

func (l *lexer) skipSpace() {
	for l.i < len(l.src) {
		switch l.src[l.i] {
		case ' ', '\t', '\n', '\r':
			l.i++
		default:
			return
		}
	}
}

func (l *lexer) looksRaw() bool {
	i := l.i + 1
	for i < len(l.src) && l.src[i] == '#' {
		i++
	}
	return i < len(l.src) && l.src[i] == '"'
}

func (l *lexer) scanRaw() token {
	off := l.i
	l.i++ // r
	hashes := 0
	for l.i < len(l.src) && l.src[l.i] == '#' {
		hashes++
		l.i++
	}
	l.i++ // "
	end := "\"" + strings.Repeat("#", hashes)
	rel := strings.Index(l.src[l.i:], end)
	if rel < 0 {
		return l.fail(off, "unterminated raw string")
	}
	lit := l.src[l.i : l.i+rel]
	l.i += rel + len(end)
	return token{kind: tokString, off: off, lit: lit}
}

func (l *lexer) scanQuoted() token {
	off := l.i
	l.i++
	var b strings.Builder
	for l.i < len(l.src) {
		c := l.src[l.i]
		l.i++
		switch c {
		case '"':
			return token{kind: tokString, off: off, lit: b.String()}
		case '\\':
			if l.i >= len(l.src) {
				return l.fail(off, "unterminated string")
			}
			n := l.src[l.i]
			l.i++
			switch n {
			case '\\', '"':
				b.WriteByte(n)
			default:
				return l.fail(l.i-1, fmt.Sprintf("unknown string escape \\%c", n))
			}
		case '\n':
			return l.fail(l.i-1, "unterminated string")
		default:
			b.WriteByte(c)
		}
	}
	return l.fail(off, "unterminated string")
}

func (l *lexer) scanIP() (token, bool) {
	n, ip, network, looked, ok := leadingIP(l.src[l.i:])
	if looked && !ok {
		off := l.i
		l.fail(off, "invalid IP address")
		return token{kind: tokEOF, off: off}, true
	}
	if !ok {
		return token{}, false
	}
	off := l.i
	l.i += n
	kind := tokIP
	if network != nil {
		kind = tokCIDR
	}
	return token{kind: kind, off: off, lit: l.src[off:l.i], ip: ip, network: network}, true
}

func (l *lexer) scanInt() token {
	off := l.i
	for l.i < len(l.src) && isDigit(l.src[l.i]) {
		l.i++
	}
	lit := l.src[off:l.i]
	var n int64
	for _, c := range lit {
		n = n*10 + int64(c-'0')
		if n < 0 {
			return l.fail(off, "integer overflow")
		}
	}
	return token{kind: tokInt, off: off, lit: lit, num: n}
}

func (l *lexer) scanIdent() token {
	off := l.i
	l.i++
	for l.i < len(l.src) && isIdentCont(l.src[l.i]) {
		l.i++
	}
	lit := l.src[off:l.i]
	if k, ok := keywords[lit]; ok {
		return token{kind: k, off: off, lit: lit}
	}
	return token{kind: tokIdent, off: off, lit: lit}
}

func (l *lexer) scanPunct(c byte) token {
	off := l.i
	l.i++
	var next byte
	if l.i < len(l.src) {
		next = l.src[l.i]
	}
	if next != 0 {
		switch string([]byte{c, next}) {
		case "==":
			l.i++
			return token{kind: tokEq, off: off}
		case "!=":
			l.i++
			return token{kind: tokNe, off: off}
		case "<=":
			l.i++
			return token{kind: tokLe, off: off}
		case ">=":
			l.i++
			return token{kind: tokGe, off: off}
		case "&&":
			l.i++
			return token{kind: tokAnd, off: off}
		case "||":
			l.i++
			return token{kind: tokOr, off: off}
		case "^^":
			l.i++
			return token{kind: tokXor, off: off}
		case "..":
			l.i++
			return token{kind: tokDotDot, off: off}
		}
	}
	switch c {
	case '(':
		return token{kind: tokLParen, off: off}
	case ')':
		return token{kind: tokRParen, off: off}
	case '{':
		return token{kind: tokLBrace, off: off}
	case '}':
		return token{kind: tokRBrace, off: off}
	case '[':
		return token{kind: tokLBrack, off: off}
	case ']':
		return token{kind: tokRBrack, off: off}
	case ',':
		return token{kind: tokComma, off: off}
	case '.':
		return token{kind: tokDot, off: off}
	case '$':
		return token{kind: tokDollar, off: off}
	case '*':
		return token{kind: tokStar, off: off}
	case '-':
		return token{kind: tokMinus, off: off}
	case '!':
		return token{kind: tokNot, off: off}
	case '<':
		return token{kind: tokLt, off: off}
	case '>':
		return token{kind: tokGt, off: off}
	case '~':
		return token{kind: tokMatches, off: off}
	default:
		r, _ := utf8.DecodeRuneInString(l.src[off:])
		return l.fail(off, fmt.Sprintf("unexpected character %q", r))
	}
}

func (l *lexer) fail(off int, msg string) token {
	if l.err == nil {
		line, col := lineCol(l.src, off)
		l.err = &Error{Offset: off, Line: line, Column: col, Msg: msg}
	}
	return token{kind: tokEOF, off: off}
}

func lineCol(src string, off int) (int, int) {
	if off < 0 {
		off = 0
	}
	if off > len(src) {
		off = len(src)
	}
	line, col := 1, 1
	for i := 0; i < off; i++ {
		if src[i] == '\n' {
			line++
			col = 1
			continue
		}
		col++
	}
	return line, col
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isHex(c byte) bool {
	return isDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}
func isIdentStart(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
func isIdentCont(c byte) bool { return isIdentStart(c) || isDigit(c) }

func joinPath(parts []string) string { return strings.Join(parts, ".") }
