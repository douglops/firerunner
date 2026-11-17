package rules

import "strings"

// Node is one node of a Rules language expression.
type Node interface {
	Pos() int
}

type node struct{ off int }

func (n node) Pos() int { return n.off }

// LiteralKind discriminates a literal value.
type LiteralKind int

const (
	// LitBool is true or false.
	LitBool LiteralKind = iota
	// LitString is a quoted or raw string.
	LitString
	// LitInt is an integer.
	LitInt
	// LitIP is a single IP address.
	LitIP
	// LitCIDR is an IP prefix. It is only meaningful as the right operand of in.
	LitCIDR
)

// Literal is a constant.
type Literal struct {
	node
	Kind LiteralKind
	Bool bool
	Str  string
	Int  int64
	IP   IPValue
	CIDR *CIDRValue
}

// Field is a dotted field path such as http.request.uri.path.
// Indexes are separate Index nodes.
type Field struct {
	node
	Path []string
}

// Index is base[index] or base[*].
type Index struct {
	node
	Base  Node
	Star  bool
	Index Node
}

// Call is a function call.
type Call struct {
	node
	Name string
	Args []Node
}

// Unary is not / !.
type Unary struct {
	node
	Op   string
	Expr Node
}

// Binary is an infix operator. Op is the canonical name: eq, ne, lt, le, gt,
// ge, contains, matches, wildcard, strictwildcard, in, and, xor, or.
type Binary struct {
	node
	Op    string
	Left  Node
	Right Node
}

// ListExpr is an inline list, the right operand of in.
type ListExpr struct {
	node
	Kind  ListKind
	Elems []ListElem
}

// ListKind is the element type of an inline list. Mixed types are a parse error.
type ListKind int

const (
	// ListEmpty is an empty inline list.
	ListEmpty ListKind = iota
	// ListString holds strings.
	ListString
	// ListInt holds integers and inclusive integer ranges.
	ListInt
	// ListIP holds IP addresses, inclusive IP ranges, and CIDR prefixes.
	ListIP
)

// ListElem is one inline-list element.
type ListElem struct {
	Str     string
	Int     int64
	IntEnd  int64
	Range   bool
	IP      IPValue
	IPEnd   IPValue
	IPRange bool
	CIDR    *CIDRValue
}

// ListRef is $<name>. Firerunner has no list catalog, so evaluation is unknown.
type ListRef struct {
	node
	Name string
}

// Program is a parsed expression.
type Program struct {
	Src  string
	Root Node
}

// ReadsResponse reports whether the expression reads a response field.
// A rate-limit counting expression that does so is applied after the response
// and cannot mitigate the same step.
func (p *Program) ReadsResponse() bool {
	if p == nil {
		return false
	}
	found := false
	walk(p.Root, func(n Node) {
		f, ok := n.(*Field)
		if !ok {
			return
		}
		path := joinPath(f.Path)
		if hasResponsePrefix(path) {
			found = true
		}
	})
	return found
}

func hasResponsePrefix(path string) bool {
	return path == "http.response" || path == "cf.response" ||
		strings.HasPrefix(path, "http.response.") ||
		strings.HasPrefix(path, "cf.response.")
}

func walk(n Node, fn func(Node)) {
	if n == nil {
		return
	}
	fn(n)
	switch n := n.(type) {
	case *Binary:
		walk(n.Left, fn)
		walk(n.Right, fn)
	case *Unary:
		walk(n.Expr, fn)
	case *Call:
		for _, arg := range n.Args {
			walk(arg, fn)
		}
	case *Index:
		walk(n.Base, fn)
		walk(n.Index, fn)
	case *Literal, *Field, *ListExpr, *ListRef:
	}
}
