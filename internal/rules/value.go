package rules

import (
	"fmt"
	"net"
	"strings"
)

// Kind is the runtime type of a value.
//
// Unknown and nil are different. Unknown means Firerunner cannot decide: a
// field outside the subset, a request field the case did not set, or an
// operator the Cloudflare docs do not define for that type. Unknown does not
// match and does not prove a non-match. Nil is Cloudflare's missing value
// (absent map key, out-of-bounds index). Comparisons against nil follow the
// table in the Rules language values documentation.
type Kind int

const (
	// KindUnknown is an undecided value.
	KindUnknown Kind = iota
	// KindNil is a missing value.
	KindNil
	// KindBool is a boolean.
	KindBool
	// KindString is a string.
	KindString
	// KindInt is an integer.
	KindInt
	// KindIP is an IP address.
	KindIP
	// KindArray is a list of values.
	KindArray
	// KindMap is a string-keyed map. Header maps compare keys case-insensitively.
	KindMap
)

// Value is one evaluated result.
type Value struct {
	Kind Kind
	Bool bool
	Str  string
	Int  int64
	IP   net.IP
	// Elems is set for KindArray.
	Elems []Value
	// Map is set for KindMap.
	Map map[string]Value
	// HeaderKeys makes map lookup case-insensitive. Only http.request.headers
	// sets it. Query argument names stay case-sensitive.
	HeaderKeys bool
	// unpacked is set by [*] so the parent operator maps over Elems.
	unpacked bool
}

func unknownVal() Value { return Value{Kind: KindUnknown} }

// Unknown is the undecided value. It does not match.
func Unknown() Value { return unknownVal() }
func nilVal() Value  { return Value{Kind: KindNil} }

func boolVal(b bool) Value { return Value{Kind: KindBool, Bool: b} }
func strVal(s string) Value {
	return Value{Kind: KindString, Str: s}
}
func intVal(n int64) Value { return Value{Kind: KindInt, Int: n} }
func ipVal(ip net.IP) Value {
	return Value{Kind: KindIP, IP: append(net.IP(nil), ip...)}
}

// Matches reports whether a rule expression matched. Only boolean true matches.
func (v Value) Matches() bool { return v.Kind == KindBool && v.Bool }

// Unknown reports whether the result cannot prove a match or a non-match.
func (v Value) Unknown() bool { return v.Kind == KindUnknown }

func (v Value) String() string {
	switch v.Kind {
	case KindUnknown:
		return "unknown"
	case KindNil:
		return "nil"
	case KindBool:
		if v.Bool {
			return "true"
		}
		return "false"
	case KindString:
		return "str:" + v.Str
	case KindInt:
		return fmt.Sprintf("int:%d", v.Int)
	case KindIP:
		return "ip:" + v.IP.String()
	case KindArray:
		parts := make([]string, len(v.Elems))
		for i, el := range v.Elems {
			parts[i] = el.String()
		}
		flag := ""
		if v.unpacked {
			flag = "*"
		}
		return "array" + flag + "[" + strings.Join(parts, " ") + "]"
	case KindMap:
		return fmt.Sprintf("map:%d", len(v.Map))
	default:
		return "invalid"
	}
}

// IPValue is a parsed IP stored on a literal so the AST does not depend on
// encoding/json. It is a net.IP.
type IPValue = net.IP

// CIDRValue is a parsed prefix.
type CIDRValue = net.IPNet
