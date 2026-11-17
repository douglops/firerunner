package rules

import (
	"net"
	"net/url"
	"sort"
	"strings"
)

// Request is the slice of an HTTP request the M1 subset can read.
//
// A nil IP or a nil pointer means the case did not set that field. The value
// is unknown, not a default address, score, or country. Headers is the map of
// headers that were sent; a missing key is Cloudflare nil, not unknown.
// http.user_agent is the first User-Agent value, or the empty string when
// that header was not sent. ssl is derived from the URL scheme. cf.threat_score
// is always 0, which is what current Cloudflare docs expose.
type Request struct {
	Method       string
	URL          *url.URL
	IP           net.IP
	Country      *string
	ASN          *int
	Colo         *string
	BotScore     *int
	Headers      map[string][]string
	Body         *string
	ResponseCode *int
}

// Env is one evaluation.
type Env struct {
	Request Request
	// Unresolved lists importer refs. A ref that occurs in the expression
	// text makes the result unknown.
	Unresolved []string
	// Tainted forces unknown even when the expression text does not contain
	// the ref. Rules that carry unresolved entries are tainted.
	Tainted bool
	// Notes receives one entry each time an evaluation hits a behavior the
	// Cloudflare docs leave unspecified. Nil discards the notes.
	Notes *[]string
}

func (e *ev) field(path []string) Value {
	switch joinPath(path) {
	case "http.request.method":
		if e.req.Method == "" {
			return unknownVal()
		}
		return strVal(e.req.Method)
	case "http.request.uri.path":
		if e.req.URL == nil {
			return unknownVal()
		}
		return strVal(uriPath(e.req.URL))
	case "http.request.uri.query":
		if e.req.URL == nil {
			return unknownVal()
		}
		return strVal(e.req.URL.RawQuery)
	case "http.request.uri":
		if e.req.URL == nil {
			return unknownVal()
		}
		p := uriPath(e.req.URL)
		if e.req.URL.RawQuery != "" {
			p += "?" + e.req.URL.RawQuery
		}
		return strVal(p)
	case "http.request.full_uri":
		if e.req.URL == nil {
			return unknownVal()
		}
		return strVal(e.req.URL.String())
	case "http.host":
		if e.req.URL == nil {
			return unknownVal()
		}
		return strVal(e.req.URL.Hostname())
	case "ssl":
		if e.req.URL == nil {
			return unknownVal()
		}
		switch e.req.URL.Scheme {
		case "https":
			return boolVal(true)
		case "http":
			return boolVal(false)
		default:
			return unknownVal()
		}
	case "http.user_agent":
		if vs := headerValues(e.req.Headers, "user-agent"); len(vs) > 0 {
			return strVal(vs[0])
		}
		return strVal("")
	case "http.request.headers":
		return headerMap(e.req.Headers)
	case "http.request.headers.names":
		names := make([]Value, 0, len(e.req.Headers))
		for name := range e.req.Headers {
			names = append(names, strVal(name))
		}
		sort.Slice(names, func(i, j int) bool { return names[i].Str < names[j].Str })
		return Value{Kind: KindArray, Elems: names}
	case "http.request.headers.values":
		names := make([]string, 0, len(e.req.Headers))
		for name := range e.req.Headers {
			names = append(names, name)
		}
		sort.Strings(names)
		var vals []Value
		for _, name := range names {
			for _, v := range e.req.Headers[name] {
				vals = append(vals, strVal(v))
			}
		}
		return Value{Kind: KindArray, Elems: vals}
	case "http.request.uri.args":
		return queryMap(e.req.URL)
	case "http.request.body.raw":
		if e.req.Body == nil {
			return unknownVal()
		}
		return strVal(*e.req.Body)
	case "ip.src":
		if e.req.IP == nil {
			return unknownVal()
		}
		return ipVal(e.req.IP)
	case "ip.src.country":
		if e.req.Country == nil {
			return unknownVal()
		}
		return strVal(*e.req.Country)
	case "ip.src.asnum":
		if e.req.ASN == nil {
			return unknownVal()
		}
		return intVal(int64(*e.req.ASN))
	case "cf.colo.id":
		if e.req.Colo == nil {
			return unknownVal()
		}
		return strVal(*e.req.Colo)
	case "cf.bot_management.score":
		if e.req.BotScore == nil {
			return unknownVal()
		}
		return intVal(int64(*e.req.BotScore))
	case "cf.threat_score":
		return intVal(0)
	case "http.response.code":
		if e.req.ResponseCode == nil {
			return unknownVal()
		}
		return intVal(int64(*e.req.ResponseCode))
	default:
		return unknownVal()
	}
}

func uriPath(u *url.URL) string {
	if u.Path == "" {
		return "/"
	}
	return u.Path
}

func headerValues(h map[string][]string, name string) []string {
	if vs, ok := h[name]; ok {
		return vs
	}
	for key, vs := range h {
		if strings.EqualFold(key, name) {
			return vs
		}
	}
	return nil
}

func headerMap(h map[string][]string) Value {
	m := make(map[string]Value, len(h))
	for name, vals := range h {
		key := strings.ToLower(name)
		elems := make([]Value, len(vals))
		for i, v := range vals {
			elems[i] = strVal(v)
		}
		m[key] = Value{Kind: KindArray, Elems: elems}
	}
	return Value{Kind: KindMap, Map: m, HeaderKeys: true}
}

func queryMap(u *url.URL) Value {
	if u == nil {
		return unknownVal()
	}
	q := u.Query()
	m := make(map[string]Value, len(q))
	for key, vals := range q {
		elems := make([]Value, len(vals))
		for i, v := range vals {
			elems[i] = strVal(v)
		}
		m[key] = Value{Kind: KindArray, Elems: elems}
	}
	return Value{Kind: KindMap, Map: m}
}
