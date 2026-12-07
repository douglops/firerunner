package scaffold

import (
	"maps"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/rules"
)

const maxAlts = 24

type solved struct {
	alts  [][]atom
	known bool
}

type atom struct {
	kind      string
	field     string
	header    string
	op        string
	str       string
	strs      []string
	num       int64
	nums      []int64
	numRanges [][2]int64
	ip        net.IP
	ips       []net.IP
	cidrs     []*net.IPNet
}

type draft struct {
	str     map[string]string
	strSet  map[string]bool
	exact   map[string]bool
	headers map[string]string
	args    map[string]string
	asn     *int
	asnSet  bool
	bot     *int
	botSet  bool
}

func (d draft) clone() draft {
	out := d
	out.str = maps.Clone(d.str)
	out.strSet = maps.Clone(d.strSet)
	out.exact = maps.Clone(d.exact)
	out.headers = maps.Clone(d.headers)
	out.args = maps.Clone(d.args)
	if d.asn != nil {
		n := *d.asn
		out.asn = &n
	}
	if d.bot != nil {
		n := *d.bot
		out.bot = &n
	}
	return out
}

func (d *draft) get(field string) (string, bool) {
	if d.strSet == nil || !d.strSet[field] {
		return "", false
	}
	return d.str[field], true
}

func (d *draft) put(field, value string, exact bool) {
	if d.str == nil {
		d.str = map[string]string{}
	}
	if d.strSet == nil {
		d.strSet = map[string]bool{}
	}
	if d.exact == nil {
		d.exact = map[string]bool{}
	}
	d.str[field] = value
	d.strSet[field] = true
	if exact {
		d.exact[field] = true
	}
}

func unsolved() solved { return solved{} }

func unsat() solved { return solved{known: true} }

func oneAtom(a atom) solved {
	return solved{known: true, alts: [][]atom{{a}}}
}

func emptyConj() solved {
	return solved{known: true, alts: [][]atom{{}}}
}

func andSolve(a, b solved) solved {
	if !a.known || !b.known {
		return unsolved()
	}
	var alts [][]atom
	for _, left := range a.alts {
		for _, right := range b.alts {
			conj := make([]atom, 0, len(left)+len(right))
			conj = append(conj, left...)
			conj = append(conj, right...)
			alts = append(alts, conj)
			if len(alts) >= maxAlts {
				return solved{known: true, alts: alts}
			}
		}
	}
	return solved{known: true, alts: alts}
}

func orSolve(a, b solved) solved {
	if !a.known && !b.known {
		return unsolved()
	}
	var alts [][]atom
	if a.known {
		alts = append(alts, a.alts...)
	}
	if b.known {
		alts = append(alts, b.alts...)
	}
	if len(alts) > maxAlts {
		alts = alts[:maxAlts]
	}
	if (!a.known || !b.known) && len(alts) == 0 {
		return unsolved()
	}
	return solved{known: true, alts: alts}
}

func solve(n rules.Node, want bool) solved {
	if n == nil {
		return unsolved()
	}
	switch n := n.(type) {
	case *rules.Literal:
		if n.Kind != rules.LitBool {
			return unsolved()
		}
		if n.Bool == want {
			return emptyConj()
		}
		return unsat()
	case *rules.Unary:
		if n.Op != "not" {
			return unsolved()
		}
		return solve(n.Expr, !want)
	case *rules.Binary:
		switch n.Op {
		case "and":
			if want {
				return andSolve(solve(n.Left, true), solve(n.Right, true))
			}
			return orSolve(solve(n.Left, false), solve(n.Right, false))
		case "or":
			if want {
				return orSolve(solve(n.Left, true), solve(n.Right, true))
			}
			return andSolve(solve(n.Left, false), solve(n.Right, false))
		case "xor":
			if want {
				return orSolve(
					andSolve(solve(n.Left, true), solve(n.Right, false)),
					andSolve(solve(n.Left, false), solve(n.Right, true)),
				)
			}
			return orSolve(
				andSolve(solve(n.Left, true), solve(n.Right, true)),
				andSolve(solve(n.Left, false), solve(n.Right, false)),
			)
		default:
			return solveCmp(n, want)
		}
	case *rules.Call:
		return solveCall(n, want)
	default:
		return unsolved()
	}
}

func solveCall(n *rules.Call, want bool) solved {
	switch n.Name {
	case "any", "all":
		if len(n.Args) != 1 {
			return unsolved()
		}
		// One header or argument value is enough for any and for all.
		return solve(n.Args[0], want)
	case "starts_with", "ends_with":
		if len(n.Args) != 2 {
			return unsolved()
		}
		op := "prefix"
		if n.Name == "ends_with" {
			op = "suffix"
		}
		if !want {
			if op == "prefix" {
				op = "not-prefix"
			} else {
				op = "not-suffix"
			}
		}
		return solveAffix(n.Args[0], n.Args[1], op)
	default:
		return unsolved()
	}
}

func solveAffix(left, right rules.Node, op string) solved {
	sub, fold := peel(left)
	lit, ok := stringLit(right)
	if !ok {
		sub, fold = peel(right)
		lit, ok = stringLit(left)
		if !ok {
			return unsolved()
		}
	}
	spec, ok := subjectOf(sub)
	if !ok {
		return unsolved()
	}
	value, ok := assignable(spec, fold, op, lit)
	if !ok {
		return unsat()
	}
	return oneAtom(atom{kind: spec.kind, field: spec.field, header: spec.header, op: op, str: value})
}

type subject struct {
	kind   string
	field  string
	header string
}

func solveCmp(n *rules.Binary, want bool) solved {
	if n.Op == "in" {
		return solveIn(n.Left, n.Right, want)
	}
	left, leftFold := peel(n.Left)
	right, rightFold := peel(n.Right)
	if spec, ok := subjectOf(left); ok {
		if lit, ok := literalAtom(spec, leftFold, n.Op, want, right); ok {
			return oneAtom(lit)
		}
		if _, isField := subjectOf(right); isField {
			return unsolved()
		}
		return unsolved()
	}
	if spec, ok := subjectOf(right); ok {
		op := flipOp(n.Op)
		if lit, ok := literalAtom(spec, rightFold, op, want, left); ok {
			return oneAtom(lit)
		}
	}
	return unsolved()
}

func flipOp(op string) string {
	switch op {
	case "lt":
		return "gt"
	case "le":
		return "ge"
	case "gt":
		return "lt"
	case "ge":
		return "le"
	default:
		return op
	}
}

func literalAtom(spec subject, fold, op string, want bool, litNode rules.Node) (atom, bool) {
	if !want {
		op = negateCmp(op)
		if op == "" {
			return atom{}, false
		}
	}
	a := atom{kind: spec.kind, field: spec.field, header: spec.header, op: op}
	switch spec.kind {
	case "num":
		n, ok := intLit(litNode)
		if !ok {
			return atom{}, false
		}
		a.num = n
		return a, true
	case "ip":
		if ip, ok := ipLit(litNode); ok && (op == "eq" || op == "ne") {
			a.ip = ip
			return a, true
		}
		return atom{}, false
	case "ssl":
		b, ok := boolLit(litNode)
		if !ok || (op != "eq" && op != "ne") {
			return atom{}, false
		}
		if op == "ne" {
			b = !b
			a.op = "eq"
		}
		if b {
			a.str = "https"
		} else {
			a.str = "http"
		}
		return a, true
	default:
		s, ok := stringLit(litNode)
		if !ok {
			return atom{}, false
		}
		value, ok := assignable(spec, fold, a.op, s)
		if !ok {
			return atom{}, false
		}
		a.str = value
		if a.op == "matches" || a.op == "not-matches" || a.op == "wildcard" || a.op == "not-wildcard" || a.op == "strictwildcard" || a.op == "not-strictwildcard" {
			a.str = s
		}
		return a, true
	}
}

func negateCmp(op string) string {
	switch op {
	case "eq":
		return "ne"
	case "ne":
		return "eq"
	case "lt":
		return "ge"
	case "le":
		return "gt"
	case "gt":
		return "le"
	case "ge":
		return "lt"
	case "contains":
		return "not-contains"
	case "matches":
		return "not-matches"
	case "wildcard":
		return "not-wildcard"
	case "strictwildcard":
		return "not-strictwildcard"
	default:
		return ""
	}
}

func solveIn(left, right rules.Node, want bool) solved {
	sub, _ := peel(left)
	spec, ok := subjectOf(sub)
	if !ok {
		return unsolved()
	}
	if lit, ok := right.(*rules.Literal); ok && lit.Kind == rules.LitCIDR {
		if spec.kind != "ip" {
			return unsolved()
		}
		op := "cidr-in"
		if !want {
			op = "cidr-out"
		}
		return oneAtom(atom{kind: "ip", field: "ip", op: op, cidrs: []*net.IPNet{lit.CIDR}})
	}
	list, ok := right.(*rules.ListExpr)
	if !ok {
		return unsolved()
	}
	for _, el := range list.Elems {
		if el.IPRange {
			return unsolved()
		}
	}
	switch list.Kind {
	case rules.ListString:
		var vals []string
		for _, el := range list.Elems {
			vals = append(vals, el.Str)
		}
		return membershipAtoms(spec, vals, want)
	case rules.ListInt:
		a := atom{kind: "num", field: spec.field, op: "num-in"}
		if !want {
			a.op = "num-out"
		}
		if spec.kind != "num" {
			return unsolved()
		}
		for _, el := range list.Elems {
			if el.Range {
				a.numRanges = append(a.numRanges, [2]int64{el.Int, el.IntEnd})
			} else {
				a.nums = append(a.nums, el.Int)
			}
		}
		return oneAtom(a)
	case rules.ListIP:
		if spec.kind != "ip" {
			return unsolved()
		}
		a := atom{kind: "ip", field: "ip"}
		if want {
			a.op = "cidr-in"
		} else {
			a.op = "cidr-out"
		}
		for _, el := range list.Elems {
			if el.CIDR != nil {
				a.cidrs = append(a.cidrs, el.CIDR)
			} else if el.IP != nil {
				a.ips = append(a.ips, el.IP)
			}
		}
		if want && len(a.ips) > 0 && len(a.cidrs) == 0 {
			var alts [][]atom
			for _, ip := range a.ips {
				if len(alts) >= 8 {
					break
				}
				alts = append(alts, []atom{{kind: "ip", field: "ip", op: "eq", ip: ip}})
			}
			return solved{known: true, alts: alts}
		}
		return oneAtom(a)
	default:
		if len(list.Elems) == 0 {
			if want {
				return unsat()
			}
			return emptyConj()
		}
		return unsolved()
	}
}

func membershipAtoms(spec subject, vals []string, want bool) solved {
	if len(vals) == 0 {
		if want {
			return unsat()
		}
		return emptyConj()
	}
	if !want {
		return oneAtom(atom{kind: spec.kind, field: spec.field, header: spec.header, op: "not-in", strs: vals})
	}
	var alts [][]atom
	for _, v := range vals {
		value, ok := assignable(spec, "", "eq", v)
		if !ok {
			continue
		}
		alts = append(alts, []atom{{kind: spec.kind, field: spec.field, header: spec.header, op: "eq", str: value}})
		if len(alts) >= 8 {
			break
		}
	}
	if len(alts) == 0 {
		return unsat()
	}
	return solved{known: true, alts: alts}
}

func peel(n rules.Node) (rules.Node, string) {
	fold := ""
	for {
		c, ok := n.(*rules.Call)
		if !ok || len(c.Args) != 1 || (c.Name != "lower" && c.Name != "upper") {
			return n, fold
		}
		fold = c.Name
		n = c.Args[0]
	}
}

func subjectOf(n rules.Node) (subject, bool) {
	if kind, name, ok := accessOf(n); ok {
		return subject{kind: kind, header: name}, true
	}
	f, ok := n.(*rules.Field)
	if !ok {
		return subject{}, false
	}
	path := strings.Join(f.Path, ".")
	switch path {
	case "http.request.method":
		return subject{kind: "str", field: "method"}, true
	case "http.request.uri.path":
		return subject{kind: "str", field: "path"}, true
	case "http.request.uri.query":
		return subject{kind: "str", field: "query"}, true
	case "http.request.uri", "http.request.full_uri":
		return subject{kind: "str", field: path}, true
	case "http.host":
		return subject{kind: "str", field: "host"}, true
	case "http.user_agent":
		return subject{kind: "str", field: "ua"}, true
	case "http.request.body.raw":
		return subject{kind: "str", field: "body"}, true
	case "ip.src":
		return subject{kind: "ip", field: "ip"}, true
	case "ip.src.country":
		return subject{kind: "str", field: "country"}, true
	case "cf.colo.id":
		return subject{kind: "str", field: "colo"}, true
	case "ssl":
		return subject{kind: "ssl", field: "scheme"}, true
	case "cf.bot_management.score":
		return subject{kind: "num", field: "bot"}, true
	case "ip.src.asnum":
		return subject{kind: "num", field: "asn"}, true
	case "cf.threat_score":
		return subject{kind: "num", field: "threat"}, true
	default:
		return subject{}, false
	}
}

func accessOf(n rules.Node) (kind, name string, ok bool) {
	if idx, is := n.(*rules.Index); is && (idx.Star || (intLitOK(idx.Index) && intMust(idx.Index) == 0)) {
		n = idx.Base
	}
	idx, is := n.(*rules.Index)
	if !is || idx.Star {
		return "", "", false
	}
	lit, ok := idx.Index.(*rules.Literal)
	if !ok || lit.Kind != rules.LitString {
		return "", "", false
	}
	f, ok := idx.Base.(*rules.Field)
	if !ok {
		return "", "", false
	}
	switch strings.Join(f.Path, ".") {
	case "http.request.headers":
		return "header", lit.Str, true
	case "http.request.uri.args":
		return "arg", lit.Str, true
	default:
		return "", "", false
	}
}

func stringLit(n rules.Node) (string, bool) {
	lit, ok := n.(*rules.Literal)
	if !ok || lit.Kind != rules.LitString {
		return "", false
	}
	return lit.Str, true
}

func intLit(n rules.Node) (int64, bool) {
	lit, ok := n.(*rules.Literal)
	if !ok || lit.Kind != rules.LitInt {
		return 0, false
	}
	return lit.Int, true
}

func intLitOK(n rules.Node) bool {
	_, ok := intLit(n)
	return ok
}

func intMust(n rules.Node) int64 {
	v, _ := intLit(n)
	return v
}

func boolLit(n rules.Node) (bool, bool) {
	lit, ok := n.(*rules.Literal)
	if !ok || lit.Kind != rules.LitBool {
		return false, false
	}
	return lit.Bool, true
}

func ipLit(n rules.Node) (net.IP, bool) {
	lit, ok := n.(*rules.Literal)
	if !ok || lit.Kind != rules.LitIP || lit.IP == nil {
		return nil, false
	}
	return lit.IP, true
}

func assignable(spec subject, fold, op, literal string) (string, bool) {
	if spec.kind == "header" || spec.kind == "arg" || spec.field == "ua" || spec.field == "path" || spec.field == "query" || spec.field == "host" || spec.field == "body" || spec.field == "colo" || spec.field == "country" || spec.field == "http.request.uri" || spec.field == "http.request.full_uri" {
		return foldString(fold, literal)
	}
	if spec.field != "method" {
		return foldString(fold, literal)
	}
	switch fold {
	case "lower":
		if literal != strings.ToLower(literal) {
			return "", false
		}
		m, ok := canonMethod(literal)
		if !ok {
			return "", false
		}
		if op == "contains" || op == "not-contains" {
			if strings.Contains(strings.ToLower(m), literal) {
				return m, true
			}
			return "", false
		}
		return m, true
	case "upper":
		if literal != strings.ToUpper(literal) {
			return "", false
		}
		return canonMethod(literal)
	default:
		if op == "contains" || op == "not-contains" {
			for _, m := range methods {
				if strings.Contains(m, literal) {
					return m, true
				}
			}
			return "", false
		}
		m, ok := canonMethod(literal)
		if !ok || m != literal {
			return "", false
		}
		return m, true
	}
}

func foldString(fold, literal string) (string, bool) {
	switch fold {
	case "lower":
		if literal != strings.ToLower(literal) {
			return "", false
		}
	case "upper":
		if literal != strings.ToUpper(literal) {
			return "", false
		}
	}
	return literal, true
}

var methods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}

func canonMethod(v string) (string, bool) {
	m := strings.ToUpper(v)
	for _, ok := range methods {
		if m == ok {
			return m, true
		}
	}
	return "", false
}

func sortAtoms(in []atom) []atom {
	out := append([]atom(nil), in...)
	sort.SliceStable(out, func(i, j int) bool { return atomRank(out[i].op) < atomRank(out[j].op) })
	return out
}

func atomRank(op string) int {
	switch op {
	case "eq", "cidr-in", "num-in":
		return 0
	case "prefix", "suffix":
		return 1
	case "contains", "matches", "wildcard", "strictwildcard":
		return 2
	default:
		return 3
	}
}

func apply(d *draft, a atom) bool {
	switch a.kind {
	case "num":
		return applyNum(d, a)
	case "ip":
		return applyIP(d, a)
	case "header":
		return applyHeader(d, a)
	case "arg":
		return applyArg(d, a)
	case "ssl":
		return constrain(d, "scheme", "eq", a.str)
	default:
		return applyStr(d, a)
	}
}

func applyStr(d *draft, a atom) bool {
	field := a.field
	switch field {
	case "http.request.full_uri":
		return applyFullURI(d, a)
	case "http.request.uri":
		return applyURI(d, a)
	}
	switch a.op {
	case "matches", "wildcard", "strictwildcard":
		sample, ok := samplePattern(a.op, a.str)
		if !ok {
			return false
		}
		return constrain(d, field, "eq", sample)
	case "not-matches", "not-wildcard", "not-strictwildcard":
		sample, ok := sampleAvoid(a.op, a.str, field)
		if !ok {
			return false
		}
		return constrain(d, field, "eq", sample)
	case "not-in":
		alt := alternate(field, "")
		for _, v := range a.strs {
			if alt == v {
				alt = alternate(field, alt)
			}
		}
		for _, v := range a.strs {
			if alt == v {
				return false
			}
		}
		return constrain(d, field, "eq", alt)
	default:
		return constrain(d, field, a.op, a.str)
	}
}

func applyFullURI(d *draft, a atom) bool {
	if a.op == "eq" {
		u, err := url.Parse(a.str)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return false
		}
		path := u.Path
		if path == "" {
			path = "/"
		}
		return constrain(d, "scheme", "eq", u.Scheme) && constrain(d, "host", "eq", u.Hostname()) && constrain(d, "path", "eq", path) && constrain(d, "query", "eq", u.RawQuery)
	}
	if a.op == "contains" || a.op == "prefix" || a.op == "suffix" {
		if strings.Contains(a.str, "://") {
			return applyFullURI(d, atom{op: "eq", str: a.str, kind: a.kind, field: a.field})
		}
		return constrain(d, "path", a.op, a.str)
	}
	return constrain(d, "path", "eq", "/not-a-match")
}

func applyURI(d *draft, a atom) bool {
	if a.op == "eq" {
		path, query, _ := strings.Cut(a.str, "?")
		if path == "" {
			path = "/"
		}
		ok := constrain(d, "path", "eq", path)
		if query != "" {
			ok = ok && constrain(d, "query", "eq", query)
		}
		return ok
	}
	if strings.Contains(a.str, "?") {
		return applyURI(d, atom{op: "eq", str: a.str})
	}
	return constrain(d, "path", a.op, a.str)
}

func samplePattern(op, pattern string) (string, bool) {
	switch op {
	case "matches":
		return sampleRegexp(pattern)
	case "wildcard", "strictwildcard":
		return sampleWildcard(pattern)
	default:
		return "", false
	}
}

func sampleAvoid(op, pattern, field string) (string, bool) {
	var re *regexp.Regexp
	var err error
	if op == "not-matches" {
		re, err = regexp.Compile(pattern)
		if err != nil {
			return "", false
		}
	}
	for _, c := range []string{"/", "/a", "a", "0", "zz", "Mozilla/5.0"} {
		switch op {
		case "not-matches":
			if !re.MatchString(c) {
				return c, true
			}
		default:
			folded := op == "not-wildcard"
			if ok, err := matchWild(pattern, c, folded); err == nil && !ok {
				return c, true
			}
		}
	}
	alt := alternate(field, pattern)
	return alt, alt != ""
}

func sampleRegexp(pattern string) (string, bool) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return "", false
	}
	cands := []string{"a", "0", "/", "/a", "test", "000"}
	for _, lit := range regexp.MustCompile(`[A-Za-z0-9_./~+-]{1,80}`).FindAllString(pattern, -1) {
		cands = append(cands, lit, "/"+lit)
	}
	if s, ok := genSimpleRE(pattern); ok {
		cands = append(cands, s)
	}
	for _, c := range cands {
		if re.MatchString(c) {
			return c, true
		}
	}
	return "", false
}

func genSimpleRE(pattern string) (string, bool) {
	if m := regexp.MustCompile(`^\\d\{(\d+)\}$`).FindStringSubmatch(pattern); m != nil {
		n := 0
		for _, c := range m[1] {
			n = n*10 + int(c-'0')
		}
		if n > 0 && n <= 32 {
			return strings.Repeat("1", n), true
		}
	}
	return "", false
}

func sampleWildcard(pattern string) (string, bool) {
	if strings.Contains(pattern, "**") {
		return "", false
	}
	s := strings.ReplaceAll(pattern, `\*`, "\x00")
	s = strings.ReplaceAll(s, `\\`, `\`)
	if strings.Contains(s, `\`) {
		return "", false
	}
	s = strings.ReplaceAll(s, "*", "www")
	s = strings.ReplaceAll(s, "\x00", "*")
	if s == "" {
		s = "www"
	}
	return s, true
}

func matchWild(pattern, value string, fold bool) (bool, error) {
	keyword := "wildcard"
	if !fold {
		keyword = "strict wildcard"
	}
	expr := "http.host " + keyword + " \"" + strings.ReplaceAll(pattern, `"`, "") + "\""
	prog, err := rules.Parse(expr)
	if err != nil {
		return false, err
	}
	req := rules.Request{URL: &url.URL{Scheme: "https", Host: value, Path: "/"}}
	v := prog.Eval(rules.Env{Request: req})
	if v.Unknown() {
		return false, nil
	}
	return v.Matches(), nil
}

func applyNum(d *draft, a atom) bool {
	if a.field == "threat" {
		return threatOK(a)
	}
	min, max := int64(0), int64(1<<30)
	if a.field == "bot" {
		min, max = 1, 99
	}
	if a.op == "num-in" || a.op == "num-out" {
		return applyNumSet(d, a, min, max)
	}
	if cur, ok := currentNum(d, a.field); ok && numHolds(a.op, cur, a.num) {
		return true
	}
	v, ok := pickNum(a.op, a.num, min, max)
	if !ok {
		return false
	}
	return putNum(d, a.field, v)
}

func currentNum(d *draft, field string) (int64, bool) {
	switch field {
	case "bot":
		if d.botSet && d.bot != nil {
			return int64(*d.bot), true
		}
	case "asn":
		if d.asnSet && d.asn != nil {
			return int64(*d.asn), true
		}
	}
	return 0, false
}

func numHolds(op string, v, bound int64) bool {
	switch op {
	case "eq":
		return v == bound
	case "ne":
		return v != bound
	case "lt":
		return v < bound
	case "le":
		return v <= bound
	case "gt":
		return v > bound
	case "ge":
		return v >= bound
	default:
		return false
	}
}

func threatOK(a atom) bool {
	const zero = int64(0)
	switch a.op {
	case "eq":
		return a.num == zero
	case "ne":
		return a.num != zero
	case "lt":
		return zero < a.num
	case "le":
		return zero <= a.num
	case "gt":
		return zero > a.num
	case "ge":
		return zero >= a.num
	case "num-in":
		return numIn(zero, a.nums, a.numRanges)
	case "num-out":
		return !numIn(zero, a.nums, a.numRanges)
	default:
		return false
	}
}

func applyNumSet(d *draft, a atom, min, max int64) bool {
	wantIn := a.op == "num-in"
	if a.field == "bot" && d.botSet {
		in := numIn(int64(*d.bot), a.nums, a.numRanges)
		return in == wantIn
	}
	if a.field == "asn" && d.asnSet {
		in := numIn(int64(*d.asn), a.nums, a.numRanges)
		return in == wantIn
	}
	if wantIn {
		for _, n := range a.nums {
			if n >= min && n <= max {
				return putNum(d, a.field, n)
			}
		}
		for _, r := range a.numRanges {
			if r[0] >= min && r[0] <= max {
				return putNum(d, a.field, r[0])
			}
		}
		return false
	}
	for n := min; n <= max && n < min+200; n++ {
		if !numIn(n, a.nums, a.numRanges) {
			return putNum(d, a.field, n)
		}
	}
	return false
}

func numIn(n int64, vals []int64, ranges [][2]int64) bool {
	for _, v := range vals {
		if n == v {
			return true
		}
	}
	for _, r := range ranges {
		if n >= r[0] && n <= r[1] {
			return true
		}
	}
	return false
}

func pickNum(op string, bound, min, max int64) (int64, bool) {
	var v int64
	switch op {
	case "eq":
		v = bound
	case "ne":
		v = bound + 1
		if v > max || v < min {
			v = bound - 1
		}
	case "lt":
		v = bound - 1
	case "le":
		v = bound
	case "gt":
		v = bound + 1
	case "ge":
		v = bound
	default:
		return 0, false
	}
	if v < min || v > max || (op == "ne" && v == bound) {
		return 0, false
	}
	return v, true
}

func putNum(d *draft, field string, v int64) bool {
	n := int(v)
	switch field {
	case "bot":
		if d.botSet && *d.bot != n {
			return false
		}
		d.bot = &n
		d.botSet = true
		return true
	case "asn":
		if d.asnSet && *d.asn != n {
			return false
		}
		d.asn = &n
		d.asnSet = true
		return true
	default:
		return false
	}
}

func applyIP(d *draft, a atom) bool {
	switch a.op {
	case "eq":
		if a.ip == nil {
			return false
		}
		return constrain(d, "ip", "eq", a.ip.String())
	case "ne":
		if a.ip == nil {
			return false
		}
		return constrain(d, "ip", "ne", a.ip.String())
	case "cidr-in":
		if cur, set := d.get("ip"); set {
			ip := net.ParseIP(cur)
			return ipInAny(ip, a.ips, a.cidrs)
		}
		if len(a.cidrs) > 0 {
			return constrain(d, "ip", "eq", sampleIn(a.cidrs[0]))
		}
		if len(a.ips) > 0 {
			return constrain(d, "ip", "eq", a.ips[0].String())
		}
		return false
	case "cidr-out":
		if cur, set := d.get("ip"); set {
			ip := net.ParseIP(cur)
			return !ipInAny(ip, a.ips, a.cidrs)
		}
		return constrain(d, "ip", "eq", sampleOut(a.ips, a.cidrs))
	default:
		return false
	}
}

func ipInAny(ip net.IP, ips []net.IP, cidrs []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, other := range ips {
		if other != nil && other.Equal(ip) {
			return true
		}
	}
	for _, n := range cidrs {
		if cidrHas(n, ip) {
			return true
		}
	}
	return false
}

func cidrHas(n *net.IPNet, ip net.IP) bool {
	if n == nil || ip == nil {
		return false
	}
	if n.IP.To4() != nil {
		v4 := ip.To4()
		if v4 == nil {
			return false
		}
		return n.Contains(v4)
	}
	return n.Contains(ip)
}

func sampleIn(n *net.IPNet) string {
	if n == nil {
		return "192.0.2.10"
	}
	ip4 := n.IP.To4()
	if ip4 == nil {
		out := append(net.IP(nil), n.IP...)
		if len(out) > 0 {
			out[len(out)-1]++
		}
		if n.Contains(out) {
			return out.String()
		}
		return n.IP.String()
	}
	for i := 1; i <= 20; i++ {
		cand := make(net.IP, 4)
		copy(cand, ip4)
		sum := int(cand[3]) + i
		if sum > 255 {
			break
		}
		cand[3] = byte(sum)
		if n.Contains(cand) {
			return cand.String()
		}
	}
	return ip4.String()
}

func sampleOut(ips []net.IP, cidrs []*net.IPNet) string {
	for _, c := range []string{"192.0.2.10", "198.51.100.10", "203.0.113.10", "192.0.2.20"} {
		ip := net.ParseIP(c)
		if !ipInAny(ip, ips, cidrs) {
			return c
		}
	}
	return "192.0.2.10"
}

func applyHeader(d *draft, a atom) bool {
	name := strings.ToLower(a.header)
	if name == "" {
		return false
	}
	value, op := a.str, a.op
	switch op {
	case "matches", "wildcard", "strictwildcard":
		sample, ok := samplePattern(op, a.str)
		if !ok {
			return false
		}
		a.str = sample
		a.op = "eq"
		return applyHeader(d, a)
	case "not-contains":
		if cur, ok := d.headers[name]; ok && strings.Contains(cur, value) {
			return false
		}
		if _, ok := d.headers[name]; !ok {
			d.headers = putMap(d.headers, name, "other")
		}
		return true
	case "ne":
		if cur, ok := d.headers[name]; ok && cur == value {
			return false
		}
		if _, ok := d.headers[name]; !ok {
			alt := "other"
			if alt == value {
				alt = "other-2"
			}
			d.headers = putMap(d.headers, name, alt)
		}
		return true
	case "contains":
		if cur, ok := d.headers[name]; ok {
			if strings.Contains(cur, value) {
				return true
			}
			d.headers[name] = cur + value
			return true
		}
		d.headers = putMap(d.headers, name, value)
		return true
	case "eq", "prefix", "suffix":
		if op == "prefix" || op == "suffix" {
			if cur, ok := d.headers[name]; ok {
				if op == "prefix" && strings.HasPrefix(cur, value) {
					return true
				}
				if op == "suffix" && strings.HasSuffix(cur, value) {
					return true
				}
				return false
			}
		}
		if cur, ok := d.headers[name]; ok && cur != value && op == "eq" {
			return false
		}
		d.headers = putMap(d.headers, name, value)
		return true
	default:
		return false
	}
}

func applyArg(d *draft, a atom) bool {
	if d.strSet != nil && d.strSet["query"] {
		return false
	}
	name := a.header
	if name == "" {
		return false
	}
	value := a.str
	if a.op == "contains" || a.op == "eq" || a.op == "prefix" || a.op == "suffix" {
		if cur, ok := d.args[name]; ok && a.op == "eq" && cur != value {
			return false
		}
		d.args = putMap(d.args, name, value)
		return true
	}
	return false
}

func putMap(m map[string]string, k, v string) map[string]string {
	if m == nil {
		m = map[string]string{}
	}
	m[k] = v
	return m
}

func constrain(d *draft, field, op, value string) bool {
	if field == "country" && (op == "eq" || op == "contains" || op == "prefix") {
		if len(value) != 2 {
			return false
		}
		value = strings.ToUpper(value)
	}
	cur, set := d.get(field)
	switch op {
	case "eq":
		if set && cur != value {
			return false
		}
		d.put(field, value, true)
		return true
	case "contains":
		if set {
			if strings.Contains(cur, value) {
				return true
			}
			if d.exact[field] {
				return false
			}
			d.put(field, cur+value, false)
			return true
		}
		v, ok := seeded(field, value)
		if !ok {
			return false
		}
		d.put(field, v, false)
		return true
	case "prefix":
		if set {
			if strings.HasPrefix(cur, value) {
				return true
			}
			if d.exact[field] || !strings.HasPrefix(value, cur) {
				return false
			}
		}
		d.put(field, value, false)
		return true
	case "suffix":
		if set {
			if strings.HasSuffix(cur, value) {
				return true
			}
			if d.exact[field] {
				return false
			}
			d.put(field, value+cur, false)
			return true
		}
		d.put(field, value, false)
		return true
	case "ne":
		if set && cur == value {
			return false
		}
		if !set {
			d.put(field, alternate(field, value), false)
		}
		return true
	case "not-contains":
		if set && strings.Contains(cur, value) {
			return false
		}
		if !set {
			alt := alternate(field, value)
			if strings.Contains(alt, value) {
				alt = "zz"
			}
			d.put(field, alt, false)
		}
		return true
	case "not-prefix":
		if set && strings.HasPrefix(cur, value) {
			return false
		}
		if !set {
			alt := alternate(field, value)
			if strings.HasPrefix(alt, value) {
				alt = "x" + alt
			}
			d.put(field, alt, false)
		}
		return true
	case "not-suffix":
		if set && strings.HasSuffix(cur, value) {
			return false
		}
		if !set {
			alt := alternate(field, value)
			if strings.HasSuffix(alt, value) {
				alt = alt + "x"
			}
			d.put(field, alt, false)
		}
		return true
	default:
		return false
	}
}

func seeded(field, needle string) (string, bool) {
	switch field {
	case "method":
		for _, m := range methods {
			if strings.Contains(m, needle) {
				return m, true
			}
		}
		return "", false
	case "path":
		if strings.HasPrefix(needle, "/") {
			return needle, true
		}
		return "/" + needle, true
	case "scheme":
		if strings.Contains("https", needle) {
			return "https", true
		}
		if strings.Contains("http", needle) {
			return "http", true
		}
		return "", false
	case "country":
		if len(needle) == 2 {
			return strings.ToUpper(needle), true
		}
		return "", false
	default:
		return needle, true
	}
}

func alternate(field, forbidden string) string {
	switch field {
	case "method":
		if forbidden != "GET" {
			return "GET"
		}
		return "POST"
	case "path":
		if forbidden != "/" && !strings.HasPrefix("/", forbidden) {
			return "/"
		}
		return "/not-a-match"
	case "ua":
		if !strings.Contains("Mozilla/5.0", forbidden) {
			return "Mozilla/5.0"
		}
		return "firerunner-agent"
	case "host":
		if forbidden != "example.com" {
			return "example.com"
		}
		return "other.example.com"
	case "ip":
		if forbidden != "192.0.2.10" {
			return "192.0.2.10"
		}
		return "198.51.100.10"
	case "country":
		if !strings.EqualFold(forbidden, "US") {
			return "US"
		}
		return "CA"
	case "colo":
		if forbidden != "init" {
			return "init"
		}
		return "other"
	case "scheme":
		if forbidden != "https" {
			return "https"
		}
		return "http"
	case "query":
		if forbidden != "q=0" {
			return "q=0"
		}
		return "q=1"
	case "body":
		if forbidden != "body" {
			return "body"
		}
		return "other-body"
	default:
		if forbidden != "other" {
			return "other"
		}
		return "other-2"
	}
}

func withDefaults(d draft, zone string) draft {
	out := d.clone()
	if _, ok := out.get("method"); !ok {
		out.put("method", "GET", false)
	}
	if _, ok := out.get("path"); !ok {
		out.put("path", "/", false)
	}
	if _, ok := out.get("scheme"); !ok {
		out.put("scheme", "https", false)
	}
	if _, ok := out.get("host"); !ok {
		out.put("host", zone, false)
	}
	if _, ok := out.get("ua"); !ok {
		out.put("ua", "Mozilla/5.0", false)
	}
	if _, ok := out.get("ip"); !ok {
		out.put("ip", "192.0.2.10", false)
	}
	return out
}

func (d draft) request(zone string) model.Request {
	method, _ := d.get("method")
	if method == "" {
		method = "GET"
	}
	req := model.Request{
		Method:  method,
		URL:     d.url(zone),
		IP:      d.str["ip"],
		Country: d.str["country"],
		Colo:    d.str["colo"],
	}
	headers := maps.Clone(d.headers)
	if ua, ok := d.get("ua"); ok && ua != "" {
		if headers == nil {
			headers = map[string]string{}
		}
		if _, exists := headers["user-agent"]; !exists {
			headers["user-agent"] = ua
		}
	}
	if len(headers) > 0 {
		req.Headers = headers
	}
	if d.asnSet && d.asn != nil {
		n := *d.asn
		req.ASN = &n
	}
	if d.botSet && d.bot != nil {
		n := *d.bot
		req.BotScore = &n
	}
	if body, ok := d.get("body"); ok {
		req.Body = body
	}
	return req
}

func (d draft) url(zone string) string {
	scheme, _ := d.get("scheme")
	if scheme == "" {
		scheme = "https"
	}
	host, _ := d.get("host")
	if host == "" {
		host = zone
	}
	path, _ := d.get("path")
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	rawQuery := ""
	if q, ok := d.get("query"); ok {
		rawQuery = q
	} else if len(d.args) > 0 {
		keys := make([]string, 0, len(d.args))
		for k := range d.args {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(d.args[k]))
		}
		rawQuery = strings.Join(parts, "&")
	}
	u := url.URL{Scheme: scheme, Host: host, Path: path, RawQuery: rawQuery}
	return u.String()
}

func draftsFor(expr string, want bool, zone string) ([]draft, bool) {
	prog, err := rules.Parse(expr)
	if err != nil {
		return nil, false
	}
	solved := solve(prog.Root, want)
	if !solved.known {
		return nil, false
	}
	if len(solved.alts) == 0 {
		return nil, true
	}
	var out []draft
	for _, conj := range solved.alts {
		var d draft
		ok := true
		for _, a := range sortAtoms(conj) {
			if !apply(&d, a) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		d = withDefaults(d, zone)
		req := d.request(zone)
		v := prog.Eval(rules.Env{Request: toRules(req)})
		if want && !v.Matches() {
			continue
		}
		if !want && (v.Kind != rules.KindBool || v.Bool) {
			continue
		}
		out = append(out, d)
		if len(out) >= 8 {
			break
		}
	}
	return out, true
}

func toRules(req model.Request) rules.Request {
	out := rules.Request{Method: req.Method}
	if u, err := url.Parse(req.URL); err == nil && u.Scheme != "" && u.Host != "" {
		out.URL = u
	}
	if req.IP != "" {
		out.IP = net.ParseIP(req.IP)
	}
	if req.Country != "" {
		country := req.Country
		out.Country = &country
	}
	if req.ASN != nil {
		n := *req.ASN
		out.ASN = &n
	}
	if req.Colo != "" {
		colo := req.Colo
		out.Colo = &colo
	}
	if req.BotScore != nil {
		n := *req.BotScore
		out.BotScore = &n
	}
	if len(req.Headers) > 0 {
		out.Headers = make(map[string][]string, len(req.Headers))
		for key, value := range req.Headers {
			out.Headers[strings.ToLower(key)] = []string{value}
		}
	}
	body := req.Body
	out.Body = &body
	return out
}
