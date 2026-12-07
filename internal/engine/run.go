package engine

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/rules"
)

// StepInput is one request for Play. ResponseCode is http.response.code.
// A case sets it with request.response.code. Omitting it leaves the field
// unknown, and a counting expression that reads it does not increment.
type StepInput struct {
	At           time.Time
	Request      model.Request
	ResponseCode *int
}

// Play evaluates steps against a ruleset with the given window and a strict
// greater-than threshold. It does not compare expectations.
func Play(rs *model.Ruleset, steps []StepInput, window string) []StepResult {
	in := make([]stepIn, len(steps))
	for i, st := range steps {
		at := st.At
		if at.IsZero() {
			at = singleRequestAt
		}
		in[i] = stepIn{at: at, req: st.Request, code: st.ResponseCode}
	}
	if window == "" {
		window = "fixed"
	}
	return compile(rs).play(in, window, true).steps
}

// singleRequestAt is the timestamp used when a case is one request.
// Rate-limit windows need a real instant. The zero time is year 1 and its
// Unix second is negative, which makes fixed-window modulo surprising.
var singleRequestAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// Run evaluates every suite against the ruleset it names.
// Callers should validate first. A suite whose ruleset was not loaded fails
// each of its cases.
func Run(rulesets []*model.Ruleset, suites []*model.TestSuite) Report {
	byName := map[string]*model.Ruleset{}
	for _, rs := range rulesets {
		if rs != nil && rs.Metadata.Name != "" {
			byName[rs.Metadata.Name] = rs
		}
	}
	var rep Report
	var sawRE2 bool
	for _, suite := range suites {
		if suite == nil {
			continue
		}
		rs := byName[suite.Spec.Ruleset]
		for i := range suite.Spec.Cases {
			cs := &suite.Spec.Cases[i]
			var got CaseResult
			if cs.Skip {
				got = CaseResult{
					Name:   cs.Name,
					Suite:  suite.Metadata.Name,
					Status: StatusSkip,
					Detail: cs.SkipReason,
				}
			} else if rs == nil {
				got = CaseResult{
					Name:     cs.Name,
					Suite:    suite.Metadata.Name,
					Status:   StatusFail,
					Failures: []string{fmt.Sprintf("ruleset %q was not loaded", suite.Spec.Ruleset)},
				}
			} else {
				var usedRE2 bool
				got, usedRE2 = runCase(compile(rs), suite, *cs)
				if usedRE2 {
					sawRE2 = true
				}
			}
			switch got.Status {
			case StatusPass:
				rep.Passed++
			case StatusInconclusive:
				rep.Inconclusive++
			case StatusSkip:
				rep.Skipped++
			default:
				got.Status = StatusFail
				rep.Failed++
			}
			rep.Cases = append(rep.Cases, got)
		}
	}
	if sawRE2 {
		rep.Warnings = append(rep.Warnings, rules.RE2Note)
	}
	return rep
}

type image struct {
	rs        *model.Ruleset
	prog      map[string]*rules.Program
	perr      map[string]string
	managed   map[string]*model.ManagedRuleset
	customRef map[string]*model.CustomRuleset
	customID  map[string]*model.CustomRuleset
}

func compile(rs *model.Ruleset) *image {
	im := &image{
		rs:        rs,
		prog:      map[string]*rules.Program{},
		perr:      map[string]string{},
		managed:   map[string]*model.ManagedRuleset{},
		customRef: map[string]*model.CustomRuleset{},
		customID:  map[string]*model.CustomRuleset{},
	}
	if rs == nil {
		return im
	}
	var rules []model.Rule
	for i := range rs.Spec.Phases {
		for j := range rs.Spec.Phases[i].Entrypoints {
			rules = append(rules, rs.Spec.Phases[i].Entrypoints[j].Rules...)
		}
	}
	for i := range rs.Spec.CustomRulesets {
		cr := &rs.Spec.CustomRulesets[i]
		im.customRef[cr.Ref] = cr
		if cr.ID != "" {
			im.customID[cr.ID] = cr
		}
		rules = append(rules, cr.Rules...)
	}
	for i := range rules {
		rule := rules[i]
		im.add(rule.Ref, rule.Expression)
		if rule.RateLimit != nil && rule.RateLimit.CountingExpression != nil {
			if expr := strings.TrimSpace(*rule.RateLimit.CountingExpression); expr != "" {
				im.add(countKey(rule.Ref), expr)
			}
		}
	}
	for i := range rs.Spec.ManagedRulesets {
		ms := &rs.Spec.ManagedRulesets[i]
		im.managed[ms.ID] = ms
		for _, mr := range ms.Rules {
			if mr.Expression != "" {
				im.add(managedKey(mr.ID), mr.Expression)
			}
		}
	}
	return im
}

func (im *image) add(key, expr string) {
	if key == "" || expr == "" {
		return
	}
	p, err := rules.Parse(expr)
	if err != nil {
		im.perr[key] = err.Error()
		return
	}
	im.prog[key] = p
}

func countKey(ref string) string  { return ref + "\x00count" }
func managedKey(id string) string { return "m:" + id }

type stepIn struct {
	at   time.Time
	req  model.Request
	code *int
	exp  model.Expectation
}

func runCase(im *image, suite *model.TestSuite, cs model.Case) (CaseResult, bool) {
	window := windowOf(suite, cs)
	steps := caseSteps(cs)
	primary := im.play(steps, window, true)
	other := "sliding"
	if window == "sliding" {
		other = "fixed"
	}
	altWindow := im.play(steps, other, true)
	altCount := im.play(steps, window, false)

	got := CaseResult{Name: cs.Name, Suite: suite.Metadata.Name, Steps: primary.steps}
	var sawRE2 bool
	if diff := diffActions(primary.steps, altWindow.steps); diff != "" {
		got.Warnings = append(got.Warnings, fmt.Sprintf("case %q would differ under a %s window: %s", cs.Name, other, diff))
	}
	if diff := diffActions(primary.steps, altCount.steps); diff != "" {
		got.Warnings = append(got.Warnings, fmt.Sprintf("case %q would differ if the threshold were count >= requests_per_period: %s", cs.Name, diff))
	}
	if primary.warnColo {
		got.Warnings = append(got.Warnings, fmt.Sprintf("case %q omits colo; rate-limit counters use one synthetic colo and say nothing about per-colo counters", cs.Name))
	}
	if primary.warnOrigin {
		got.Warnings = append(got.Warnings, fmt.Sprintf("case %q counts a requests_to_origin rule; every M1 request is treated as reaching the origin", cs.Name))
	}
	got.Warnings = append(got.Warnings, dropRunNotes(primary.notes, &sawRE2)...)
	dropRunNotes(altWindow.notes, &sawRE2)
	dropRunNotes(altCount.notes, &sawRE2)

	inconclusive := false
	for i, st := range primary.steps {
		if st.Inconclusive {
			inconclusive = true
			got.Failures = append(got.Failures, fmt.Sprintf("%s inconclusive: %s", stepLabel(i, len(primary.steps)), strings.Join(st.Reasons, "; ")))
			continue
		}
		got.Failures = append(got.Failures, mismatches(steps[i].exp, st, i, len(primary.steps))...)
	}
	switch {
	case inconclusive:
		got.Status = StatusInconclusive
	case len(got.Failures) > 0:
		got.Status = StatusFail
	default:
		got.Status = StatusPass
	}
	return got, sawRE2
}

// dropRunNotes removes the RE2 note from a case. The run prints it once.
func dropRunNotes(notes []string, sawRE2 *bool) []string {
	if len(notes) == 0 {
		return notes
	}
	out := make([]string, 0, len(notes))
	for _, note := range notes {
		if note == rules.RE2Note {
			*sawRE2 = true
			continue
		}
		out = append(out, note)
	}
	return out
}

func windowOf(suite *model.TestSuite, cs model.Case) string {
	if cs.RateLimit != nil && cs.RateLimit.Window != "" {
		return cs.RateLimit.Window
	}
	if suite != nil && suite.Spec.RateLimit != nil && suite.Spec.RateLimit.Window != "" {
		return suite.Spec.RateLimit.Window
	}
	return "fixed"
}

func caseSteps(cs model.Case) []stepIn {
	if cs.Request != nil {
		exp := model.Expectation{}
		if cs.Expect != nil {
			exp = *cs.Expect
		}
		return []stepIn{{at: singleRequestAt, req: *cs.Request, code: cs.Request.ResponseCode(), exp: exp}}
	}
	out := make([]stepIn, len(cs.Sequence))
	for i, st := range cs.Sequence {
		at, err := time.Parse(time.RFC3339, st.At)
		if err != nil {
			at = time.Time{}
		}
		out[i] = stepIn{at: at, req: st.Request, code: st.Request.ResponseCode(), exp: st.Expect}
	}
	return out
}

type played struct {
	steps      []StepResult
	warnColo   bool
	warnOrigin bool
	notes      []string
}

func (im *image) play(steps []stepIn, window string, greater bool) played {
	ctr := newCounters()
	var out played
	for _, st := range steps {
		w := &walker{
			im:              im,
			ctr:             ctr,
			req:             rulesRequest(st.req, st.code),
			at:              st.at,
			window:          window,
			greater:         greater,
			phasesAll:       map[string]bool{},
			phasesAccount:   map[string]bool{},
			rulesetsAccount: map[string]bool{},
			rulesetsZone:    map[string]bool{},
			rulesAccount:    map[string]map[string]bool{},
			rulesZone:       map[string]map[string]bool{},
			stack:           map[string]bool{},
		}
		w.badTime = st.at.IsZero()
		w.walk()
		out.steps = append(out.steps, w.finish())
		if w.warnColo {
			out.warnColo = true
		}
		if w.warnOrigin {
			out.warnOrigin = true
		}
		out.notes = appendUnique(out.notes, w.notes)
	}
	return out
}

func appendUnique(dst, src []string) []string {
	for _, s := range src {
		if !containsString(dst, s) {
			dst = append(dst, s)
		}
	}
	return dst
}

func containsString(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func rulesRequest(req model.Request, code *int) rules.Request {
	out := rules.Request{Method: req.Method, ResponseCode: code}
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
	// The v1 body field is a string, so omitted and empty are the same value.
	body := req.Body
	out.Body = &body
	return out
}

func diffActions(a, b []StepResult) string {
	var parts []string
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		left, right := "", ""
		if i < len(a) {
			left = a[i].Action
		}
		if i < len(b) {
			right = b[i].Action
		}
		if left != right {
			parts = append(parts, fmt.Sprintf("step %d %s vs %s", i+1, left, right))
		}
	}
	return strings.Join(parts, ", ")
}

func mismatches(exp model.Expectation, st StepResult, i, n int) []string {
	var out []string
	label := stepLabel(i, n)
	if exp.Action != "" && exp.Action != st.Action {
		out = append(out, fmt.Sprintf("%s: expected action %s, got %s", label, exp.Action, st.Action))
	}
	if exp.Rule != "" && exp.Rule != st.Rule {
		got := st.Rule
		if got == "" {
			got = "none"
		}
		out = append(out, fmt.Sprintf("%s: expected rule %s, got %s", label, exp.Rule, got))
	}
	if exp.Matched != nil && !sameStrings(exp.Matched, st.Matched) {
		out = append(out, fmt.Sprintf("%s: expected matched [%s], got [%s]", label, strings.Join(exp.Matched, ", "), strings.Join(st.Matched, ", ")))
	}
	return out
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
