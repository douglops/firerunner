package diff

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/douglops/firerunner/internal/engine"
	"github.com/douglops/firerunner/internal/lint"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/scaffold"
)

// ExitChanged is the process status when a verdict changed and the CLI was
// asked to fail on that change.
const ExitChanged = 3

// Snapshot is one side of a comparison.
type Snapshot struct {
	Label    string
	Rulesets []*model.Ruleset
	Suites   []*model.TestSuite
}

// Options selects optional traffic and trace text.
type Options struct {
	Trace  bool
	Probes bool
}

// Report is the rule diff, new dead or shadowed rules, and verdict changes.
type Report struct {
	Base            string       `json:"base"`
	Head            string       `json:"head"`
	Renames         []Rename     `json:"renames"`
	RulesAdded      int          `json:"rules_added"`
	RulesRemoved    int          `json:"rules_removed"`
	RulesModified   int          `json:"rules_modified"`
	Rules           []RuleChange `json:"rules"`
	Lint            []LintNote   `json:"lint"`
	CasesCompared   int          `json:"cases_compared"`
	CasesChanged    int          `json:"cases_changed"`
	BehaviorChanged bool         `json:"behavior_changed"`
	ProbesSkipped   int          `json:"probes_skipped"`
	Unbound         int          `json:"unbound"`
	Cases           []CaseDiff   `json:"cases"`
	evaluated       []evaluatedCase
}

// Rename is a one-ruleset document whose metadata.name changed.
type Rename struct {
	Base string `json:"base"`
	Head string `json:"head"`
}

// RuleChange is one added, removed, or modified rule.
type RuleChange struct {
	Kind           string   `json:"kind"`
	Ruleset        string   `json:"ruleset"`
	Ref            string   `json:"ref"`
	Phase          string   `json:"phase,omitempty"`
	Entrypoint     string   `json:"entrypoint,omitempty"`
	Fields         []string `json:"fields,omitempty"`
	BaseExpression string   `json:"base_expression,omitempty"`
	HeadExpression string   `json:"head_expression,omitempty"`
	BaseAction     string   `json:"base_action,omitempty"`
	HeadAction     string   `json:"head_action,omitempty"`
	BasePhase      string   `json:"base_phase,omitempty"`
	HeadPhase      string   `json:"head_phase,omitempty"`
	BaseIndex      int      `json:"base_index,omitempty"`
	HeadIndex      int      `json:"head_index,omitempty"`
	File           string   `json:"file,omitempty"`
	Line           int      `json:"line,omitempty"`
	Column         int      `json:"column,omitempty"`
}

// LintNote is a shadowed or dead rule that lint reports on the head and did
// not report on the base for that ref.
type LintNote struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Ruleset string `json:"ruleset"`
	Rule    string `json:"rule,omitempty"`
	Message string `json:"message"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
	Column  int    `json:"column,omitempty"`
}

// CaseDiff is one case whose final action or deciding rule changed.
type CaseDiff struct {
	Suite   string     `json:"suite"`
	Name    string     `json:"name"`
	Ruleset string     `json:"ruleset,omitempty"`
	Steps   []StepDiff `json:"steps"`
	File    string     `json:"-"`
	Line    int        `json:"-"`
}

// StepDiff is one request in a changed case.
type StepDiff struct {
	Step             int    `json:"step"`
	BaseAction       string `json:"base_action"`
	HeadAction       string `json:"head_action"`
	BaseRule         string `json:"base_rule,omitempty"`
	HeadRule         string `json:"head_rule,omitempty"`
	BaseInconclusive bool   `json:"base_inconclusive,omitempty"`
	HeadInconclusive bool   `json:"head_inconclusive,omitempty"`
	BaseMissing      bool   `json:"base_missing,omitempty"`
	HeadMissing      bool   `json:"head_missing,omitempty"`
	BaseTrace        string `json:"base_trace,omitempty"`
	HeadTrace        string `json:"head_trace,omitempty"`
}

type evaluatedCase struct {
	CaseDiff
	Changed bool
	Unbound bool
}

// Compare diffs rules, new lint findings, and verdicts. Suites on either
// snapshot and extra are the same traffic, played on both sides. Cases with
// skip set are not played. With Options.Probes, the cases init --from would
// write are played too, except skipped TODO placeholders.
func Compare(base, head Snapshot, extra []*model.TestSuite, opt Options) Report {
	rep := Report{
		Base:    base.Label,
		Head:    head.Label,
		Renames: []Rename{},
		Rules:   []RuleChange{},
		Lint:    []LintNote{},
		Cases:   []CaseDiff{},
	}
	pairs, renames := buildPairs(base.Rulesets, head.Rulesets)
	rep.Renames = renames
	if rep.Renames == nil {
		rep.Renames = []Rename{}
	}
	for _, p := range pairs {
		rep.Rules = append(rep.Rules, diffRules(p)...)
		rep.Lint = append(rep.Lint, lintNew(p)...)
	}
	sortRules(rep.Rules)
	sortLint(rep.Lint)
	for _, ch := range rep.Rules {
		switch ch.Kind {
		case "added":
			rep.RulesAdded++
		case "removed":
			rep.RulesRemoved++
		case "modified":
			rep.RulesModified++
		}
	}
	traffic := collectTraffic(pairs, base.Suites, head.Suites, extra, opt.Probes, &rep.ProbesSkipped)
	for _, item := range traffic {
		ev := playTraffic(pairs, item, opt.Trace)
		rep.evaluated = append(rep.evaluated, ev)
		if ev.Unbound {
			rep.Unbound++
		}
		if ev.Changed {
			rep.Cases = append(rep.Cases, ev.CaseDiff)
		}
	}
	rep.CasesCompared = len(rep.evaluated)
	rep.CasesChanged = len(rep.Cases)
	rep.BehaviorChanged = rep.CasesChanged > 0
	return rep
}

func sortRules(list []RuleChange) {
	sort.Slice(list, func(i, j int) bool {
		if kindRank(list[i].Kind) != kindRank(list[j].Kind) {
			return kindRank(list[i].Kind) < kindRank(list[j].Kind)
		}
		if list[i].Ruleset != list[j].Ruleset {
			return list[i].Ruleset < list[j].Ruleset
		}
		if list[i].Phase != list[j].Phase {
			return list[i].Phase < list[j].Phase
		}
		return list[i].Ref < list[j].Ref
	})
}

func kindRank(kind string) int {
	switch kind {
	case "added":
		return 0
	case "removed":
		return 1
	default:
		return 2
	}
}

func sortLint(list []LintNote) {
	sort.Slice(list, func(i, j int) bool {
		if list[i].Ruleset != list[j].Ruleset {
			return list[i].Ruleset < list[j].Ruleset
		}
		if list[i].Rule != list[j].Rule {
			return list[i].Rule < list[j].Rule
		}
		return list[i].ID < list[j].ID
	})
}

var deadFinding = map[string]bool{
	"unreachable-disabled":     true,
	"unreachable-skip":         true,
	"empty-expression":         true,
	"shadowed-by-true":         true,
	"shadowed-same-expression": true,
}

func lintNew(p pair) []LintNote {
	if p.head == nil {
		return nil
	}
	before := map[string]bool{}
	if p.base != nil {
		for _, f := range lint.Lint([]*model.Ruleset{p.base}) {
			if deadFinding[f.ID] {
				before[f.ID+"\x00"+f.RuleRef] = true
			}
		}
	}
	label := rulesetLabel(p)
	var out []LintNote
	for _, f := range lint.Lint([]*model.Ruleset{p.head}) {
		if !deadFinding[f.ID] || before[f.ID+"\x00"+f.RuleRef] {
			continue
		}
		out = append(out, LintNote{
			ID:      f.ID,
			Label:   f.Label,
			Ruleset: label,
			Rule:    f.RuleRef,
			Message: f.Message,
			File:    f.File,
			Line:    f.Line,
			Column:  f.Column,
		})
	}
	return out
}

type trafficItem struct {
	pair    int
	suite   *model.TestSuite
	cs      model.Case
	display string
}

func collectTraffic(pairs []pair, base, head, extra []*model.TestSuite, probes bool, skipped *int) []trafficItem {
	var items []trafficItem
	seen := map[string]bool{}
	addSuite := func(suite *model.TestSuite, pairHint int) {
		if suite == nil {
			return
		}
		idx := pairHint
		if idx < 0 {
			idx = pairFor(pairs, suite.Spec.Ruleset)
		}
		for i := range suite.Spec.Cases {
			cs := suite.Spec.Cases[i]
			if cs.Skip {
				continue
			}
			fp := fingerprint(cs)
			key := fmt.Sprintf("%d\x00%s\x00%s\x00%s", idx, suite.Metadata.Name, cs.Name, fp)
			if seen[key] {
				continue
			}
			seen[key] = true
			items = append(items, trafficItem{pair: idx, suite: suite, cs: cs})
		}
	}
	for _, suite := range base {
		addSuite(suite, -1)
	}
	for _, suite := range head {
		addSuite(suite, -1)
	}
	for _, suite := range extra {
		addSuite(suite, -1)
	}
	if probes {
		skipSeen := map[string]bool{}
		for i, p := range pairs {
			for _, rs := range []*model.Ruleset{p.base, p.head} {
				if rs == nil {
					continue
				}
				for _, suite := range scaffold.ProbeSuites([]*model.Ruleset{rs}) {
					for j := range suite.Spec.Cases {
						cs := suite.Spec.Cases[j]
						if !cs.Skip {
							continue
						}
						key := rs.Metadata.Name + "\x00" + cs.Name
						if skipSeen[key] {
							continue
						}
						skipSeen[key] = true
						*skipped++
					}
					addSuite(suite, i)
				}
			}
		}
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].suite.Metadata.Name != items[j].suite.Metadata.Name {
			return items[i].suite.Metadata.Name < items[j].suite.Metadata.Name
		}
		if items[i].cs.Name != items[j].cs.Name {
			return items[i].cs.Name < items[j].cs.Name
		}
		return fingerprint(items[i].cs) < fingerprint(items[j].cs)
	})
	used := map[string]int{}
	for i := range items {
		title := items[i].suite.Metadata.Name + "\x00" + items[i].cs.Name
		used[title]++
		if used[title] > 1 {
			items[i].cs.Name = fmt.Sprintf("%s (%d)", items[i].cs.Name, used[title])
		}
		items[i].display = items[i].cs.Name
	}
	return items
}

func pairFor(pairs []pair, name string) int {
	for i, p := range pairs {
		if p.base != nil && p.base.Metadata.Name == name {
			return i
		}
		if p.head != nil && p.head.Metadata.Name == name {
			return i
		}
	}
	if len(pairs) == 1 {
		return 0
	}
	return -1
}

type sideView struct {
	action       string
	rule         string
	trace        string
	inconclusive bool
	missing      bool
}

func playTraffic(pairs []pair, item trafficItem, trace bool) evaluatedCase {
	var baseRS, headRS *model.Ruleset
	if item.pair >= 0 && item.pair < len(pairs) {
		baseRS = pairs[item.pair].base
		headRS = pairs[item.pair].head
	}
	baseSteps, baseOK := play(baseRS, item.suite, item.cs)
	headSteps, headOK := play(headRS, item.suite, item.cs)
	baseViews := views(baseSteps, baseOK, trace)
	headViews := views(headSteps, headOK, trace)
	n := len(baseViews)
	if len(headViews) > n {
		n = len(headViews)
	}
	ev := evaluatedCase{CaseDiff: CaseDiff{
		Suite:   item.suite.Metadata.Name,
		Name:    item.display,
		Ruleset: item.suite.Spec.Ruleset,
		File:    item.cs.Pos.File,
		Line:    item.cs.Pos.Line,
	}}
	ev.Unbound = !baseOK && !headOK
	for i := 0; i < n; i++ {
		b := viewAt(baseViews, i)
		h := viewAt(headViews, i)
		if sameView(b, h) {
			continue
		}
		ev.Changed = true
		ev.Steps = append(ev.Steps, StepDiff{
			Step:             i + 1,
			BaseAction:       b.action,
			HeadAction:       h.action,
			BaseRule:         b.rule,
			HeadRule:         h.rule,
			BaseInconclusive: b.inconclusive,
			HeadInconclusive: h.inconclusive,
			BaseMissing:      b.missing,
			HeadMissing:      h.missing,
			BaseTrace:        b.trace,
			HeadTrace:        h.trace,
		})
	}
	if ev.Steps == nil {
		ev.Steps = []StepDiff{}
	}
	return ev
}

func play(rs *model.Ruleset, suite *model.TestSuite, cs model.Case) ([]engine.StepResult, bool) {
	if rs == nil {
		return nil, false
	}
	inputs := inputsOf(cs)
	if len(inputs) == 0 {
		return nil, false
	}
	return engine.Play(rs, inputs, windowOf(suite, cs)), true
}

func inputsOf(cs model.Case) []engine.StepInput {
	if cs.Request != nil {
		return []engine.StepInput{{Request: *cs.Request, ResponseCode: cs.Request.ResponseCode()}}
	}
	out := make([]engine.StepInput, 0, len(cs.Sequence))
	for _, st := range cs.Sequence {
		at, err := time.Parse(time.RFC3339, st.At)
		if err != nil {
			at = time.Time{}
		}
		out = append(out, engine.StepInput{At: at, Request: st.Request, ResponseCode: st.Request.ResponseCode()})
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

func views(steps []engine.StepResult, ok, trace bool) []sideView {
	if !ok {
		return []sideView{{missing: true}}
	}
	out := make([]sideView, len(steps))
	for i, st := range steps {
		out[i] = sideView{action: st.Action, rule: st.Rule, inconclusive: st.Inconclusive}
		if trace {
			out[i].trace = traceText(st)
		}
	}
	return out
}

func viewAt(list []sideView, i int) sideView {
	if i < len(list) {
		return list[i]
	}
	return sideView{missing: true}
}

func sameView(a, b sideView) bool {
	return a.missing == b.missing && a.action == b.action && a.rule == b.rule && a.inconclusive == b.inconclusive
}

func traceText(st engine.StepResult) string {
	var b strings.Builder
	for _, ev := range st.Events {
		b.WriteString(ev.String())
		b.WriteByte('\n')
	}
	return b.String()
}

func fingerprint(cs model.Case) string {
	type req struct {
		Method  string   `json:"method"`
		URL     string   `json:"url"`
		IP      string   `json:"ip,omitempty"`
		Country string   `json:"country,omitempty"`
		ASN     *int     `json:"asn,omitempty"`
		Colo    string   `json:"colo,omitempty"`
		Bot     *int     `json:"bot,omitempty"`
		Headers []string `json:"headers,omitempty"`
		Body    string   `json:"body,omitempty"`
		At      string   `json:"at,omitempty"`
	}
	one := func(r model.Request, at string) req {
		keys := make([]string, 0, len(r.Headers))
		for k, v := range r.Headers {
			keys = append(keys, k+"="+v)
		}
		sort.Strings(keys)
		return req{
			Method: r.Method, URL: r.URL, IP: r.IP, Country: r.Country,
			ASN: r.ASN, Colo: r.Colo, Bot: r.BotScore, Headers: keys, Body: r.Body, At: at,
		}
	}
	var body any
	if cs.Request != nil {
		body = one(*cs.Request, "")
	} else {
		list := make([]req, len(cs.Sequence))
		for i, st := range cs.Sequence {
			list[i] = one(st.Request, st.At)
		}
		body = list
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return cs.Name
	}
	return string(raw)
}
