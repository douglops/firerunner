package engine

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/nullniverse/firerunner/internal/model"
	"github.com/nullniverse/firerunner/internal/rules"
)

// syntheticColo is the single colo used when a request omits colo.
// It is not a claim that Cloudflare counted the request globally.
const syntheticColo = "firerunner-synthetic-colo"

type walker struct {
	im      *image
	ctr     *counters
	req     rules.Request
	at      time.Time
	window  string
	greater bool

	terminated     bool
	terminalAction string
	terminalRule   string
	lastLog        string
	lastSkip       string
	matched        []string
	events         []Event
	reasons        []string

	// depth is 0 in an entry point and increases inside an executed ruleset.
	// skipDepth is the depth whose remaining rules a ruleset:current skip
	// removed. -1 means no such skip is in force.
	depth           int
	skipDepth       int
	skipPhase       bool
	phasesAll       map[string]bool
	phasesAccount   map[string]bool
	rulesetsAccount map[string]bool
	rulesetsZone    map[string]bool
	rulesAccount    map[string]map[string]bool
	rulesZone       map[string]map[string]bool
	products        []string
	stack           map[string]bool

	warnColo   bool
	warnOrigin bool
	notes      []string
	badTime    bool
	scope      string
	phase      string
	entrypoint string
}

func (w *walker) walk() {
	if w.badTime {
		w.inconclusive("step timestamp is not RFC3339")
		return
	}
	if w.im == nil || w.im.rs == nil {
		w.inconclusive("ruleset was not loaded")
		return
	}
	for i := range w.im.rs.Spec.Phases {
		if w.terminated {
			return
		}
		ph := &w.im.rs.Spec.Phases[i]
		name := string(ph.Name)
		w.phase = name
		w.skipPhase = false
		info, _ := model.LookupPhase(name)
		if info.Class == model.PhaseConfigOnly || info.Class == model.PhaseNetwork {
			w.event(Event{Kind: "skip", Phase: name, Detail: "phase is not executed"})
			continue
		}
		if w.phasesAll[name] {
			w.event(Event{Kind: "skip", Phase: name, Detail: "skipped"})
			continue
		}
		for j := range ph.Entrypoints {
			if w.terminated {
				return
			}
			ep := &ph.Entrypoints[j]
			w.entrypoint = ep.Ref
			w.scope = ep.Scope
			w.depth = 0
			w.skipDepth = -1
			if w.phaseSkipped(name, ep.Scope) {
				w.event(Event{Kind: "skip", Phase: name, Scope: ep.Scope, Detail: "phase skipped for " + ep.Scope})
				continue
			}
			if w.skipPhase {
				w.skipRules(ep.Rules, "phase current")
				continue
			}
			for k := range ep.Rules {
				if w.terminated {
					return
				}
				rule := ep.Rules[k]
				if !rule.IsEnabled() {
					w.event(Event{Kind: "disabled", Rule: rule.Ref, Where: w.where(rule), Phase: name})
					continue
				}
				if w.skipDepth == w.depth || w.skipPhase {
					why := "ruleset current"
					if w.skipPhase {
						why = "phase current"
					}
					w.event(Event{Kind: "skipped", Rule: rule.Ref, Where: w.where(rule), Detail: why})
					continue
				}
				if name == "http_ratelimit" {
					w.rateRule(rule)
					continue
				}
				w.plainRule(rule)
			}
		}
	}
}

func (w *walker) skipRules(list []model.Rule, why string) {
	for i := range list {
		if list[i].IsEnabled() {
			w.event(Event{Kind: "skipped", Rule: list[i].Ref, Detail: why})
		}
	}
}

func (w *walker) plainRule(rule model.Rule) {
	val := w.truth(rule, rule.Ref)
	match, bad, why := decide(val)
	if bad {
		w.unknownRule(rule.Ref, w.where(rule), why)
		return
	}
	if !match {
		w.event(Event{Kind: "nomatch", Rule: rule.Ref, Where: w.where(rule)})
		return
	}
	w.apply(rule, rule.Action)
}

func (w *walker) unknownRule(ref, where, why string) {
	if why == "" {
		why = "expression is unknown"
	}
	w.inconclusive("rule %s %s", ref, why)
	w.event(Event{Kind: "unknown", Rule: ref, Where: where})
}

func (w *walker) apply(rule model.Rule, action string) {
	w.event(Event{Kind: "match", Rule: rule.Ref, Action: action, Where: w.where(rule), Phase: w.phase})
	switch action {
	case "log":
		w.matched = append(w.matched, rule.Ref)
		w.lastLog = rule.Ref
	case "skip", "bypass":
		w.matched = append(w.matched, rule.Ref)
		w.lastSkip = rule.Ref
		w.applySkip(rule)
	case "execute":
		w.matched = append(w.matched, rule.Ref)
		w.execute(rule)
	case "block", "challenge", "js_challenge", "managed_challenge":
		w.matched = append(w.matched, rule.Ref)
		w.terminate(rule.Ref, action)
	case "allow":
		w.matched = append(w.matched, rule.Ref)
		w.terminate(rule.Ref, "allow")
	default:
		w.inconclusive("rule %s has action %s, which this engine does not apply", rule.Ref, action)
	}
}

func (w *walker) terminate(ref, action string) {
	w.terminated = true
	w.terminalAction = action
	w.terminalRule = ref
	w.event(Event{Kind: "stop", Rule: ref, Action: action, Detail: "later phases do not run"})
}

func (w *walker) applySkip(rule model.Rule) {
	ap := rule.ActionParameters
	if ap == nil {
		w.inconclusive("rule %s skip has no action_parameters", rule.Ref)
		return
	}
	if ap.Ruleset == "current" {
		// Current means the ruleset being evaluated, which is the executed
		// custom ruleset when depth > 0 and the entry point otherwise.
		w.skipDepth = w.depth
		w.event(Event{Kind: "skip", Rule: rule.Ref, Detail: "ruleset current"})
	}
	if ap.Phase == "current" {
		w.skipPhase = true
		w.event(Event{Kind: "skip", Rule: rule.Ref, Detail: "phase current"})
	}
	for _, name := range ap.Phases {
		if w.scope == "account" && !propagate(w.im.rs) {
			w.phasesAccount[name] = true
			w.event(Event{Kind: "skip", Rule: rule.Ref, Detail: "phase " + name + " at account"})
			w.addNote("account phases skip stayed at the account because spec.skip.account_phases_propagate_to_zone is false; the skip-options page says an account phases skip also skips the zone phase")
		} else {
			w.phasesAll[name] = true
			w.event(Event{Kind: "skip", Rule: rule.Ref, Detail: "phase " + name})
		}
	}
	for _, id := range ap.Rulesets {
		if w.scope == "account" {
			w.rulesetsAccount[id] = true
		} else {
			w.rulesetsZone[id] = true
		}
		w.event(Event{Kind: "skip", Rule: rule.Ref, Detail: "ruleset " + id})
	}
	ids := make([]string, 0, len(ap.Rules))
	for id := range ap.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		dest := w.rulesZone
		if w.scope == "account" {
			dest = w.rulesAccount
		}
		if dest[id] == nil {
			dest[id] = map[string]bool{}
		}
		for _, rid := range ap.Rules[id] {
			dest[id][rid] = true
			w.event(Event{Kind: "skip", Rule: rule.Ref, Detail: "rule " + rid + " in " + id})
		}
	}
	if len(ap.Products) > 0 {
		w.products = append(w.products, ap.Products...)
		w.event(Event{Kind: "skip", Rule: rule.Ref, Detail: "products " + strings.Join(ap.Products, ",")})
		// Legacy products are not simulated. v1 has no way to turn one on,
		// so recording the skip does not by itself make the case inconclusive.
	}
}

func (w *walker) phaseSkipped(name, scope string) bool {
	if w.phasesAll[name] {
		return true
	}
	return scope == "account" && w.phasesAccount[name]
}

func (w *walker) rulesetSkipped(id string) bool {
	if w.scope == "account" {
		return w.rulesetsAccount[id]
	}
	return w.rulesetsZone[id]
}

func (w *walker) ruleSkipped(rulesetID, ruleID string) bool {
	var set map[string]map[string]bool
	if w.scope == "account" {
		set = w.rulesAccount
	} else {
		set = w.rulesZone
	}
	return set[rulesetID][ruleID]
}

func (w *walker) truth(rule model.Rule, key string) rules.Value {
	if len(rule.Unresolved) > 0 {
		return rulesValueUnknown()
	}
	return w.evalKey(key, unresolvedRefs(rule))
}

func (w *walker) evalKey(key string, unresolved []string) rules.Value {
	if msg, ok := w.im.perr[key]; ok {
		w.inconclusive("rule expression failed to parse: %s", msg)
		return rulesValueUnknown()
	}
	p := w.im.prog[key]
	if p == nil {
		return rulesValueUnknown()
	}
	var notes []string
	val := p.Eval(rules.Env{Request: w.req, Unresolved: unresolved, Tainted: len(unresolved) > 0, Notes: &notes})
	for _, note := range notes {
		w.addNote(note)
	}
	return val
}

func (w *walker) addNote(msg string) {
	for _, have := range w.notes {
		if have == msg {
			return
		}
	}
	w.notes = append(w.notes, msg)
}

// decide reports whether a rule expression matched. Only boolean true matches.
// Unknown, nil, and any other non-boolean are not a proof of a non-match.
func decide(v rules.Value) (match bool, bad bool, why string) {
	switch v.Kind {
	case rules.KindBool:
		return v.Bool, false, ""
	case rules.KindUnknown:
		return false, true, ""
	case rules.KindNil:
		return false, true, "expression evaluated to nil, which is not a boolean and does not prove a non-match"
	case rules.KindArray:
		return false, true, "expression evaluated to an array, which is not a boolean and does not prove a non-match"
	default:
		return false, true, "expression evaluated to " + v.String() + ", which is not a boolean and does not prove a non-match"
	}
}

func (w *walker) inconclusive(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	for _, have := range w.reasons {
		if have == msg {
			return
		}
	}
	w.reasons = append(w.reasons, msg)
}

func (w *walker) event(ev Event) {
	if ev.Phase == "" {
		ev.Phase = w.phase
	}
	w.events = append(w.events, ev)
}

func (w *walker) where(rule model.Rule) string {
	if rule.Source.File == "" || rule.Source.Line == 0 {
		return ""
	}
	return fmt.Sprintf("%s:%d", filepath.Base(rule.Source.File), rule.Source.Line)
}

func (w *walker) finish() StepResult {
	sr := StepResult{
		At:           w.at,
		Matched:      append([]string{}, w.matched...),
		Events:       w.events,
		Reasons:      append([]string{}, w.reasons...),
		Inconclusive: len(w.reasons) > 0,
	}
	switch {
	case w.terminated:
		sr.Action = w.terminalAction
		sr.Rule = w.terminalRule
	case w.lastLog != "":
		sr.Action = "log"
		sr.Rule = w.lastLog
	default:
		sr.Action = "allow"
		sr.Rule = w.lastSkip
	}
	detail := ""
	if sr.Rule != "" {
		detail = "by " + sr.Rule
	}
	sr.Events = append(sr.Events, Event{Kind: "final", Action: sr.Action, Detail: detail})
	return sr
}

func propagate(rs *model.Ruleset) bool {
	if rs == nil || rs.Spec.Skip == nil || rs.Spec.Skip.AccountPhasesPropagateToZone == nil {
		return false
	}
	return *rs.Spec.Skip.AccountPhasesPropagateToZone
}

func unresolvedRefs(rule model.Rule) []string {
	out := make([]string, 0, len(rule.Unresolved))
	for _, u := range rule.Unresolved {
		if u.Ref != "" {
			out = append(out, u.Ref)
		}
	}
	return out
}

func rulesValueUnknown() rules.Value {
	return rules.Unknown()
}
