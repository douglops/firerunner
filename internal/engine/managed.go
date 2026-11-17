package engine

import (
	"github.com/nullniverse/firerunner/internal/model"
)

func (w *walker) execute(rule model.Rule) {
	ap := rule.ActionParameters
	if ap == nil || (ap.ID == "" && ap.RulesetRef == "") {
		w.inconclusive("rule %s execute has no target", rule.Ref)
		return
	}
	if ap.RulesetRef != "" {
		cr := w.im.customRef[ap.RulesetRef]
		if cr == nil {
			w.inconclusive("rule %s ruleset_ref %s is not in the catalog", rule.Ref, ap.RulesetRef)
			return
		}
		if cr.ID != "" && w.rulesetSkipped(cr.ID) {
			w.event(Event{Kind: "skipped", Rule: rule.Ref, Detail: "ruleset " + cr.ID})
			return
		}
		w.runCustom(cr, ap.Overrides)
		return
	}
	if w.rulesetSkipped(ap.ID) {
		w.event(Event{Kind: "skipped", Rule: rule.Ref, Detail: "ruleset " + ap.ID})
		return
	}
	if ms := w.im.managed[ap.ID]; ms != nil {
		w.runManaged(ms, ap.Overrides)
		return
	}
	if cr := w.im.customID[ap.ID]; cr != nil {
		w.runCustom(cr, ap.Overrides)
		return
	}
	w.inconclusive("rule %s executes %s, which is not in the catalog", rule.Ref, ap.ID)
}

func (w *walker) runCustom(cr *model.CustomRuleset, ov *model.Overrides) {
	if w.stack[cr.Ref] || (cr.ID != "" && w.stack[cr.ID]) {
		w.inconclusive("ruleset %s executes itself", cr.Ref)
		return
	}
	w.stack[cr.Ref] = true
	if cr.ID != "" {
		w.stack[cr.ID] = true
	}
	defer func() {
		delete(w.stack, cr.Ref)
		if cr.ID != "" {
			delete(w.stack, cr.ID)
		}
	}()
	savedPhase := w.phase
	w.phase = "custom:" + cr.Ref
	w.depth++
	defer func() {
		if w.skipDepth == w.depth {
			w.skipDepth = -1
		}
		w.depth--
		w.phase = savedPhase
	}()
	for i := range cr.Rules {
		if w.terminated {
			break
		}
		rule := cr.Rules[i]
		if w.skipPhase {
			w.event(Event{Kind: "skipped", Rule: rule.Ref, Detail: "phase current"})
			continue
		}
		if w.skipDepth == w.depth {
			w.event(Event{Kind: "skipped", Rule: rule.Ref, Detail: "ruleset current"})
			continue
		}
		if cr.ID != "" && rule.ID != "" && w.ruleSkipped(cr.ID, rule.ID) {
			w.event(Event{Kind: "skipped", Rule: rule.Ref, Detail: "exception"})
			continue
		}
		action, enabled := effectiveCustom(rule, ov)
		if !enabled {
			w.event(Event{Kind: "disabled", Rule: rule.Ref})
			continue
		}
		val := w.truth(rule, rule.Ref)
		match, bad, why := decide(val)
		if bad {
			w.unknownRule(rule.Ref, w.where(rule), why)
			continue
		}
		if !match {
			w.event(Event{Kind: "nomatch", Rule: rule.Ref})
			continue
		}
		rule.Action = action
		w.apply(rule, action)
	}
}

func (w *walker) runManaged(ms *model.ManagedRuleset, ov *model.Overrides) {
	if w.stack[ms.ID] {
		w.inconclusive("managed ruleset %s executes itself", ms.ID)
		return
	}
	w.stack[ms.ID] = true
	defer delete(w.stack, ms.ID)

	if !ms.Complete {
		// Unlisted rules are not evidence of a non-match. Skipping one
		// listed rule does not change that.
		w.inconclusive("managed ruleset %s is a partial stub", ms.ID)
	}
	for i := range ms.Rules {
		if w.terminated {
			break
		}
		mr := ms.Rules[i]
		if w.ruleSkipped(ms.ID, mr.ID) {
			w.event(Event{Kind: "skipped", Rule: mr.ID, Detail: "exception"})
			continue
		}
		action, enabled := effectiveManaged(mr, ov)
		if !enabled {
			w.event(Event{Kind: "disabled", Rule: mr.ID})
			continue
		}
		if mr.ExpressionStatus == "unknown" || mr.Expression == "" {
			// Unknown never matches, and it does not prove a non-match.
			w.inconclusive("managed rule %s expression is unknown", mr.ID)
			w.event(Event{Kind: "unknown", Rule: mr.ID})
			continue
		}
		val := w.evalKey(managedKey(mr.ID), nil)
		if val.Unknown() {
			w.inconclusive("managed rule %s expression is unknown", mr.ID)
			w.event(Event{Kind: "unknown", Rule: mr.ID})
			continue
		}
		if !val.Matches() {
			w.event(Event{Kind: "nomatch", Rule: mr.ID})
			continue
		}
		if action == "" {
			w.inconclusive("managed rule %s matched and the stub sets no action", mr.ID)
			continue
		}
		w.fireManaged(mr.ID, action)
	}
}

func (w *walker) fireManaged(id, action string) {
	w.matched = append(w.matched, id)
	w.event(Event{Kind: "match", Rule: id, Action: action})
	switch action {
	case "log":
		w.lastLog = id
	case "block", "challenge", "js_challenge", "managed_challenge":
		w.terminate(id, action)
	default:
		w.inconclusive("managed rule %s has action %s, which this engine does not apply", id, action)
	}
}

// effectiveManaged applies override precedence: rule, then category, then
// ruleset. Within categories, the last matching tag in the override list wins.
// A category that does not set a field leaves the ruleset-level value in place.
func effectiveManaged(mr model.ManagedRule, ov *model.Overrides) (string, bool) {
	action := mr.Action
	enabled := mr.Enabled == nil || *mr.Enabled
	if ov == nil {
		return action, enabled
	}
	if ov.Action != "" {
		action = ov.Action
	}
	if ov.Enabled != nil {
		enabled = *ov.Enabled
	}
	var catAction string
	var catEnabled *bool
	cat := false
	for _, c := range ov.Categories {
		if containsStr(mr.Categories, c.Category) {
			cat = true
			catAction = c.Action
			catEnabled = c.Enabled
		}
	}
	if cat {
		if catAction != "" {
			action = catAction
		}
		if catEnabled != nil {
			enabled = *catEnabled
		}
	}
	for _, r := range ov.Rules {
		if r.ID == mr.ID {
			if r.Action != "" {
				action = r.Action
			}
			if r.Enabled != nil {
				enabled = *r.Enabled
			}
		}
	}
	return action, enabled
}

func effectiveCustom(rule model.Rule, ov *model.Overrides) (string, bool) {
	action := rule.Action
	enabled := rule.IsEnabled()
	if ov == nil {
		return action, enabled
	}
	if ov.Action != "" {
		action = ov.Action
	}
	if ov.Enabled != nil {
		enabled = *ov.Enabled
	}
	for _, r := range ov.Rules {
		if r.ID != "" && r.ID == rule.ID {
			if r.Action != "" {
				action = r.Action
			}
			if r.Enabled != nil {
				enabled = *r.Enabled
			}
		}
	}
	return action, enabled
}

func containsStr(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}
