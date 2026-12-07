package diff

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/douglops/firerunner/internal/model"
)

type placed struct {
	rule  model.Rule
	phase string
	entry string
	index int
}

type pair struct {
	base    *model.Ruleset
	head    *model.Ruleset
	renamed bool
}

func buildPairs(base, head []*model.Ruleset) ([]pair, []Rename) {
	bmap := byName(base)
	hmap := byName(head)
	names := make([]string, 0, len(bmap)+len(hmap))
	seen := map[string]bool{}
	for name := range bmap {
		seen[name] = true
		names = append(names, name)
	}
	for name := range hmap {
		if !seen[name] {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	var matched []pair
	usedB := map[string]bool{}
	usedH := map[string]bool{}
	for _, name := range names {
		bs, hs := bmap[name], hmap[name]
		if bs != nil && hs != nil {
			matched = append(matched, pair{base: bs, head: hs})
			usedB[name] = true
			usedH[name] = true
		}
	}
	var bLeft, hLeft []*model.Ruleset
	for _, rs := range base {
		if rs != nil && rs.Metadata.Name != "" && !usedB[rs.Metadata.Name] {
			bLeft = append(bLeft, rs)
		}
	}
	for _, rs := range head {
		if rs != nil && rs.Metadata.Name != "" && !usedH[rs.Metadata.Name] {
			hLeft = append(hLeft, rs)
		}
	}
	if len(matched) == 0 && len(bLeft) == 1 && len(hLeft) == 1 {
		return []pair{{base: bLeft[0], head: hLeft[0], renamed: true}}, []Rename{{
			Base: bLeft[0].Metadata.Name,
			Head: hLeft[0].Metadata.Name,
		}}
	}
	out := append([]pair{}, matched...)
	for _, rs := range bLeft {
		out = append(out, pair{base: rs})
	}
	for _, rs := range hLeft {
		out = append(out, pair{head: rs})
	}
	return out, nil
}

func byName(list []*model.Ruleset) map[string]*model.Ruleset {
	out := map[string]*model.Ruleset{}
	for _, rs := range list {
		if rs == nil || rs.Metadata.Name == "" {
			continue
		}
		out[rs.Metadata.Name] = rs
	}
	return out
}

func diffRules(p pair) []RuleChange {
	label := rulesetLabel(p)
	if p.base == nil {
		return allChanges(label, p.head, "added")
	}
	if p.head == nil {
		return allChanges(label, p.base, "removed")
	}
	bp := placements(p.base)
	hp := placements(p.head)
	bseq := sequences(p.base)
	hseq := sequences(p.head)
	refs := map[string]bool{}
	for ref := range bp {
		refs[ref] = true
	}
	for ref := range hp {
		refs[ref] = true
	}
	order := make([]string, 0, len(refs))
	for ref := range refs {
		order = append(order, ref)
	}
	sort.Strings(order)
	var out []RuleChange
	for _, ref := range order {
		b, bok := bp[ref]
		h, hok := hp[ref]
		switch {
		case bok && !hok:
			out = append(out, ruleChange(label, "removed", b))
		case !bok && hok:
			out = append(out, ruleChange(label, "added", h))
		default:
			if ch, ok := ruleModified(label, b, h, bseq, hseq); ok {
				out = append(out, ch)
			}
		}
	}
	return out
}

func rulesetLabel(p pair) string {
	switch {
	case p.renamed && p.base != nil && p.head != nil:
		return p.base.Metadata.Name + " -> " + p.head.Metadata.Name
	case p.head != nil:
		return p.head.Metadata.Name
	case p.base != nil:
		return p.base.Metadata.Name
	default:
		return ""
	}
}

func allChanges(label string, rs *model.Ruleset, kind string) []RuleChange {
	if rs == nil {
		return nil
	}
	var refs []string
	placed := placements(rs)
	for ref := range placed {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	var out []RuleChange
	for _, ref := range refs {
		out = append(out, ruleChange(label, kind, placed[ref]))
	}
	return out
}

func ruleChange(label, kind string, p placed) RuleChange {
	ch := RuleChange{
		Kind:       kind,
		Ruleset:    label,
		Ref:        p.rule.Ref,
		Phase:      p.phase,
		Entrypoint: p.entry,
		File:       p.rule.Pos.File,
		Line:       p.rule.Pos.Line,
		Column:     p.rule.Pos.Column,
	}
	if kind == "added" {
		ch.HeadAction = p.rule.Action
		ch.HeadExpression = p.rule.Expression
		ch.HeadIndex = p.index
	} else {
		ch.BaseAction = p.rule.Action
		ch.BaseExpression = p.rule.Expression
		ch.BaseIndex = p.index
	}
	return ch
}

func ruleModified(label string, base, head placed, bseq, hseq map[string][]string) (RuleChange, bool) {
	ch := RuleChange{
		Kind:       "modified",
		Ruleset:    label,
		Ref:        head.rule.Ref,
		Phase:      head.phase,
		Entrypoint: head.entry,
		File:       head.rule.Pos.File,
		Line:       head.rule.Pos.Line,
		Column:     head.rule.Pos.Column,
	}
	var fields []string
	if strings.TrimSpace(base.rule.Expression) != strings.TrimSpace(head.rule.Expression) {
		fields = append(fields, "expression")
		ch.BaseExpression = base.rule.Expression
		ch.HeadExpression = head.rule.Expression
	}
	if base.rule.Action != head.rule.Action || actionKey(base.rule) != actionKey(head.rule) {
		fields = append(fields, "action")
		ch.BaseAction = base.rule.Action
		ch.HeadAction = head.rule.Action
	}
	if base.rule.IsEnabled() != head.rule.IsEnabled() {
		fields = append(fields, "enabled")
	}
	if rateKey(base.rule) != rateKey(head.rule) {
		fields = append(fields, "ratelimit")
	}
	if base.phase != head.phase {
		fields = append(fields, "phase")
		ch.BasePhase = base.phase
		ch.HeadPhase = head.phase
	} else if base.entry != head.entry || orderMoved(base, head, bseq, hseq) {
		fields = append(fields, "order")
		ch.BaseIndex = base.index
		ch.HeadIndex = head.index
	}
	if len(fields) == 0 {
		return RuleChange{}, false
	}
	ch.Fields = fields
	return ch, true
}

func orderMoved(base, head placed, bseq, hseq map[string][]string) bool {
	if base.phase != head.phase || base.entry != head.entry {
		return false
	}
	key := base.phase + "\x00" + base.entry
	ia, ib, ok := sharedIndex(bseq[key], hseq[key], base.rule.Ref)
	return ok && ia != ib
}

func sharedIndex(a, b []string, ref string) (int, int, bool) {
	inA := map[string]bool{}
	inB := map[string]bool{}
	for _, item := range a {
		inA[item] = true
	}
	for _, item := range b {
		inB[item] = true
	}
	ia, ib := -1, -1
	n := 0
	for _, item := range a {
		if !inB[item] {
			continue
		}
		if item == ref {
			ia = n
		}
		n++
	}
	n = 0
	for _, item := range b {
		if !inA[item] {
			continue
		}
		if item == ref {
			ib = n
		}
		n++
	}
	if ia < 0 || ib < 0 {
		return 0, 0, false
	}
	return ia, ib, true
}

func placements(rs *model.Ruleset) map[string]placed {
	out := map[string]placed{}
	if rs == nil {
		return out
	}
	for i := range rs.Spec.Phases {
		ph := &rs.Spec.Phases[i]
		for j := range ph.Entrypoints {
			ep := &ph.Entrypoints[j]
			for k := range ep.Rules {
				rule := ep.Rules[k]
				if rule.Ref == "" {
					continue
				}
				out[rule.Ref] = placed{rule: rule, phase: string(ph.Name), entry: ep.Ref, index: k + 1}
			}
		}
	}
	for i := range rs.Spec.CustomRulesets {
		cr := &rs.Spec.CustomRulesets[i]
		for k := range cr.Rules {
			rule := cr.Rules[k]
			if rule.Ref == "" {
				continue
			}
			out[rule.Ref] = placed{rule: rule, phase: "custom:" + cr.Ref, entry: cr.Ref, index: k + 1}
		}
	}
	return out
}

func sequences(rs *model.Ruleset) map[string][]string {
	out := map[string][]string{}
	if rs == nil {
		return out
	}
	for i := range rs.Spec.Phases {
		ph := &rs.Spec.Phases[i]
		for j := range ph.Entrypoints {
			ep := &ph.Entrypoints[j]
			key := string(ph.Name) + "\x00" + ep.Ref
			for k := range ep.Rules {
				if ep.Rules[k].Ref == "" {
					continue
				}
				out[key] = append(out[key], ep.Rules[k].Ref)
			}
		}
	}
	for i := range rs.Spec.CustomRulesets {
		cr := &rs.Spec.CustomRulesets[i]
		key := "custom:" + cr.Ref + "\x00" + cr.Ref
		for k := range cr.Rules {
			if cr.Rules[k].Ref == "" {
				continue
			}
			out[key] = append(out[key], cr.Rules[k].Ref)
		}
	}
	return out
}

func actionKey(rule model.Rule) string {
	ap := rule.ActionParameters
	if ap == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "id=%s ref=%s ver=%s ruleset=%s phase=%s", ap.ID, ap.RulesetRef, ap.Version, ap.Ruleset, ap.Phase)
	b.WriteString(" phases=" + joinSorted(ap.Phases))
	b.WriteString(" products=" + joinSorted(ap.Products))
	b.WriteString(" rulesets=" + joinSorted(ap.Rulesets))
	if len(ap.Rules) > 0 {
		keys := make([]string, 0, len(ap.Rules))
		for k := range ap.Rules {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ids := append([]string{}, ap.Rules[k]...)
			sort.Strings(ids)
			fmt.Fprintf(&b, " rules %s=%s", k, strings.Join(ids, ","))
		}
	}
	if ap.Overrides != nil {
		b.WriteString(" ov=" + overrideKey(ap.Overrides))
	}
	return b.String()
}

func overrideKey(ov *model.Overrides) string {
	var b strings.Builder
	b.WriteString(ov.Action)
	if ov.Enabled != nil {
		b.WriteString("/" + strconv.FormatBool(*ov.Enabled))
	}
	for _, cat := range ov.Categories {
		fmt.Fprintf(&b, ";%s=%s", cat.Category, cat.Action)
		if cat.Enabled != nil {
			b.WriteString("/" + strconv.FormatBool(*cat.Enabled))
		}
	}
	for _, item := range ov.Rules {
		fmt.Fprintf(&b, ";%s=%s", item.ID, item.Action)
		if item.Enabled != nil {
			b.WriteString("/" + strconv.FormatBool(*item.Enabled))
		}
	}
	return b.String()
}

func rateKey(rule model.Rule) string {
	rl := rule.RateLimit
	if rl == nil {
		return ""
	}
	chars := append([]string{}, rl.Characteristics...)
	sort.Strings(chars)
	req, mit, score, origin, count := "", "", "", "", ""
	if rl.RequestsPerPeriod != nil {
		req = strconv.Itoa(*rl.RequestsPerPeriod)
	}
	if rl.MitigationTimeout != nil {
		mit = strconv.Itoa(*rl.MitigationTimeout)
	}
	if rl.ScorePerPeriod != nil {
		score = strconv.Itoa(*rl.ScorePerPeriod)
	}
	if rl.RequestsToOrigin != nil {
		origin = strconv.FormatBool(*rl.RequestsToOrigin)
	}
	if rl.CountingExpression != nil {
		count = strings.TrimSpace(*rl.CountingExpression)
	}
	return strings.Join([]string{
		strings.Join(chars, ","),
		strconv.Itoa(rl.Period),
		req, mit, score, origin, count, rl.ScoreResponseHeaderName,
	}, "|")
}

func joinSorted(in []string) string {
	cp := append([]string{}, in...)
	sort.Strings(cp)
	return strings.Join(cp, ",")
}
