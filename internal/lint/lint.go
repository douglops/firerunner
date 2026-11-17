package lint

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/nullniverse/firerunner/internal/model"
	"github.com/nullniverse/firerunner/internal/rules"
)

// Label is proven or heuristic.
const (
	LabelProven    = "proven"
	LabelHeuristic = "heuristic"
)

// Finding is one lint result. ID is stable. SARIF in M4 uses ID and Label.
type Finding struct {
	ID      string
	Label   string
	RuleRef string
	File    string
	Line    int
	Column  int
	Message string
}

func (f Finding) String() string {
	loc := f.File
	if loc == "" {
		loc = "<input>"
	}
	if f.Line > 0 {
		col := f.Column
		if col <= 0 {
			col = 1
		}
		loc = fmt.Sprintf("%s:%d:%d", loc, f.Line, col)
	}
	return fmt.Sprintf("%s %s %s: %s", f.Label, f.ID, loc, f.Message)
}

// Lint walks rulesets and returns findings in source order.
func Lint(rulesets []*model.Ruleset) []Finding {
	var out []Finding
	for _, rs := range rulesets {
		if rs == nil {
			continue
		}
		for i := range rs.Spec.Phases {
			ph := &rs.Spec.Phases[i]
			for j := range ph.Entrypoints {
				ep := &ph.Entrypoints[j]
				if len(ep.Rules) == 0 {
					out = append(out, Finding{
						ID:      "empty-entrypoint",
						Label:   LabelHeuristic,
						File:    ep.Pos.File,
						Line:    ep.Pos.Line,
						Column:  ep.Pos.Column,
						Message: fmt.Sprintf("entrypoint %s in %s has no rules", ep.Ref, ph.Name),
					})
				}
				out = append(out, lintEntrypoint(ep.Rules)...)
			}
		}
	}
	return out
}

func lintEntrypoint(list []model.Rule) []Finding {
	var out []Finding
	blocked := false // an unknown expression has been seen; proven claims stop
	var skipRest bool
	var skipRef string
	for i := range list {
		rule := list[i]
		if !rule.IsEnabled() {
			out = append(out, at(rule, "unreachable-disabled", LabelProven,
				fmt.Sprintf("rule %s is disabled", rule.Ref)))
			continue
		}
		if strings.TrimSpace(rule.Expression) == "" {
			out = append(out, at(rule, "empty-expression", LabelProven,
				fmt.Sprintf("rule %s has an empty expression", rule.Ref)))
			continue
		}
		unknown := uncertain(rule)
		if skipRest && !blocked {
			out = append(out, at(rule, "unreachable-skip", LabelProven,
				fmt.Sprintf("rule %s is unreachable: %s skips the rest of this entry point or phase with expression true", rule.Ref, skipRef)))
			continue
		}
		if isTrue(rule.Expression) && !unknown && isRestSkip(rule) {
			skipRest = true
			skipRef = rule.Ref
		}
		if unknown {
			blocked = true
		}
		if isSkip(rule) {
			out = append(out, overbroad(rule)...)
		}
		if !terminating(rule.Action) || unknown {
			continue
		}
		for k := i + 1; k < len(list); k++ {
			later := list[k]
			if !later.IsEnabled() {
				continue
			}
			if uncertain(later) || blocked {
				break
			}
			if isTrue(rule.Expression) {
				out = append(out, at(later, "shadowed-by-true", LabelProven,
					fmt.Sprintf("rule %s is shadowed by %s, whose expression is true and whose action %s terminates", later.Ref, rule.Ref, rule.Action)))
				continue
			}
			if strings.TrimSpace(later.Expression) == strings.TrimSpace(rule.Expression) {
				out = append(out, at(later, "shadowed-same-expression", LabelProven,
					fmt.Sprintf("rule %s is shadowed by %s: same expression and %s terminates", later.Ref, rule.Ref, rule.Action)))
			}
		}
		for k := i + 1; k < len(list); k++ {
			later := list[k]
			if !later.IsEnabled() || isTrue(rule.Expression) {
				continue
			}
			if shareField(rule.Expression, later.Expression) && strings.TrimSpace(rule.Expression) != strings.TrimSpace(later.Expression) {
				out = append(out, at(later, "overlap", LabelHeuristic,
					fmt.Sprintf("rule %s and %s mention the same field; overlap was not proved", rule.Ref, later.Ref)))
			}
		}
	}
	return dedupe(out)
}

func overbroad(rule model.Rule) []Finding {
	if uncertain(rule) && !isTrue(rule.Expression) {
		return nil
	}
	if isTrue(rule.Expression) {
		return []Finding{at(rule, "overbroad-skip-true", LabelProven,
			fmt.Sprintf("rule %s skips with expression true", rule.Ref))}
	}
	phases, products := skipTargets(rule)
	allPhases := containsAll(phases, model.SkippablePhases)
	allProducts := containsAll(products, model.SkipProducts)
	if allPhases && allProducts {
		return []Finding{at(rule, "overbroad-skip-all", LabelProven,
			fmt.Sprintf("rule %s skips every skippable phase and every legacy product", rule.Ref))}
	}
	if allPhases && wide(rule.Expression) {
		return []Finding{at(rule, "overbroad-skip-phases", LabelHeuristic,
			fmt.Sprintf("rule %s skips every skippable phase and the expression is only a method check, a wide CIDR, or a single comparison", rule.Ref))}
	}
	return nil
}

// wide patterns, listed for the M3 review:
//   - a single method equality, such as http.request.method eq "GET"
//   - a CIDR of 0.0.0.0/0 or ::/0
//   - one comparison and no and/or
func wide(expr string) bool {
	s := strings.TrimSpace(expr)
	if methodOnly.MatchString(s) {
		return true
	}
	if strings.Contains(s, "0.0.0.0/0") || strings.Contains(s, "::/0") {
		return true
	}
	if !strings.Contains(s, " and ") && !strings.Contains(s, " or ") && !strings.Contains(s, "&&") && !strings.Contains(s, "||") {
		return strings.Contains(s, " eq ") || strings.Contains(s, " in ") || strings.Contains(s, "==")
	}
	return false
}

var methodOnly = regexp.MustCompile(`^http\.request\.method eq "[A-Z]+"$`)

func uncertain(rule model.Rule) bool {
	if len(rule.Unresolved) > 0 {
		return true
	}
	if _, err := rules.Parse(rule.Expression); err != nil {
		return true
	}
	return false
}

func isTrue(expr string) bool {
	return strings.TrimSpace(expr) == "true"
}

func isSkip(rule model.Rule) bool {
	return rule.Action == "skip" || rule.Action == "bypass"
}

func isRestSkip(rule model.Rule) bool {
	if !isSkip(rule) || rule.ActionParameters == nil {
		return false
	}
	ap := rule.ActionParameters
	return ap.Ruleset == "current" || ap.Phase == "current"
}

func terminating(action string) bool {
	switch action {
	case "block", "challenge", "js_challenge", "managed_challenge", "allow":
		return true
	default:
		return false
	}
}

func skipTargets(rule model.Rule) (phases, products []string) {
	if rule.ActionParameters == nil {
		return nil, nil
	}
	return rule.ActionParameters.Phases, rule.ActionParameters.Products
}

func containsAll(have, need []string) bool {
	if len(need) == 0 {
		return false
	}
	for _, n := range need {
		found := false
		for _, h := range have {
			if h == n {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

var fieldRE = regexp.MustCompile(`\b(?:http|ip|cf|ssl)(?:\.[a-zA-Z0-9_]+)+`)

func shareField(a, b string) bool {
	seen := map[string]bool{}
	for _, f := range fieldRE.FindAllString(a, -1) {
		seen[f] = true
	}
	for _, f := range fieldRE.FindAllString(b, -1) {
		if seen[f] {
			return true
		}
	}
	return false
}

func at(rule model.Rule, id, label, message string) Finding {
	file, line, col := rule.Source.File, rule.Source.Line, rule.Source.Column
	if line == 0 {
		file, line, col = rule.Pos.File, rule.Pos.Line, rule.Pos.Column
	}
	return Finding{ID: id, Label: label, RuleRef: rule.Ref, File: file, Line: line, Column: col, Message: message}
}

func dedupe(in []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range in {
		key := f.ID + "\x00" + f.RuleRef + "\x00" + f.Message
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}
