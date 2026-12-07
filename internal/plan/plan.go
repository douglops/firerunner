// Package plan records Cloudflare plan limits that a live zone refused.
//
// The list is not a complete plan matrix. It is the set of features a Free
// zone refused in a real deploy: the log action, cf.bot_management.score, a
// rate-limit period other than 10, and executing or skipping the Cloudflare
// Managed Ruleset. See docs/DESIGN.md#free-plan.
package plan

import (
	"fmt"
	"strings"

	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/rules"
)

// Free is the only plan name firerunner checks.
const Free = "free"

// ManagedRulesetID is the Cloudflare Managed Ruleset.
// A Free plan refuses rules that execute or skip it.
const ManagedRulesetID = "efb7b8c949ac4650a09736fc376e9aee"

const botScoreField = "cf.bot_management.score"

// Issue is one plan refusal. ID is stable. Lint reports it as heuristic.
type Issue struct {
	ID      string
	RuleRef string
	File    string
	Line    int
	Column  int
	Message string
}

// Check reports Free-plan refusals in the rulesets.
// Other plan names are not defined. Callers should reject them before calling.
func Check(rulesets []*model.Ruleset) []Issue {
	var out []Issue
	for _, rs := range rulesets {
		if rs == nil {
			continue
		}
		for i := range rs.Spec.Phases {
			for j := range rs.Spec.Phases[i].Entrypoints {
				for k := range rs.Spec.Phases[i].Entrypoints[j].Rules {
					out = append(out, ruleIssues(&rs.Spec.Phases[i].Entrypoints[j].Rules[k])...)
				}
			}
		}
		for i := range rs.Spec.CustomRulesets {
			for k := range rs.Spec.CustomRulesets[i].Rules {
				out = append(out, ruleIssues(&rs.Spec.CustomRulesets[i].Rules[k])...)
			}
		}
	}
	return out
}

func ruleIssues(rule *model.Rule) []Issue {
	if rule == nil {
		return nil
	}
	var out []Issue
	if rule.Action == "log" {
		out = append(out, issue(rule, "free-log-action",
			fmt.Sprintf("rule %s uses action log, which a Cloudflare Free plan refuses (--plan free)", rule.Ref)))
	}
	if overrideLog(rule) {
		out = append(out, issue(rule, "free-log-action",
			fmt.Sprintf("rule %s sets an override action log, which a Cloudflare Free plan refuses (--plan free)", rule.Ref)))
	}
	if expressionMentions(rule.Expression, botScoreField) || countingMentions(rule, botScoreField) {
		out = append(out, issue(rule, "free-bot-score",
			fmt.Sprintf("rule %s reads cf.bot_management.score, which a Cloudflare Free plan refuses (--plan free)", rule.Ref)))
	}
	if rule.RateLimit != nil && rule.RateLimit.Period != 10 {
		out = append(out, issue(rule, "free-rate-period",
			fmt.Sprintf("rule %s ratelimit.period is %d; a Cloudflare Free plan allows only 10 (--plan free)", rule.Ref, rule.RateLimit.Period)))
	}
	if executesManaged(rule) {
		out = append(out, issue(rule, "free-managed-ruleset",
			fmt.Sprintf("rule %s executes managed ruleset %s, which a Cloudflare Free plan refuses (--plan free)", rule.Ref, ManagedRulesetID)))
	}
	if skipsManaged(rule) {
		out = append(out, issue(rule, "free-managed-ruleset",
			fmt.Sprintf("rule %s skips managed ruleset %s, which a Cloudflare Free plan refuses (--plan free)", rule.Ref, ManagedRulesetID)))
	}
	return out
}

func issue(rule *model.Rule, id, message string) Issue {
	return Issue{
		ID:      id,
		RuleRef: rule.Ref,
		File:    rule.Pos.File,
		Line:    rule.Pos.Line,
		Column:  rule.Pos.Column,
		Message: message,
	}
}

func overrideLog(rule *model.Rule) bool {
	if rule.ActionParameters == nil || rule.ActionParameters.Overrides == nil {
		return false
	}
	ov := rule.ActionParameters.Overrides
	if ov.Action == "log" {
		return true
	}
	for _, cat := range ov.Categories {
		if cat.Action == "log" {
			return true
		}
	}
	for _, item := range ov.Rules {
		if item.Action == "log" {
			return true
		}
	}
	return false
}

func countingMentions(rule *model.Rule, field string) bool {
	if rule.RateLimit == nil || rule.RateLimit.CountingExpression == nil {
		return false
	}
	return expressionMentions(*rule.RateLimit.CountingExpression, field)
}

func executesManaged(rule *model.Rule) bool {
	if rule.Action != "execute" || rule.ActionParameters == nil {
		return false
	}
	return rule.ActionParameters.ID == ManagedRulesetID
}

func skipsManaged(rule *model.Rule) bool {
	if rule.Action != "skip" && rule.Action != "bypass" || rule.ActionParameters == nil {
		return false
	}
	ap := rule.ActionParameters
	for _, id := range ap.Rulesets {
		if id == ManagedRulesetID {
			return true
		}
	}
	if _, ok := ap.Rules[ManagedRulesetID]; ok {
		return true
	}
	return false
}

func expressionMentions(expr, field string) bool {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return false
	}
	prog, err := rules.Parse(expr)
	if err != nil {
		return strings.Contains(expr, field)
	}
	found := false
	walk(prog.Root, func(n rules.Node) {
		f, ok := n.(*rules.Field)
		if !ok {
			return
		}
		if strings.Join(f.Path, ".") == field {
			found = true
		}
	})
	return found
}

func walk(n rules.Node, fn func(rules.Node)) {
	if n == nil {
		return
	}
	fn(n)
	switch n := n.(type) {
	case *rules.Binary:
		walk(n.Left, fn)
		walk(n.Right, fn)
	case *rules.Unary:
		walk(n.Expr, fn)
	case *rules.Call:
		for _, arg := range n.Args {
			walk(arg, fn)
		}
	case *rules.Index:
		walk(n.Base, fn)
		walk(n.Index, fn)
	}
}
