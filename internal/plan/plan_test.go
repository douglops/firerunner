package plan

import (
	"testing"

	"github.com/douglops/firerunner/internal/model"
)

func TestFreePlanRefusals(t *testing.T) {
	period := 60
	rs := &model.Ruleset{
		Metadata: model.Metadata{Name: "shop"},
		Spec: model.RulesetSpec{
			Phases: []model.PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []model.Entrypoint{{
					Ref: "zone", Scope: "zone",
					Rules: []model.Rule{
						{Ref: "logged", Expression: "true", Action: "log"},
						{Ref: "bots", Expression: `cf.bot_management.score lt 30 and http.request.uri.path eq "/login"`, Action: "managed_challenge"},
						{
							Ref: "exec", Expression: "true", Action: "execute",
							ActionParameters: &model.ActionParameters{
								ID: ManagedRulesetID,
								Overrides: &model.Overrides{
									Categories: []model.CategoryOverride{{Category: "wordpress", Action: "log"}},
								},
							},
						},
						{
							Ref: "skip-one", Expression: "true", Action: "skip",
							ActionParameters: &model.ActionParameters{
								Rules: map[string][]string{ManagedRulesetID: {"abc"}},
							},
						},
						{Ref: "quoted", Expression: `http.request.uri.path contains "cf.bot_management.score"`, Action: "block"},
					},
				}},
			}, {
				Name: "http_ratelimit",
				Entrypoints: []model.Entrypoint{{
					Ref: "rate", Scope: "zone",
					Rules: []model.Rule{{
						Ref: "login-rate", Expression: "true", Action: "block",
						RateLimit: &model.RateLimit{Period: period, Characteristics: []string{"cf.colo.id"}},
					}},
				}},
			}},
		},
	}
	got := Check([]*model.Ruleset{rs})
	want := map[string]bool{
		"logged free-log-action":        false,
		"exec free-log-action":          false,
		"bots free-bot-score":           false,
		"login-rate free-rate-period":   false,
		"exec free-managed-ruleset":     false,
		"skip-one free-managed-ruleset": false,
		"quoted free-bot-score":         false,
	}
	for _, issue := range got {
		key := issue.RuleRef + " " + issue.ID
		if _, ok := want[key]; !ok {
			t.Fatalf("unexpected %s: %s", key, issue.Message)
		}
		want[key] = true
		if issue.Message == "" {
			t.Fatal("empty message")
		}
	}
	for key, seen := range want {
		if key == "quoted free-bot-score" {
			if seen {
				t.Fatal("a string literal was treated as the bot score field")
			}
			continue
		}
		if !seen {
			t.Fatalf("missing %s", key)
		}
	}
}

func TestFreePlanCountingAndBypass(t *testing.T) {
	count := `cf.bot_management.score lt 10`
	bad := `cf.bot_management.score lt`
	rs := &model.Ruleset{Spec: model.RulesetSpec{
		Phases: []model.PhaseBlock{{
			Entrypoints: []model.Entrypoint{{
				Rules: []model.Rule{
					{
						Ref: "count", Expression: "true", Action: "block",
						RateLimit: &model.RateLimit{Period: 10, CountingExpression: &count},
					},
					{Ref: "broken", Expression: bad, Action: "block"},
					{
						Ref: "bypass-managed", Expression: "true", Action: "bypass",
						ActionParameters: &model.ActionParameters{
							Rulesets: []string{ManagedRulesetID},
							Products: []string{"bic"},
						},
					},
					{
						Ref: "log-override", Expression: "true", Action: "execute",
						ActionParameters: &model.ActionParameters{
							Overrides: &model.Overrides{Action: "log"},
						},
					},
				},
			}},
		}},
		CustomRulesets: []model.CustomRuleset{{
			Ref: "custom",
			Rules: []model.Rule{{
				Ref: "custom-log", Expression: "true", Action: "log",
			}},
		}},
	}}
	got := Check([]*model.Ruleset{rs})
	seen := map[string]bool{}
	for _, issue := range got {
		seen[issue.RuleRef+" "+issue.ID] = true
	}
	for _, key := range []string{
		"count free-bot-score",
		"broken free-bot-score",
		"bypass-managed free-managed-ruleset",
		"log-override free-log-action",
		"custom-log free-log-action",
	} {
		if !seen[key] {
			t.Fatalf("missing %s in %v", key, seen)
		}
	}
}

func TestFreePlanPeriodTenIsQuiet(t *testing.T) {
	rs := &model.Ruleset{Spec: model.RulesetSpec{
		Phases: []model.PhaseBlock{{
			Entrypoints: []model.Entrypoint{{
				Rules: []model.Rule{{
					Ref: "ok", Expression: `http.request.uri.path eq "/a"`, Action: "block",
					RateLimit: &model.RateLimit{Period: 10},
				}},
			}},
		}},
	}}
	if issues := Check([]*model.Ruleset{rs, nil}); len(issues) != 0 {
		t.Fatal(issues)
	}
}
