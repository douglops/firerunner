package model

import (
	"strings"
	"testing"
)

func TestRateLimitRuleExpressionCannotReadTheResponse(t *testing.T) {
	timeout := 0
	threshold := 1
	rs := &Ruleset{
		APIVersion: APIVersion,
		Kind:       KindRuleset,
		Metadata:   Metadata{Name: "resp-rule"},
		Spec: RulesetSpec{
			Zone: Zone{Name: "shop.example.com"},
			Phases: []PhaseBlock{{
				Name: "http_ratelimit",
				Entrypoints: []Entrypoint{{
					Ref:   "zone-rl",
					Scope: "zone",
					Kind:  "zone",
					Rules: []Rule{{
						Ref:        "by-status",
						Expression: `http.response.code eq 403`,
						Action:     "block",
						RateLimit: &RateLimit{
							Characteristics:   []string{"cf.colo.id"},
							Period:            60,
							RequestsPerPeriod: &threshold,
							MitigationTimeout: &timeout,
						},
					}},
				}},
			}},
		},
	}
	diags := ValidateBundle([]*Ruleset{rs}, nil)
	if !HasErrors(diags) {
		t.Fatal("expected an error")
	}
	text := joinDiags(diags)
	if !strings.Contains(text, "only counting_expression may") {
		t.Fatalf("diags:\n%s", text)
	}
}

func TestExpectCanNameACustomRule(t *testing.T) {
	rs := &Ruleset{
		APIVersion: APIVersion,
		Kind:       KindRuleset,
		Metadata:   Metadata{Name: "custom"},
		Spec: RulesetSpec{
			Zone: Zone{Name: "shop.example.com"},
			Phases: []PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []Entrypoint{{
					Ref:   "zone-custom",
					Scope: "zone",
					Kind:  "zone",
					Rules: []Rule{{
						Ref:        "run",
						Expression: "true",
						Action:     "execute",
						ActionParameters: &ActionParameters{
							RulesetRef: "extra",
						},
					}},
				}},
			}},
			CustomRulesets: []CustomRuleset{{
				Ref: "extra",
				Rules: []Rule{{
					Ref:        "inner",
					Expression: "true",
					Action:     "block",
				}},
			}},
		},
	}
	suite := &TestSuite{
		APIVersion: APIVersion,
		Kind:       KindTestSuite,
		Metadata:   Metadata{Name: "custom-tests"},
		Spec: TestSuiteSpec{
			Ruleset: "custom",
			Cases: []Case{{
				Name: "inner blocks",
				Request: &Request{
					Method: "GET",
					URL:    "https://shop.example.com/",
				},
				Expect: &Expectation{
					Action:  "block",
					Rule:    "inner",
					Matched: []string{"run", "inner"},
				},
			}},
		},
	}
	diags := ValidateBundle([]*Ruleset{rs}, []*TestSuite{suite})
	if HasErrors(diags) {
		t.Fatalf("diags:\n%s", joinDiags(diags))
	}
}

func joinDiags(ds []Diagnostic) string {
	var b strings.Builder
	for _, d := range ds {
		b.WriteString(d.String())
		b.WriteByte('\n')
	}
	return b.String()
}
