package engine

import (
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/rules"
)

func TestRE2NoteOncePerRun(t *testing.T) {
	rs := &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: "re2"},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []model.Entrypoint{{
					Ref:   "zone-custom",
					Scope: "zone",
					Kind:  "zone",
					Rules: []model.Rule{{
						Ref:        "admin",
						Expression: `http.request.uri.path matches "^/admin"`,
						Action:     "block",
					}},
				}},
			}},
		},
	}
	suite := &model.TestSuite{
		APIVersion: model.APIVersion,
		Kind:       model.KindTestSuite,
		Metadata:   model.Metadata{Name: "re2-tests"},
		Spec: model.TestSuiteSpec{
			Ruleset: "re2",
			Cases: []model.Case{
				{
					Name:    "admin is blocked",
					Request: &model.Request{Method: "GET", URL: "https://shop.example.com/admin"},
					Expect:  &model.Expectation{Action: "block", Rule: "admin"},
				},
				{
					Name:    "home is allowed",
					Request: &model.Request{Method: "GET", URL: "https://shop.example.com/"},
					Expect:  &model.Expectation{Action: "allow"},
				},
			},
		},
	}
	rep := Run([]*model.Ruleset{rs}, []*model.TestSuite{suite})
	if rep.Failed != 0 || rep.Passed != 2 {
		t.Fatalf("passed=%d failed=%d\n%s", rep.Passed, rep.Failed, Format(rep))
	}
	text := Format(rep)
	if got := strings.Count(text, rules.RE2Note); got != 1 {
		t.Fatalf("report printed the RE2 note %d times\n%s", got, text)
	}
	if got := strings.Count(strings.Join(Warnings(rep), "\n"), rules.RE2Note); got != 1 {
		t.Fatalf("warnings printed the RE2 note %d times: %v", got, Warnings(rep))
	}
	for _, cs := range rep.Cases {
		for _, warning := range cs.Warnings {
			if warning == rules.RE2Note {
				t.Fatalf("case %s carried the run note: %v", cs.Name, cs.Warnings)
			}
		}
	}
	plain := &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: "plain"},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []model.Entrypoint{{
					Ref:   "zone-custom",
					Scope: "zone",
					Kind:  "zone",
					Rules: []model.Rule{{
						Ref:        "block-root",
						Expression: `http.request.uri.path eq "/"`,
						Action:     "block",
					}},
				}},
			}},
		},
	}
	other := &model.TestSuite{
		APIVersion: model.APIVersion,
		Kind:       model.KindTestSuite,
		Metadata:   model.Metadata{Name: "plain-tests"},
		Spec: model.TestSuiteSpec{
			Ruleset: "plain",
			Cases: []model.Case{{
				Name:    "root is blocked",
				Request: &model.Request{Method: "GET", URL: "https://shop.example.com/"},
				Expect:  &model.Expectation{Action: "block"},
			}},
		},
	}
	quiet := Run([]*model.Ruleset{plain}, []*model.TestSuite{other})
	if strings.Contains(Format(quiet), "RE2") || len(quiet.Warnings) != 0 {
		t.Fatalf("run without matches warned: %v\n%s", quiet.Warnings, Format(quiet))
	}
}
