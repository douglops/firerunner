package engine

import (
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/model"
)

func TestSkippedCaseIsNotEvaluated(t *testing.T) {
	rs := &model.Ruleset{
		Metadata: model.Metadata{Name: "tiny"},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []model.Entrypoint{{
					Ref: "zone", Scope: "zone", Kind: "zone",
					Rules: []model.Rule{{
						Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block",
					}},
				}},
			}},
		},
	}
	suite := &model.TestSuite{
		Metadata: model.Metadata{Name: "tiny-tests"},
		Spec: model.TestSuiteSpec{
			Ruleset: "tiny",
			Cases: []model.Case{{
				Name:       "needs a request",
				Skip:       true,
				SkipReason: "TODO: expression uses a field init cannot set",
				Request:    &model.Request{Method: "GET", URL: "https://shop.example.com/"},
				Expect:     &model.Expectation{Action: "block", Rule: "block-admin"},
			}},
		},
	}
	rep := Run([]*model.Ruleset{rs}, []*model.TestSuite{suite})
	if rep.Failed != 0 || rep.Passed != 0 || rep.Skipped != 1 {
		t.Fatalf("%+v", rep)
	}
	text := Format(rep)
	if !strings.Contains(text, "SKIP  needs a request") || !strings.Contains(text, "TODO:") || !strings.Contains(text, "1 skipped") {
		t.Fatal(text)
	}
	var buf strings.Builder
	if err := WriteJUnit(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "<skipped") || strings.Contains(buf.String(), "<failure") {
		t.Fatal(buf.String())
	}
}
