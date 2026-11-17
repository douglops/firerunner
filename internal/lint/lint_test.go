package lint

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nullniverse/firerunner/internal/load"
	"github.com/nullniverse/firerunner/internal/model"
)

func TestSkipTrueIsProvenAndHealthzIsNot(t *testing.T) {
	root := repoRoot(t)
	res, err := load.ValidatePaths([]string{filepath.Join(root, "examples")})
	if err != nil {
		t.Fatal(err)
	}
	findings := Lint(res.Rulesets)
	for _, f := range findings {
		if f.RuleRef == "skip-healthz" {
			t.Fatalf("skip-healthz should not be over-broad: %s", f)
		}
	}
	rs := &model.Ruleset{Spec: model.RulesetSpec{Phases: []model.PhaseBlock{{
		Name: "http_request_firewall_custom",
		Entrypoints: []model.Entrypoint{{
			Ref: "ep",
			Rules: []model.Rule{
				{Ref: "skip-all", Expression: "true", Action: "skip", ActionParameters: &model.ActionParameters{Ruleset: "current"}},
				{Ref: "later", Expression: `http.request.uri.path eq "/x"`, Action: "block"},
			},
		}},
	}}}}
	findings = Lint([]*model.Ruleset{rs})
	if !has(findings, "overbroad-skip-true", LabelProven, "skip-all") {
		t.Fatalf("missing proven true skip: %v", findings)
	}
	if !has(findings, "unreachable-skip", LabelProven, "later") {
		t.Fatalf("missing unreachable: %v", findings)
	}
}

func TestDisabledAndUnknown(t *testing.T) {
	rs := &model.Ruleset{Spec: model.RulesetSpec{Phases: []model.PhaseBlock{{
		Entrypoints: []model.Entrypoint{{
			Rules: []model.Rule{
				{Ref: "off", Expression: "true", Action: "block", Enabled: boolPtr(false)},
				{Ref: "mystery", Expression: "cf.waf.score gt 1", Action: "block", Unresolved: []model.Unresolved{{Ref: "var.x", Marker: model.MarkerUnknown}}},
				{Ref: "after", Expression: "true", Action: "block"},
			},
		}},
	}}}}
	findings := Lint([]*model.Ruleset{rs})
	if !has(findings, "unreachable-disabled", LabelProven, "off") {
		t.Fatalf("disabled: %v", findings)
	}
	for _, f := range findings {
		if f.RuleRef == "after" && f.Label == LabelProven {
			t.Fatalf("unknown must not produce a proven claim about a later rule: %s", f)
		}
	}
}

func TestWidePhaseSkipIsHeuristic(t *testing.T) {
	rs := &model.Ruleset{Spec: model.RulesetSpec{Phases: []model.PhaseBlock{{
		Entrypoints: []model.Entrypoint{{
			Rules: []model.Rule{{
				Ref:        "wide",
				Expression: `http.request.method eq "GET"`,
				Action:     "skip",
				ActionParameters: &model.ActionParameters{Phases: []string{
					"http_ratelimit", "http_request_firewall_managed", "http_request_sbfm",
				}},
			}},
		}},
	}}}}
	findings := Lint([]*model.Ruleset{rs})
	if !has(findings, "overbroad-skip-phases", LabelHeuristic, "wide") {
		t.Fatalf("%v", findings)
	}
}

func has(findings []Finding, id, label, ref string) bool {
	for _, f := range findings {
		if f.ID == id && f.Label == label && f.RuleRef == ref {
			return true
		}
	}
	return false
}

func boolPtr(v bool) *bool { return &v }

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}
