package live

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/model"
)

func TestSkippedCaseIsNotSent(t *testing.T) {
	rs := zoneRuleset(model.Rule{Ref: "block", Expression: "true", Action: "block"})
	suite := oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", "block")
	suite.Spec.Cases = append(suite.Spec.Cases, model.Case{
		Name:       "todo",
		Skip:       true,
		SkipReason: "TODO: cannot synthesize",
		Request:    &model.Request{Method: "GET", URL: "https://shop.example.com/secret"},
		Expect:     &model.Expectation{Action: "block", Rule: "block"},
	})
	dep, err := buildDeployment(rs, []*model.TestSuite{suite}, "shop.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(dep.Requests) != 1 || strings.Contains(dep.Requests[0].URL, "secret") {
		t.Fatalf("%+v", dep.Requests)
	}
	found := false
	for _, note := range dep.Notes {
		if strings.Contains(note, "1 skipped") {
			found = true
		}
	}
	if !found {
		t.Fatal(dep.Notes)
	}
}

func TestDeployPayloadOmitsFirerunnerFields(t *testing.T) {
	disabled := false
	rs := zoneRuleset(model.Rule{
		Ref:         "skip-healthz",
		Description: "skip",
		Expression:  "true",
		Action:      "skip",
		Enabled:     &disabled,
		ActionParameters: &model.ActionParameters{
			Ruleset: "current",
			Phases:  []string{"http_ratelimit"},
		},
	})
	dep, err := buildDeployment(rs, []*model.TestSuite{oneCase(rs.Metadata.Name, "https://shop.example.com/healthz", "allow", "")}, "shop.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := marshalRules(dep.Phases[0].Rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "ruleset_ref") || strings.Contains(text, "not-sent") {
		t.Fatalf("ruleset_ref leaked: %s", text)
	}
	if !strings.Contains(text, `"ruleset":"current"`) || !strings.Contains(text, `"enabled":false`) {
		t.Fatalf("%s", text)
	}
}

func TestDeployRefusals(t *testing.T) {
	base := zoneRuleset(model.Rule{Ref: "block", Expression: "true", Action: "block"})
	suites := []*model.TestSuite{oneCase(base.Metadata.Name, "https://shop.example.com/", "block", "")}
	if _, err := buildDeployment(base, suites, "shop.example.com", ""); err != nil {
		t.Fatal(err)
	}
	allow := zoneRuleset(model.Rule{Ref: "old", Expression: "true", Action: "allow"})
	if _, err := buildDeployment(allow, retarget(suites, allow), "shop.example.com", ""); err == nil || !strings.Contains(err.Error(), "legacy action") {
		t.Fatal(err)
	}
	account := zoneRuleset(model.Rule{Ref: "block", Expression: "true", Action: "block"})
	account.Spec.Phases[0].Entrypoints = append([]model.Entrypoint{{
		Ref: "acct", Scope: "account", Kind: "root",
		Rules: []model.Rule{{Ref: "acct-block", Expression: "true", Action: "block"}},
	}}, account.Spec.Phases[0].Entrypoints...)
	if _, err := buildDeployment(account, retarget(suites, account), "shop.example.com", ""); err == nil || !strings.Contains(err.Error(), "account") {
		t.Fatal(err)
	}
	flag := true
	base.Spec.Skip = &model.SkipPolicy{AccountPhasesPropagateToZone: &flag}
	if _, err := buildDeployment(base, suites, "shop.example.com", ""); err == nil || !strings.Contains(err.Error(), "account_phases_propagate_to_zone") {
		t.Fatal(err)
	}
	base.Spec.Skip = nil
	two := zoneRuleset(model.Rule{Ref: "a", Expression: "true", Action: "block"})
	two.Spec.Phases[0].Entrypoints = append(two.Spec.Phases[0].Entrypoints, model.Entrypoint{
		Ref: "second", Scope: "zone", Kind: "zone",
		Rules: []model.Rule{{Ref: "b", Expression: "true", Action: "log"}},
	})
	if _, err := buildDeployment(two, retarget(suites, two), "shop.example.com", ""); err == nil || !strings.Contains(err.Error(), "does not merge") {
		t.Fatal(err)
	}
	netPhase := zoneRuleset(model.Rule{Ref: "a", Expression: "true", Action: "block"})
	netPhase.Spec.Phases[0].Name = "ddos_l4"
	if _, err := buildDeployment(netPhase, retarget(suites, netPhase), "shop.example.com", ""); err == nil || !strings.Contains(err.Error(), "network-layer") {
		t.Fatal(err)
	}
	unknown := zoneRuleset(model.Rule{
		Ref: "a", Expression: "true", Action: "block",
		Unresolved: []model.Unresolved{{Ref: "var.cidr", Marker: "unknown"}},
	})
	if _, err := buildDeployment(unknown, retarget(suites, unknown), "shop.example.com", ""); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Fatal(err)
	}
	if _, err := buildDeployment(base, suites, "shop.example.com", ""); err != nil {
		t.Fatal(err)
	}
	badURL := oneCase(base.Metadata.Name, "javascript:alert(1)", "block", "")
	if _, err := buildDeployment(base, []*model.TestSuite{badURL}, "shop.example.com", ""); err == nil {
		t.Fatal("javascript URL")
	}
	host := oneCase(base.Metadata.Name, "https://shop.example.com/", "block", "")
	host.Spec.Cases[0].Request.Headers = map[string]string{"host": "evil.example"}
	if _, err := buildDeployment(base, []*model.TestSuite{host}, "shop.example.com", ""); err == nil || !strings.Contains(err.Error(), "Host") {
		t.Fatal(err)
	}
}

func TestExecuteOverrideAndCustomPlaceholder(t *testing.T) {
	rs := zoneRuleset(model.Rule{
		Ref:        "execute-managed",
		Expression: "true",
		Action:     "execute",
		ActionParameters: &model.ActionParameters{
			ID: "efb7b8c949ac4650a09736fc376e9aee",
			Overrides: &model.Overrides{
				Categories: []model.CategoryOverride{{Category: "wordpress", Action: "log", Enabled: boolPtr(true)}},
				Rules:      []model.RuleOverride{{ID: "5de7edfa648c4d6891dc3e7f84534ffa", Action: "log"}},
			},
		},
	})
	rs.Spec.Phases[0].Name = "http_request_firewall_managed"
	dep, err := buildDeployment(rs, []*model.TestSuite{oneCase(rs.Metadata.Name, "https://shop.example.com/wp-login.php", "allow", "")}, "shop.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := marshalRules(dep.Phases[0].Rules, placeholderIDs(dep))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{"efb7b8c949ac4650a09736fc376e9aee", "wordpress", "5de7edfa648c4d6891dc3e7f84534ffa"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %s in %s", want, text)
		}
	}
	if !strings.Contains(strings.Join(dep.Notes, "\n"), "not in the local") {
		t.Fatalf("notes %v", dep.Notes)
	}

	custom := zoneRuleset(model.Rule{
		Ref:        "run-custom",
		Expression: "true",
		Action:     "execute",
		ActionParameters: &model.ActionParameters{
			RulesetRef: "extra",
		},
	})
	custom.Spec.CustomRulesets = []model.CustomRuleset{{
		Ref:   "extra",
		Rules: []model.Rule{{Ref: "inside", Expression: `http.request.uri.path eq "/nope"`, Action: "block"}},
	}}
	dep, err = buildDeployment(custom, []*model.TestSuite{oneCase(custom.Metadata.Name, "https://shop.example.com/", "allow", "")}, "shop.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err = marshalRules(dep.Phases[0].Rules, placeholderIDs(dep))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "create custom ruleset extra") || strings.Contains(string(raw), "ruleset_ref") {
		t.Fatalf("%s", raw)
	}
}

func TestRateAndSyntheticNotes(t *testing.T) {
	period := 60
	timeout := 0
	requests := 5
	rs := zoneRuleset(model.Rule{
		Ref: "login", Expression: "true", Action: "block",
		RateLimit: &model.RateLimit{
			Characteristics:   []string{"cf.colo.id", "ip.src"},
			Period:            period,
			RequestsPerPeriod: &requests,
			MitigationTimeout: &timeout,
		},
	})
	rs.Spec.Phases[0].Name = "http_ratelimit"
	suite := oneCase(rs.Metadata.Name, "https://shop.example.com/login", "block", "")
	suite.Spec.Cases[0].Request.IP = "203.0.113.5"
	dep, err := buildDeployment(rs, []*model.TestSuite{suite}, "waf-test.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(dep.Notes, "\n")
	if !strings.Contains(text, "rate-limit") || !strings.Contains(text, "cannot set ip") {
		t.Fatal(text)
	}
	if !strings.Contains(dep.Requests[0].URL, "https://waf-test.example.com/login") {
		t.Fatal(dep.Requests[0].URL)
	}
}

func boolPtr(v bool) *bool { return &v }

func zoneRuleset(rule model.Rule) *model.Ruleset {
	return &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: "tiny"},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []model.Entrypoint{{
					Ref: "zone-custom", Scope: "zone", Kind: "zone",
					Rules: []model.Rule{rule},
				}},
			}},
		},
	}
}

func oneCase(ruleset, rawURL, action, rule string) *model.TestSuite {
	exp := &model.Expectation{Action: action, Rule: rule}
	return &model.TestSuite{
		APIVersion: model.APIVersion,
		Kind:       model.KindTestSuite,
		Metadata:   model.Metadata{Name: "tiny-tests"},
		Spec: model.TestSuiteSpec{
			Ruleset: ruleset,
			Cases: []model.Case{{
				Name: "case",
				Request: &model.Request{
					Method: "GET",
					URL:    rawURL,
				},
				Expect: exp,
			}},
		},
	}
}

func retarget(suites []*model.TestSuite, rs *model.Ruleset) []*model.TestSuite {
	out := make([]*model.TestSuite, len(suites))
	for i, suite := range suites {
		cp := *suite
		cp.Spec.Ruleset = rs.Metadata.Name
		out[i] = &cp
	}
	return out
}
