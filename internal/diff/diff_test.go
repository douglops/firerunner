package diff

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/model"
)

func TestCompareExpressionAndShadow(t *testing.T) {
	base := ruleset("shop", rule("block-scanners", `http.user_agent contains "sqlmap"`, "block"), rule("keep", `http.request.uri.path eq "/keep"`, "log"))
	head := ruleset("shop",
		rule("gate", "true", "block"),
		rule("block-scanners", `http.user_agent contains "sqlmap" or http.user_agent contains "nikto"`, "block"),
		rule("keep", `http.request.uri.path eq "/keep"`, "log"),
	)
	head.Spec.Phases[0].Entrypoints[0].Rules[2].Description = "edited description only"
	traffic := suite("shop", "traffic",
		reqCase("sqlmap is blocked", "sqlmap/1.8", "/"),
		reqCase("nikto", "nikto/2.1", "/"),
		reqCase("browser", "Mozilla/5.0", "/"),
	)
	rep := Compare(Snapshot{Label: "base", Rulesets: []*model.Ruleset{base}, Suites: []*model.TestSuite{traffic}},
		Snapshot{Label: "head", Rulesets: []*model.Ruleset{head}}, nil, Options{})
	if rep.RulesAdded != 1 || rep.RulesModified != 1 || rep.RulesRemoved != 0 {
		t.Fatalf("rules %+v", rep.Rules)
	}
	if !rep.BehaviorChanged || rep.CasesChanged != 3 {
		t.Fatalf("cases %d %+v", rep.CasesChanged, rep.Cases)
	}
	var sawNikto, sawBrowser bool
	for _, cs := range rep.Cases {
		switch cs.Name {
		case "nikto":
			sawNikto = true
			if len(cs.Steps) != 1 || cs.Steps[0].BaseAction != "allow" || cs.Steps[0].HeadAction != "block" || cs.Steps[0].HeadRule != "gate" {
				t.Fatalf("nikto %+v", cs.Steps)
			}
		case "browser":
			sawBrowser = true
		}
	}
	if !sawNikto || !sawBrowser {
		t.Fatalf("cases %+v", rep.Cases)
	}
	var shadowedKeep bool
	for _, note := range rep.Lint {
		if note.ID == "shadowed-by-true" && note.Rule == "keep" {
			shadowedKeep = true
		}
	}
	if !shadowedKeep {
		t.Fatalf("lint %+v", rep.Lint)
	}
	text, err := Format(rep, "text")
	if err != nil || !strings.Contains(text, "nikto") || strings.Contains(text, "no behavior change") {
		t.Fatalf("text:\n%s\nerr %v", text, err)
	}
	md, err := Format(rep, "markdown")
	if err != nil || !strings.Contains(md, "<!-- firerunner-diff -->") || !strings.Contains(md, "<details>") || !strings.Contains(md, "nikto") {
		t.Fatalf("markdown:\n%s\nerr %v", md, err)
	}
	raw, err := Format(rep, "json")
	if err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal([]byte(raw), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.BehaviorChanged || decoded.RulesModified != 1 {
		t.Fatalf("json %+v", decoded)
	}
	if _, err := Format(rep, "yaml"); err == nil {
		t.Fatal("yaml should be rejected")
	}
}

func TestInsertDoesNotReorderAndDescriptionIsQuiet(t *testing.T) {
	base := ruleset("shop", rule("a", `http.request.uri.path eq "/a"`, "block"), rule("b", `http.request.uri.path eq "/b"`, "block"))
	head := ruleset("shop", rule("a", `http.request.uri.path eq "/a"`, "block"), rule("x", `http.request.uri.path eq "/x"`, "block"), rule("b", `http.request.uri.path eq "/b"`, "block"))
	head.Spec.Phases[0].Entrypoints[0].Rules[0].Description = "comment only"
	rep := Compare(Snapshot{Rulesets: []*model.Ruleset{base}}, Snapshot{Rulesets: []*model.Ruleset{head}}, nil, Options{})
	if rep.RulesAdded != 1 || rep.RulesModified != 0 || rep.BehaviorChanged {
		t.Fatalf("added %d modified %d behavior %v rules %+v", rep.RulesAdded, rep.RulesModified, rep.BehaviorChanged, rep.Rules)
	}
	swapped := ruleset("shop", rule("b", `http.request.uri.path eq "/b"`, "block"), rule("a", `http.request.uri.path eq "/a"`, "block"))
	rep = Compare(Snapshot{Rulesets: []*model.Ruleset{base}}, Snapshot{Rulesets: []*model.Ruleset{swapped}}, nil, Options{})
	if rep.RulesModified != 2 {
		t.Fatalf("swap %+v", rep.Rules)
	}
	for _, ch := range rep.Rules {
		if len(ch.Fields) != 1 || ch.Fields[0] != "order" {
			t.Fatalf("field %+v", ch)
		}
	}
}

func TestPhaseMoveKeepsVerdict(t *testing.T) {
	base := ruleset("shop", rule("secret", `http.request.uri.path eq "/secret"`, "block"))
	head := ruleset("shop", rule("secret", `http.request.uri.path eq "/secret"`, "block"))
	head.Spec.Phases[0].Name = "http_response_firewall_custom"
	traffic := suite("shop", "traffic", reqCase("secret", "Mozilla/5.0", "/secret"))
	rep := Compare(Snapshot{Rulesets: []*model.Ruleset{base}, Suites: []*model.TestSuite{traffic}}, Snapshot{Rulesets: []*model.Ruleset{head}}, nil, Options{Trace: true})
	if rep.BehaviorChanged || rep.RulesModified != 1 || !containsField(rep.Rules[0], "phase") {
		t.Fatalf("%+v cases %+v", rep.Rules, rep.Cases)
	}
	if len(rep.evaluated) != 1 || rep.evaluated[0].Changed {
		t.Fatal(rep.evaluated)
	}
	text, err := Format(rep, "text")
	if err != nil || !strings.Contains(text, "phase http_request_firewall_custom -> http_response_firewall_custom") || !strings.Contains(text, "no behavior change") {
		t.Fatalf("text:\n%s", text)
	}
}

func TestProbesReplayInitCases(t *testing.T) {
	base := ruleset("shop", rule("block-scanners", `http.user_agent contains "sqlmap"`, "block"))
	head := ruleset("shop",
		rule("block-scanners", `http.user_agent contains "sqlmap"`, "block"),
		rule("block-admin", `http.request.uri.path eq "/admin"`, "block"),
	)
	todo := ruleset("shop", rule("mystery", "true", "block"))
	todo.Spec.Phases[0].Entrypoints[0].Rules[0].Unresolved = []model.Unresolved{{Ref: "var.cidr", Marker: model.MarkerUnknown}}
	rep := Compare(Snapshot{Label: "b", Rulesets: []*model.Ruleset{base}}, Snapshot{Label: "h", Rulesets: []*model.Ruleset{head}}, nil, Options{Probes: true, Trace: true})
	if !rep.BehaviorChanged {
		t.Fatalf("expected a probe verdict change\n%s", mustText(t, rep))
	}
	var admin bool
	for _, cs := range rep.Cases {
		if strings.Contains(cs.Name, "block-admin") && len(cs.Steps) == 1 && cs.Steps[0].HeadAction == "block" && cs.Steps[0].HeadRule == "block-admin" {
			admin = true
			if cs.Steps[0].HeadTrace == "" || !strings.Contains(cs.Steps[0].HeadTrace, "final") {
				t.Fatalf("trace %q", cs.Steps[0].HeadTrace)
			}
		}
	}
	if !admin {
		t.Fatalf("cases %+v\n%s", rep.Cases, mustText(t, rep))
	}
	skipped := Compare(Snapshot{Rulesets: []*model.Ruleset{base}}, Snapshot{Rulesets: []*model.Ruleset{todo}}, nil, Options{Probes: true})
	if skipped.ProbesSkipped == 0 {
		t.Fatalf("skipped %d", skipped.ProbesSkipped)
	}
}

func TestRenamePairsTheOnlyRuleset(t *testing.T) {
	base := ruleset("old", rule("block-scanners", `http.user_agent contains "sqlmap"`, "block"))
	head := ruleset("new", rule("block-scanners", `http.user_agent contains "sqlmap"`, "block"))
	traffic := suite("old", "traffic", reqCase("sqlmap", "sqlmap/1.8", "/"))
	rep := Compare(Snapshot{Rulesets: []*model.Ruleset{base}, Suites: []*model.TestSuite{traffic}}, Snapshot{Rulesets: []*model.Ruleset{head}}, nil, Options{})
	if len(rep.Renames) != 1 || rep.Renames[0].Base != "old" || rep.Renames[0].Head != "new" {
		t.Fatalf("renames %+v", rep.Renames)
	}
	if rep.BehaviorChanged || rep.RulesModified != 0 {
		t.Fatalf("rules %+v cases %+v", rep.Rules, rep.Cases)
	}
	if rep.Unbound != 0 || rep.CasesCompared != 1 {
		t.Fatalf("compared %d unbound %d", rep.CasesCompared, rep.Unbound)
	}
}

func TestReports(t *testing.T) {
	base := ruleset("shop", rule("block-scanners", `http.user_agent contains "sqlmap"`, "block"))
	head := ruleset("shop", rule("block-scanners", `http.user_agent contains "nikto"`, "block"))
	base.Spec.Phases[0].Entrypoints[0].Rules[0].Pos = model.Position{File: "base.yaml", Line: 4, Column: 3}
	head.Spec.Phases[0].Entrypoints[0].Rules[0].Pos = model.Position{File: "head.yaml", Line: 8, Column: 3}
	traffic := suite("shop", "traffic", reqCase("nikto", "nikto/2.1", "/"))
	traffic.Spec.Cases[0].Pos = model.Position{File: "traffic.yaml", Line: 12}
	rep := Compare(Snapshot{Label: "base", Rulesets: []*model.Ruleset{base}, Suites: []*model.TestSuite{traffic}}, Snapshot{Label: "head", Rulesets: []*model.Ruleset{head}}, nil, Options{})
	dir := t.TempDir()
	junitPath := filepath.Join(dir, "out.xml")
	sarifPath := filepath.Join(dir, "out.sarif")
	if err := WriteJUnitFile(junitPath, rep); err != nil {
		t.Fatal(err)
	}
	if err := WriteSARIFFile(sarifPath, rep); err != nil {
		t.Fatal(err)
	}
	junit, err := os.ReadFile(junitPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(junit), `name="traffic / nikto"`) || !strings.Contains(string(junit), "<failure") || !strings.Contains(string(junit), "<testsuites>") {
		t.Fatalf("junit:\n%s", junit)
	}
	sarif, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(sarif)
	if !strings.Contains(text, "heuristic/rule-modified") || !strings.Contains(text, "heuristic/behavior-changed") || !strings.Contains(text, "head.yaml") {
		t.Fatalf("sarif:\n%s", text)
	}
	if err := WriteJUnitFile("", rep); err == nil || WriteSARIFFile("", rep) == nil {
		t.Fatal("empty paths should fail")
	}
}

func TestEnabledAndRateLimitAreFields(t *testing.T) {
	off := false
	base := ruleset("shop", rule("block-scanners", `http.user_agent contains "sqlmap"`, "block"))
	head := ruleset("shop", rule("block-scanners", `http.user_agent contains "sqlmap"`, "block"))
	head.Spec.Phases[0].Entrypoints[0].Rules[0].Enabled = &off
	rep := Compare(Snapshot{Rulesets: []*model.Ruleset{base}}, Snapshot{Rulesets: []*model.Ruleset{head}}, nil, Options{})
	if rep.RulesModified != 1 || !containsField(rep.Rules[0], "enabled") {
		t.Fatalf("%+v", rep.Rules)
	}
	baseRL := ruleset("shop", rateRule("login", 5))
	headRL := ruleset("shop", rateRule("login", 2))
	rep = Compare(Snapshot{Rulesets: []*model.Ruleset{baseRL}}, Snapshot{Rulesets: []*model.Ruleset{headRL}}, nil, Options{})
	if rep.RulesModified != 1 || !containsField(rep.Rules[0], "ratelimit") {
		t.Fatalf("%+v", rep.Rules)
	}
}

func TestOneSidedSequencesActionsAndQuietMarkdown(t *testing.T) {
	shop := ruleset("shop", rule("a", `http.request.uri.path eq "/a"`, "block"))
	gone := ruleset("gone", rule("old", `http.request.uri.path eq "/old"`, "block"))
	extra := ruleset("extra", rule("new", `http.request.uri.path eq "/new"`, "block"))
	extra.Spec.CustomRulesets = []model.CustomRuleset{{
		Ref:   "custom",
		Rules: []model.Rule{rule("inside", `http.request.uri.path eq "/in"`, "block")},
	}}
	asn := 1
	bot := 10
	seq := model.Case{
		Name: "walk",
		Sequence: []model.Step{
			{At: "2026-01-01T00:00:00Z", Request: model.Request{Method: "GET", URL: "https://shop.example.com/old", IP: "203.0.113.10", Country: "US", ASN: &asn, BotScore: &bot, Headers: map[string]string{"user-agent": "x"}, Body: "a"}},
			{At: "2026-01-01T00:00:01Z", Request: model.Request{Method: "GET", URL: "https://shop.example.com/old"}},
		},
		RateLimit: &model.RateLimitSim{Window: "sliding"},
	}
	rep := Compare(
		Snapshot{Label: "base", Rulesets: []*model.Ruleset{shop, gone}, Suites: []*model.TestSuite{suite("gone", "only-base", seq), suite("shop", "empty", model.Case{Name: "blank"})}},
		Snapshot{Label: "head", Rulesets: []*model.Ruleset{shop, extra}},
		[]*model.TestSuite{suite("missing", "nowhere", reqCase("nope", "Mozilla/5.0", "/"))},
		Options{Trace: true},
	)
	if rep.RulesRemoved < 1 || rep.RulesAdded < 2 || rep.Unbound == 0 || !rep.BehaviorChanged {
		t.Fatalf("added %d removed %d unbound %d behavior %v\n%s", rep.RulesAdded, rep.RulesRemoved, rep.Unbound, rep.BehaviorChanged, mustText(t, rep))
	}
	text := mustText(t, rep)
	if !strings.Contains(text, "not loaded") || !strings.Contains(text, "base trace:") {
		t.Fatalf("text:\n%s", text)
	}
	md, err := Format(rep, "markdown")
	if err != nil || !strings.Contains(md, "Offline traces") {
		t.Fatalf("markdown err %v\n%s", err, md)
	}
	quiet := Compare(Snapshot{Label: "base", Rulesets: []*model.Ruleset{shop}}, Snapshot{Label: "head", Rulesets: []*model.Ruleset{shop}}, nil, Options{})
	md, err = Format(quiet, "markdown")
	if err != nil || !strings.Contains(md, "No rule changes and no verdict changes.") {
		t.Fatalf("quiet:\n%s", md)
	}
	if (CaseDiff{Name: "only"}).title() != "only" {
		t.Fatal("title")
	}
	long := strings.Repeat("abc ", 40)
	edited := ruleset("shop", rule("a", `http.user_agent contains "`+long+`"`, "block"))
	baseLong := ruleset("shop", rule("a", `http.user_agent contains "short"`, "block"))
	changed := Compare(Snapshot{Rulesets: []*model.Ruleset{baseLong}}, Snapshot{Rulesets: []*model.Ruleset{edited}}, nil, Options{})
	if len(changed.Rules) != 1 || !strings.Contains(changed.Rules[0].summary(), "...") {
		t.Fatalf("summary %q", changed.Rules[0].summary())
	}
	skipBase := ruleset("shop", skipRule([]string{"http_ratelimit"}))
	skipHead := ruleset("shop", skipRule([]string{"http_request_firewall_managed", "http_ratelimit"}))
	skips := Compare(Snapshot{Rulesets: []*model.Ruleset{skipBase}}, Snapshot{Rulesets: []*model.Ruleset{skipHead}}, nil, Options{})
	if len(skips.Rules) != 1 || !containsField(skips.Rules[0], "action") {
		t.Fatalf("skip %+v", skips.Rules)
	}
	suiteWindow := suite("shop", "windowed", reqCase("home", "Mozilla/5.0", "/"))
	suiteWindow.Spec.RateLimit = &model.RateLimitSim{Window: "fixed"}
	_ = Compare(Snapshot{Rulesets: []*model.Ruleset{shop}, Suites: []*model.TestSuite{suiteWindow}}, Snapshot{Rulesets: []*model.Ruleset{shop}}, nil, Options{})
}

func skipRule(phases []string) model.Rule {
	on := true
	return model.Rule{
		Ref: "skip-office", Expression: "true", Action: "skip",
		ActionParameters: &model.ActionParameters{
			Ruleset:  "current",
			Phases:   phases,
			Products: []string{"waf", "bic"},
			Rulesets: []string{"abc"},
			Rules:    map[string][]string{"rs": {"r2", "r1"}},
			Overrides: &model.Overrides{
				Action:     "log",
				Enabled:    &on,
				Categories: []model.CategoryOverride{{Category: "wordpress", Action: "block", Enabled: &on}},
				Rules:      []model.RuleOverride{{ID: "rid", Action: "log", Enabled: &on}},
			},
		},
	}
}

func ruleset(name string, rules ...model.Rule) *model.Ruleset {
	return &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: name},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []model.Entrypoint{{
					Ref:   "zone-custom",
					Scope: "zone",
					Kind:  "zone",
					Rules: rules,
				}},
			}},
		},
	}
}

func rule(ref, expr, action string) model.Rule {
	return model.Rule{Ref: ref, Expression: expr, Action: action}
}

func rateRule(ref string, requests int) model.Rule {
	timeout := 60
	return model.Rule{
		Ref: ref, Expression: `http.request.uri.path eq "/login"`, Action: "block",
		RateLimit: &model.RateLimit{
			Characteristics:   []string{"cf.colo.id", "ip.src"},
			Period:            60,
			RequestsPerPeriod: &requests,
			MitigationTimeout: &timeout,
		},
	}
}

func suite(rulesetName, name string, cases ...model.Case) *model.TestSuite {
	return &model.TestSuite{
		APIVersion: model.APIVersion,
		Kind:       model.KindTestSuite,
		Metadata:   model.Metadata{Name: name},
		Spec:       model.TestSuiteSpec{Ruleset: rulesetName, Cases: cases},
	}
}

func reqCase(name, ua, path string) model.Case {
	return model.Case{
		Name: name,
		Request: &model.Request{
			Method:  "GET",
			URL:     "https://shop.example.com" + path,
			Headers: map[string]string{"user-agent": ua},
		},
	}
}

func containsField(ch RuleChange, field string) bool {
	for _, f := range ch.Fields {
		if f == field {
			return true
		}
	}
	return false
}

func mustText(t *testing.T, rep Report) string {
	t.Helper()
	text, err := Format(rep, "text")
	if err != nil {
		t.Fatal(err)
	}
	return text
}
