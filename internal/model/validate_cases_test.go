package model

import (
	"strings"
	"testing"
)

func TestSmallHelpers(t *testing.T) {
	var rule Rule
	if !rule.IsEnabled() {
		t.Fatal("omitted enabled is true")
	}
	off := false
	rule.Enabled = &off
	if rule.IsEnabled() {
		t.Fatal("explicit false")
	}
	if _, ok := LookupPhase("not-a-phase"); ok {
		t.Fatal("unknown phase")
	}
	if _, ok := LookupPhase("http_ratelimit"); !ok {
		t.Fatal("ratelimit")
	}
	if !strings.Contains((Diagnostic{Severity: SevWarning, Message: "careful"}).String(), "warning") {
		t.Fatal("warning string")
	}
	if !HasErrors([]Diagnostic{{Severity: SevError, Message: "no"}}) || HasErrors(nil) {
		t.Fatal("HasErrors")
	}
}

func TestValidateBranches(t *testing.T) {
	timeout := 0
	negative := -1
	one := 1
	zero := 0
	score := 1
	cases := []struct {
		name string
		rs   *Ruleset
		ts   *TestSuite
		want string
		fail bool
	}{
		{name: "missing zone", rs: &Ruleset{Metadata: Metadata{Name: "n"}}, want: "spec.zone.name", fail: true},
		{name: "no phases", rs: &Ruleset{Metadata: Metadata{Name: "n"}, Spec: RulesetSpec{Zone: Zone{Name: "shop.example.com"}}}, want: "spec.phases", fail: true},
		{name: "duplicate name", rs: minimalRS(), ts: nil, want: "", fail: false},
		{
			name: "unknown phase",
			rs:   withPhase("not_real"),
			want: "unknown phase", fail: true,
		},
		{
			name: "unordered phase",
			rs:   withPhase("http_response_cache_settings"),
			want: "does not give it an order", fail: false,
		},
		{
			name: "network phase",
			rs:   withPhase("ddos_l4"),
			want: "network-layer", fail: false,
		},
		{
			name: "ddos config",
			rs:   withPhase("ddos_l7"),
			want: "configuration-only", fail: false,
		},
		{
			name: "phase order",
			rs: &Ruleset{Metadata: Metadata{Name: "n"}, Spec: RulesetSpec{
				Zone: Zone{Name: "shop.example.com"},
				Phases: []PhaseBlock{
					{Name: "http_request_firewall_custom", Entrypoints: []Entrypoint{{Ref: "z", Scope: "zone", Rules: []Rule{logRule("a")}}}},
					{Name: "http_request_sanitize", Entrypoints: []Entrypoint{{Ref: "s", Scope: "zone", Rules: []Rule{logRule("b")}}}},
				},
			}},
			want: "out of Cloudflare order", fail: true,
		},
		{
			name: "account after zone",
			rs: &Ruleset{Metadata: Metadata{Name: "n"}, Spec: RulesetSpec{
				Zone: Zone{Name: "shop.example.com"},
				Phases: []PhaseBlock{{
					Name: "http_request_firewall_custom",
					Entrypoints: []Entrypoint{
						{Ref: "z", Scope: "zone", Kind: "zone", Rules: []Rule{logRule("a")}},
						{Ref: "a", Scope: "account", Kind: "root", Rules: []Rule{logRule("b")}},
					},
				}},
			}},
			want: "account rules run first", fail: true,
		},
		{
			name: "bad kinds",
			rs: &Ruleset{Metadata: Metadata{Name: "n"}, Spec: RulesetSpec{
				Zone: Zone{Name: "shop.example.com"},
				Phases: []PhaseBlock{{
					Name: "http_request_firewall_custom",
					Entrypoints: []Entrypoint{
						{Ref: "a", Scope: "account", Kind: "zone", Rules: []Rule{logRule("a")}},
						{Ref: "z", Scope: "zone", Kind: "root", Rules: []Rule{logRule("z")}},
						{Ref: "", Scope: "", Rules: []Rule{logRule("x")}},
						{Ref: "q", Scope: "other", Rules: []Rule{logRule("q")}},
					},
				}},
			}},
			want: "kind zone", fail: true,
		},
		{
			name: "duplicate ref and empty expression",
			rs:   phaseWith(Rule{Ref: "a", Expression: "", Action: "log"}, Rule{Ref: "a", Expression: "true", Action: "log"}),
			want: "duplicate rule ref", fail: true,
		},
		{
			name: "legacy allow and bypass",
			rs:   phaseWith(Rule{Ref: "a", Expression: "true", Action: "allow"}, Rule{Ref: "b", Expression: "true", Action: "bypass"}),
			want: "legacy action allow", fail: true,
		},
		{
			name: "bad marker",
			rs:   phaseWith(Rule{Ref: "a", Expression: "true", Action: "log", Unresolved: []Unresolved{{Ref: "var.x", Marker: "guess"}, {Marker: "unknown"}}}),
			want: "only marker is unknown", fail: true,
		},
		{
			name: "ratelimit outside phase",
			rs:   phaseWith(Rule{Ref: "a", Expression: "true", Action: "block", RateLimit: &RateLimit{Period: 60, Characteristics: []string{"cf.colo.id"}, RequestsPerPeriod: &one, MitigationTimeout: &timeout}}),
			want: "outside phase http_ratelimit", fail: true,
		},
		{
			name: "rate limit fields",
			rs:   rateRule(Rule{Ref: "a", Expression: "true", Action: "skip", RateLimit: &RateLimit{Period: 0, MitigationTimeout: &negative, RequestsPerPeriod: &zero, ScorePerPeriod: &score}}),
			want: "rate limiting actions are", fail: true,
		},
		{
			name: "both characteristics",
			rs: rateRule(Rule{Ref: "a", Expression: "true", Action: "block", RateLimit: &RateLimit{
				Period: 60, Characteristics: []string{"ip.src", "cf.unique_visitor_id"},
				RequestsPerPeriod: &one, ScorePerPeriod: &one, ScoreResponseHeaderName: "", MitigationTimeout: &timeout,
			}}),
			want: "incompatible", fail: true,
		},
		{
			name: "skip combinations",
			rs: phaseWith(Rule{Ref: "a", Expression: "true", Action: "skip", ActionParameters: &ActionParameters{
				Ruleset: "other", Phase: "current", Phases: []string{"http_ratelimit", "http_ratelimit", "nope"},
				Products: []string{"nope"}, Rulesets: []string{"id"}, Rules: map[string][]string{"id": {"r"}},
			}}),
			want: "must be current", fail: true,
		},
		{
			name: "phase current on account",
			rs: &Ruleset{Metadata: Metadata{Name: "n"}, Spec: RulesetSpec{
				Zone: Zone{Name: "shop.example.com"},
				Phases: []PhaseBlock{{
					Name: "http_request_firewall_custom",
					Entrypoints: []Entrypoint{{
						Ref: "a", Scope: "account", Kind: "root",
						Rules: []Rule{{Ref: "s", Expression: "true", Action: "skip", ActionParameters: &ActionParameters{Phase: "current"}}},
					}},
				}},
			}},
			want: "zone entry points", fail: true,
		},
		{
			name: "execute missing and unknown",
			rs: func() *Ruleset {
				rs := phaseWith(
					Rule{Ref: "a", Expression: "true", Action: "execute"},
					Rule{Ref: "b", Expression: "true", Action: "execute", ActionParameters: &ActionParameters{ID: "missing", RulesetRef: "nope"}},
				)
				return rs
			}(),
			want: "execute needs", fail: true,
		},
		{
			name: "response on log",
			rs:   phaseWith(Rule{Ref: "a", Expression: "true", Action: "log", ActionParameters: &ActionParameters{Response: &CustomResponse{StatusCode: 500, ContentType: "image/png"}}}),
			want: "only valid for action block", fail: true,
		},
		{
			name: "block response",
			rs:   phaseWith(Rule{Ref: "a", Expression: "true", Action: "block", ActionParameters: &ActionParameters{Response: &CustomResponse{StatusCode: 200, ContentType: "image/png"}}}),
			want: "status_code must be between", fail: true,
		},
		{
			name: "bad expression",
			rs:   phaseWith(Rule{Ref: "a", Expression: "((((", Action: "log"}),
			want: "expression:", fail: true,
		},
		{
			name: "response field on the rule",
			rs: rateRule(Rule{Ref: "a", Expression: `http.response.code eq 500`, Action: "block", RateLimit: &RateLimit{
				Period: 60, Characteristics: []string{"cf.colo.id"}, RequestsPerPeriod: &one, MitigationTimeout: &timeout,
			}}),
			want: "only counting_expression may", fail: true,
		},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			var suites []*TestSuite
			if tt.ts != nil {
				suites = []*TestSuite{tt.ts}
			}
			text := diagText(ValidateBundle([]*Ruleset{tt.rs}, suites))
			if tt.want != "" && !strings.Contains(text, tt.want) {
				t.Fatalf("missing %q\n%s", tt.want, text)
			}
			if tt.fail && !HasErrors(ValidateBundle([]*Ruleset{tt.rs}, suites)) {
				t.Fatalf("expected an error\n%s", text)
			}
		})
	}

	// Duplicate ruleset names.
	a, b := minimalRS(), minimalRS()
	text := diagText(ValidateBundle([]*Ruleset{a, b}, nil))
	if !strings.Contains(text, "duplicate ruleset name") {
		t.Fatalf("%s", text)
	}

	rs := minimalRS()
	suite := &TestSuite{Metadata: Metadata{Name: "s"}, Spec: TestSuiteSpec{Ruleset: "missing"}}
	text = diagText(ValidateBundle([]*Ruleset{rs}, []*TestSuite{suite, {Metadata: Metadata{Name: ""}}}))
	for _, want := range []string{"metadata.name is required", "bound to it", "at least one case"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
	if suite.Spec.Ruleset != "n" {
		t.Fatalf("suite ruleset %q, want n", suite.Spec.Ruleset)
	}
	other := minimalRS()
	other.Metadata.Name = "other"
	miss := &TestSuite{Metadata: Metadata{Name: "s"}, Spec: TestSuiteSpec{Ruleset: "missing", Cases: []Case{{
		Name: "c", Request: &Request{Method: "GET", URL: "https://shop.example.com/"}, Expect: &Expectation{Action: "allow"},
	}}}}
	text = diagText(ValidateBundle([]*Ruleset{rs, other}, []*TestSuite{miss}))
	if !strings.Contains(text, "was not loaded") {
		t.Fatalf("two rulesets should not bind\n%s", text)
	}
	forced := &TestSuite{Metadata: Metadata{Name: "s"}, Spec: TestSuiteSpec{Ruleset: "missing", Cases: []Case{{
		Name: "c", Request: &Request{Method: "GET", URL: "https://shop.example.com/"}, Expect: &Expectation{Action: "allow"},
	}}}}
	text = diagText(ValidateLoaded([]*Ruleset{rs, other}, []*TestSuite{forced}, "other"))
	if HasErrors(ValidateLoaded([]*Ruleset{minimalRS(), other}, []*TestSuite{{
		Metadata: Metadata{Name: "s"},
		Spec:     TestSuiteSpec{Ruleset: "missing", Cases: forced.Spec.Cases},
	}}, "other")) {
		t.Fatalf("override should bind\n%s", text)
	}
	if !strings.Contains(text, "binds the suite to \"other\"") || forced.Spec.Ruleset != "other" {
		t.Fatalf("override bind\n%s\nruleset %s", text, forced.Spec.Ruleset)
	}

	badReq := &Request{Method: "TRACE", URL: "not a url", IP: "nope", BotScore: &zero, ASN: &negative, Country: "USA", Headers: map[string]string{"User-Agent": "x"}}
	suite = &TestSuite{Metadata: Metadata{Name: "s"}, Spec: TestSuiteSpec{
		Ruleset: "n",
		Cases: []Case{
			{Name: "one", Request: badReq},
			{Name: "status", Request: &Request{Method: "GET", URL: "https://shop.example.com/", Response: &SimResponse{Code: &zero}}, Expect: &Expectation{Action: "allow"}},
			{Name: "one", Request: &Request{Method: "GET", URL: "https://other.example/"}, Expect: &Expectation{Action: "dance", Rule: "missing", Matched: []string{"nope"}}},
			{Name: "both", Request: &Request{Method: "GET", URL: "https://shop.example.com/"}, Sequence: []Step{{At: "yesterday"}}},
			{Name: "neither"},
			{Name: "seq", Sequence: []Step{
				{At: "not-a-time", Request: Request{Method: "GET", URL: "https://shop.example.com/"}, Expect: Expectation{Action: "allow"}},
				{At: "2026-11-17T00:00:10Z", Request: Request{Method: "GET", URL: "https://shop.example.com/"}, Expect: Expectation{Action: "allow"}},
				{At: "2026-11-17T00:00:00Z", Request: Request{Method: "GET", URL: "https://shop.example.com/"}, Expect: Expectation{Action: "allow"}},
			}, Expect: &Expectation{Action: "allow"}},
		},
	}}
	text = diagText(ValidateBundle([]*Ruleset{minimalRS()}, []*TestSuite{suite}))
	for _, want := range []string{"needs expect", "duplicate case", "unsupported method", "absolute URL", "has IP", "bot_score", "asn must", "two letters", "not lowercase", "expect.action", "does not match a rule", "both request and sequence", "needs a request", "goes backwards", "expect on the sequence", "missing from matched", "use RFC3339", "response.code"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
}

func TestManagedAndCustomCatalog(t *testing.T) {
	enabled := false
	rs := minimalRS()
	rs.Spec.CustomRulesets = []CustomRuleset{
		{Ref: "extra", ID: "same", Rules: []Rule{{Ref: "r", Expression: "true", Action: "block"}, {Expression: "true", Action: "log"}}},
		{Ref: "extra", ID: "same"},
		{Ref: ""},
	}
	rs.Spec.ManagedRulesets = []ManagedRuleset{
		{ID: "cat", Rules: []ManagedRule{{ID: ""}, {ID: "m", ExpressionStatus: "known"}, {ID: "m", Expression: "true", ExpressionStatus: "unknown"}, {ID: "both", Expression: "true", ExpressionStatus: "unknown"}, {ID: "n", ExpressionStatus: "other"}}},
		{Rules: []ManagedRule{{ID: "orphan"}}},
		{ID: "ms", Rules: []ManagedRule{{ID: "r", Expression: "true"}}},
	}
	rs.Spec.Phases[0].Entrypoints[0].Rules = append(rs.Spec.Phases[0].Entrypoints[0].Rules,
		Rule{Ref: "run", Expression: "true", Action: "execute", ActionParameters: &ActionParameters{
			ID: "ms", Overrides: &Overrides{Rules: []RuleOverride{{ID: ""}, {ID: "absent"}}},
		}},
		Rule{Ref: "empty-exec", Expression: "true", Action: "execute", ActionParameters: &ActionParameters{}},
	)
	_ = enabled
	text := diagText(ValidateBundle([]*Ruleset{rs}, nil))
	for _, want := range []string{"duplicate custom ruleset", "custom ruleset ref is required", "rule ref is required", "managed ruleset id is required", "managed rule id is required", "expression_status known", "delete one of them", "unknown expression_status", "duplicate managed rule", "collides with rule ref", "override needs a rule id", "not in the stub catalog", "execute needs"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
}

func TestExpectAgreesWithMatched(t *testing.T) {
	rs := minimalRS()
	rs.Spec.Phases[0].Entrypoints[0].Rules = []Rule{
		{Ref: "first", Expression: "true", Action: "block"},
		{Ref: "second", Expression: "true", Action: "log"},
		{Ref: "run", Expression: "true", Action: "execute", ActionParameters: &ActionParameters{ID: "ms"}},
	}
	rs.Spec.ManagedRulesets = []ManagedRuleset{{
		ID: "ms", Complete: true,
		Rules: []ManagedRule{{ID: "mid", Expression: "true", Action: "block"}},
	}}
	suite := &TestSuite{Metadata: Metadata{Name: "s"}, Spec: TestSuiteSpec{
		Ruleset: "n",
		Cases: []Case{{
			Name:    "bad",
			Request: &Request{Method: "GET", URL: "https://shop.example.com/"},
			Expect: &Expectation{
				Action:  "log",
				Rule:    "second",
				Matched: []string{"second", "first", "first", "mid"},
			},
		}},
	}}
	text := diagText(ValidateBundle([]*Ruleset{rs}, []*TestSuite{suite}))
	for _, want := range []string{"before an earlier rule", "before the execute rule", "more than one terminating"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
}

func TestInBareStringNamesTheFile(t *testing.T) {
	rs := phaseWith(Rule{Ref: "a", Expression: `http.request.method in "GET"`, Action: "log"})
	rs.Spec.Phases[0].Entrypoints[0].Rules[0].Pos = Position{File: "rules.yaml", Line: 12, Column: 3}
	text := diagText(ValidateBundle([]*Ruleset{rs}, nil))
	if !strings.Contains(text, "rules.yaml:12:") || !strings.Contains(text, `right side of "in"`) {
		t.Fatalf("%s", text)
	}
	listed := phaseWith(Rule{Ref: "a", Expression: `http.request.method in $methods`, Action: "log"})
	if HasErrors(ValidateBundle([]*Ruleset{listed}, nil)) {
		t.Fatal(diagText(ValidateBundle([]*Ruleset{listed}, nil)))
	}
	cidr := phaseWith(Rule{Ref: "a", Expression: `ip.src in 203.0.113.0/24`, Action: "log"})
	if HasErrors(ValidateBundle([]*Ruleset{cidr}, nil)) {
		t.Fatal(diagText(ValidateBundle([]*Ruleset{cidr}, nil)))
	}
}

func minimalRS() *Ruleset {
	return &Ruleset{
		Metadata: Metadata{Name: "n"},
		Spec: RulesetSpec{
			Zone: Zone{Name: "shop.example.com"},
			Phases: []PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []Entrypoint{{
					Ref: "z", Scope: "zone", Kind: "zone",
					Rules: []Rule{logRule("r")},
				}},
			}},
		},
	}
}

func logRule(ref string) Rule {
	return Rule{Ref: ref, Expression: "true", Action: "log"}
}

func withPhase(name PhaseName) *Ruleset {
	rs := minimalRS()
	rs.Spec.Phases[0].Name = name
	return rs
}

func phaseWith(rules ...Rule) *Ruleset {
	rs := minimalRS()
	rs.Spec.Phases[0].Entrypoints[0].Rules = rules
	return rs
}

func rateRule(rule Rule) *Ruleset {
	rs := minimalRS()
	rs.Spec.Phases[0].Name = "http_ratelimit"
	rs.Spec.Phases[0].Entrypoints[0].Rules = []Rule{rule}
	return rs
}

func diagText(ds []Diagnostic) string {
	var b strings.Builder
	for _, d := range ds {
		b.WriteString(d.String())
		b.WriteByte('\n')
	}
	return b.String()
}
