package scaffold

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/douglops/firerunner/internal/engine"
	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/rules"
	"github.com/douglops/firerunner/internal/tfimport"
)

func TestExpressionShapesPassOrSkip(t *testing.T) {
	exprs := []string{
		`http.request.uri.path eq "/a"`,
		`not http.request.uri.path eq "/a"`,
		`http.request.method eq "POST" or http.request.method eq "PUT"`,
		`http.request.uri.path contains "admin" and http.request.method eq "GET"`,
		`starts_with(http.request.uri.path, "/api")`,
		`ends_with(http.request.uri.path, ".php")`,
		`lower(http.request.method) eq "post"`,
		`upper(http.host) eq "SHOP.EXAMPLE.COM"`,
		`http.user_agent contains "curl"`,
		`not http.user_agent contains "sqlmap"`,
		`ip.src in {203.0.113.0/24}`,
		`ip.src eq 203.0.113.10`,
		`not ip.src in {203.0.113.0/24}`,
		`ip.src in {2001:db8::/32}`,
		`ip.src.country eq "US"`,
		`ip.src.country ne "US"`,
		`ip.src.asnum eq 13335`,
		`ip.src.asnum gt 1000`,
		`cf.bot_management.score lt 30`,
		`cf.bot_management.score gt 10 and cf.bot_management.score lt 80`,
		`cf.bot_management.score in {10 20 30}`,
		`cf.bot_management.score in {1..10}`,
		`cf.threat_score eq 0`,
		`cf.threat_score gt 0`,
		`ssl`,
		`not ssl`,
		`http.host eq "shop.example.com"`,
		`http.host contains "example"`,
		`http.host wildcard "*.example.com"`,
		`http.host strict wildcard "shop.*"`,
		`http.request.uri.query contains "q="`,
		`http.request.body.raw contains "drop"`,
		`http.request.uri.path matches "^/admin"`,
		`http.request.uri.path matches "\\d{3}"`,
		`any(http.request.headers["x-token"][*] eq "secret")`,
		`any(http.request.headers["x-token"][*] contains "sec")`,
		`http.request.headers["x-token"][0] eq "secret"`,
		`any(http.request.uri.args["q"][*] eq "1")`,
		`http.request.uri.path in {"/a" "/b"}`,
		`http.request.method in {"GET" "POST"}`,
		`http.request.method ne "POST"`,
		`cf.colo.id eq "LAX"`,
		`http.request.full_uri eq "https://shop.example.com/admin"`,
		`http.request.full_uri contains "/admin"`,
		`http.request.uri eq "/hello?x=1"`,
		`http.request.uri contains "hello"`,
		`true`,
		`false`,
		`http.request.uri.path eq "/a" xor http.request.method eq "POST"`,
		`"GET" eq http.request.method`,
		`not http.request.headers["x-token"][0] eq "secret"`,
		`http.request.headers["x-token"][0] contains "sec"`,
		`http.request.uri.path matches "nope"`,
		`http.host wildcard "shop.example.com"`,
		`ip.src in {203.0.113.10 198.51.100.10}`,
		`cf.bot_management.score ne 10`,
		`cf.bot_management.score le 20`,
		`cf.bot_management.score ge 20`,
		`len(http.request.uri.path) gt 1`,
		`http.request.uri.path eq "/only" and http.request.version eq "HTTP/2"`,
	}
	for i, expr := range exprs {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			if _, err := rules.Parse(expr); err != nil {
				t.Fatalf("parse: %v", err)
			}
			rs := shapeRuleset("r"+strconv.Itoa(i), expr, "block", nil)
			assertSuite(t, rs)
		})
	}
}

func TestRateAndSkippedShapes(t *testing.T) {
	two := 2
	timeout := 10
	score := 40
	count := `(http.response.code eq 401)`
	rs := &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: "rates"},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: "http_ratelimit",
				Entrypoints: []model.Entrypoint{{
					Ref: "rate", Scope: "zone", Kind: "zone",
					Rules: []model.Rule{
						{
							Ref: "short", Expression: `http.request.uri.path eq "/login"`, Action: "block",
							RateLimit: &model.RateLimit{
								Characteristics:   []string{"cf.colo.id", "ip.src"},
								Period:            10,
								RequestsPerPeriod: &two,
								MitigationTimeout: &timeout,
							},
						},
						{
							Ref: "scored", Expression: `http.request.uri.path eq "/api"`, Action: "block",
							RateLimit: &model.RateLimit{
								Characteristics:         []string{"cf.colo.id"},
								Period:                  10,
								ScorePerPeriod:          &score,
								ScoreResponseHeaderName: "x-score",
								MitigationTimeout:       &timeout,
							},
						},
						{
							Ref: "response", Expression: `http.request.uri.path eq "/auth"`, Action: "block",
							RateLimit: &model.RateLimit{
								Characteristics:    []string{"cf.colo.id", "ip.src"},
								Period:             10,
								RequestsPerPeriod:  &two,
								MitigationTimeout:  &timeout,
								CountingExpression: &count,
							},
						},
						{
							Ref: "huge", Expression: "true", Action: "log",
							RateLimit: &model.RateLimit{
								Characteristics:   []string{"cf.colo.id"},
								Period:            60,
								RequestsPerPeriod: intPtr(100),
								MitigationTimeout: &timeout,
							},
						},
						{
							Ref: "off", Expression: "true", Action: "block", Enabled: boolPtr(false),
							RateLimit: &model.RateLimit{
								Characteristics:   []string{"cf.colo.id"},
								Period:            10,
								RequestsPerPeriod: &two,
								MitigationTimeout: &timeout,
							},
						},
						{
							Ref: "unknown-ref", Expression: "true", Action: "block",
							Unresolved: []model.Unresolved{{Ref: "var.x", Marker: model.MarkerUnknown}},
							RateLimit: &model.RateLimit{
								Characteristics:   []string{"cf.colo.id"},
								Period:            10,
								RequestsPerPeriod: &two,
								MitigationTimeout: &timeout,
							},
						},
					},
				}},
			}},
		},
	}
	yaml, stats, err := TestsFor([]*model.Ruleset{rs}, "rates.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if stats.Skipped < 4 {
		t.Fatalf("skipped %d\n%s", stats.Skipped, yaml)
	}
	if _, known := draftsFor(`ip.src in {1.2.3.4..1.2.3.9}`, true, "shop.example.com"); known {
		t.Fatal("ip range should not be solved")
	}
}

func shapeRuleset(ref, expr, action string, rl *model.RateLimit) *model.Ruleset {
	phase := "http_request_firewall_custom"
	if rl != nil {
		phase = "http_ratelimit"
	}
	return &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: ref},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: model.PhaseName(phase),
				Entrypoints: []model.Entrypoint{{
					Ref: "zone", Scope: "zone", Kind: "zone",
					Rules: []model.Rule{{
						Ref: ref, Expression: expr, Action: action, RateLimit: rl,
					}},
				}},
			}},
		},
	}
}

func assertSuite(t *testing.T, rs *model.Ruleset) {
	t.Helper()
	yaml, _, err := TestsFor([]*model.Ruleset{rs}, "shape.yaml")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tfimport.Marshal([]*model.Ruleset{rs})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ruleset.yaml"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tests.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := load.ValidatePaths([]string{dir})
	if err != nil || model.HasErrors(loaded.Diags) {
		t.Fatalf("%v %v\n%s", err, loaded.Diags, yaml)
	}
	rep := engine.Run(loaded.Rulesets, loaded.Suites)
	if rep.Failed != 0 || rep.Inconclusive != 0 {
		t.Fatalf("%s\n%s", engine.Format(rep), yaml)
	}
}

func intPtr(n int) *int { return &n }

func boolPtr(b bool) *bool { return &b }
