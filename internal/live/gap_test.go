package live

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/douglops/firerunner/internal/model"
)

func TestGuardrailNumbersAndToken(t *testing.T) {
	_, err := Run(context.Background(), Options{RPS: 0, MaxRequests: 1})
	if err == nil || !strings.Contains(err.Error(), "--rps") {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), Options{RPS: 1, MaxRequests: 0})
	if err == nil || !strings.Contains(err.Error(), "--max-requests") {
		t.Fatal(err)
	}
	_, err = Run(context.Background(), Options{RPS: 1, MaxRequests: 1, EventWait: -time.Second})
	if err == nil || !strings.Contains(err.Error(), "--event-wait") {
		t.Fatal(err)
	}
	opts := Options{RPS: 1, MaxRequests: 1, token: func() string { return "bad\ntoken" }}
	if _, err := opts.lookupToken(); err == nil || !strings.Contains(err.Error(), "newline") {
		t.Fatal(err)
	}
	opts.token = func() string { return "   " }
	if _, err := opts.lookupToken(); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatal(err)
	}
	var empty Exit
	if empty.Error() == "" {
		t.Fatal("empty exit")
	}
	if (*Exit)(nil).Error() != "" {
		t.Fatal("nil exit")
	}
}

func TestDefaultSleep(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := defaultSleep(ctx, time.Hour); err == nil {
		t.Fatal("cancelled sleep returned nil")
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := defaultSleep(ctx, time.Millisecond); err != nil {
		t.Fatal(err)
	}
}

func TestJUnitFileAndWarnings(t *testing.T) {
	rep := Report{Warnings: []string{"once"}, Failed: 1, DivergenceFlags: 1, Cases: []CaseResult{{
		Name: "both", Suite: "s", Status: statusFail, Divergent: true,
		Steps: []StepView{{
			Expected: "allow", Offline: "allow", Live: "block",
			Notes: []string{"expected allow, live block", "divergence: offline allow != live block"},
		}},
		Warnings: []string{"careful"},
	}}}
	if got := Warnings(rep); len(got) != 2 {
		t.Fatal(got)
	}
	text := Format(rep)
	if !strings.Contains(text, "FAIL DIVERGENCE") || !strings.Contains(text, "divergence flagged: 1") {
		t.Fatal(text)
	}
	if err := WriteJUnitFile("", rep); err == nil {
		t.Fatal("empty junit path")
	}
	path := filepath.Join(t.TempDir(), "live.xml")
	if err := WriteJUnitFile(path, rep); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), `type="expectation"`) || !strings.Contains(string(raw), "divergence:") {
		t.Fatalf("%v %s", err, raw)
	}
}

func TestSequenceAndKnownExecute(t *testing.T) {
	rs := zoneRuleset(model.Rule{
		Ref: "execute-managed", Expression: "true", Action: "execute",
		ActionParameters: &model.ActionParameters{ID: "efb7b8c949ac4650a09736fc376e9aee"},
	})
	rs.Spec.ManagedRulesets = []model.ManagedRuleset{{ID: "efb7b8c949ac4650a09736fc376e9aee"}}
	suite := oneCase(rs.Metadata.Name, "https://shop.example.com/a", "allow", "")
	suite.Spec.Cases[0].Request = nil
	suite.Spec.Cases[0].Sequence = []model.Step{
		{At: "2026-01-01T00:00:00Z", Request: model.Request{Method: "GET", URL: "https://shop.example.com/a"}, Expect: model.Expectation{Action: "allow"}},
		{At: "2026-01-01T00:00:01Z", Request: model.Request{Method: "GET", URL: "https://shop.example.com/b"}, Expect: model.Expectation{Action: "allow"}},
	}
	dep, err := buildDeployment(rs, []*model.TestSuite{suite}, "shop.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(dep.Requests) != 2 {
		t.Fatal(len(dep.Requests))
	}
	if strings.Contains(strings.Join(dep.Notes, "\n"), "not in the local") {
		t.Fatal(dep.Notes)
	}
	if !strings.Contains(strings.Join(dep.Notes, "\n"), "rate-limit") && !strings.Contains(strings.Join(dep.Notes, "\n"), "timestamps") {
		t.Fatal(dep.Notes)
	}
	u, err := rewriteURL("https://shop.example.com/a", "shop.example.com", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := refuseForeignHost(u, "other.example.com", ""); err == nil {
		t.Fatal("foreign host accepted")
	}
	if _, err := entrypointPath("nope", "http_request_firewall_custom"); err == nil {
		t.Fatal("bad zone")
	}
	if _, _, err := normalizeRules(jsonRaw("{")); err == nil {
		t.Fatal("bad rules")
	}
}

func TestDryRunPrintsCustomRuleset(t *testing.T) {
	rs := zoneRuleset(model.Rule{
		Ref: "run-custom", Expression: "true", Action: "execute",
		ActionParameters: &model.ActionParameters{RulesetRef: "extra"},
	})
	rs.Spec.CustomRulesets = []model.CustomRuleset{{
		Ref:   "extra",
		ID:    "dddddddddddddddddddddddddddddddd",
		Rules: []model.Rule{{Ref: "inside", Expression: "true", Action: "log"}},
	}}
	var stdout strings.Builder
	opts := dryOptions(t, rs, &stdout)
	opts.token = func() string {
		t.Fatal("token")
		return ""
	}
	rep, err := Run(context.Background(), opts)
	if err != nil || !rep.DryRun {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "already has id dddddddddddddddddddddddddddddddd") {
		t.Fatal(stdout.String())
	}
	if strings.Contains(stdout.String(), "super-secret-token-value") {
		t.Fatal(stdout.String())
	}
}

func TestGraphQLErrorAndMissingRay(t *testing.T) {
	w := newWorld(t)
	w.graphqlErr = "analytics unavailable"
	rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: "true", Action: "block"})
	_, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", ""))
	if err == nil || !strings.Contains(err.Error(), "analytics unavailable") || strings.Contains(err.Error(), testToken) {
		t.Fatal(err)
	}

	w = newWorld(t)
	w.noRay = true
	rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", ""))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Inconclusive != 1 {
		t.Fatalf("%s", Format(rep))
	}
}

func TestPollWaitsForEvent(t *testing.T) {
	w := newWorld(t)
	w.dropGraphQL = 2
	w.eventAction = "block"
	rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: "true", Action: "block"})
	opts := w.options(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", ""))
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	opts.now = func() time.Time { return now }
	opts.sleep = func(context.Context, time.Duration) error {
		now = now.Add(2 * time.Second)
		return nil
	}
	opts.EventWait = 5 * time.Second
	rep, err := Run(context.Background(), opts)
	if err != nil || !rep.OK() {
		t.Fatalf("%v\n%s", err, Format(rep))
	}
	if w.graphql < 3 {
		t.Fatalf("graphql calls %d", w.graphql)
	}
}

func TestCreateCustomRejectsMissingID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true,"errors":[],"result":{}}`))
	}))
	t.Cleanup(srv.Close)
	client, err := newCFClient(srv.URL, "token")
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = client.createCustom(context.Background(), testZone, customDocument{
		Name: "firerunner-extra", Kind: "custom", Phase: "http_request_firewall_custom",
	})
	if err == nil || !strings.Contains(err.Error(), "no ruleset id") {
		t.Fatal(err)
	}
}

func dryOptions(t *testing.T, rs *model.Ruleset, stdout *strings.Builder) Options {
	t.Helper()
	scope := writeScope(t, "zones:\n  - id: \""+testZone+"\"\n    hostnames:\n      - shop.example.com\n")
	return Options{
		Ruleset: rs, Suites: []*model.TestSuite{oneCase(rs.Metadata.Name, "https://shop.example.com/", "allow", "")},
		ZoneID: testZone, Hostname: "shop.example.com", ScopePath: scope,
		DryRun: true, RPS: 1, MaxRequests: 40, EventWait: time.Second,
		Stdout: stdout, Stderr: &strings.Builder{},
	}
}

func jsonRaw(s string) json.RawMessage { return json.RawMessage(s) }
