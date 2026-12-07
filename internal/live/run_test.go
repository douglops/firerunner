package live

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/douglops/firerunner/internal/model"
)

const (
	testZone  = "0123456789abcdef0123456789abcdef"
	testToken = "super-secret-token-value"
	testRay   = "abcdabcdabcdabcd"
)

func TestLivePassDivergenceAndExpectation(t *testing.T) {
	t.Run("pass", func(t *testing.T) {
		w := newWorld(t)
		w.eventAction = "block"
		w.eventRule = "00000000000000000000000000000001"
		rs := zoneRuleset(model.Rule{
			Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block",
		})
		suite := oneCase(rs.Metadata.Name, "https://shop.example.com/admin", "block", "block-admin")
		suite.Spec.Cases[0].Request.Headers = map[string]string{"user-agent": "sqlmap/1.8"}
		rep, err := w.run(t, rs, suite)
		if err != nil || !rep.OK() {
			t.Fatalf("err %v\n%s", err, Format(rep))
		}
		if rep.Cases[0].Steps[0].Live != "block" || rep.DivergenceFlags != 0 {
			t.Fatalf("%+v", rep.Cases[0].Steps[0])
		}
		if got := w.edgeReqs[0].ua; got != "sqlmap/1.8" {
			t.Fatalf("user agent %q", got)
		}
		if w.edgeReqs[0].auth != "" || w.edgeReqs[0].caseID == "" {
			t.Fatalf("%+v", w.edgeReqs[0])
		}
		text := Format(rep)
		for _, want := range []string{"expected:", "offline:", "live:", "divergence flagged: 0"} {
			if !strings.Contains(text, want) {
				t.Fatalf("missing %s\n%s", want, text)
			}
		}
		var buf bytes.Buffer
		if err := WriteJUnit(&buf, rep); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), `name="expected"`) || !strings.Contains(buf.String(), `name="live"`) {
			t.Fatal(buf.String())
		}
		if len(w.puts) == 0 || !strings.Contains(w.puts[0], "block-admin") {
			t.Fatalf("deploy body %v", w.puts)
		}
		if strings.TrimSpace(w.rules["http_request_firewall_custom"]) != "[]" {
			t.Fatalf("restore did not clear rules: %s", w.rules["http_request_firewall_custom"])
		}
	})

	t.Run("divergence", func(t *testing.T) {
		w := newWorld(t)
		w.eventAction = "block"
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block"})
		rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", ""))
		if err != nil {
			t.Fatal(err)
		}
		if rep.OK() || rep.Divergence != 1 || rep.Cases[0].Status != statusDivergence {
			t.Fatalf("%+v\n%s", rep, Format(rep))
		}
		var buf bytes.Buffer
		if err := WriteJUnit(&buf, rep); err != nil {
			t.Fatal(err)
		}
		got := buf.String()
		if !strings.Contains(got, `type="divergence"`) || !strings.Contains(got, "divergence:") {
			t.Fatal(got)
		}
	})

	t.Run("expectation", func(t *testing.T) {
		w := newWorld(t)
		w.eventAction = "block"
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block"})
		rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/admin", "allow", ""))
		if err != nil {
			t.Fatal(err)
		}
		if rep.Failed != 1 || rep.Cases[0].Divergent || rep.Divergence != 0 {
			t.Fatalf("failed %d divergent %v divergence %d\n%s", rep.Failed, rep.Cases[0].Divergent, rep.Divergence, Format(rep))
		}
		var buf bytes.Buffer
		if err := WriteJUnit(&buf, rep); err != nil {
			t.Fatal(err)
		}
		got := buf.String()
		if !strings.Contains(got, `type="expectation"`) || strings.Contains(got, "divergence:") {
			t.Fatal(got)
		}
	})
}

func TestScopeRefusalAndDryRunSendNothing(t *testing.T) {
	w := newWorld(t)
	w.failOnCall = true
	rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: "true", Action: "block"})
	suite := oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", "")
	opts := w.options(t, rs, suite)
	opts.ZoneID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	opts.token = func() string {
		t.Fatal("token was read")
		return ""
	}
	if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "not listed") {
		t.Fatal(err)
	}

	opts = w.options(t, rs, suite)
	opts.DryRun = true
	opts.Confirm = false
	opts.targetBase = ""
	opts.token = func() string {
		t.Fatal("token was read")
		return testToken
	}
	var stdout bytes.Buffer
	opts.Stdout = &stdout
	rep, err := Run(context.Background(), opts)
	if err != nil || !rep.DryRun {
		t.Fatal(err)
	}
	text := stdout.String()
	for _, want := range []string{"dry-run: no request will be sent", "PUT /zones/" + testZone, "https://shop.example.com/", "token: not read"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
	if strings.Contains(text, testToken) {
		t.Fatal("token in dry-run output")
	}
}

func TestExistingRulesOverrideAndRestore(t *testing.T) {
	w := newWorld(t)
	w.rules["http_request_firewall_custom"] = `[{"action":"log","expression":"true","ref":"old"}]`
	rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: "true", Action: "block"})
	suite := oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", "")
	opts := w.options(t, rs, suite)
	if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "override-existing") {
		t.Fatal(err)
	}
	if len(w.puts) != 0 {
		t.Fatalf("PUT before override: %d", len(w.puts))
	}

	w.eventAction = "block"
	opts.OverrideExisting = true
	rep, err := Run(context.Background(), opts)
	if err != nil || !rep.OK() {
		t.Fatalf("%v\n%s", err, Format(rep))
	}
	if !strings.Contains(w.puts[0], "block-admin") {
		t.Fatalf("deploy body %s", w.puts[0])
	}
	var restored struct {
		Rules []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal([]byte(w.puts[len(w.puts)-1]), &restored); err != nil {
		t.Fatal(err)
	}
	if len(restored.Rules) != 1 || restored.Rules[0]["ref"] != "old" {
		t.Fatalf("restored %#v", restored.Rules)
	}
}

func TestIrrelevantPhaseIsNotRead(t *testing.T) {
	w := newWorld(t)
	w.eventAction = "block"
	w.rules["http_request_sbfm"] = `[{"action":"block","expression":"true"}]`
	rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: "true", Action: "block"})
	rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", ""))
	if err != nil || !rep.OK() {
		t.Fatalf("%v\n%s", err, Format(rep))
	}
	for _, path := range w.paths {
		if strings.Contains(path, "http_request_sbfm") || strings.Contains(path, "/accounts/") {
			t.Fatal(path)
		}
	}
}

func TestRestoreOnAPIFailureAndCancel(t *testing.T) {
	t.Run("put failure", func(t *testing.T) {
		w := newWorld(t)
		w.failPutFrom = 2
		w.eventAction = "block"
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: "true", Action: "block"})
		opts := w.options(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", ""))
		_, err := Run(context.Background(), opts)
		if err == nil || strings.Contains(err.Error(), testToken) {
			t.Fatalf("%v", err)
		}
		if len(w.puts) < 2 {
			t.Fatalf("restore was not attempted: %d", len(w.puts))
		}
		snap := filepath.Join(opts.snapshotDir, "firerunner-snapshot-"+testZone+".json")
		raw, readErr := readFile(snap)
		if readErr != nil {
			t.Fatal(err, readErr)
		}
		if strings.Contains(string(raw), testToken) {
			t.Fatal("snapshot contains the token")
		}
		if !strings.Contains(err.Error(), "firerunner-snapshot-") {
			t.Fatal(err)
		}
	})

	t.Run("cancel", func(t *testing.T) {
		w := newWorld(t)
		started := make(chan struct{})
		var once sync.Once
		w.edgeWait = func(r *http.Request) {
			once.Do(func() { close(started) })
			<-r.Context().Done()
		}
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: "true", Action: "block"})
		opts := w.options(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "block", ""))
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			<-started
			cancel()
		}()
		_, err := Run(ctx, opts)
		if err == nil || !strings.Contains(err.Error(), "interrupted") || strings.Contains(err.Error(), testToken) {
			t.Fatal(err)
		}
		if len(w.puts) < 2 {
			t.Fatalf("puts %d", len(w.puts))
		}
		if !strings.Contains(w.puts[len(w.puts)-1], "[]") && !strings.Contains(w.rules["http_request_firewall_custom"], "[]") {
			t.Fatalf("last put %s stored %s", w.puts[len(w.puts)-1], w.rules["http_request_firewall_custom"])
		}
	})
}

func TestZoneSnapshotEdges(t *testing.T) {
	t.Run("code 10003 is an empty snapshot", func(t *testing.T) {
		w := newWorld(t)
		w.notFoundHTTP = http.StatusOK
		w.eventAction = "block"
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block"})
		rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/admin", "block", "block-admin"))
		if err != nil || !rep.OK() {
			t.Fatalf("%v\n%s", err, Format(rep))
		}
		if strings.TrimSpace(w.rules["http_request_firewall_custom"]) != "[]" {
			t.Fatalf("restore left %s", w.rules["http_request_firewall_custom"])
		}
	})

	t.Run("unknown phase does not abort", func(t *testing.T) {
		w := newWorld(t)
		w.unknownPhase["http_request_sbfm"] = `unknown phase "http_request_sbfm"`
		w.eventAction = "block"
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block"})
		rs.Spec.Phases = append(rs.Spec.Phases, model.PhaseBlock{
			Name: "http_request_sbfm",
			Entrypoints: []model.Entrypoint{{
				Ref: "sbfm", Scope: "zone", Kind: "zone",
				Rules: []model.Rule{{Ref: "block-bots", Expression: `http.request.uri.path eq "/bot"`, Action: "block"}},
			}},
		})
		suite := oneCase(rs.Metadata.Name, "https://shop.example.com/admin", "block", "block-admin")
		suite.Spec.Cases = append(suite.Spec.Cases, model.Case{
			Name:    "bot",
			Request: &model.Request{Method: "GET", URL: "https://shop.example.com/bot"},
			Expect:  &model.Expectation{Action: "block", Rule: "block-bots"},
		})
		rep, err := w.run(t, rs, suite)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Passed != 1 || rep.Inconclusive != 1 {
			t.Fatalf("%s", Format(rep))
		}
		for _, put := range w.puts {
			if strings.Contains(put, "block-bots") {
				t.Fatalf("deployed unsupported phase: %s", put)
			}
		}
		text := Format(rep)
		if !strings.Contains(text, "http_request_sbfm") || !strings.Contains(text, "was not deployed") || !strings.Contains(text, "block-bots") {
			t.Fatal(text)
		}
	})

	t.Run("rejected put restores earlier phases", func(t *testing.T) {
		w := newWorld(t)
		w.rejectPutOnce = map[string]string{
			"http_ratelimit": "not entitled to use cf.bot_management.score " + testToken,
		}
		w.eventAction = "block"
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block"})
		rs.Spec.Phases = append(rs.Spec.Phases, model.PhaseBlock{
			Name: "http_ratelimit",
			Entrypoints: []model.Entrypoint{{
				Ref: "rate", Scope: "zone", Kind: "zone",
				Rules: []model.Rule{{
					Ref: "login-rate", Expression: `cf.bot_management.score lt 30`, Action: "managed_challenge",
				}},
			}},
		})
		_, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/admin", "block", "block-admin"))
		if err == nil || strings.Contains(err.Error(), testToken) {
			t.Fatalf("%v", err)
		}
		msg := err.Error()
		for _, want := range []string{"http_ratelimit", "login-rate", "not entitled to use cf.bot_management.score", "refused"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("missing %q\n%s", want, msg)
			}
		}
		if strings.TrimSpace(w.rules["http_request_firewall_custom"]) != "[]" {
			t.Fatalf("custom phase was not restored: %s", w.rules["http_request_firewall_custom"])
		}
		if _, ok := w.rules["http_ratelimit"]; ok {
			t.Fatalf("rejected phase was stored: %s", w.rules["http_ratelimit"])
		}
	})

	t.Run("skip unsupported drops the refused rule", func(t *testing.T) {
		w := newWorld(t)
		w.rejectPutOnce = map[string]string{
			"http_request_firewall_custom": `rules[1].expression: not entitled to use cf.bot_management.score`,
		}
		w.eventAction = "block"
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block"})
		rs.Spec.Phases[0].Entrypoints[0].Rules = append(rs.Spec.Phases[0].Entrypoints[0].Rules, model.Rule{
			Ref: "low-bots", Expression: `cf.bot_management.score lt 30`, Action: "managed_challenge",
		})
		suite := oneCase(rs.Metadata.Name, "https://shop.example.com/admin", "block", "block-admin")
		suite.Spec.Cases = append(suite.Spec.Cases, model.Case{
			Name: "bots",
			Request: &model.Request{
				Method: "POST", URL: "https://shop.example.com/login",
				BotScore: intPtr(10),
			},
			Expect: &model.Expectation{Action: "managed_challenge", Rule: "low-bots"},
		})
		opts := w.options(t, rs, suite)
		opts.SkipUnsupported = true
		rep, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Passed != 1 || rep.Inconclusive != 1 {
			t.Fatalf("%s", Format(rep))
		}
		var deployed string
		for _, put := range w.puts {
			if strings.Contains(put, "block-admin") && !strings.Contains(put, "low-bots") {
				deployed = put
			}
		}
		if deployed == "" {
			t.Fatalf("retry did not deploy the remaining rule: %v", w.puts)
		}
		retry := w.puts[len(w.puts)-2]
		if strings.Contains(retry, "low-bots") {
			t.Fatalf("retry still contains the refused rule: %s", retry)
		}
	})
}

func intPtr(v int) *int { return &v }

func TestCustomRulesetIsDeletedOnRestore(t *testing.T) {
	w := newWorld(t)
	w.eventAction = "allow"
	rs := zoneRuleset(model.Rule{
		Ref: "run-custom", Expression: "true", Action: "execute",
		ActionParameters: &model.ActionParameters{RulesetRef: "extra"},
	})
	rs.Spec.CustomRulesets = []model.CustomRuleset{{
		Ref:   "extra",
		Rules: []model.Rule{{Ref: "inside", Expression: `http.request.uri.path eq "/nope"`, Action: "block"}},
	}}
	rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "allow", ""))
	if err != nil || !rep.OK() {
		t.Fatalf("%v\n%s", err, Format(rep))
	}
	if len(w.posts) != 1 || !strings.Contains(w.puts[0], "cccccccccccccccccccccccccccccccc") || strings.Contains(w.puts[0], "ruleset_ref") {
		t.Fatalf("posts %d put %s", len(w.posts), w.puts[0])
	}
	if len(w.deletes) != 1 || w.deletes[0] != "cccccccccccccccccccccccccccccccc" {
		t.Fatal(w.deletes)
	}
}

func TestInconclusiveConfirmationAndChallenge(t *testing.T) {
	w := newWorld(t)
	rs := zoneRuleset(model.Rule{Ref: "mystery", Expression: "cf.waf.score gt 1", Action: "block"})
	rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "allow", ""))
	if err != nil || !rep.OK() {
		t.Fatalf("%v\n%s", err, Format(rep))
	}
	if !strings.Contains(strings.Join(rep.Cases[0].Warnings, " "), "inconclusive") {
		t.Fatal(rep.Cases[0].Warnings)
	}

	w = newWorld(t)
	w.mitigated = "challenge"
	w.edgeStatus = http.StatusForbidden
	rs = zoneRuleset(model.Rule{Ref: "ch", Expression: "true", Action: "managed_challenge"})
	rep, err = w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "managed_challenge", ""))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Inconclusive != 1 {
		t.Fatalf("%s", Format(rep))
	}
	var buf bytes.Buffer
	if err := WriteJUnit(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `type="inconclusive"`) {
		t.Fatal(buf.String())
	}
}

func TestMissingEventDoesNotBecomeAllow(t *testing.T) {
	t.Run("expected log", func(t *testing.T) {
		w := newWorld(t)
		rs := zoneRuleset(model.Rule{Ref: "log-all", Expression: "true", Action: "log"})
		rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "log", ""))
		if err != nil {
			t.Fatal(err)
		}
		assertNoEvent(t, rep)
	})
	t.Run("offline log", func(t *testing.T) {
		w := newWorld(t)
		rs := zoneRuleset(model.Rule{Ref: "log-all", Expression: "true", Action: "log"})
		rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "allow", ""))
		if err != nil {
			t.Fatal(err)
		}
		assertNoEvent(t, rep)
	})
	t.Run("offline skip", func(t *testing.T) {
		w := newWorld(t)
		rs := zoneRuleset(model.Rule{
			Ref: "skip-rest", Expression: "true", Action: "skip",
			ActionParameters: &model.ActionParameters{Ruleset: "current"},
		})
		rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "allow", ""))
		if err != nil {
			t.Fatal(err)
		}
		assertNoEvent(t, rep)
	})
	t.Run("plain allow", func(t *testing.T) {
		w := newWorld(t)
		rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block"})
		rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "allow", ""))
		if err != nil || !rep.OK() {
			t.Fatalf("%v\n%s", err, Format(rep))
		}
		if rep.Cases[0].Steps[0].Live != "allow" || rep.Inconclusive != 0 {
			t.Fatalf("%s", Format(rep))
		}
	})
}

func assertNoEvent(t *testing.T, rep Report) {
	t.Helper()
	if rep.Inconclusive != 1 || rep.Divergence != 0 || rep.Failed != 0 || rep.Cases[0].Divergent {
		t.Fatalf("inconclusive %d failed %d divergence %d\n%s", rep.Inconclusive, rep.Failed, rep.Divergence, Format(rep))
	}
	step := rep.Cases[0].Steps[0]
	if step.Live == "allow" || !containsNote(step.Notes, "no event observed") {
		t.Fatalf("%+v", step)
	}
	var buf bytes.Buffer
	if err := WriteJUnit(&buf, rep); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	if !strings.Contains(got, `type="inconclusive"`) || !strings.Contains(got, "no event observed") || strings.Contains(got, "divergence:") {
		t.Fatal(got)
	}
}

func containsNote(notes []string, want string) bool {
	for _, note := range notes {
		if note == want {
			return true
		}
	}
	return false
}

func TestSkipComparesAsAllow(t *testing.T) {
	w := newWorld(t)
	w.eventAction = "skip"
	rs := zoneRuleset(model.Rule{
		Ref: "skip-rest", Expression: "true", Action: "skip",
		ActionParameters: &model.ActionParameters{Ruleset: "current"},
	})
	rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/", "allow", ""))
	if err != nil || !rep.OK() {
		t.Fatalf("%v\n%s", err, Format(rep))
	}
	if !strings.Contains(rep.Cases[0].Steps[0].Live, "skip") {
		t.Fatal(rep.Cases[0].Steps[0].Live)
	}
}

func TestRequestCapBeforeSocket(t *testing.T) {
	w := newWorld(t)
	w.failOnCall = true
	rs := zoneRuleset(model.Rule{Ref: "block-admin", Expression: "true", Action: "block"})
	suite := oneCase(rs.Metadata.Name, "https://shop.example.com/a", "block", "")
	suite.Spec.Cases = append(suite.Spec.Cases, model.Case{
		Name:    "second",
		Request: &model.Request{Method: "GET", URL: "https://shop.example.com/b"},
		Expect:  &model.Expectation{Action: "block"},
	})
	opts := w.options(t, rs, suite)
	opts.MaxRequests = 1
	opts.token = func() string {
		t.Fatal("token")
		return ""
	}
	if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "max-requests") {
		t.Fatal(err)
	}
}

func TestGraphQLRetriesWithoutPath(t *testing.T) {
	w := newWorld(t)
	w.dropGraphQL = 1
	w.eventAction = "log"
	rs := zoneRuleset(model.Rule{Ref: "log-all", Expression: "true", Action: "log"})
	rep, err := w.run(t, rs, oneCase(rs.Metadata.Name, "https://shop.example.com/admin", "log", ""))
	if err != nil || !rep.OK() {
		t.Fatalf("%v\n%s", err, Format(rep))
	}
	if w.graphql < 2 {
		t.Fatalf("graphql calls %d", w.graphql)
	}
}

type world struct {
	t             *testing.T
	api           *httptest.Server
	edge          *httptest.Server
	mu            sync.Mutex
	rules         map[string]string
	puts          []string
	posts         []string
	deletes       []string
	paths         []string
	edgeReqs      []edgeReq
	eventAction   string
	eventRule     string
	mitigated     string
	edgeStatus    int
	failPutFrom   int
	putN          int
	notFoundHTTP  int
	unknownPhase  map[string]string
	rejectPutOnce map[string]string
	dropGraphQL   int
	graphql       int
	graphqlErr    string
	noRay         bool
	failOnCall    bool
	edgeWait      func(*http.Request)
}

type edgeReq struct {
	path   string
	ua     string
	auth   string
	caseID string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{
		t:             t,
		rules:         map[string]string{},
		unknownPhase:  map[string]string{},
		rejectPutOnce: map[string]string{},
	}
	w.api = httptest.NewServer(http.HandlerFunc(w.serveAPI))
	w.edge = httptest.NewServer(http.HandlerFunc(w.serveEdge))
	t.Cleanup(w.api.Close)
	t.Cleanup(w.edge.Close)
	return w
}

func (w *world) options(t *testing.T, rs *model.Ruleset, suite *model.TestSuite) Options {
	t.Helper()
	dir := t.TempDir()
	scope := filepath.Join(dir, "scope.yaml")
	body := "zones:\n  - id: \"" + testZone + "\"\n    hostnames:\n      - shop.example.com\n"
	if err := writeFile(scope, body); err != nil {
		t.Fatal(err)
	}
	return Options{
		Ruleset:     rs,
		Suites:      []*model.TestSuite{suite},
		ZoneID:      testZone,
		Hostname:    "shop.example.com",
		ScopePath:   scope,
		Confirm:     true,
		RPS:         5,
		MaxRequests: 40,
		EventWait:   0,
		Stdout:      &bytes.Buffer{},
		Stderr:      &bytes.Buffer{},
		apiBase:     w.api.URL + "/client/v4",
		targetBase:  w.edge.URL,
		token:       func() string { return testToken },
		snapshotDir: dir,
	}
}

func (w *world) run(t *testing.T, rs *model.Ruleset, suite *model.TestSuite) (Report, error) {
	t.Helper()
	return Run(context.Background(), w.options(t, rs, suite))
}

func (w *world) serveAPI(rw http.ResponseWriter, r *http.Request) {
	if w.failOnCall {
		w.t.Errorf("API was called: %s %s", r.Method, r.URL.Path)
		http.Error(rw, "no", http.StatusInternalServerError)
		return
	}
	w.mu.Lock()
	w.paths = append(w.paths, r.URL.Path)
	w.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		http.Error(rw, "no", http.StatusUnauthorized)
		return
	}
	if strings.Contains(r.URL.Path, "/accounts/") {
		w.t.Errorf("account API call %s", r.URL.Path)
	}
	path := strings.TrimPrefix(r.URL.Path, "/client/v4")
	body, _ := io.ReadAll(r.Body)
	switch {
	case r.Method == http.MethodPost && path == "/graphql":
		w.serveGraphQL(rw, body)
	case strings.HasSuffix(path, "/entrypoint"):
		w.serveEntrypoint(rw, r.Method, path, body)
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/rulesets"):
		w.mu.Lock()
		w.posts = append(w.posts, string(body))
		w.mu.Unlock()
		writeJSON(rw, http.StatusOK, map[string]any{
			"success": true,
			"errors":  []any{},
			"result": map[string]any{
				"id":    "cccccccccccccccccccccccccccccccc",
				"kind":  "custom",
				"rules": echoRules(body),
			},
		})
	case r.Method == http.MethodDelete && strings.Contains(path, "/rulesets/"):
		id := path[strings.LastIndex(path, "/")+1:]
		w.mu.Lock()
		w.deletes = append(w.deletes, id)
		w.mu.Unlock()
		writeJSON(rw, http.StatusOK, map[string]any{"success": true, "errors": []any{}, "result": nil})
	default:
		http.NotFound(rw, r)
	}
}

func (w *world) serveEntrypoint(rw http.ResponseWriter, method, path string, body []byte) {
	phase := phaseFrom(path)
	if method == http.MethodGet {
		w.mu.Lock()
		raw, ok := w.rules[phase]
		why := w.unknownPhase[phase]
		status := w.notFoundHTTP
		w.mu.Unlock()
		if why != "" {
			writeJSON(rw, http.StatusBadRequest, map[string]any{"success": false, "errors": []any{map[string]any{"code": 10000, "message": why}}})
			return
		}
		if !ok {
			if status == 0 {
				status = http.StatusNotFound
			}
			writeJSON(rw, status, map[string]any{"success": false, "errors": []any{map[string]any{"code": 10003, "message": "could not find entrypoint ruleset in this phase"}}})
			return
		}
		writeJSON(rw, http.StatusOK, map[string]any{"success": true, "errors": []any{}, "result": map[string]any{"id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "rules": json.RawMessage(raw)}})
		return
	}
	if method != http.MethodPut {
		http.Error(rw, "method", http.StatusMethodNotAllowed)
		return
	}
	w.mu.Lock()
	w.putN++
	n := w.putN
	fail := w.failPutFrom > 0 && n >= w.failPutFrom
	reject := w.rejectPutOnce[phase]
	if reject != "" {
		delete(w.rejectPutOnce, phase)
	}
	w.puts = append(w.puts, string(body))
	w.mu.Unlock()
	if reject != "" {
		writeJSON(rw, http.StatusBadRequest, map[string]any{
			"success": false,
			"errors":  []any{map[string]any{"code": 1001, "message": reject}},
		})
		return
	}
	if fail {
		writeJSON(rw, http.StatusInternalServerError, map[string]any{
			"success": false,
			"errors":  []any{map[string]any{"message": "nope " + testToken}},
		})
		return
	}
	var doc struct {
		Rules json.RawMessage `json:"rules"`
	}
	_ = json.Unmarshal(body, &doc)
	if len(doc.Rules) == 0 {
		doc.Rules = json.RawMessage("[]")
	}
	w.mu.Lock()
	w.rules[phase] = string(doc.Rules)
	w.mu.Unlock()
	writeJSON(rw, http.StatusOK, map[string]any{
		"success": true,
		"errors":  []any{},
		"result": map[string]any{
			"id":    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"rules": echoRules(body),
		},
	})
}

func (w *world) serveGraphQL(rw http.ResponseWriter, body []byte) {
	w.mu.Lock()
	w.graphql++
	drop := w.dropGraphQL > 0
	if drop {
		w.dropGraphQL--
	}
	action := w.eventAction
	rule := w.eventRule
	graphqlErr := w.graphqlErr
	w.mu.Unlock()
	if graphqlErr != "" {
		writeJSON(rw, http.StatusOK, map[string]any{
			"data":   nil,
			"errors": []any{map[string]any{"message": graphqlErr}},
		})
		return
	}
	var events []any
	if !drop && action != "" {
		events = []any{map[string]string{
			"action": action, "rayName": testRay, "ruleId": rule,
			"source": "firewallCustom", "clientRequestPath": "/", "datetime": "2026-01-01T00:00:00Z",
		}}
	}
	if events == nil {
		events = []any{}
	}
	_ = body
	writeJSON(rw, http.StatusOK, map[string]any{
		"data": map[string]any{
			"viewer": map[string]any{
				"zones": []any{map[string]any{"firewallEventsAdaptive": events}},
			},
		},
		"errors": nil,
	})
}

func TestLiveDoesNotSendSkippedCases(t *testing.T) {
	w := newWorld(t)
	w.eventAction = "block"
	w.eventRule = "00000000000000000000000000000001"
	rs := zoneRuleset(model.Rule{
		Ref: "block-admin", Expression: `http.request.uri.path eq "/admin"`, Action: "block",
	})
	suite := oneCase(rs.Metadata.Name, "https://shop.example.com/admin", "block", "block-admin")
	suite.Spec.Cases = append(suite.Spec.Cases, model.Case{
		Name:       "todo",
		Skip:       true,
		SkipReason: "TODO: cannot synthesize",
		Request:    &model.Request{Method: "GET", URL: "https://shop.example.com/secret"},
		Expect:     &model.Expectation{Action: "block", Rule: "block-admin"},
	})
	rep, err := w.run(t, rs, suite)
	if err != nil || !rep.OK() || rep.Skipped != 1 {
		t.Fatalf("err %v skipped %d\n%s", err, rep.Skipped, Format(rep))
	}
	if len(w.edgeReqs) != 1 || w.edgeReqs[0].path != "/admin" {
		t.Fatalf("%+v", w.edgeReqs)
	}
	text := Format(rep)
	if !strings.Contains(text, "SKIP  todo") || !strings.Contains(text, "1 skipped") {
		t.Fatal(text)
	}
	var buf bytes.Buffer
	if err := WriteJUnit(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "<skipped") {
		t.Fatal(buf.String())
	}
}

func (w *world) serveEdge(rw http.ResponseWriter, r *http.Request) {
	if w.failOnCall {
		w.t.Errorf("target was called")
		http.Error(rw, "no", http.StatusInternalServerError)
		return
	}
	if w.edgeWait != nil {
		w.edgeWait(r)
		return
	}
	w.mu.Lock()
	w.edgeReqs = append(w.edgeReqs, edgeReq{
		path:   r.URL.Path,
		ua:     r.Header.Get("User-Agent"),
		auth:   r.Header.Get("Authorization"),
		caseID: r.Header.Get(caseHeader),
	})
	status := w.edgeStatus
	mitigated := w.mitigated
	noRay := w.noRay
	w.mu.Unlock()
	if status == 0 {
		status = http.StatusOK
	}
	if !noRay {
		rw.Header().Set("Cf-Ray", testRay+"-TEST")
	}
	if mitigated != "" {
		rw.Header().Set("Cf-Mitigated", mitigated)
	}
	rw.WriteHeader(status)
}

func phaseFrom(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i, part := range parts {
		if part == "phases" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

func echoRules(body []byte) []any {
	var doc struct {
		Rules []map[string]any `json:"rules"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return []any{}
	}
	out := make([]any, len(doc.Rules))
	for i, rule := range doc.Rules {
		if rule["id"] == nil {
			rule["id"] = fmt.Sprintf("%032x", i+1)
		}
		out[i] = rule
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, doc any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(doc)
}

func writeFile(path, body string) error {
	return os.WriteFile(path, []byte(body), 0o644)
}

func readFile(path string) ([]byte, error) {
	return os.ReadFile(path)
}
