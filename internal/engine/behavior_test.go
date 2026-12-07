package engine

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
)

func TestShopGolden(t *testing.T) {
	root := repoRoot(t)
	res := mustLoad(t, filepath.Join(root, "examples"))
	if model.HasErrors(res.Diags) || len(res.Diags) != 0 {
		t.Fatalf("examples: %v", res.Diags)
	}
	rep := Run(res.Rulesets, res.Suites)
	if rep.Failed != 0 || rep.Inconclusive != 0 || rep.Passed != 7 {
		t.Fatalf("passed=%d failed=%d inconclusive=%d\n%s", rep.Passed, rep.Failed, rep.Inconclusive, Format(rep))
	}
	seq := findCase(t, rep, "sixth login POST in a minute is rate limited")
	if seq.Steps[4].Action != "allow" || seq.Steps[5].Action != "managed_challenge" || seq.Steps[5].Rule != "login-rate-limit" {
		t.Fatalf("login sequence: %+v %+v", seq.Steps[4], seq.Steps[5])
	}
	if len(seq.Warnings) != 1 || !strings.Contains(seq.Warnings[0], "step 5 allow vs managed_challenge") {
		t.Fatalf("warnings: %v", seq.Warnings)
	}
	got := Format(rep)
	path := filepath.Join(root, "testdata", "golden", "shop.txt")
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Fatalf("golden mismatch:\n%s", got)
	}
}

func TestWrongExpectationTrace(t *testing.T) {
	rep := evalDocs(t, shopPlus(t, `
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: wrong
spec:
  ruleset: shop-example
  cases:
    - name: homepage should not be a block
      request:
        method: GET
        url: https://shop.example.com/
        ip: 203.0.113.43
      expect:
        action: block
        rule: block-scanners
`))
	cs := findCase(t, rep, "homepage should not be a block")
	if cs.Status != StatusFail {
		t.Fatalf("status %s\n%s", cs.Status, Format(rep))
	}
	text := Format(rep)
	for _, want := range []string{"expected action block, got allow", "nomatch block-scanners", "final allow"} {
		if !strings.Contains(text, want) {
			t.Fatalf("trace missing %q\n%s", want, text)
		}
	}
}

func TestWpLoginIsInconclusive(t *testing.T) {
	rep := evalDocs(t, shopPlus(t, `
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: wp
spec:
  ruleset: shop-example
  cases:
    - name: wp-login
      request:
        method: GET
        url: https://shop.example.com/wp-login.php
        ip: 203.0.113.10
      expect:
        action: allow
`))
	cs := findCase(t, rep, "wp-login")
	if cs.Status != StatusInconclusive {
		t.Fatalf("status %s action %s\n%s", cs.Status, cs.Steps[0].Action, Format(rep))
	}
	if cs.Steps[0].Action == "block" {
		t.Fatal("partial stub was treated as a block")
	}
	text := strings.Join(cs.Steps[0].Reasons, " ")
	if !strings.Contains(text, "partial stub") {
		t.Fatalf("reasons: %s", text)
	}
}

func TestAccountSkipStaysAtTheAccount(t *testing.T) {
	rep := evalDocs(t, accountSkip(false)+accountSuite("block", "zone-limit"))
	cs := findCase(t, rep, "second request")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
	if cs.Steps[1].Rule != "zone-limit" || cs.Steps[1].Action != "block" {
		t.Fatalf("step2 %+v", cs.Steps[1])
	}
	if !strings.Contains(strings.Join(cs.Warnings, " "), "account phases skip stayed at the account") {
		t.Fatalf("warnings %v", cs.Warnings)
	}
}

func TestAccountPhaseSkipPropagatesWhenAsked(t *testing.T) {
	rep := evalDocs(t, accountSkip(true)+accountSuite("log", "zone-log"))
	cs := findCase(t, rep, "second request")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
	if cs.Steps[1].Action != "log" || cs.Steps[1].Rule != "zone-log" {
		t.Fatalf("step2 %+v", cs.Steps[1])
	}
}

func TestAccountExceptionDoesNotSkipZoneManaged(t *testing.T) {
	rep := evalDocs(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: acct-exc
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_managed
      entrypoints:
        - ref: account-managed
          scope: account
          kind: root
          rules:
            - ref: account-exception
              expression: "true"
              action: skip
              action_parameters:
                rules:
                  efb7b8c949ac4650a09736fc376e9aee:
                    - "rule-one"
        - ref: zone-managed
          scope: zone
          kind: zone
          rules:
            - ref: run-managed
              expression: "true"
              action: execute
              action_parameters:
                id: efb7b8c949ac4650a09736fc376e9aee
  managed_rulesets:
    - id: efb7b8c949ac4650a09736fc376e9aee
      name: stub
      complete: true
      rules:
        - id: rule-one
          expression: "true"
          expression_status: known
          action: block
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: acct-exc-tests
spec:
  ruleset: acct-exc
  cases:
    - name: zone still blocks
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: block
        rule: rule-one
        matched:
          - account-exception
          - run-managed
          - rule-one
`)
	cs := findCase(t, rep, "zone still blocks")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
}

func TestOverridePrecedence(t *testing.T) {
	mr := model.ManagedRule{
		ID:         "r1",
		Action:     "block",
		Categories: []string{"wordpress", "sqli"},
	}
	enabled := true
	ov := &model.Overrides{
		Action:  "log",
		Enabled: &enabled,
		Categories: []model.CategoryOverride{
			{Category: "wordpress", Action: "challenge"},
			{Category: "sqli", Action: "managed_challenge"},
		},
		Rules: []model.RuleOverride{{ID: "r1", Action: "log"}},
	}
	action, on := effectiveManaged(mr, ov)
	if action != "log" || !on {
		t.Fatalf("rule override lost: %s enabled=%v", action, on)
	}
	ov.Rules = nil
	action, on = effectiveManaged(mr, ov)
	if action != "managed_challenge" || !on {
		t.Fatalf("last category should win: %s enabled=%v", action, on)
	}
	ov.Categories[0], ov.Categories[1] = ov.Categories[1], ov.Categories[0]
	action, _ = effectiveManaged(mr, ov)
	if action != "challenge" {
		t.Fatalf("swapped categories: %s", action)
	}
}

func TestSlidingWindowWarns(t *testing.T) {
	rep := evalDocs(t, rateRuleset(1, 60, 0)+`
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: windows
spec:
  ruleset: rate
  rate_limit:
    window: fixed
  cases:
    - name: crosses a fixed boundary
      sequence:
        - at: "2026-11-17T00:00:50Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
          expect:
            action: allow
        - at: "2026-11-17T00:01:10Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
          expect:
            action: allow
`)
	cs := findCase(t, rep, "crosses a fixed boundary")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
	var sawSliding bool
	for _, warning := range cs.Warnings {
		if strings.Contains(warning, "sliding") && strings.Contains(warning, "step 2 allow vs managed_challenge") {
			sawSliding = true
		}
	}
	if !sawSliding {
		t.Fatalf("warnings %v", cs.Warnings)
	}
}

func TestMitigationTimeout(t *testing.T) {
	base := rateRuleset(1, 10, 30)
	rep := evalDocs(t, base+timeoutSuite("sticky"))
	cs := findCase(t, rep, "sticky")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
	if cs.Steps[2].Action != "managed_challenge" || cs.Steps[3].Action != "allow" {
		t.Fatalf("sticky steps: %s then %s", cs.Steps[2].Action, cs.Steps[3].Action)
	}

	rep = evalDocs(t, rateRuleset(1, 10, 0)+timeoutSuite("throttle"))
	cs = findCase(t, rep, "throttle")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
	if cs.Steps[1].Action != "managed_challenge" || cs.Steps[2].Action != "allow" {
		t.Fatalf("throttle steps: %s then %s", cs.Steps[1].Action, cs.Steps[2].Action)
	}
}

func TestCountingExpressionDoesNotMitigateSameStep(t *testing.T) {
	enabled := true
	period := 60
	threshold := 1
	timeout := 0
	count := `http.response.code eq 401`
	rs := &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: "resp"},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: "http_ratelimit",
				Entrypoints: []model.Entrypoint{{
					Ref:   "zone-rl",
					Scope: "zone",
					Kind:  "zone",
					Rules: []model.Rule{{
						Ref:        "by-status",
						Expression: `http.request.uri.path eq "/login"`,
						Action:     "managed_challenge",
						Enabled:    &enabled,
						RateLimit: &model.RateLimit{
							Characteristics:    []string{"cf.colo.id", "ip.src"},
							Period:             period,
							RequestsPerPeriod:  &threshold,
							MitigationTimeout:  &timeout,
							CountingExpression: &count,
						},
					}},
				}},
			}},
		},
	}
	code := 401
	req := model.Request{Method: "POST", URL: "https://shop.example.com/login", IP: "203.0.113.44", Colo: "test-colo"}
	at := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	steps := Play(rs, []StepInput{
		{At: at, Request: req, ResponseCode: &code},
		{At: at.Add(10 * time.Second), Request: req, ResponseCode: &code},
		{At: at.Add(20 * time.Second), Request: req, ResponseCode: &code},
	}, "fixed")
	if steps[0].Action != "allow" || steps[1].Action != "allow" || steps[2].Action != "managed_challenge" {
		t.Fatalf("actions %s %s %s", steps[0].Action, steps[1].Action, steps[2].Action)
	}
}

func TestFalseRuleIgnoresUnknownCountingExpression(t *testing.T) {
	// The rule expression is path /login. The counting expression reads a
	// response code this case does not set.
	rep := evalDocs(t, strings.Replace(rateRuleset(1, 60, 0), "mitigation_timeout: 0", `mitigation_timeout: 0
                counting_expression: 'http.response.code eq 401'`, 1)+`
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: count-tests
spec:
  ruleset: rate
  cases:
    - name: other path
      request:
        method: GET
        url: https://shop.example.com/healthz
        ip: 203.0.113.10
        colo: test-colo
      expect:
        action: allow
    - name: login without a response code
      request:
        method: POST
        url: https://shop.example.com/login
        ip: 203.0.113.10
        colo: test-colo
      expect:
        action: allow
`)
	other := findCase(t, rep, "other path")
	if other.Status != StatusPass {
		t.Fatalf("other path %s\n%s", other.Status, Format(rep))
	}
	login := findCase(t, rep, "login without a response code")
	if login.Status != StatusInconclusive {
		t.Fatalf("login %s\n%s", login.Status, Format(rep))
	}
}

func TestResponseCodeMakesCountingConclusive(t *testing.T) {
	doc := strings.Replace(rateRuleset(1, 60, 0), "mitigation_timeout: 0", `mitigation_timeout: 0
                counting_expression: 'http.response.code eq 401'`, 1) + `
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: count-tests
spec:
  ruleset: rate
  cases:
    - name: three 401s
      sequence:
        - at: "2026-11-17T00:00:00Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
            response:
              code: 401
          expect:
            action: allow
        - at: "2026-11-17T00:00:10Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
            response:
              code: 401
          expect:
            action: allow
        - at: "2026-11-17T00:00:20Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
            response:
              code: 401
          expect:
            action: managed_challenge
            rule: limit
`
	rep := evalDocs(t, doc)
	cs := findCase(t, rep, "three 401s")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
}

func TestUnknownExpressionIsInconclusive(t *testing.T) {
	rep := evalDocs(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: unk
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: mystery
              expression: 'cf.waf.score gt 1'
              action: block
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: unk-tests
spec:
  ruleset: unk
  cases:
    - name: cannot prove a miss
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: allow
`)
	cs := findCase(t, rep, "cannot prove a miss")
	if cs.Status != StatusInconclusive {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
}

func TestLegacyAllowTerminates(t *testing.T) {
	rep := evalDocs(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: allow
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: old-allow
              expression: "true"
              action: allow
    - name: http_request_firewall_managed
      entrypoints:
        - ref: zone-managed
          scope: zone
          kind: zone
          rules:
            - ref: too-late
              expression: "true"
              action: block
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: allow-tests
spec:
  ruleset: allow
  cases:
    - name: allow stops the block
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: allow
        rule: old-allow
        matched:
          - old-allow
`)
	cs := findCase(t, rep, "allow stops the block")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
}

func TestDisabledRuleDoesNotMatch(t *testing.T) {
	rep := evalDocs(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: off
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: off
              expression: "true"
              action: block
              enabled: false
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: off-tests
spec:
  ruleset: off
  cases:
    - name: disabled
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: allow
`)
	cs := findCase(t, rep, "disabled")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
	if !strings.Contains(Format(rep), "disabled off") {
		t.Fatalf("%s", Format(rep))
	}
}

func TestRequestsToOriginWarns(t *testing.T) {
	rep := evalDocs(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: origin
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_ratelimit
      entrypoints:
        - ref: zone-rl
          scope: zone
          kind: zone
          rules:
            - ref: origin-only
              expression: "true"
              action: block
              ratelimit:
                characteristics: [cf.colo.id]
                period: 60
                requests_per_period: 5
                mitigation_timeout: 0
                requests_to_origin: true
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: origin-tests
spec:
  ruleset: origin
  cases:
    - name: counted anyway
      request:
        method: GET
        url: https://shop.example.com/
        colo: test-colo
      expect:
        action: allow
`)
	cs := findCase(t, rep, "counted anyway")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
	if len(cs.Warnings) != 1 || !strings.Contains(cs.Warnings[0], "reaching the origin") {
		t.Fatalf("warnings %v", cs.Warnings)
	}
}

func TestRateLimitLogDoesNotStopLaterPhases(t *testing.T) {
	rep := evalDocs(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: rl-log
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_ratelimit
      entrypoints:
        - ref: zone-rl
          scope: zone
          kind: zone
          rules:
            - ref: count-log
              expression: "true"
              action: log
              ratelimit:
                characteristics: [cf.colo.id, ip.src]
                period: 60
                requests_per_period: 1
                mitigation_timeout: 0
    - name: http_request_sbfm
      entrypoints:
        - ref: zone-sbfm
          scope: zone
          kind: zone
          rules:
            - ref: later-block
              expression: "true"
              action: block
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: rl-log-tests
spec:
  ruleset: rl-log
  cases:
    - name: second request still reaches the later block
      sequence:
        - at: "2026-11-17T00:00:00Z"
          request: &req
            method: GET
            url: https://shop.example.com/
            ip: 203.0.113.10
            colo: test-colo
          expect:
            action: block
            rule: later-block
        - at: "2026-11-17T00:00:10Z"
          request: *req
          expect:
            action: block
            rule: later-block
            matched:
              - count-log
              - later-block
`)
	cs := findCase(t, rep, "second request still reaches the later block")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
}

func TestCustomRulesetSkipStaysInsideThatRuleset(t *testing.T) {
	rep := evalDocs(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: custom-skip
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: skip-inner
              expression: "true"
              action: skip
              action_parameters:
                rules:
                  custom1:
                    - inner-id
            - ref: run-extra
              expression: "true"
              action: execute
              action_parameters:
                id: custom1
            - ref: after
              expression: "true"
              action: log
  custom_rulesets:
    - ref: extra
      id: custom1
      rules:
        - ref: skip-rest
          expression: "true"
          action: skip
          action_parameters:
            ruleset: current
        - ref: inner
          id: inner-id
          expression: "true"
          action: block
        - ref: also-inner
          expression: "true"
          action: block
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: custom-skip-tests
spec:
  ruleset: custom-skip
  cases:
    - name: parent continues and the inner block does not run
      request:
        method: GET
        url: https://shop.example.com/
      expect:
        action: log
        rule: after
        matched:
          - skip-inner
          - run-extra
          - skip-rest
          - after
`)
	cs := findCase(t, rep, "parent continues and the inner block does not run")
	if cs.Status != StatusPass {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
}

func TestNonBooleanExpressionIsInconclusive(t *testing.T) {
	rep := evalDocs(t, `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: nonbool
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: mapped
              expression: 'http.request.headers["accept"][*] eq "application/json"'
              action: block
---
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: nonbool-tests
spec:
  ruleset: nonbool
  cases:
    - name: an array is not a miss
      request:
        method: GET
        url: https://shop.example.com/
        headers:
          accept: application/json
      expect:
        action: allow
`)
	cs := findCase(t, rep, "an array is not a miss")
	if cs.Status != StatusInconclusive {
		t.Fatalf("%s\n%s", cs.Status, Format(rep))
	}
	if !strings.Contains(strings.Join(cs.Steps[0].Reasons, " "), "not a boolean") {
		t.Fatalf("reasons %v", cs.Steps[0].Reasons)
	}
}

func evalDocs(t *testing.T, doc string) Report {
	t.Helper()
	path := filepath.Join(t.TempDir(), "doc.yaml")
	if err := os.WriteFile(path, []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := load.ValidatePaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if model.HasErrors(res.Diags) {
		t.Fatalf("validate:\n%s", joinDiags(res.Diags))
	}
	return Run(res.Rulesets, res.Suites)
}

func mustLoad(t *testing.T, path string) load.Result {
	t.Helper()
	res, err := load.ValidatePaths([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func findCase(t *testing.T, rep Report, name string) CaseResult {
	t.Helper()
	for _, cs := range rep.Cases {
		if cs.Name == name {
			return cs
		}
	}
	t.Fatalf("missing case %q", name)
	return CaseResult{}
}

func joinDiags(ds []model.Diagnostic) string {
	var b strings.Builder
	for _, d := range ds {
		b.WriteString(d.String())
		b.WriteByte('\n')
	}
	return b.String()
}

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

func accountSkip(propagate bool) string {
	flag := "false"
	if propagate {
		flag = "true"
	}
	return `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: account-skip
spec:
  zone:
    name: shop.example.com
  skip:
    account_phases_propagate_to_zone: ` + flag + `
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: account-custom
          scope: account
          kind: root
          rules:
            - ref: skip-rate
              expression: "true"
              action: skip
              action_parameters:
                phases: [http_ratelimit]
        - ref: zone-custom
          scope: zone
          kind: zone
          rules:
            - ref: zone-log
              expression: "true"
              action: log
    - name: http_ratelimit
      entrypoints:
        - ref: account-rl
          scope: account
          kind: root
          rules:
            - ref: account-limit
              expression: "true"
              action: block
              ratelimit:
                characteristics: [cf.colo.id, ip.src]
                period: 60
                requests_per_period: 1
                mitigation_timeout: 0
        - ref: zone-rl
          scope: zone
          kind: zone
          rules:
            - ref: zone-limit
              expression: "true"
              action: block
              ratelimit:
                characteristics: [cf.colo.id, ip.src]
                period: 60
                requests_per_period: 1
                mitigation_timeout: 0
---
`
}

func accountSuite(secondAction, secondRule string) string {
	return `
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: account-skip-tests
spec:
  ruleset: account-skip
  cases:
    - name: second request
      sequence:
        - at: "2026-11-17T00:00:00Z"
          request:
            method: GET
            url: https://shop.example.com/
            ip: 203.0.113.10
            colo: test-colo
          expect:
            action: log
            rule: zone-log
        - at: "2026-11-17T00:00:10Z"
          request:
            method: GET
            url: https://shop.example.com/
            ip: 203.0.113.10
            colo: test-colo
          expect:
            action: ` + secondAction + `
            rule: ` + secondRule + `
`
}

func rateRuleset(threshold, period, timeout int) string {
	return `
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: rate
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_ratelimit
      entrypoints:
        - ref: zone-rl
          scope: zone
          kind: zone
          rules:
            - ref: limit
              expression: 'http.request.uri.path eq "/login"'
              action: managed_challenge
              ratelimit:
                characteristics: [cf.colo.id, ip.src]
                period: ` + itoa(period) + `
                requests_per_period: ` + itoa(threshold) + `
                mitigation_timeout: ` + itoa(timeout) + `
---
`
}

func timeoutSuite(name string) string {
	third := "managed_challenge"
	fourth := "allow"
	if name == "throttle" {
		// 00:00:15 is a new window and timeout 0 does not stick.
		third = "allow"
		fourth = "allow"
	}
	return `
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: timeout-tests
spec:
  ruleset: rate
  cases:
    - name: ` + name + `
      sequence:
        - at: "2026-11-17T00:00:00Z"
          request: &req
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
          expect:
            action: allow
        - at: "2026-11-17T00:00:05Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
          expect:
            action: managed_challenge
            rule: limit
        - at: "2026-11-17T00:00:15Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
          expect:
            action: ` + third + `
        - at: "2026-11-17T00:00:40Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            colo: test-colo
          expect:
            action: ` + fourth + `
`
}

func itoa(n int) string {
	return strconv.Itoa(n)
}

func shopPlus(t *testing.T, suite string) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(repoRoot(t), "examples", "shop.ruleset.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(body) + "\n---\n" + suite
}
