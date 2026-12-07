package tfimport

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/engine"
	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
)

func TestShopV4AndV5MatchYAML(t *testing.T) {
	root := repoRoot(t)
	yamlRes, err := load.ValidatePaths([]string{filepath.Join(root, "examples")})
	if err != nil {
		t.Fatal(err)
	}
	if model.HasErrors(yamlRes.Diags) {
		t.Fatal(yamlRes.Diags)
	}
	opt := Options{Name: "shop-example", ZoneName: "shop.example.com"}
	v4, err := ImportPaths([]string{filepath.Join(root, "testdata", "terraform", "shop.v4.tf")}, opt)
	if err != nil {
		t.Fatal(err)
	}
	v5, err := ImportPaths([]string{filepath.Join(root, "testdata", "terraform", "shop.v5.tf")}, opt)
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range []string{"v4", "v5"} {
		got := v4
		if label == "v5" {
			got = v5
		}
		if len(got.Rulesets) != 1 {
			t.Fatalf("%s rulesets %d", label, len(got.Rulesets))
		}
		raw, err := Marshal(got.Rulesets)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), label+".yaml")
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		checked, err := load.ValidatePaths([]string{path})
		if err != nil {
			t.Fatal(err)
		}
		if model.HasErrors(checked.Diags) {
			t.Fatalf("%s validate:\n%s\n%s", label, join(checked.Diags), raw)
		}
	}
	yamlRun := engine.Run(yamlRes.Rulesets, yamlRes.Suites)
	v4Run := engine.Run(v4.Rulesets, yamlRes.Suites)
	v5Run := engine.Run(v5.Rulesets, yamlRes.Suites)
	if yamlRun.Failed != 0 || yamlRun.Inconclusive != 0 {
		t.Fatalf("yaml baseline\n%s", engine.Format(yamlRun))
	}
	if fingerprint(v4Run) != fingerprint(yamlRun) || fingerprint(v5Run) != fingerprint(yamlRun) {
		t.Fatalf("v4:\n%s\nv5:\n%s\nyaml:\n%s", engine.Format(v4Run), engine.Format(v5Run), engine.Format(yamlRun))
	}
}

func TestUnresolvedOfficeCIDR(t *testing.T) {
	root := repoRoot(t)
	got, err := ImportPaths([]string{filepath.Join(root, "testdata", "terraform", "var_office.tf")}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	text := join(got.Diags)
	if !strings.Contains(text, "var.office_cidr") {
		t.Fatalf("diagnostics:\n%s", text)
	}
	if len(got.Rulesets) != 1 || len(got.Rulesets[0].Spec.Phases) != 1 {
		t.Fatalf("ruleset shape")
	}
	rule := got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0]
	if len(rule.Unresolved) == 0 || rule.Unresolved[0].Marker != model.MarkerUnknown {
		t.Fatalf("unresolved %+v", rule.Unresolved)
	}
	if !strings.Contains(rule.Unresolved[0].Ref, "var.office_cidr") {
		t.Fatalf("ref %q", rule.Unresolved[0].Ref)
	}
}

func TestLegacyFirewallAndRateLimit(t *testing.T) {
	root := repoRoot(t)
	got, err := ImportPaths([]string{filepath.Join(root, "testdata", "terraform", "legacy.tf")}, Options{ZoneName: "shop.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	text := join(got.Diags)
	for _, want := range []string{"bypass was imported as skip", "url_pattern", "correlate.by = nat"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q in\n%s", want, text)
		}
	}
	rs := got.Rulesets[0]
	var firewall, limits []model.Rule
	for _, ph := range rs.Spec.Phases {
		for _, ep := range ph.Entrypoints {
			switch ep.Ref {
			case "legacy-firewall":
				firewall = ep.Rules
			case "legacy-rate-limit":
				limits = ep.Rules
			}
		}
	}
	if len(firewall) != 2 || firewall[0].Ref != "bypass_bots" || firewall[0].Action != "skip" {
		t.Fatalf("firewall %+v", firewall)
	}
	if len(firewall[0].ActionParameters.Products) != 2 {
		t.Fatalf("products %+v", firewall[0].ActionParameters)
	}
	if firewall[1].Action != "block" {
		t.Fatalf("second firewall action %s", firewall[1].Action)
	}
	if len(limits) != 2 || limits[0].Action != "block" || limits[1].Action != "log" {
		t.Fatalf("limits %+v", limits)
	}
	foundNAT := false
	for _, u := range limits[0].Unresolved {
		if u.Ref == "correlate.by" && u.Marker == model.MarkerUnknown {
			foundNAT = true
		}
	}
	if !foundNAT {
		t.Fatalf("nat unresolved %+v", limits[0].Unresolved)
	}
}

func TestShopV4AndV5HaveTheSameRules(t *testing.T) {
	root := repoRoot(t)
	opt := Options{Name: "shop-example", ZoneName: "shop.example.com"}
	v4, err := ImportPaths([]string{filepath.Join(root, "testdata", "terraform", "shop.v4.tf")}, opt)
	if err != nil {
		t.Fatal(err)
	}
	v5, err := ImportPaths([]string{filepath.Join(root, "testdata", "terraform", "shop.v5.tf")}, opt)
	if err != nil {
		t.Fatal(err)
	}
	if semantic(v4.Rulesets[0]) != semantic(v5.Rulesets[0]) {
		t.Fatalf("v4:\n%s\nv5:\n%s", semantic(v4.Rulesets[0]), semantic(v5.Rulesets[0]))
	}
	yamlRes, err := load.ValidatePaths([]string{filepath.Join(root, "examples", "shop.ruleset.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	yamlRules := indexRules(yamlRes.Rulesets[0])
	for ref, got := range indexRules(v4.Rulesets[0]) {
		want, ok := yamlRules[ref]
		if !ok {
			t.Fatalf("yaml has no %s", ref)
		}
		if got.Action != want.Action || got.Expression != want.Expression {
			t.Fatalf("%s\n import %s %q\n yaml   %s %q", ref, got.Action, got.Expression, want.Action, want.Expression)
		}
	}
}

func TestCfTerraformingPairsMatch(t *testing.T) {
	root := filepath.Join(repoRoot(t), "testdata", "terraform", "cf-terraforming")
	pairs := []string{"custom", "ratelimit", "managed", "exposed"}
	for _, name := range pairs {
		t.Run(name, func(t *testing.T) {
			v4 := mustImport(t, filepath.Join(root, name+".v4.tf"))
			v5 := mustImport(t, filepath.Join(root, name+".v5.tf"))
			if semantic(v4.Rulesets[0]) != semantic(v5.Rulesets[0]) {
				t.Fatalf("v4:\n%s\nv5:\n%s", semantic(v4.Rulesets[0]), semantic(v5.Rulesets[0]))
			}
		})
	}
}

func TestCfTerraformingFields(t *testing.T) {
	root := filepath.Join(repoRoot(t), "testdata", "terraform", "cf-terraforming")
	custom := mustImport(t, filepath.Join(root, "custom.v4.tf"))
	rules := indexRules(custom.Rulesets[0])
	block := rules["block_sqlmap"]
	if block.ActionParameters == nil || block.ActionParameters.Response == nil {
		t.Fatalf("response dropped: %+v", block.ActionParameters)
	}
	resp := block.ActionParameters.Response
	if resp.StatusCode != 403 || resp.ContentType != "application/json" || resp.Content != `{"success":false}` {
		t.Fatalf("response %+v", resp)
	}
	skip := rules["skip_healthz"]
	if skip.Logging == nil || skip.Logging.Enabled == nil || *skip.Logging.Enabled {
		t.Fatalf("logging %+v", skip.Logging)
	}
	if skip.ActionParameters == nil || skip.ActionParameters.Ruleset != "current" || len(skip.ActionParameters.Products) != 2 {
		t.Fatalf("skip params %+v", skip.ActionParameters)
	}

	rl := mustImport(t, filepath.Join(root, "ratelimit.v5.tf"))
	score := indexRules(rl.Rulesets[0])["api_score"]
	if score.RateLimit == nil || score.RateLimit.ScorePerPeriod == nil || *score.RateLimit.ScorePerPeriod != 40 {
		t.Fatalf("score %+v", score.RateLimit)
	}
	if score.RateLimit.ScoreResponseHeaderName != "x-score" || score.RateLimit.RequestsToOrigin == nil || !*score.RateLimit.RequestsToOrigin {
		t.Fatalf("origin/header %+v", score.RateLimit)
	}
	login := indexRules(rl.Rulesets[0])["login_posts"]
	if login.RateLimit.CountingExpression == nil || !strings.Contains(*login.RateLimit.CountingExpression, "http.response.code") {
		t.Fatalf("counting %+v", login.RateLimit)
	}

	managed := mustImport(t, filepath.Join(root, "managed.v4.tf"))
	exec := indexRules(managed.Rulesets[0])["execute_managed"]
	if exec.ActionParameters == nil || exec.ActionParameters.Overrides == nil {
		t.Fatal("overrides dropped")
	}
	ov := exec.ActionParameters.Overrides
	if ov.Action != "managed_challenge" || len(ov.Categories) != 1 || ov.Categories[0].Category != "wordpress" {
		t.Fatalf("overrides %+v", ov)
	}
	if len(ov.Rules) != 1 || ov.Rules[0].ScoreThreshold == nil || *ov.Rules[0].ScoreThreshold != 40 {
		t.Fatalf("rule override %+v", ov.Rules)
	}
	if !strings.Contains(join(managed.Diags), "score_threshold") {
		t.Fatalf("diagnostics:\n%s", join(managed.Diags))
	}

	exposed := mustImport(t, filepath.Join(root, "exposed.v5.tf"))
	if !strings.Contains(join(exposed.Diags), "exposed_credential_check") {
		t.Fatalf("diagnostics:\n%s", join(exposed.Diags))
	}
	if !strings.Contains(join(exposed.Diags), "kind custom") {
		t.Fatalf("diagnostics:\n%s", join(exposed.Diags))
	}
	if len(exposed.Rulesets[0].Spec.Phases) != 0 {
		t.Fatalf("custom ruleset was imported as an entry point: %+v", exposed.Rulesets[0].Spec.Phases)
	}
	if len(exposed.Rulesets[0].Spec.CustomRulesets) != 1 || exposed.Rulesets[0].Spec.CustomRulesets[0].Rules[0].Action != "log" {
		t.Fatalf("custom %+v", exposed.Rulesets[0].Spec.CustomRulesets)
	}
}

func TestActionParametersListIsUnknown(t *testing.T) {
	multi := `
resource "cloudflare_ruleset" "skip" {
  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"
  name    = "default"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    ref        = "multi"
    expression = "true"
    action     = "skip"
    action_parameters = [
      { ruleset = "current" },
      { phase = "http_ratelimit" }
    ]
  }]
}
`
	got := importHCL(t, multi)
	if !strings.Contains(join(got.Diags), "action_parameters has more than one list element") {
		t.Fatalf("diagnostics:\n%s", join(got.Diags))
	}
	rule := got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0]
	if rule.Action != "skip" || rule.ActionParameters != nil {
		t.Fatalf("params were kept: %+v", rule.ActionParameters)
	}
	if len(rule.Unresolved) == 0 || rule.Unresolved[0].Marker != model.MarkerUnknown || rule.Unresolved[0].Ref != "action_parameters" {
		t.Fatalf("unresolved %+v", rule.Unresolved)
	}
	suite := &model.TestSuite{
		Metadata: model.Metadata{Name: "s"},
		Spec: model.TestSuiteSpec{
			Ruleset: got.Rulesets[0].Metadata.Name,
			Cases: []model.Case{{
				Name:    "evaluates the skip",
				Request: &model.Request{Method: "GET", URL: "https://shop.example.com/"},
				Expect:  &model.Expectation{Action: "allow"},
			}},
		},
	}
	rep := engine.Run(got.Rulesets, []*model.TestSuite{suite})
	if rep.Inconclusive != 1 || rep.Passed != 0 {
		t.Fatalf("report\n%s", engine.Format(rep))
	}

	one := `
resource "cloudflare_ruleset" "skip" {
  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"
  name    = "default"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    ref        = "one"
    expression = "true"
    action     = "skip"
    action_parameters = [{ ruleset = "current" }]
  }]
}
`
	got = importHCL(t, one)
	if strings.Contains(join(got.Diags), "more than one list element") {
		t.Fatalf("one element warned:\n%s", join(got.Diags))
	}
	kept := got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0]
	if kept.ActionParameters == nil || kept.ActionParameters.Ruleset != "current" || len(kept.Unresolved) != 0 {
		t.Fatalf("one element %+v unresolved %+v", kept.ActionParameters, kept.Unresolved)
	}

	blocks := `
resource "cloudflare_ruleset" "skip" {
  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"
  name    = "default"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules {
    ref        = "blocks"
    expression = "true"
    action     = "skip"
    action_parameters {
      ruleset = "current"
    }
    action_parameters {
      phase = "http_ratelimit"
    }
  }
}
`
	got = importHCL(t, blocks)
	if !strings.Contains(join(got.Diags), "action_parameters has more than one list element") {
		t.Fatalf("blocks diagnostics:\n%s", join(got.Diags))
	}
	blocked := got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0]
	if blocked.ActionParameters != nil || len(blocked.Unresolved) == 0 {
		t.Fatalf("blocks params %+v unresolved %+v", blocked.ActionParameters, blocked.Unresolved)
	}
}

func TestImportEdgeForms(t *testing.T) {
	flattened := `
resource "cloudflare_ruleset" "block" {
  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"
  name    = "default"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules = [{
    ref        = "flat"
    expression = "true"
    action     = "block"
    action_parameters = {
      status_code  = 401
      content_type = "text/plain"
      content      = "no"
    }
  }]
}
`
	got := importHCL(t, flattened)
	resp := got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0].ActionParameters.Response
	if resp == nil || resp.StatusCode != 401 || resp.Content != "no" {
		t.Fatalf("flattened response %+v", got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0].ActionParameters)
	}

	phase := `
resource "cloudflare_ruleset" "skip" {
  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"
  name    = "default"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules {
    ref        = "rest"
    expression = "true"
    action     = "skip"
    action_parameters {
      phase   = "current"
      ruleset = "current"
    }
  }
}
`
	got = importHCL(t, phase)
	if !strings.Contains(join(got.Diags), "action_parameters.phase") {
		t.Fatalf("diagnostics:\n%s", join(got.Diags))
	}
	if got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0].ActionParameters.Phase != "current" {
		t.Fatal("phase current was dropped")
	}

	counting := `
resource "cloudflare_ruleset" "rl" {
  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"
  name    = "default"
  kind    = "zone"
  phase   = "http_ratelimit"
  rules = [{
    ref        = "rl"
    expression = "true"
    action     = "log"
    ratelimit = {
      characteristics     = ["cf.colo.id"]
      period              = 60
      requests_per_period = 1
      mitigation_timeout  = 0
      counting_expression = "http.host eq ${var.host_name}"
    }
  }]
}
`
	got = importHCL(t, counting)
	rule := got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0]
	if rule.RateLimit == nil || rule.RateLimit.CountingExpression == nil || !strings.Contains(*rule.RateLimit.CountingExpression, "var.host_name") {
		t.Fatalf("counting expression was dropped: %+v", rule.RateLimit)
	}
	if len(rule.Unresolved) == 0 || !strings.Contains(join(got.Diags), "var.host_name") {
		t.Fatalf("unresolved %+v\n%s", rule.Unresolved, join(got.Diags))
	}

	rewrite := `
resource "cloudflare_ruleset" "rw" {
  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"
  name    = "default"
  kind    = "zone"
  phase   = "http_request_transform"
  rules = [{
    ref        = "rw"
    expression = "true"
    action     = "rewrite"
  }]
}
`
	got = importHCL(t, rewrite)
	if got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0].Action != "rewrite" {
		t.Fatal("rewrite was rewritten")
	}
	if !strings.Contains(join(got.Diags), "outside the firerunner v1 set") {
		t.Fatalf("diagnostics:\n%s", join(got.Diags))
	}
}

func mustImport(t *testing.T, path string) Result {
	t.Helper()
	got, err := ImportPaths([]string{path}, Options{ZoneName: "shop.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rulesets) != 1 {
		t.Fatalf("rulesets %d", len(got.Rulesets))
	}
	return got
}

func importHCL(t *testing.T, body string) Result {
	t.Helper()
	path := filepath.Join(t.TempDir(), "in.tf")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return mustImport(t, path)
}

func indexRules(rs *model.Ruleset) map[string]model.Rule {
	out := map[string]model.Rule{}
	if rs == nil {
		return out
	}
	for _, ph := range rs.Spec.Phases {
		for _, ep := range ph.Entrypoints {
			for _, rule := range ep.Rules {
				out[rule.Ref] = rule
			}
		}
	}
	return out
}

func semantic(rs *model.Ruleset) string {
	if rs == nil {
		return ""
	}
	var b strings.Builder
	for _, ph := range rs.Spec.Phases {
		fmt.Fprintf(&b, "phase %s\n", ph.Name)
		for _, ep := range ph.Entrypoints {
			fmt.Fprintf(&b, "  ep %s %s %s\n", ep.Ref, ep.Scope, ep.Kind)
			for _, rule := range ep.Rules {
				b.WriteString(ruleLine(rule))
			}
		}
	}
	for _, cr := range rs.Spec.CustomRulesets {
		fmt.Fprintf(&b, "custom %s\n", cr.Ref)
		for _, rule := range cr.Rules {
			b.WriteString(ruleLine(rule))
		}
	}
	return b.String()
}

func ruleLine(rule model.Rule) string {
	var b strings.Builder
	enabled := "omit"
	if rule.Enabled != nil {
		enabled = fmt.Sprintf("%v", *rule.Enabled)
	}
	fmt.Fprintf(&b, "    %s action=%s enabled=%s expr=%s\n", rule.Ref, rule.Action, enabled, rule.Expression)
	if rule.Logging != nil && rule.Logging.Enabled != nil {
		fmt.Fprintf(&b, "      logging %v\n", *rule.Logging.Enabled)
	}
	if ap := rule.ActionParameters; ap != nil {
		fmt.Fprintf(&b, "      params id=%s ruleset=%s phase=%s phases=%v products=%v rulesets=%v rules=%v\n", ap.ID, ap.Ruleset, ap.Phase, ap.Phases, ap.Products, ap.Rulesets, ap.Rules)
		if ap.Response != nil {
			fmt.Fprintf(&b, "      response %d %s %s\n", ap.Response.StatusCode, ap.Response.ContentType, ap.Response.Content)
		}
		if ov := ap.Overrides; ov != nil {
			fmt.Fprintf(&b, "      override action=%s\n", ov.Action)
			for _, c := range ov.Categories {
				fmt.Fprintf(&b, "        cat %s %s\n", c.Category, c.Action)
			}
			for _, r := range ov.Rules {
				score := ""
				if r.ScoreThreshold != nil {
					score = fmt.Sprintf(" score=%d", *r.ScoreThreshold)
				}
				fmt.Fprintf(&b, "        rule %s %s%s\n", r.ID, r.Action, score)
			}
		}
	}
	if rl := rule.RateLimit; rl != nil {
		count := ""
		if rl.CountingExpression != nil {
			count = *rl.CountingExpression
		}
		req, score := -1, -1
		if rl.RequestsPerPeriod != nil {
			req = *rl.RequestsPerPeriod
		}
		if rl.ScorePerPeriod != nil {
			score = *rl.ScorePerPeriod
		}
		origin := "omit"
		if rl.RequestsToOrigin != nil {
			origin = fmt.Sprintf("%v", *rl.RequestsToOrigin)
		}
		timeout := -1
		if rl.MitigationTimeout != nil {
			timeout = *rl.MitigationTimeout
		}
		fmt.Fprintf(&b, "      rl chars=%v period=%d req=%d score=%d header=%s timeout=%d origin=%s count=%s\n", rl.Characteristics, rl.Period, req, score, rl.ScoreResponseHeaderName, timeout, origin, count)
	}
	return b.String()
}

func TestRateLimitListOfTwoIsUnknown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "two.tf")
	body := `
resource "cloudflare_ruleset" "rl" {
  zone_id = "z"
  name = "rl"
  kind = "zone"
  phase = "http_ratelimit"
  rules = [{
    ref = "rl"
    expression = "true"
    action = "block"
    ratelimit = [
      { period = 60, requests_per_period = 1, mitigation_timeout = 0, characteristics = ["cf.colo.id"] },
      { period = 30, requests_per_period = 2, mitigation_timeout = 0, characteristics = ["cf.colo.id"] },
    ]
  }]
}
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := ImportPaths([]string{path}, Options{ZoneName: "shop.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(join(got.Diags), "more than one list element") {
		t.Fatalf("diagnostics:\n%s", join(got.Diags))
	}
	rule := got.Rulesets[0].Spec.Phases[0].Entrypoints[0].Rules[0]
	if rule.RateLimit != nil {
		t.Fatalf("rate limit was merged: %+v", rule.RateLimit)
	}
}

func fingerprint(rep engine.Report) string {
	var b strings.Builder
	for _, cs := range rep.Cases {
		b.WriteString(cs.Status)
		b.WriteByte('|')
		b.WriteString(cs.Name)
		for _, st := range cs.Steps {
			b.WriteByte('|')
			b.WriteString(st.Action)
			b.WriteByte(':')
			b.WriteString(st.Rule)
			b.WriteByte(':')
			b.WriteString(strings.Join(st.Matched, ","))
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func join(ds []model.Diagnostic) string {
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
