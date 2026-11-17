package tfimport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nullniverse/firerunner/internal/engine"
	"github.com/nullniverse/firerunner/internal/load"
	"github.com/nullniverse/firerunner/internal/model"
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
