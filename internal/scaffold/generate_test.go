package scaffold

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/engine"
	"github.com/douglops/firerunner/internal/load"
	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/tfimport"
)

func TestBlankStarterPasses(t *testing.T) {
	for _, free := range []bool{false, true} {
		files, err := Blank("starter", "example.com", free)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		for _, f := range files {
			path := filepath.Join(dir, f.RelPath)
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, f.Body, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		result, err := load.ValidatePaths([]string{dir})
		if err != nil {
			t.Fatal(err)
		}
		if model.HasErrors(result.Diags) {
			t.Fatalf("free=%v diags %#v", free, result.Diags)
		}
		if result.Files != 2 || result.Documents != 2 {
			t.Fatalf("free=%v files=%d docs=%d", free, result.Files, result.Documents)
		}
		rep := engine.Run(result.Rulesets, result.Suites)
		if rep.Failed != 0 || rep.Inconclusive != 0 || rep.Passed != 5 {
			t.Fatalf("free=%v\n%s", free, engine.Format(rep))
		}
		for _, name := range []string{"ruleset.yaml", "tests.yaml"} {
			got := string(mustRead(t, filepath.Join(dir, name)))
			if !strings.HasPrefix(got, model.SchemaModeline()+"\n") {
				t.Fatalf("free=%v %s missing schema modeline:\n%s", free, name, got)
			}
		}
		scope := string(mustRead(t, filepath.Join(dir, "scope.yaml")))
		if strings.Contains(scope, "yaml-language-server") {
			t.Fatal("scope.yaml is a live allowlist, not a firerunner document")
		}
		body := string(mustRead(t, filepath.Join(dir, "ruleset.yaml")))
		if free && strings.Contains(body, "period: 60") {
			t.Fatal("free plan kept period 60")
		}
		if !free && !strings.Contains(body, "period: 60") {
			t.Fatal(body)
		}
		if strings.Contains(body, "action: log") || strings.Contains(body, "cf.bot_management.score lt") {
			t.Fatal("starter rules use a Free-plan refusal")
		}
		wf := string(mustRead(t, filepath.Join(dir, ".github/workflows/firerunner.yml")))
		if !strings.Contains(wf, "douglops/firerunner@v0.2.1") || !strings.Contains(wf, "secrets.CLOUDFLARE_API_TOKEN") {
			t.Fatal(wf)
		}
		for _, line := range strings.Split(wf, "\n") {
			trim := strings.TrimSpace(line)
			if trim == "" || strings.HasPrefix(trim, "#") {
				continue
			}
			if strings.Contains(trim, "CLOUDFLARE_API_TOKEN") || strings.Contains(trim, "--live") || strings.Contains(trim, "confirm-live") {
				t.Fatalf("live mode is not off: %s", line)
			}
		}
	}
}

func TestTestsForShop(t *testing.T) {
	result, err := load.ValidatePaths([]string{filepath.Join("..", "..", "examples", "shop.ruleset.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	yaml, stats, err := TestsFor(result.Rulesets, "shop.ruleset.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(yaml, model.SchemaModeline()+"\n") {
		t.Fatal("generated tests missing schema modeline")
	}
	if stats.Cases == 0 || stats.Skipped == 0 {
		t.Fatalf("stats %+v\n%s", stats, yaml)
	}
	for _, suite := range ProbeSuites(result.Rulesets) {
		for _, cs := range suite.Spec.Cases {
			if !strings.Contains(yaml, strconv.Quote(cs.Name)) {
				t.Fatalf("probe %q is not in the init YAML", cs.Name)
			}
		}
	}
	dir := t.TempDir()
	rules, err := os.ReadFile(filepath.Join("..", "..", "examples", "shop.ruleset.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ruleset.yaml"), rules, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tests.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := load.ValidatePaths([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if model.HasErrors(loaded.Diags) {
		t.Fatalf("%v\n%s", loaded.Diags, yaml)
	}
	rep := engine.Run(loaded.Rulesets, loaded.Suites)
	if rep.Failed != 0 || rep.Inconclusive != 0 {
		t.Fatalf("%s\n%s", engine.Format(rep), yaml)
	}
	if !strings.Contains(yaml, "skip: true") || !strings.Contains(yaml, "TODO:") {
		t.Fatal("expected a skipped TODO")
	}
	if !strings.Contains(yaml, "block-scanners matches") || !strings.Contains(yaml, "login-rate-limit matches") {
		t.Fatal(yaml)
	}
	if !strings.Contains(yaml, "sequence:") {
		t.Fatal("rate limit case was not a sequence")
	}
}

func TestTestsForTerraform(t *testing.T) {
	imported, err := tfimport.ImportPaths([]string{filepath.Join("..", "..", "testdata", "terraform", "cf-terraforming", "custom.v5.tf")}, tfimport.Options{
		Name: "custom", ZoneName: "shop.example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	yaml, _, err := TestsFor(imported.Rulesets, "custom.v5.tf")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := tfimport.Marshal(imported.Rulesets)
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
	if err != nil {
		t.Fatal(err)
	}
	if model.HasErrors(loaded.Diags) {
		t.Fatalf("%v\n%s", loaded.Diags, yaml)
	}
	rep := engine.Run(loaded.Rulesets, loaded.Suites)
	if rep.Failed != 0 || rep.Inconclusive != 0 {
		t.Fatalf("%s\n%s", engine.Format(rep), yaml)
	}
	if !strings.Contains(yaml, "block_sqlmap matches") || !strings.Contains(yaml, "skip_healthz matches") {
		t.Fatal(yaml)
	}
}

func TestUnsolvedExpressionIsSkipped(t *testing.T) {
	rs := &model.Ruleset{
		APIVersion: model.APIVersion,
		Kind:       model.KindRuleset,
		Metadata:   model.Metadata{Name: "odd"},
		Spec: model.RulesetSpec{
			Zone: model.Zone{Name: "shop.example.com"},
			Phases: []model.PhaseBlock{{
				Name: "http_request_firewall_custom",
				Entrypoints: []model.Entrypoint{{
					Ref: "zone", Scope: "zone", Kind: "zone",
					Rules: []model.Rule{{
						Ref:        "weird",
						Expression: `http.request.version eq "HTTP/1.1"`,
						Action:     "block",
					}},
				}},
			}},
		},
	}
	yaml, stats, err := TestsFor([]*model.Ruleset{rs}, "odd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if stats.Skipped != 1 || !strings.Contains(yaml, "skip: true") || !strings.Contains(yaml, "TODO:") {
		t.Fatalf("%+v\n%s", stats, yaml)
	}
	dir := t.TempDir()
	raw, err := tfimport.Marshal([]*model.Ruleset{rs})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "ruleset.yaml"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tests.yaml"), []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	loaded, err := load.ValidatePaths([]string{dir})
	if err != nil || model.HasErrors(loaded.Diags) {
		t.Fatalf("%v %v", err, loaded.Diags)
	}
	rep := engine.Run(loaded.Rulesets, loaded.Suites)
	if rep.Failed != 0 || rep.Inconclusive != 0 || rep.Skipped != 1 {
		t.Fatal(engine.Format(rep))
	}
}

func TestBlankRejectsBadZone(t *testing.T) {
	if _, err := Blank("starter", "https://example.com/a", false); err == nil {
		t.Fatal("expected host error")
	}
	if _, err := Blank("", "example.com", false); err == nil {
		t.Fatal("expected name error")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
