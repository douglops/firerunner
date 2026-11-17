package tfimport

import (
	"os"
	"path/filepath"
	"testing"
)

func FuzzImportHCL(f *testing.F) {
	f.Add([]byte(`
resource "cloudflare_ruleset" "zone_custom" {
  zone_id = "0da42c8d2132a9ddaf714f9e7c920711"
  kind    = "zone"
  phase   = "http_request_firewall_custom"
  rules {
    action     = "block"
    expression = "http.request.uri.path eq \"/\""
    action_parameters {
      response {
        status_code  = 403
        content_type = "text/plain"
        content      = "no"
      }
    }
  }
}
`))
	f.Add([]byte(`resource "cloudflare_ruleset" "r" { rules = [{ action = "skip", expression = "true", action_parameters = { ruleset = "current" } }] }`))
	f.Add([]byte(`resource "cloudflare_firewall_rule" "a" { action = "block" filter_id = cloudflare_filter.f.id }`))
	f.Add([]byte(""))
	f.Add([]byte("not hcl"))
	f.Fuzz(func(t *testing.T, src []byte) {
		dir := t.TempDir()
		path := filepath.Join(dir, "fuzz.tf")
		if err := os.WriteFile(path, src, 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := ImportPaths([]string{path}, Options{ZoneName: "shop.example.com"})
		if err != nil {
			t.Fatalf("import: %v", err)
		}
	})
}
