package live

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadScopeAndAuthorize(t *testing.T) {
	path := writeScope(t, `
zones:
  - id: AAAAAAAAAAAAAAAA0123456789ABCDEF
    hostnames:
      - Shop.Example.com.
  - id: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    hostnames:
      - other.example.com
`)
	doc, err := LoadScope(path)
	if err != nil {
		t.Fatal(err)
	}
	zone, host, err := doc.Authorize("aaaaaaaaaaaaaaaa0123456789abcdef", "shop.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if zone != "aaaaaaaaaaaaaaaa0123456789abcdef" || host != "shop.example.com" {
		t.Fatalf("got %s %s", zone, host)
	}
	if _, _, err := doc.Authorize("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "shop.example.com"); err == nil {
		t.Fatal("hostname on another zone was accepted")
	}
	if _, _, err := doc.Authorize("cccccccccccccccccccccccccccccccc", "shop.example.com"); err == nil {
		t.Fatal("unknown zone was accepted")
	}
}

func TestScopeRefusals(t *testing.T) {
	dir := t.TempDir()
	cases := []struct {
		name string
		body string
		file string
	}{
		{name: "empty", body: "zones: []\n"},
		{name: "wildcard", body: "zones:\n  - id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    hostnames: [\"*.example.com\"]\n"},
		{name: "short id", body: "zones:\n  - id: abc\n    hostnames: [shop.example.com]\n"},
		{name: "port", body: "zones:\n  - id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    hostnames: [\"shop.example.com:443\"]\n"},
		{name: "duplicate host", body: "zones:\n  - id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    hostnames: [shop.example.com]\n  - id: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\n    hostnames: [shop.example.com]\n"},
		{name: "unknown field", body: "zones:\n  - id: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n    hostnames: [shop.example.com]\n    extra: true\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".yaml")
			if err := os.WriteFile(path, []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadScope(path); err == nil {
				t.Fatal("expected error")
			}
		})
	}
	env := filepath.Join(dir, ".env")
	if err := os.WriteFile(env, []byte("CLOUDFLARE_API_TOKEN=nope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScope(env); err == nil || !strings.Contains(err.Error(), "refusing to read .env") {
		t.Fatalf("env: %v", err)
	}
	if _, err := LoadScope(""); err == nil {
		t.Fatal("empty path")
	}
}

func writeScope(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
