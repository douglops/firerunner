package cli

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

func TestFormatVersion(t *testing.T) {
	full := "0123456789abcdef0123456789abcdef01234567"
	short := full[:12]
	cases := []struct {
		name  string
		built string
		info  *debug.BuildInfo
		want  string
	}{
		{name: "ldflags", built: "0.2.1", info: &debug.BuildInfo{Main: debug.Module{Version: "v9.9.9"}}, want: "0.2.1"},
		{name: "ldflags ignore revision", built: "v0.2.1", info: infoWith("v0.2.1", full, false), want: "v0.2.1"},
		{name: "module version", built: "dev", info: &debug.BuildInfo{Main: debug.Module{Version: "v0.2.1"}}, want: "v0.2.1"},
		{name: "module version and revision", built: "dev", info: infoWith("v0.2.1", full, false), want: "v0.2.1 (" + short + ")"},
		{name: "module version dirty", built: "", info: infoWith("v0.2.1", full, true), want: "v0.2.1 (" + short + ", modified)"},
		{name: "devel revision", built: "dev", info: infoWith("(devel)", full, false), want: "dev (" + short + ")"},
		{name: "devel dirty", built: "dev", info: infoWith("(devel)", "abc", true), want: "dev (abc, modified)"},
		{name: "no info", built: "dev", info: nil, want: "dev"},
		{name: "empty module version", built: "dev", info: &debug.BuildInfo{}, want: "dev"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatVersion(tc.built, tc.info); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestVersionCommandUsesDisplayVersion(t *testing.T) {
	want := "firerunner " + DisplayVersion() + "\n"
	code, stdout, stderr := exec(t, "version")
	if code != 0 || stdout != want {
		t.Fatalf("version %d %q %s", code, stdout, stderr)
	}
	code, stdout, stderr = exec(t, "--version")
	if code != 0 || stdout != want {
		t.Fatalf("--version %d %q %s", code, stdout, stderr)
	}
}

func TestDockerfileSetsVersionLdflag(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(root(t), "Dockerfile"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, want := range []string{
		"ARG VERSION=dev",
		"-X github.com/douglops/firerunner/internal/cli.Version=${VERSION}",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("Dockerfile missing %s\n%s", want, text)
		}
	}
}

func infoWith(version, rev string, modified bool) *debug.BuildInfo {
	dirty := "false"
	if modified {
		dirty = "true"
	}
	return &debug.BuildInfo{
		Main: debug.Module{Version: version},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: rev},
			{Key: "vcs.modified", Value: dirty},
		},
	}
}
