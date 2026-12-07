package cli

import (
	"runtime/debug"
)

// Version is the release version. GoReleaser sets it with
// -X github.com/douglops/firerunner/internal/cli.Version.
// An empty value or "dev" means the linker did not set one.
// DisplayVersion then uses the main module version and VCS revision
// from runtime/debug.ReadBuildInfo.
var Version = "dev"

// DisplayVersion is the string `firerunner version` prints.
// A linker version wins. Otherwise the main module version from the
// build info is used, with the short VCS revision when the build recorded one.
// A local build whose module version is "(devel)" prints dev, plus that revision.
func DisplayVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return formatVersion(Version, nil)
	}
	return formatVersion(Version, info)
}

func formatVersion(built string, info *debug.BuildInfo) string {
	if built != "" && built != "dev" {
		return built
	}
	ver := ""
	if info != nil {
		ver = info.Main.Version
	}
	rev := shortRev(buildSetting(info, "vcs.revision"))
	modified := buildSetting(info, "vcs.modified") == "true"
	if ver != "" && ver != "(devel)" {
		return withRevision(ver, rev, modified)
	}
	if rev == "" {
		return "dev"
	}
	return withRevision("dev", rev, modified)
}

func withRevision(ver, rev string, modified bool) string {
	if rev == "" {
		return ver
	}
	if modified {
		return ver + " (" + rev + ", modified)"
	}
	return ver + " (" + rev + ")"
}

func shortRev(rev string) string {
	if len(rev) > 12 {
		return rev[:12]
	}
	return rev
}

func buildSetting(info *debug.BuildInfo, key string) string {
	if info == nil {
		return ""
	}
	for _, setting := range info.Settings {
		if setting.Key == key {
			return setting.Value
		}
	}
	return ""
}
