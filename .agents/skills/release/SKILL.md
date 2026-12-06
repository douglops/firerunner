---
name: release
description: Cut a tagged firerunner release with GoReleaser. Use only when the owner asks for a release. Publishes linux, darwin, and windows archives plus checksums and SBOMs.
---

# Cut a release

Do not create a tag or a GitHub Release unless the owner asked for that release. Do not change repository visibility. Do not force-push a tag.

The release is Apache-2.0, copyright 2024-2026 Doug Oliveira (nullniverse). `LICENSE` and `NOTICE` are packed into the archives.

## What publishes

`.goreleaser.yaml` builds `./cmd/firerunner` with `CGO_ENABLED=0` and `-trimpath` for linux, darwin, and windows on amd64 and arm64. Archives are tar.gz, and zip on Windows. The version ldflag is `github.com/nullniverse/firerunner/internal/cli.Version`. Each archive gets an SBOM (`sboms.artifacts: archive`, default `syft` command). `checksums.txt` covers the artifacts. GoReleaser's generated changelog is disabled; release notes point at `CHANGELOG.md`.

`.github/workflows/release.yml` runs on a push of a `v*` tag. Its only permission is `contents: write`. Actions are pinned by commit SHA. The workflow installs Syft v1.57.2 and runs GoReleaser v2.20.5 (`goreleaser release --clean`) with `GITHUB_TOKEN`.

The README usage example for the composite Action is `nullniverse/firerunner@v0.1.0`. The Action builds from that tag. It does not download the GoReleaser archive. This workflow does not move a floating `@v0` tag. Do not document `@v0` until that tag exists.

## Before the tag

1. `CHANGELOG.md` has a section for the version. Move items out of Unreleased. Do not date the section until the tag is pushed.
2. CI on the commit you will tag is green (`go test`, fuzz, `govulncheck`, golangci-lint, the Action workflow).
3. From a clean tree, with `syft` on `PATH` and GoReleaser v2.20.5:

```sh
goreleaser check
goreleaser release --snapshot --clean
```

`--snapshot` does not publish. Confirm `dist/` contains six archives, `checksums.txt`, and an SBOM per archive. `dist/` is gitignored. Do not commit it.

4. `firerunner version` on a snapshot binary prints the snapshot version, not `dev`.

## Tag

On the commit the owner named:

```sh
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

Use the real version in place of `v0.1.0`. Pushing the tag is what starts the release workflow. Do not also create a release by hand. Do not point the tag at a dirty tree.

After the workflow succeeds, check that the GitHub Release assets are the six archives, `checksums.txt`, and the SBOM files, and that the release body links to `CHANGELOG.md`.
