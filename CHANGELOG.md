# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.2] - 2026-12-07

### Added

- `firerunner version` uses `runtime/debug.ReadBuildInfo` when the linker did not set a version. `go install github.com/douglops/firerunner/cmd/firerunner@v0.2.2` prints the module version, and the short VCS revision when the build recorded one. GoReleaser still sets `-X github.com/douglops/firerunner/internal/cli.Version`. The Dockerfile build takes the same ldflag through `VERSION` (default `dev`).
- The README has an Install section: Go 1.26.11, release archives with `checksums.txt`, `go install`, Docker, and the composite Action.
- Examples and the `ruleset.yaml` and `tests.yaml` files from `firerunner init` start with a `yaml-language-server` modeline. The schema `$id` is `https://raw.githubusercontent.com/douglops/firerunner/main/schema/firerunner-v1.schema.json`.

### Changed

- `matches` still records that Go RE2 and the Rust regex crate can disagree. `firerunner test` prints that note once per run.
- `firerunner import` validates the normalized YAML before writing it. Validation errors are printed and the command exits 1 without writing the document. A custom ruleset with no phase entry point fails that check (`/spec/phases`). Warnings are still written. Exit 2 remains usage.

### Fixed

- JUnit failure bodies count the failed or inconclusive case. A failed case no longer ends with `0 passed, 0 failed, 0 inconclusive`.
- The live `--dry-run` example uses the zone id and hostname `firerunner init` writes (`0123456789abcdef0123456789abcdef` and `example.com`) and that project's `scope.yaml`.

## [0.2.1] - 2026-12-07

### Fixed

- `firerunner test`, `lint`, `diff`, and `validate` check a TestSuite after YAML and Terraform rulesets are both loaded. A suite whose `spec.ruleset` matches none of them is bound to the only loaded ruleset, with a warning, so `firerunner test testdata/terraform/shop.v5.tf examples/shop.tests.yaml` passes. `firerunner test --ruleset NAME` binds every suite to that ruleset when more than one was loaded. A suite that names `shop.v5` matches the imported file with no warning.
- A rate-limit rule whose expression is conclusively false is a non-match even when its counting expression is unknown, such as `http.response.code eq 401` on a request that sets no response. A case or step may set `response.code` (100–599) so that counting expression can be conclusive. The field is optional and `apiVersion` stays `firerunner/v1`.
- Terraform import warns when `action_parameters` is a list of more than one element, or more than one block, and marks the rule `unknown` instead of dropping the parameters. A test that evaluates the rule is inconclusive.
- The composite Action uploads JUnit and SARIF artifacts when the firerunner command fails. Action inputs and `github.base_ref` are passed into the run script as environment variables.
- `in` against a bare string, such as `http.request.method in "GET"`, is a validation error with file and line. Cloudflare requires a set `{...}` or a list `$name` on the right. A bare CIDR still parses. `in $list` still parses and evaluates as `unknown`.

## [0.2.0] - 2026-12-07

### Added

- `firerunner diff` compares a base and a head ruleset from a path or a git revision, including YAML and Terraform. It lists added, removed, and modified rules, shadowed or dead rules that lint newly reports, and every test case whose final action or deciding rule changed. `--probes` replays the cases `init --from` would write, except skipped TODO placeholders. `--format` is text, markdown, or json. `--junit` and `--sarif` use the existing report shapes. `--trace` includes the offline traces. Exit 0 when no verdict changed. Exit 3 with `--fail-on-change` when one did. See [docs/DESIGN.md](docs/DESIGN.md#behavior-diff).
- The composite Action accepts `pr-summary: true`. On a pull request it diffs the base commit against `HEAD`, writes the markdown to the step summary, and updates one sticky comment. A fork pull request keeps the step summary and does not call the comment API. `command: diff` runs the same comparison on paths. Callers pin `douglops/firerunner@v0.2.0`. The Action still has no live-mode input.
- `firerunner init` writes a commented ruleset, a passing test suite, a `scope.yaml` allowlist template, and `.github/workflows/firerunner.yml`. The workflow pins `douglops/firerunner@v0.2.0`, does not run live mode, and does not contain a token. `scope.yaml` is not loaded by `validate`, `test`, or `lint`.
- `firerunner init --from` reads a ruleset, a Terraform file or directory, or a cf-terraforming export and drafts a matching request per rule, plus a near miss when that is feasible. A request it cannot synthesize is a skipped case with a `TODO`, not a guess. Skipped cases do not fail `firerunner test`. Rate-limit rules become sequences. `--free-plan` writes period 10 and does not rewrite rules passed to `--from`.
- `firerunner validate --plan free` warns, and `firerunner lint --plan free` reports heuristic findings, for four refusals observed on a Cloudflare Free zone: the `log` action, `cf.bot_management.score`, a rate-limit `period` other than 10, and executing or skipping managed ruleset `efb7b8c949ac4650a09736fc376e9aee`. That list is not a complete plan matrix.
- Test cases may set `skip: true`. `firerunner test` records them and does not evaluate them. Live mode does not send them.
- Opt-in live mode on `firerunner test --live`. It deploys zone entry points to a zone you name, replays each test request, and reports the expected action, the offline verdict, and the live outcome. Divergence is separate from an expectation failure, including in JUnit. `--dry-run` prints the plan and sends nothing. The zone is snapshotted and restored, including after a failure or an interrupt. The token is `CLOUDFLARE_API_TOKEN` only. The GitHub Action stays offline. See [docs/DESIGN.md](docs/DESIGN.md#live-mode).

### Changed

- When no firewall event arrives within `--event-wait` and the HTTP response shows no block or challenge, a live outcome is `allow` only if the expectation and the offline verdict are both a plain `allow`. Log and skip, including an offline allow that came from a skip, are inconclusive (`no event observed`) so a late event is not reported as a match or a divergence.
- Live snapshot and deploy only touch zone phases the ruleset would write. A missing entry point (`404` or error code 10003) is an empty snapshot. An unknown phase is skipped instead of aborting the run, and a refused PUT restores phases already written and names the phase, the rules, and Cloudflare's message. `--skip-unsupported` drops the refused rules and marks cases those rules decided inconclusive.

## [0.1.1] - 2026-12-06

### Fixed

- The GitHub Action now builds Firerunner from its own checkout (`github.action_path`) instead of the caller's workspace, so it works from other repositories. v0.1.0's Action only worked inside this repo.
- CI runs the Action from a subfolder, the way an outside repository calls it.

### Added

- Marketplace branding and author in `action.yml`.

## [0.1.0] - 2026-12-06

First public release. Offline evaluation of stacked Cloudflare WAF configuration, milestones M0 through M4 in [docs/ROADMAP.md](docs/ROADMAP.md). Live mode (M5) is not included. There is no Cloudflare API client and no token flag.

### Validate and schema

- Go CLI for `firerunner/v1` Ruleset and TestSuite documents. `firerunner validate` checks the generated JSON Schema, the semantic rules, and every Rules language expression. A broken document names the file, line, and field (#2).
- `schema/firerunner-v1.schema.json` is generated from `internal/model`.
- Distroless static image. Local `.env` files are gitignored (#1).

### Rules language and tests

- Pure-Go Rules language subset. `unknown` does not match and does not prove a non-match (#3, #11).
- `firerunner test` walks Cloudflare's phase order, account entry point then zone entry point, including terminating actions, `log`, skip, rate-limit replay, and managed-rule stubs (#4).
- A threshold of 5 trips on the 6th counted request. A partial managed catalog is inconclusive, which is not a pass.
- `--junit` writes JUnit XML (#9).

### Terraform import

- `firerunner import` reads `cloudflare_ruleset` from provider v4 (repeated blocks) and v5 (lists), including action parameters, logging, overrides, and rate-limit objects (#7, #12).
- Legacy `cloudflare_filter` / `cloudflare_firewall_rule` and `cloudflare_rate_limit` map onto v1 rules. A value that cannot be reduced stays as written and is marked `unknown` (#7).

### Lint, CI, and the Action

- `firerunner lint` reports unreachable, shadowed, overlapping, and over-broad rules. Each finding is `proven` or `heuristic`. `--sarif` writes SARIF (#8, #9).
- Composite GitHub Action with no live-mode input. It builds the binary from the checked-out ref (#9).
- Fuzz targets for the parser and the HCL importer, and golden CLI output (#14).
- CI runs `govulncheck`. Actions are pinned by commit SHA (#16).
- README, design notes, schema reference, and contributor docs (#6, #10, #15).

### Distribution

- GoReleaser publishes linux, darwin, and windows archives for amd64 and arm64, plus `checksums.txt` and an SBOM per archive, from `.github/workflows/release.yml` when a `v*` tag is pushed.
- Apache License, Version 2.0. Copyright 2024-2026 Doug Oliveira (douglops).

Work merged for this release: #1, #2, #3, #4, #6, #7, #8, #9, #10, #11, #12, #14, #15, and #16.

[Unreleased]: https://github.com/douglops/firerunner/compare/v0.2.2...HEAD
[0.2.2]: https://github.com/douglops/firerunner/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/douglops/firerunner/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/douglops/firerunner/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/douglops/firerunner/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/douglops/firerunner/releases/tag/v0.1.0
