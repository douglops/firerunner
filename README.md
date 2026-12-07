<p align="center"><img src="docs/assets/firerunner-banner.jpg" alt="Firerunner" width="720"></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache_2.0-blue" alt="License: Apache-2.0"></a>
  <a href="https://github.com/douglops/firerunner/actions/workflows/ci.yml"><img src="https://github.com/douglops/firerunner/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
</p>

# Firerunner

Firerunner tells you what a stacked Cloudflare WAF configuration will do to a request before that configuration reaches production.

Custom rules, rate limiting rules, managed rulesets and their overrides, and skip rules run in Cloudflare's phase order. Account entry points run before zone entry points. The default is offline: `validate`, `test` without `--live`, `import`, `lint`, `init`, and `diff` do not call the Cloudflare API, do not read a dotenv file, and do not take a token. `firerunner test --live` is opt-in and is described below.

## Install

Firerunner needs **Go 1.26.11 or newer**. That is the version in `go.mod`, and it is the version CI uses.

### GitHub release

[Release v0.2.1](https://github.com/douglops/firerunner/releases/tag/v0.2.1) publishes `checksums.txt` and archives for linux, darwin, and windows, on amd64 and arm64. Archive names look like `firerunner_0.2.1_linux_amd64.tar.gz`. Windows archives are `.zip`. Download the archive for your machine and check it against `checksums.txt` before you unpack it.

```sh
ver=0.2.1
asset="firerunner_${ver}_linux_amd64.tar.gz"
curl -fsSL -O "https://github.com/douglops/firerunner/releases/download/v${ver}/checksums.txt"
curl -fsSL -O "https://github.com/douglops/firerunner/releases/download/v${ver}/${asset}"
grep " ${asset}$" checksums.txt | sha256sum -c -
tar -xzf "${asset}"
./firerunner version
```

`sha256sum -c` reads the matching line from `checksums.txt`. The same file lists the other archives and the SBOM for each one. A checksum mismatch means the download is not the published archive.

### Go install

```sh
go install github.com/douglops/firerunner/cmd/firerunner@latest
```

`@v0.2.1` installs that release instead of the latest tag. `go install` does not set the GoReleaser ldflag, so `firerunner version` prints the main module version from the build, for example `v0.2.1`, and the short VCS revision when the build recorded one. A binary from GoReleaser prints the version passed with `-X github.com/douglops/firerunner/internal/cli.Version`. When the build info has no module version, the command prints `dev`, plus that revision when one is present.

### Docker

```sh
docker build -t firerunner .
docker run --rm -v "$PWD:/work" -w /work firerunner test examples
```

The image is distroless and the entrypoint is `firerunner`. `--build-arg VERSION=0.2.1` sets the same version ldflag GoReleaser uses. Without that argument the binary prints `dev`.

### GitHub Action

```yaml
- uses: douglops/firerunner@v0.2.1
  with:
    command: test
    paths: examples
```

The Action builds Firerunner from the ref GitHub checks out. It has no live-mode input. The [CI](#ci) section shows JUnit, SARIF, and the pull-request diff comment.

## See it in action

<p align="center"><img src="docs/demo/test.gif" alt="Terminal recording of firerunner test on the shop ruleset. The office health check passes because skip-healthz skips the later rules. A sqlmap request on /admin passes because block-scanners blocks it. A homepage that was expected to be blocked fails, and the trace shows the request was allowed." width="880"></p>

The shop ruleset, with one expectation that is wrong on purpose. `skip-healthz` skips the rest of the custom ruleset, rate limiting, and managed rules. An admin scanner is logged and then `block-scanners` blocks it. The homepage does not match that rule, so the case fails and the trace stays on screen.

Lint, init, diff, a cf-terraforming import, and a live `--dry-run` are in [docs/demo/README.md](docs/demo/README.md). `make demos` records them again. The live recording uses the documentation zone id and sends nothing.

## Status

| Command | What it does |
| --- | --- |
| `firerunner validate` | Checks `firerunner/v1` YAML against the generated JSON Schema and the semantic rules, and parses every Rules language expression |
| `firerunner test` | Evaluates each case through the phase pipeline. `--junit` writes JUnit XML. `--live` is off unless you pass it |
| `firerunner import` | Reads Terraform HCL and writes v1 YAML. `test`, `lint`, and `diff` also load `.tf` files in the paths you pass |
| `firerunner lint` | Reports unreachable, shadowed, overlapping, and over-broad rules. `--sarif` writes SARIF. Each finding is `proven` or `heuristic`. `--plan free` adds Free-plan refusals |
| `firerunner init` | Writes a starter project, or drafts tests from a ruleset or Terraform export. `--free-plan` avoids features a Free plan refuses |
| `firerunner diff` | Compares two rulesets and the same test traffic. Lists rule edits, new shadowed or dead rules, and cases whose action or deciding rule changed |

Exit codes: **0** success (warnings allowed; `inconclusive` is not a success, and a live divergence is not a success; `diff` exits 0 when no verdict changed), **1** a failed or inconclusive test, a live divergence, a live restore failure, a lint finding, a schema or semantic error, or `firerunner import` when the normalized YAML does not validate, **2** usage, a refused live-mode guardrail, or another configuration error, **3** `diff --fail-on-change` when a verdict changed.

## Quickstart

```sh
go build -o bin/firerunner ./cmd/firerunner
./bin/firerunner version
./bin/firerunner init examples-starter
./bin/firerunner init --free-plan examples-free
./bin/firerunner init --from examples-starter/ruleset.yaml examples-from
./bin/firerunner validate examples
./bin/firerunner test examples
./bin/firerunner lint examples
./bin/firerunner diff --base main --head HEAD examples
```

`firerunner test examples` passes. The login sequence warns, and still passes, because the 5th POST would have been challenged if the comparison were `>=` instead of `>`.

A broken document names the file, line, and field:

```text
error: testdata/invalid/missing-action.yaml:15:15: /spec/phases/0/entrypoints/0/rules/0: missing property 'action'
```

## YAML

Two documents, `Ruleset` and `TestSuite`. The shop example is the normative one: `examples/shop.ruleset.yaml` and `examples/shop.tests.yaml`. The field reference is [docs/SCHEMA.md](docs/SCHEMA.md). The behavior is [docs/DESIGN.md](docs/DESIGN.md).

```yaml
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: shop-example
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
            - ref: block-scanners
              expression: 'http.user_agent contains "sqlmap"'
              action: block
```

```yaml
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: shop-example-tests
spec:
  ruleset: shop-example
  cases:
    - name: scanner is blocked
      request:
        method: GET
        url: https://shop.example.com/
        headers:
          user-agent: sqlmap/1.8
      expect:
        action: block
        rule: block-scanners
```

## Terraform

`firerunner import` reads provider v4 blocks and v5 lists, plus legacy `cloudflare_filter` / `cloudflare_firewall_rule` and `cloudflare_rate_limit`. A value that cannot be reduced stays as written and is marked `unknown`. A multi-element `action_parameters` list warns, does not guess the parameters, and marks the rule `unknown`, so a test that evaluates it is inconclusive. HCL has a zone id, not a hostname, so pass `--zone` when you want `spec.zone.name` to be the hostname.

The normalized YAML is validated before it is written. Validation errors are printed and the command exits **1** without writing the document. Warnings are printed and the document is still written. Exit **2** is usage, including a path with no ruleset.

```sh
./bin/firerunner import --zone shop.example.com testdata/terraform/shop.v5.tf
./bin/firerunner test testdata/terraform/shop.v5.tf examples/shop.tests.yaml
```

The v4 file, the v5 file, and the YAML example produce the same test results. `test`, `lint`, `diff`, and `validate` load Terraform and YAML first, then check `spec.ruleset`. `shop.v5.tf` imports as `shop.v5`. The suite names `shop-example`. When that is the only ruleset in the run, the suite is bound to it and firerunner warns. The cases still pass. A suite that already names `shop.v5`, including one written by `init --from` for that file, matches with no warning. `firerunner test --ruleset NAME` binds every suite to NAME when more than one ruleset was loaded.

## Sample output

`firerunner test examples` prints this for the healthcheck. The trace is the whole decision, not a summary:

```text
PASS  healthcheck from the office range is skipped
  request  allow rule skip-healthz
  trace:
    match skip-healthz shop.ruleset.yaml:19 skip
    skip skip-healthz ruleset current
    skip skip-healthz phase http_ratelimit
    skip skip-healthz phase http_request_firewall_managed
    skipped log-admin-probes shop.ruleset.yaml:31 ruleset current
    skipped block-scanners shop.ruleset.yaml:36 ruleset current
    skipped challenge-login-bots shop.ruleset.yaml:41 ruleset current
    skip http_ratelimit skipped
    skip http_request_firewall_managed skipped
    final allow by skip-healthz
```

The login sequence ends like this. The same warning is also printed on stderr.

```text
  step 6  managed_challenge rule login-rate-limit
  trace:
    nomatch skip-healthz shop.ruleset.yaml:19
    nomatch log-admin-probes shop.ruleset.yaml:31
    nomatch block-scanners shop.ruleset.yaml:36
    nomatch challenge-login-bots shop.ruleset.yaml:41
    rate login-rate-limit shop.ruleset.yaml:53 managed_challenge count 6 > 5
    stop login-rate-limit managed_challenge later phases do not run
    final managed_challenge by login-rate-limit
  warning: case "sixth login POST in a minute is rate limited" would differ if the threshold were count >= requests_per_period: step 5 allow vs managed_challenge
7 passed, 0 failed, 0 inconclusive
```

`PASS`, `FAIL`, `INCONCLUSIVE`, and `SKIP` are colored when stdout is a terminal. `NO_COLOR` or `--no-color` leaves the text plain. `firerunner version` prints the linker version when GoReleaser set one. Otherwise it prints the main module version from the build, or `dev` when that version is missing. A recorded VCS revision is included.

## Init

`firerunner init` writes four files and refuses to overwrite them unless `--force` is set:

| File | What it is |
| --- | --- |
| `ruleset.yaml` | A commented custom rule, a skip, and a login rate limit. `firerunner test` on the directory passes |
| `tests.yaml` | The cases for that ruleset |
| `scope.yaml` | A live-mode allowlist template. `validate`, `test`, `lint`, and `diff` do not load this filename |
| `.github/workflows/firerunner.yml` | The composite Action pinned at `douglops/firerunner@v0.2.1`. Live mode stays off. A token is not stored in the file |

`--free-plan` is the same project with rate-limit `period: 10`. A Cloudflare Free zone refused the `log` action, the field `cf.bot_management.score`, any rate-limit period other than 10, and executing or skipping managed ruleset `efb7b8c949ac4650a09736fc376e9aee`. `firerunner lint --plan free` reports those as heuristic findings. `firerunner validate --plan free` prints the same checks as warnings and still exits 0. The list is not a complete plan matrix.

`firerunner init --from` reads a `firerunner/v1` ruleset, a `.tf` file, a directory of Terraform, or a cf-terraforming export. For each rule it tries to build a request that matches (the expected action is the rule's action, and the expected rule is that ref) and a near miss that does not. Skip becomes `allow`. A rate-limit rule becomes a sequence that trips on the request after `requests_per_period`. When the expression cannot be turned into a request, or the only requests are inconclusive, the case is written with `skip: true` and a `TODO` instead of a guess. Those cases do not fail `firerunner test`, and live mode does not send them.

```sh
./bin/firerunner init --from testdata/terraform/shop.v5.tf --zone shop.example.com shop-from
./bin/firerunner test shop-from
```

A wrong expectation exits 1 and prints the trace: which rules matched, which were skipped, and the final action.

## Diff

`firerunner diff` loads a base ruleset and a head ruleset, then plays the same requests on both. `--base` and `--head` are a directory or file, a git revision, or `revision:path`. A path that exists is read from disk. A bare revision needs repository paths after the flags; those paths are read with `git show`. YAML and Terraform both load. The command does not call Cloudflare.

```sh
./bin/firerunner diff --base main --head HEAD examples
./bin/firerunner diff --base testdata/diff/base --head testdata/diff/head testdata/diff/traffic.yaml
./bin/firerunner diff --base examples/shop.ruleset.yaml --head examples/shop.ruleset.yaml --probes --format markdown
```

The report lists rules that were added, removed, or edited (expression, action, enabled, rate limit, phase, or order among rules that exist on both sides). It also lists shadowed or unreachable rules that `firerunner lint` reports on the head and did not report on the base. A case is listed when its final action or deciding rule changes. `--trace` adds the offline traces. `--probes` replays the cases `init --from` would write, except skipped TODO placeholders. `--format` is `text`, `markdown`, or `json`. `--junit` records verdict changes as failures. `--sarif` uses the same SARIF shape as lint.

Exit 0 when no verdict changed, even if rules were edited. Exit 3 when a verdict changed and `--fail-on-change` is set. Exit 1 is an invalid document. Exit 2 is usage. `testdata/diff` is the fixture: nikto and `/admin` change verdict, and `dead-admin` is newly shadowed.

`--format markdown` is the sticky pull-request comment. The verdict table stays visible. Rule edits and new lint findings sit in collapsible sections.

```markdown
<!-- firerunner-diff -->
## Firerunner diff

Offline comparison of `testdata/diff/base` and `testdata/diff/head`. No Cloudflare request was sent.

| | |
| --- | ---: |
| Rules added | 2 |
| Rules removed | 1 |
| Rules modified | 1 |
| Newly shadowed or dead | 1 |
| Cases compared | 4 |
| Verdicts changed | 2 |

| Case | Base | Head |
| --- | --- | --- |
| shop-diff-traffic / admin path | allow | block by block-admin |
| shop-diff-traffic / nikto reaches the origin on the base | allow | block by block-scanners |
```

## CI

`.github/workflows/ci.yml` runs `go vet`, `go test`, short fuzz targets, `govulncheck`, and golangci-lint. The action workflow runs this repository's composite action on `examples/` and uploads SARIF to code scanning when the repository is public or `FIRERUNNER_CODE_SCANNING` is set. It also runs `diff` on `testdata/diff` and, on pull requests, posts the diff summary comment via `pr-summary`.

The composite action in `action.yml` has no live-mode input. It builds the binary from the ref GitHub checks out and does not call Cloudflare. `pr-summary: true` diffs the pull request base against `HEAD`, writes `$GITHUB_STEP_SUMMARY`, and updates one comment marked `<!-- firerunner-diff -->`. A fork pull request skips the comment and keeps the step summary. That job needs `pull-requests: write` and a full checkout (`fetch-depth: 0`). `.goreleaser.yaml` builds the release archives, and `.github/workflows/release.yml` publishes them to GitHub Releases when a `v*` tag is pushed. Workflows in this repository pin third-party Actions by commit SHA. The snippets below use tags so they are short to read; pin those Actions by commit SHA in a workflow you run.

```yaml
- uses: actions/checkout@v4
- uses: douglops/firerunner@v0.2.1
  with:
    command: test
    paths: examples
    junit: firerunner-junit.xml
```

```yaml
permissions:
  contents: read
  pull-requests: write
steps:
  - uses: actions/checkout@v4
    with:
      fetch-depth: 0
  - uses: douglops/firerunner@v0.2.1
    with:
      pr-summary: true
      paths: examples
```

`command` is `test`, `lint`, or `diff`. `junit` and `sarif` are optional paths. The action uploads those files as artifacts when they are set, including when the command fails. `pr-summary` runs only on `pull_request`. `base` and `head` override the commits. `fail-on-change` exits 3 when a verdict changed. `probes` adds the `init --from` cases. Inputs are passed into the action script as environment variables.

## Limitations

- The Rules language subset is pure Go. Syntax outside that subset, and a request field the case did not set, evaluates as `unknown`. `unknown` does not match and does not prove a non-match. A test that depends on it is `inconclusive`. `in` requires a set `{...}`, a list `$name`, or a bare CIDR. `http.request.method in "GET"` is a validation error. `matches` uses Go's RE2 engine. `firerunner test` prints that once per run.
- A managed ruleset with `complete: false` is `inconclusive` when the request still executes it. A partial catalog is not evidence that an unlisted rule missed.
- Rate-limit windows default to a fixed window aligned to the Unix epoch. The runner warns when a sliding window or a `>=` comparison would change the result. Cloudflare does not document that alignment.
- `requests_to_origin: true` still counts every request. The test model has no cache status.
- A counting expression that reads `http.response.code` does not mitigate the same step. Set `response.code` (100–599) on the request when the count should be conclusive. Omitting it leaves the field `unknown`. A rate-limit rule whose expression is false is a non-match even when the counting expression is `unknown`.
- Legacy products named by a skip are recorded and not simulated.
- Live mode does not deploy account entry points, does not replay fixture timestamps or rate-limit periods, and cannot set `ip`, country, ASN, colo, or bot score on the request the edge sees. If no security event arrives within `--event-wait` and the response shows no block or challenge, log and skip are inconclusive rather than `allow`. A plain allow on both sides can stay allow. A phase entry point that did not exist is restored as an empty rules array. Those gaps are in [docs/DESIGN.md](docs/DESIGN.md#what-live-mode-does-not-decide).

## Live mode

Live mode checks the offline verdict against a zone you already control. It is off unless you pass `--live`. You name the zone id and the hostname, both of which must be listed together in a scope file. `--confirm-live` is required before anything is sent. `--dry-run` prints the `PUT` bodies and the rewritten requests and does not read a token.

`firerunner init` writes `scope.yaml` for the documentation zone id `0123456789abcdef0123456789abcdef` and the hostname `example.com`, which is the default `spec.zone.name`. `--dry-run` sends nothing.

```sh
firerunner init starter
firerunner test starter --live --dry-run \
  --zone 0123456789abcdef0123456789abcdef \
  --hostname example.com \
  --scope starter/scope.yaml
```

The scope file from that `init` looks like this:

```yaml
zones:
  - id: "0123456789abcdef0123456789abcdef"
    hostnames:
      - "example.com"
```

A real run reads `CLOUDFLARE_API_TOKEN` from the environment. Do not pass the token as a flag. Scope it to the test zone with Zone > WAF: Edit and Zone > Analytics: Read. Do not grant Account > WAF: Edit, Account > Firewall Access Rules: Edit, or Account > Rulesets: Edit. The run snapshots the phases it will write, refuses one of those phases that already has rules unless you pass `--override-existing`, and treats a missing entry point (HTTP 404 or error code 10003) as empty. A phase the zone does not support is skipped. A refused update restores what was already written and prints Cloudflare's message. `--skip-unsupported` drops the refused rules and marks the cases they decided inconclusive. Requests go out at 1 request per second (`--rps`), capped at 40 requests by default (`--max-requests`, 100 max), and the snapshot is restored on success, failure, and interrupt.

The report has three columns: expected, offline, and live. `DIVERGENCE` means the offline engine and Cloudflare disagreed. `FAIL` means the live outcome missed the expectation. A case can be both. `--junit` records the same fields.

```sh
export CLOUDFLARE_API_TOKEN=...   # not committed; .env is not read
firerunner test starter --live --confirm-live \
  --zone 0123456789abcdef0123456789abcdef \
  --hostname example.com \
  --scope starter/scope.yaml \
  --junit live-junit.xml
```

Use a zone that exists for this purpose. The examples talk about `shop.example.com` and a documentation zone id. Point `--hostname` at a hostname on your test zone. The case URLs are rewritten to that host. The safety rules and the Cloudflare behaviors this mode does not guess are in [docs/DESIGN.md](docs/DESIGN.md#live-mode).

## Development

```sh
make test
make vet
make lint
make schema
make demos
```

`make schema` rewrites `schema/firerunner-v1.schema.json` from the Go types. `go test` fails if that file drifts. `make demos` rebuilds the GIFs in [docs/demo/](docs/demo/README.md). It needs [VHS](https://github.com/charmbracelet/vhs) 0.10.0, ttyd, ffmpeg, and gifsicle.

```sh
docker build -t firerunner .
docker run --rm -v "$PWD:/work" -w /work firerunner test examples
```

See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [AGENTS.md](AGENTS.md).

## License

Firerunner is licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2024-2026 Doug Oliveira (douglops). Attribution for this project and its third-party modules is in [NOTICE](NOTICE).
