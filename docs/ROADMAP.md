# Firerunner roadmap

Each slice below is one reviewable pull request. Milestone acceptance is the sum of its slices. M0 is the scaffold this repository contains now.

Dates are not estimated. A slice is sized by the code it touches: one package boundary, fixtures checked in with the change, and no new Cloudflare behavior beyond what [DESIGN.md](DESIGN.md) already says.

## M0 — Scaffold

This pull request.

Acceptance:

- The TypeScript stub, committed `dist/`, package files, and Node Dockerfile are gone.
- `go build ./...` and `go test ./...` pass.
- `firerunner validate examples` exits 0 on `examples/shop.ruleset.yaml` and `examples/shop.tests.yaml`.
- `firerunner validate` on a broken document exits 1 and names the file, line, and field.
- `test`, `import`, and `lint` exist, print the milestone that will implement them, and exit 2.
- `schema/firerunner-v1.schema.json` is generated from `internal/model`, and a test fails if it drifts.
- CI runs `go vet`, `go test`, and golangci-lint.
- The Dockerfile builds a distroless static binary. Live mode is not implemented.

## M1 — Model, evaluator, test runner

The rate-limit comparison, the account-level skip, and partial-stub results are decided in DESIGN.md. M1a can start immediately.

### M1a — Rules language subset

New package `internal/rules`. Pure Go parser and evaluator for the subset named in the design. A table test for `eq`, `ne`, `contains`, `in`, `and`, `or`, `not`, parentheses, and `starts_with`, over the request fields the model already stores. A field or function outside the subset returns `unknown` and does not return false. No cgo.

Acceptance:

- [x] The table tests pass, and an expression that mentions an `unresolved` ref evaluates to `unknown`.

### M1b — Phase walk

New package `internal/engine`. Walk phases, account entry point then zone entry point, then rules. Implement terminating actions, including legacy `allow`, plus `log` and skip (`ruleset: current`, `phase: current`, `phases`, `products` recorded only, `rulesets`, `rules`). An account skip stays on account rules unless `account_phases_propagate_to_zone` is true. An account exception does not skip zone managed rules.

Acceptance:

- [x] The shop cases that do not depend on the rate-limit counter or on a managed-rule match pass under `firerunner test`. A skip of `http_request_firewall_managed` keeps a partial stub from making the result inconclusive.

### M1c — Rate-limit replay

Extend the engine with counters over `sequence` steps. Default to a fixed window. Trip when the count is greater than `requests_per_period`. Honor `rate_limit.window: sliding` on the suite or the case. Warn when the case result depends on that choice. Include `mitigation_timeout` of 0 and of a positive number. Missing `colo` warns and uses one synthetic colo.

Acceptance:

- [x] The shop login sequence passes (the 6th POST trips a threshold of 5). A second fixture shows that the 5th request does not trip, and a sliding-window fixture warns when its result would differ. A counting expression that reads `http.response.code` does not mitigate the same step.

### M1d — Managed stubs and overrides

Apply rule, category, and ruleset overrides with the documented precedence. `complete: false` yields status `inconclusive` when the request still executes that ruleset. That status is not a pass. `expression_status: unknown` never matches.

Acceptance:

- [x] Unit tests for precedence, including two category overrides on one rule. A request to `/wp-login.php` in the shop ruleset is `inconclusive`, not `allow` and not a pass. `firerunner test` exits 1 when any case failed or was inconclusive, and 0 when every case passed.

## M2 — Terraform import

Add `github.com/hashicorp/hcl/v2`. `firerunner import` reads files and directories and writes v1 YAML to stdout. No network.

### M2a — `cloudflare_ruleset` v4 and v5

Parse repeated `rules` blocks and `rules = [...]`. Map action parameters, logging, and rate limit objects, including the one-element list form. A longer list warns and marks the value `unknown`. Variables, locals, and dynamic blocks that cannot be reduced become `unresolved` entries. The expression text is not rewritten with a guessed literal.

Acceptance:

- [x] Fixture pairs under `testdata/terraform/` for one v4 file and one v5 file of the shop ruleset, each importing to a document that `firerunner validate` accepts. A fixture with `var.office_cidr` warns and sets `marker: unknown`. The v4, v5, and YAML forms produce the same test results.

### M2b — Legacy rate limit and firewall rules

Map `cloudflare_filter` plus `cloudflare_firewall_rule`, and `cloudflare_rate_limit`, using the table in the design. Do not translate `url_pattern` globs into Rules language. Order firewall rules by priority, lower number first, and warn on ties. Add the optional `legacy` object to the schema in this PR if a raw field has nowhere else to go, and regenerate the schema.

Acceptance:

- [x] One fixture for each legacy resource. `bypass` becomes `skip` with the same products. `ban` becomes `block`. `simulate` becomes `log`. `correlate.by = "nat"` is `unknown`.

## M3 — Analysis

`firerunner lint` reads a ruleset and writes findings. Each finding has a stable rule id, a `proven` or `heuristic` label, and a source location.

### M3a — Proven checks

Unreachable rules (disabled, or behind an earlier `true` skip of the rest of the entry point or phase) and shadows that a small solver can prove inside the M1a grammar. `unknown` blocks a proven claim.

Acceptance:

- [x] Fixtures for a `true` skip that shadows the next rule, a disabled rule, and an `unknown` expression that must not be reported as proven.

### M3b — Heuristic checks

Overlap and over-broad skip, always labeled heuristic. The patterns that count as over-broad are listed in the PR, starting with the ones in the design.

Acceptance:

- [x] The shop `skip-healthz` rule is not flagged as over-broad (it names a path and a CIDR). A skip with expression `true` is flagged proven. A skip of every phase with a wide expression is flagged heuristic. Wide means a single method check, a CIDR of `0.0.0.0/0` or `::/0`, or one comparison with no `and`/`or`.

## M4 — CI outputs and the GitHub Action

### M4a — JUnit and SARIF

`--junit` on `test` and `--sarif` on `lint`. Exit codes stay 0, 1, and 2 as in the design. SARIF rule ids include the proven or heuristic label.

Acceptance:

- [x] A failing shop-style case produces a JUnit file with that case name, and a lint finding produces a SARIF result with the YAML line.

### M4b — GitHub Action

`action.yml` runs the released binary, uploads JUnit and SARIF, and has no live-mode input. The workflow that publishes the binary can be a follow-up if release plumbing is larger than the action itself. Keep the action's workflow_dispatch story out of this PR; live mode is M5.

Acceptance:

- [x] A workflow in this repo uses the action on the examples and on a fixture that fails, and the failure is a failed check rather than a crash.

## M5 — Live mode

One PR, only if the guardrails in the design are implemented together. `--live` is off by default. A zone that is not on the allowlist exits 2 before a socket opens. Requests go only to the allowlisted hostname. Redirects are not followed. A rate cap and a total cap are on by default. `--dry-run` sends nothing. There is no Cloudflare API client in this PR.

Acceptance: tests with a local HTTP server show that a host outside the allowlist is refused, a dry run performs no request, and a live run against the local server logs method, URL, and status. The CI workflow does not gain a pull_request job that calls a real zone.
