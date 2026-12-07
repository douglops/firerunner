# Agent guide

Firerunner is a Go CLI for stacked Cloudflare WAF configuration. It loads custom rules, rate limiting, managed rulesets, and skip rules from `firerunner/v1` YAML or Terraform HCL and reports what a request sequence would do. Offline commands do not call the Cloudflare API. `firerunner test --live` is opt-in and deploys only to a zone named on the command line and listed in a scope file.

## Hard rules

- Never commit secrets. `.env` is gitignored. `.env.example` is the only dotenv file in git, and its values stay empty.
- Default to offline evaluation. `validate`, `test` without `--live`, `import`, and `lint` do not open a socket. The GitHub Action has no live-mode input.
- Never send live traffic to or modify any Cloudflare zone unless the owner explicitly names and authorizes it in writing. Tests use a fake API and `shop.example.com`. Do not put a real token or a real zone id in the repo.
- Never test third-party or employer domains. Fixtures use `shop.example.com` and public documentation ids.
- Prefer pull requests over direct pushes. Keep branches clean: the owner uses GitButler (`but`) locally. Do not rebase, amend, or force-push a branch that has already been pushed.
- Stacked pull requests cannot be merged through the plain REST merge endpoint (`POST /repos/{owner}/{repo}/pulls/{pull_number}/merge` returns 403). Use the async merge endpoint or the GitHub UI.
- Known semantic gaps and TODOs are in [docs/DESIGN.md](docs/DESIGN.md). Do not invent a Cloudflare behavior the docs leave open. Link the gap from the code comment and from the design note.

Read these sections of the design before changing evaluation:

- [Engine semantics](docs/DESIGN.md#engine-semantics) (`unknown`, the grammar, RE2 versus the Rust regex crate, inclusive ranges)
- [What the runner decides](docs/DESIGN.md#what-the-runner-decides) (Unix-epoch window alignment, mitigation-timeout boundary, managed-ruleset order, `requests_to_origin`)
- [Live mode](docs/DESIGN.md#live-mode) and [Live mode guardrails](docs/DESIGN.md#live-mode-guardrails). `account_phases_propagate_to_zone` is still unchecked; live mode refuses the run when it is true.
- [Open questions](docs/DESIGN.md#open-questions)

## Architecture

| Path | Role |
| --- | --- |
| `cmd/firerunner` | Process entry. Calls `internal/cli.Main`. |
| `cmd/gen-schema` | Writes `schema/firerunner-v1.schema.json` from the Go types. |
| `internal/cli` | Cobra commands: `validate`, `test`, `import`, `lint`, `init`, `diff`, `version`. `init` scaffolds a project or drafts tests. `diff` compares two rulesets offline. Exit codes 0, 1, and 2, plus 3 for `diff --fail-on-change` when a verdict changed. |
| `internal/load` | YAML load, JSON Schema validation, source positions. Refuses `.env`. |
| `internal/model` | `firerunner/v1` types, cross-field checks, schema reflection. `APIVersion` is `firerunner/v1`. |
| `internal/rules` | Pure-Go Rules language parser and tri-state evaluator. No cgo, no wirefilter. |
| `internal/engine` | Phase walk, rate-limit replay, managed stubs, JUnit. |
| `internal/live` | Opt-in live mode. Scope file, snapshot and restore, deploy, replay, compare. Tests use `httptest` only. |
| `internal/diff` | Rule diff, verdict diff, markdown, JSON, JUnit, and SARIF. Git revisions via `git show`. No network. |
| `internal/lint` | Unreachable, shadowed, overlapping, and over-broad checks. SARIF. Each finding is `proven` or `heuristic`. |
| `internal/tfimport` | HCL import via `hashicorp/hcl/v2` only. No Terraform CLI and no Cloudflare API. |
| `schema/` | Generated JSON Schema, embedded for the loader. |
| `examples/` | Normative shop ruleset and tests. |
| `testdata/` | Invalid documents, Terraform fixtures, golden CLI output, SARIF schema. |
| `action.yml` | Composite Action. Builds from the checkout. No live-mode input. `pr-summary` posts an offline diff comment on pull requests. |
| `.goreleaser.yaml` | Release archives. Published by `.github/workflows/release.yml` on `v*` tags. |

Phase order, skip scope, and override precedence are specified in [docs/DESIGN.md](docs/DESIGN.md) and [docs/SCHEMA.md](docs/SCHEMA.md). The roadmap's milestone checklists are in [docs/ROADMAP.md](docs/ROADMAP.md).

## Build, test, lint, fuzz

Go 1.26.11 or newer. CI uses that version because earlier toolchains still fail `govulncheck`.

```sh
make build    # bin/firerunner
make test     # go test ./...
make vet      # go vet ./...
make lint     # golangci-lint run, config in .golangci.yml
make schema   # regenerate schema/firerunner-v1.schema.json
```

Fuzz targets CI runs for 10 seconds:

```sh
go test ./internal/rules -fuzz=FuzzParse -fuzztime=10s
go test ./internal/tfimport -fuzz=FuzzImportHCL -fuzztime=10s
```

`go test` fails when `schema/firerunner-v1.schema.json` drifts from `internal/model.SchemaJSON()`.

## Schema versioning

The only document version is `firerunner/v1` (`internal/model.APIVersion`). The schema id is `https://raw.githubusercontent.com/douglops/firerunner/main/schema/firerunner-v1.schema.json`. Unknown fields fail validation.

- Do not edit `schema/firerunner-v1.schema.json` by hand. Change the Go types and run `make schema`.
- A new optional field that does not change the meaning of existing documents stays on v1. Regenerate the schema and update [docs/SCHEMA.md](docs/SCHEMA.md). If the behavior is new, update [docs/DESIGN.md](docs/DESIGN.md) in the same change.
- A rename, a removal, a new required field, or a change in meaning is a new `apiVersion`. Add `firerunner/v2`, a new schema file, and a loader path that rejects v1 documents with a clear error or accepts both on purpose. Do not silently retcon v1.
- `TestSchemaMatchesFile` is the drift check. `TestSchemaIsStable` checks that reflection is deterministic.

## Adding a Rules language function

Follow [.agents/skills/rules-language/SKILL.md](.agents/skills/rules-language/SKILL.md).

The short version: declare arity in `knownFuncArity` (`internal/rules/parse.go`), implement it in `call` / `callScalar` (`internal/rules/eval.go`), propagate `unknown` and nil, and extend the table tests. A call this package does not implement parses and evaluates as `unknown`. `unknown` does not match and does not prove a non-match. `false and unknown` is false. `true or unknown` is true.

## Adding a Terraform resource shape

Follow [.agents/skills/add-terraform-resource/SKILL.md](.agents/skills/add-terraform-resource/SKILL.md).

The importer already accepts `cloudflare_ruleset`, `cloudflare_firewall_rule` (with `cloudflare_filter`), and `cloudflare_rate_limit`. Provider v4 uses nested blocks. Provider v5 uses objects and lists. `nestedOne` accepts one block, one object, or a one-element list. A longer list warns and is `unknown`. It is not merged.

## Golden tests

CLI goldens honor `UPDATE_GOLDEN=1` in `internal/cli/cli_test.go` (`TestExamplesGolden`):

```sh
UPDATE_GOLDEN=1 go test ./internal/cli -run TestExamplesGolden
```

That rewrites `testdata/golden/examples-test.stdout`, `examples-test.stderr`, `examples-test.junit.xml`, `examples-lint.stdout`, and `examples-lint.sarif`.

`testdata/golden/shop.txt` is compared by `TestShopGolden` in `internal/engine/behavior_test.go`. `UPDATE_GOLDEN` does not rewrite it. If the trace change is intended, replace that file with the new `Format(rep)` output and run the test again.

Read the diff before keeping it. Do not refresh a golden to hide a behavior change you did not mean.

## Release

Follow [.agents/skills/release/SKILL.md](.agents/skills/release/SKILL.md). Do not create a tag or a GitHub Release unless the owner asked for that release. Do not change repository visibility.

Before a tag, from a clean tree, with `syft` on `PATH`:

```sh
goreleaser check
goreleaser release --snapshot --clean
```

Pushing a `v*` tag runs `.github/workflows/release.yml`, which publishes archives, `checksums.txt`, and SBOMs. The Action usage example in the README is `douglops/firerunner@v0.2.1`.

## Skills

Procedures live in `.agents/skills/<name>/SKILL.md`. `.cursor/skills` is a symlink to that directory.

| Skill | Use when |
| --- | --- |
| `firerunner-dev` | Building, testing, linting, fuzzing, regenerating the schema, or updating goldens |
| `rules-language` | Extending the parser or evaluator |
| `add-terraform-resource` | Normalizing another cf-terraforming resource for provider v4 and v5 |
| `release` | Cutting a tagged release the owner asked for |
| `waf-safety` | Touching zones, tokens, network calls, fixtures, or dotenv files |
| `gitbutler` | Branching, rebasing, or opening a pull request |
