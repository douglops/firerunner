---
name: firerunner-dev
description: Build, test, vet, lint, fuzz, regenerate the firerunner/v1 schema, and update golden files. Use when changing the CLI, engine, loader, or fixtures.
---

# Firerunner development

Go 1.26.11 or newer. The module is `github.com/douglops/firerunner`. CI in `.github/workflows/ci.yml` uses that Go version.

Offline commands stay offline. Do not add a network call, a token flag, or a dotenv load outside `internal/live`. Live-mode tests must use `httptest` and must not call a real zone. See the `waf-safety` skill.

## Commands

```sh
make build
make test
make vet
make lint
make schema
```

`make build` writes `bin/firerunner` with `-trimpath`. `make lint` runs golangci-lint using `.golangci.yml` (errcheck, govet, ineffassign, staticcheck, unused). `make schema` runs `go run ./cmd/gen-schema -o schema/firerunner-v1.schema.json`.

Fuzz the two targets CI fuzzes. Ten seconds matches CI:

```sh
go test ./internal/rules -fuzz=FuzzParse -fuzztime=10s
go test ./internal/tfimport -fuzz=FuzzImportHCL -fuzztime=10s
```

`FuzzParse` must only return `*rules.Error` on failure, and a successful parse must survive `Eval` and `ReadsResponse`. `FuzzImportHCL` must not panic and must not return an error from `ImportPaths` for syntactically arbitrary input (diagnostics are fine; a hard error is not).

## Schema drift

`internal/model/schema_test.go` `TestSchemaMatchesFile` fails with `schema/firerunner-v1.schema.json is stale; run make schema` when the committed JSON differs from `SchemaJSON()`. Run `make schema` and commit the result. Do not hand-edit the JSON.

## Golden files

CLI output is locked by `TestExamplesGolden` in `internal/cli/cli_test.go`. `compareGolden` rewrites a file only when `UPDATE_GOLDEN=1`:

```sh
UPDATE_GOLDEN=1 go test ./internal/cli -run TestExamplesGolden
```

Files:

- `testdata/golden/examples-test.stdout`
- `testdata/golden/examples-test.stderr`
- `testdata/golden/examples-test.junit.xml`
- `testdata/golden/examples-lint.stdout`
- `testdata/golden/examples-lint.sarif`

The shop trace `testdata/golden/shop.txt` is compared by `TestShopGolden` in `internal/engine/behavior_test.go`. That test does not read `UPDATE_GOLDEN`. If the new trace is the behavior you meant, replace `shop.txt` with the `Format(rep)` text the test prints on failure, then run:

```sh
go test ./internal/engine -run TestShopGolden
go test ./internal/cli -run TestExamplesGolden
```

Read the diff. A golden update that hides an unintended trace change is a failed change, not a finished one.

## What else moves with a behavior change

- Table tests in `internal/rules/eval_test.go` for expression results.
- [docs/DESIGN.md](../../../docs/DESIGN.md) when a Cloudflare gap is resolved or a new gap is left as a TODO.
- The README status table and [docs/ROADMAP.md](../../../docs/ROADMAP.md) when a command's behavior changes.
- [docs/SCHEMA.md](../../../docs/SCHEMA.md) when a YAML field changes.

Exit codes stay 0 (success, warnings allowed, inconclusive is not success), 1 (failed or inconclusive test, lint finding, schema or semantic error), and 2 (usage).
