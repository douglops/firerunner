<p align="center"><img src="docs/assets/firerunner-banner.jpg" alt="Firerunner" width="720"></p>

# Firerunner

Firerunner tests stacked Cloudflare WAF configuration before it reaches production: custom rules, rate limiting, managed rulesets and their overrides, and skip rules, in Cloudflare's phase order.

It is offline. `validate` reads YAML and does not call the Cloudflare API.

## Status

M1 evaluates rules offline. The design and the later milestones are in [docs/DESIGN.md](docs/DESIGN.md) and [docs/ROADMAP.md](docs/ROADMAP.md).

| Command | Status |
| --- | --- |
| `firerunner validate` | Loads `firerunner/v1` YAML, checks the generated JSON Schema, runs the semantic checks, and parses every Rules language expression |
| `firerunner test` | Evaluates each case through the phase pipeline. Exit 0 when every case passed, 1 when a case failed or was inconclusive, 2 on usage errors |
| `firerunner import` | Reads Terraform HCL (rulesets, legacy firewall rules, and legacy rate limits) and writes v1 YAML. `test` also loads `.tf` files in the given paths |
| `firerunner lint` | Reports unreachable, shadowed, overlapping, and over-broad rules. Each finding is `proven` or `heuristic`. Exit 1 when there is a finding |

There is no LICENSE file yet. Adding one is the repository owner's decision.

## Quickstart

```sh
go build -o bin/firerunner ./cmd/firerunner
./bin/firerunner validate examples
./bin/firerunner test examples
```

A document that does not match the model exits 1 and names the file, line, and field:

```sh
./bin/firerunner validate testdata/invalid/missing-action.yaml
```

```text
error: testdata/invalid/missing-action.yaml:15:15: /spec/phases/0/entrypoints/0/rules/0: missing property 'action'
```

Warnings print to stderr and still exit 0. Errors exit 1. Usage errors and the unimplemented commands exit 2.

The example is a zone with a skip, a log rule, a block, a managed challenge, a rate limiting rule, a managed-ruleset exception, and an execute rule with a category override and a rule override. The cases are in `examples/shop.tests.yaml`. `firerunner test examples` runs them. The login sequence warns, and still passes, because the 5th request would have been challenged if the threshold comparison were `>=` instead of `>`.

## Development

```sh
make test
make vet
make lint
make schema
```

`make schema` rewrites `schema/firerunner-v1.schema.json` from the Go types. `go test` fails if that file drifts.

The module path is `github.com/nullniverse/firerunner`. The Dockerfile builds a static binary and copies it onto `gcr.io/distroless/static-debian12:nonroot`.

```sh
docker build -t firerunner .
docker run --rm -v "$PWD:/work" -w /work firerunner validate examples
```

CI is `.github/workflows/ci.yml` (`go vet`, `go test`, golangci-lint).
