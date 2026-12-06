# Contributing

Offline commands must not call the Cloudflare API, read a dotenv file, or accept a token as a flag. Live mode is the `internal/live` package behind `firerunner test --live`. Its tests use a fake API and a fake target. Do not point them at a real zone, and do not commit a token.

## Setup

Go 1.26.11 or newer. CI uses that version because earlier toolchains still carry the standard-library fixes `govulncheck` reports.

```sh
make test
make vet
make lint
```

`make lint` runs golangci-lint with `.golangci.yml`. `make schema` regenerates `schema/firerunner-v1.schema.json`. Tests fail if the committed schema drifts.

## What to change

Behavior is specified in [docs/DESIGN.md](docs/DESIGN.md). If Cloudflare's public docs are silent, follow the design and leave a TODO. Do not invent a semantic and leave it undocumented.

[docs/ROADMAP.md](docs/ROADMAP.md) splits the work into reviewable slices. A slice touches one package boundary and lands with the fixtures that prove it.

## Pull requests

- Keep the diff limited to the slice.
- Add or update tests. Table tests for the rules language, golden output for the shop example when the trace changes.
- Update the README status table and the roadmap checkboxes when a command's behavior changes.
- The license is Apache-2.0. Copyright 2024-2026 Doug Oliveira (douglops). See LICENSE and NOTICE.
- Do not commit `.env` files. `.env.example` is the only dotenv file in git, and its values stay empty. The loader refuses to read `.env`.

## Commit messages

State what changed and why in the subject and the body. The body should still make sense when someone reads it next to the diff.

Notes for coding agents are in [AGENTS.md](AGENTS.md).
