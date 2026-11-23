# Contributing

Firerunner is offline. A change must not call the Cloudflare API, read a dotenv file, or accept a token as a flag.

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
- Do not add a LICENSE file. The license is the owner's decision.
- Do not commit `.env` files. The loader refuses to read them.

## Commit messages

State what changed and why in the subject and the body. The body should still make sense when someone reads it next to the diff.
