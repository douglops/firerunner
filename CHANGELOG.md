# Changelog

## Unreleased

- `validate` parses every Rules language expression.
- `test` evaluates the phase pipeline, rate-limit replay, and managed-rule stubs. `--junit` writes JUnit XML.
- `import` reads Terraform HCL (rulesets v4 and v5, legacy firewall rules, legacy rate limits) and writes v1 YAML. `test` and `lint` load `.tf` files in the given paths.
- `lint` reports unreachable, shadowed, overlapping, and over-broad rules. `--sarif` writes SARIF. Findings are `proven` or `heuristic`.
- A composite GitHub Action and a GoReleaser config. Releases are not published from this repository.
- The README banner, contributor docs, and issue and pull request templates.

The license is TBD.
