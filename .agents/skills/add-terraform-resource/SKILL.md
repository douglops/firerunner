---
name: add-terraform-resource
description: Normalize a new cf-terraforming Cloudflare resource into firerunner/v1 YAML for provider v4 and v5. Use when extending internal/tfimport.
---

# Add a Terraform resource

`internal/tfimport` reads HCL with `github.com/hashicorp/hcl/v2` only. It does not run Terraform and it does not call the Cloudflare API. A value that cannot be reduced to a literal stays as written and is recorded with `marker: unknown`.

Resources handled today, in the switch in `importFile`:

- `cloudflare_ruleset` via `decodeRuleset`
- `cloudflare_firewall_rule`, joined to a `cloudflare_filter` in the same file, via `decodeFirewall`
- `cloudflare_rate_limit` via `decodeRateLimit`

## Provider v4 and v5

Check the provider schema for both v4 and v5 before mapping a field. The shapes in this package:

- v4 nested blocks (`rules { }`, `ratelimit { }`, `overrides { }`).
- v5 attributes: an object, or a list of objects. `rules = [...]` is decoded by `decodeRules`. Nested objects go through `nestedOne` in `internal/tfimport/import.go`.

`nestedOne` accepts one block, one object expression, or a one-element list. More than one block or list element sets `unknownList`, warns, and does not merge elements. A `dynamic` block makes the rule list unknown (`dynamic()`); it is not expanded. `var`, `local`, module output, and data-source references stay in the expression text with an `unresolved` entry. Do not substitute a guessed literal.

`action_parameters.phase` is kept and warned: the provider v4 and v5 ruleset schemas that this importer was checked against do not list that attribute, and the API does.

## Steps

1. Add a `case` in `importFile` and a decoder next to the existing ones. Build a `resource` (type, name, address, phase, kind, scope, zone id, rules, position).
2. Map actions onto the v1 set in `ruleFromBag`: `block`, `challenge`, `js_challenge`, `managed_challenge`, `log`, `skip`, `execute`, plus legacy `allow` and `bypass`. Other actions warn and are not simulated. Legacy `ban` becomes `block`, `simulate` becomes `log`, and `bypass` becomes `skip` with the same products. Do that mapping in the legacy decoder, before YAML is written.
3. Leave legacy `url_pattern` unresolved. It is a glob, not Rules language. `correlate.by = "nat"` is `unknown`; do not rewrite it to `cf.unique_visitor_id`.
4. HCL has a zone id, not a hostname. Do not copy the zone id into `spec.zone.name`. Callers pass `--zone` (`Options.ZoneName`) for the hostname. An unresolved `zone_id` warns and is not used as an API call.
5. Add a v4 file and a v5 file under `testdata/terraform/cf-terraforming/<name>.v4.tf` and `<name>.v5.tf`. Add `<name>` to the `pairs` slice in `TestCfTerraformingPairsMatch` so both imports have the same semantic document. Assert any new field the way `TestCfTerraformingFields` asserts the block response.
6. If the field has nowhere to live on the v1 model, do not invent a YAML key quietly. Adding an optional field means `internal/model`, `make schema`, [docs/SCHEMA.md](../../../docs/SCHEMA.md), and a note in [docs/DESIGN.md](../../../docs/DESIGN.md). The design says an optional `legacy` object is the escape hatch for a raw field with no other home.
7. Run `go test ./internal/tfimport` and `go test ./internal/tfimport -fuzz=FuzzImportHCL -fuzztime=10s`. Import of arbitrary bytes must not return a hard error from `ImportPaths`.

The shop pair (`testdata/terraform/shop.v4.tf`, `shop.v5.tf`, and `examples/shop.ruleset.yaml`) must keep producing the same test results.

## What not to do

- Do not shell out to `terraform`, `cf-terraforming`, or the Cloudflare API to "complete" a fixture.
- Do not drop a field on the floor because only one provider version uses that shape. Read both, and warn when they disagree.
- Do not put a real zone hostname, account id, or token in a fixture. Use `shop.example.com` and the documentation-style ids already in `testdata/terraform/`.
