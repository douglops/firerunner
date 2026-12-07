---
name: rules-language
description: Extend the pure-Go Cloudflare Rules language parser and evaluator, keeping tri-state unknown semantics. Use when adding a function, operator, or field to internal/rules.
---

# Rules language

Package `internal/rules` is a pure-Go subset of the Cloudflare Rules language. wirefilter is not linked. cgo is not allowed. Syntax this package does not implement still parses when it is otherwise valid, and evaluates as `unknown`.

The grammar and the gaps are in [docs/DESIGN.md](../../../docs/DESIGN.md) under the Rules language section and "What the runner decides". If Cloudflare's public docs do not specify a case, return `unknown` or record a note and a TODO in the design. Do not fill the gap with a guess.

## Tri-state unknown

`unknown` is a third value. It does not match, and it does not prove a non-match. A test whose result depends on it is `inconclusive`.

- Only boolean true matches a rule. A non-boolean result is `unknown`.
- `false and unknown` is false. `true or unknown` is true. Any other combination that needs the unknown operand stays `unknown`.
- `KindUnknown` propagates through functions. Do not coerce it to false, `""`, or `0`.
- `KindNil` is Cloudflare nil, not unknown. A missing `http.request.headers` key is nil. An IP, country, ASN, bot score, colo, body, or response code the case did not set is unknown. Nil comparisons for `eq`, `ne`, `lt`, `le`, `gt`, and `ge` follow the values table in the design, including `nil eq nil` being true. `contains`, `matches`, and `wildcard` are not in that table: a nil operand is `unknown` and the test warns.

`Env.Unresolved` makes an expression that contains that ref unknown. `Env.Tainted` forces unknown even when the text does not contain the ref. Keep both checks.

## Adding a function

1. Add the name and min/max arity to `knownFuncArity` in `internal/rules/parse.go`. Names absent from that map still parse. Wrong arity for a known name is a parse error (`checkCall`).
2. Implement the call in `internal/rules/eval.go`. `call` dispatches `concat`, `any`, `all`, and `coalesce` itself. Scalar string functions go through `mapCall` and `callScalar`. The default arm of both switches returns `unknownVal()`.
3. If the function maps element-wise over a `[*]` array, add its name to `mapsOverArray`. `lower`, `upper`, `len`, `to_string`, `substring`, `starts_with`, and `ends_with` do.
4. `starts_with` and `ends_with` reject a string literal as the source (`checkCall`). Copy that restriction only when the function docs say the same thing.
5. Add a row to the table in `internal/rules/eval_test.go`, including one case that stays `unknown` (missing field, nil where the docs are silent, or an unsupported type).
6. Add the function to the Calls row of the grammar table in [docs/DESIGN.md](../../../docs/DESIGN.md).
7. Run `go test ./internal/rules` and `go test ./internal/rules -fuzz=FuzzParse -fuzztime=10s`.

A function that is only half-specified should return `unknown` for the unspecified cases and add a note via `e.addNote` when the design already warns for similar gaps (`substring` out of range, non-ASCII `lower`).

## Adding a field

Fields are resolved in `field()` in `internal/rules/fields.go`. A path with no case returns unknown. A field the request model cannot supply yet stays unknown; do not invent a default IP, score, or country. `cf.threat_score` is always 0 because current Cloudflare docs say that. Document any new field next to the field list in the design.

## What not to do

- Do not treat unknown as a failed match inside the lint solver. [docs/DESIGN.md](../../../docs/DESIGN.md) says unknown blocks a proven shadow or unreachable claim.
- Do not translate an unsupported call into a boolean false so a test can pass.
- Do not add cgo to match the Rust regex crate. `matches` uses Go RE2. The evaluator records that note when the operator runs, and `firerunner test` prints it once per run.
