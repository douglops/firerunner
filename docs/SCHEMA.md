# Schema reference

`firerunner/v1` documents are YAML. `apiVersion` is `firerunner/v1`. `kind` is `Ruleset` or `TestSuite`. Unknown fields fail validation. The machine-readable schema is [schema/firerunner-v1.schema.json](../schema/firerunner-v1.schema.json), generated from `internal/model` by `make schema`. Its `$id` is `https://raw.githubusercontent.com/douglops/firerunner/main/schema/firerunner-v1.schema.json`. A document can point an editor at that URL with `# yaml-language-server: $schema=https://raw.githubusercontent.com/douglops/firerunner/main/schema/firerunner-v1.schema.json` on the first line. `firerunner init` writes that line on `ruleset.yaml` and `tests.yaml`.

The normative example is [examples/shop.ruleset.yaml](../examples/shop.ruleset.yaml) and [examples/shop.tests.yaml](../examples/shop.tests.yaml). Behavior is [DESIGN.md](DESIGN.md).

## Ruleset

| Field | Required | Meaning |
| --- | --- | --- |
| `metadata.name` | yes | Name a TestSuite points at |
| `spec.zone.name` | yes | Zone hostname. Never used as an API call |
| `spec.zone.id` | no | Recorded zone id |
| `spec.phases` | yes | Phase blocks in Cloudflare order. A phase name may appear once |
| `spec.phases[].entrypoints` | yes | Account entry points first, then zone |
| `spec.phases[].entrypoints[].scope` | yes | `account` or `zone` |
| `spec.phases[].entrypoints[].kind` | no | `root` for account, `zone` for zone |
| `spec.custom_rulesets` | no | Kind `custom` rulesets referenced by `execute` |
| `spec.managed_rulesets` | no | Stub catalog. `complete: true` means every deployed rule is listed |
| `spec.skip.account_phases_propagate_to_zone` | no | Default false |

## Rule

| Field | Required | Meaning |
| --- | --- | --- |
| `ref` | yes | Stable id. Unique in the document |
| `expression` | yes | Cloudflare Rules language. Parsed by the M1 subset |
| `action` | yes | `block`, `challenge`, `js_challenge`, `managed_challenge`, `log`, `skip`, `execute`, plus legacy `allow` and `bypass` |
| `enabled` | no | Omitted means enabled |
| `action_parameters` | when the action needs it | Skip targets, execute target, overrides |
| `ratelimit` | on every rule in `http_ratelimit` | Counting and mitigation. Illegal on any other phase |
| `unresolved` | no | `{ref, marker: unknown, message}` |

Skip needs at least one of `ruleset` (`current`), `phase` (`current`), `phases`, `products`, `rulesets`, or `rules`.

`execute` needs `action_parameters.id` or `action_parameters.ruleset_ref`. Override precedence, highest first, is rule, then category, then ruleset. The last matching category in the list wins.

## Rate limit

| Field | Required | Meaning |
| --- | --- | --- |
| `characteristics` | yes | Must include `cf.colo.id` |
| `period` | yes | Window length in seconds, at least 1 |
| `requests_per_period` or `score_per_period` | one | Threshold. Setting both warns; the engine treats that as inconclusive |
| `mitigation_timeout` | yes | `0` throttles. A positive value keeps the action in force |
| `counting_expression` | no | Defaults to the rule expression |

## TestSuite

| Field | Required | Meaning |
| --- | --- | --- |
| `spec.ruleset` | yes | `metadata.name` of a Ruleset loaded in the same run, after YAML and Terraform are both loaded. If the name matches none and exactly one ruleset was loaded, the suite is bound to it and the command warns. `firerunner test --ruleset NAME` binds every suite to that name |
| `spec.cases[].name` | yes | Unique in the suite |
| `spec.cases[].skip` | no | When true, `firerunner test` records the case and does not evaluate it. Live mode does not send it. `init` sets this, with `skip_reason` starting `TODO`, when it cannot synthesize a request |
| `request` or `sequence` | exactly one | A single request, or timestamped steps |
| `expect.action` | yes | `block`, `managed_challenge`, `js_challenge`, `challenge`, `log`, or `allow` |
| `expect.rule` | no | Rule `ref`, or a stubbed managed rule id |
| `expect.matched` | no | Every match in evaluation order |
| `spec.rate_limit.window` | no | `fixed` (default) or `sliding` |

`allow` means no terminating action. It is the outcome for "the request proceeds", including a request that matched `skip`.

A request field the case did not set (`ip`, `country`, `asn`, `bot_score`, `colo`, or `response.code`) is `unknown` to the engine, not a default. `http.user_agent` is the User-Agent header or an empty string when that header was not sent.

`response.code` is the simulated origin status, an integer from 100 to 599, exposed as `http.response.code`. A counting expression can read it. Omitting it leaves the field `unknown`. A rate-limit rule whose own expression is conclusively false does not match even when that counting expression is `unknown`. Live mode does not send `response.code`.

A file named `scope.yaml` or `scope.yml` is a live-mode allowlist, not a `firerunner/v1` document. `validate`, `test`, and `lint` do not load it. Live mode reads it only through `--scope`.
