# Firerunner design

Firerunner is an offline test tool for stacked Cloudflare WAF configuration. It loads custom rules, rate limiting rules, managed ruleset deployments, and skip rules, then tells you what a request sequence would do before that configuration reaches production.

M0 validates `firerunner/v1` YAML. M1 evaluates it offline: `firerunner test` walks the phase pipeline and compares each case with its expectation. The tool does not import Terraform or contact Cloudflare. Later milestones are specified here so the model does not have to be redesigned when they land. [docs/ROADMAP.md](ROADMAP.md) splits that work into reviewable pull requests.

This document was checked against Cloudflare's public docs on 2026-11-17. Where those docs disagree, or where they do not specify a behavior the engine needs, the gap is called out. Those gaps are not filled with guesses.

## Architecture

```
YAML (firerunner/v1) ──┐
                       ├─► model ─► engine ─► test result / lint
Terraform (HCL, M2) ───┘              ▲
                                      │
                         managed-rule stubs, tri-state unknown
```

| Piece | Package, when it exists | Role |
| --- | --- | --- |
| CLI | `cmd/firerunner`, `internal/cli` | `validate` (M0), `test` (M1), `import` (M2), `lint` (M3), `diff` |
| Loader | `internal/load` | YAML, JSON Schema, source positions |
| Model | `internal/model` | The types below, plus cross-field checks |
| Schema | `schema/firerunner-v1.schema.json` | Generated from the Go types |
| Engine | `internal/rules`, `internal/engine` | Rules language subset, phase walk, rate-limit replay, managed stubs |
| Importer | M2 | `hashicorp/hcl/v2` only. No Terraform CLI, no Cloudflare API |
| Analysis | M3 | Shadowing, overlap, over-broad skip. Each finding is proven or heuristic |
| Reports | M4 | JUnit, SARIF, GitHub Action |
| Live mode | M5 | Opt-in deploy, replay, and compare against one named zone. `internal/live` |

The binary is a single static Go executable. CI in M0 runs `go vet`, `go test`, and golangci-lint. The product GitHub Action is M4.

Firerunner does not load dotenv files. Offline commands do not read a Cloudflare token. `firerunner test --live` reads `CLOUDFLARE_API_TOKEN` only after the guardrails below have passed, and only when the run is not a dry run.

## Internal model

```
zone
  phases, in Cloudflare order
    entry point rulesets, account then zone
      rules, in list order
        ref and optional Cloudflare id
        expression
        action and action_parameters
        enabled
        source (file:line, Terraform address, or both)
```

An entry point is the ruleset boundary inside a phase. That boundary is what makes "skip the rest of this ruleset" (`ruleset: current`) different from "skip the rest of this phase" (`phase: current`). A flat rule list cannot express that.

For one phase, Cloudflare evaluates the account entry point before the zone entry point ([Phases](https://developers.cloudflare.com/ruleset-engine/about/phases/)). `validate` rejects a document that lists a zone entry point and then an account entry point in the same phase.

### Phase order

Request phases, then response phases, from the [phases list](https://developers.cloudflare.com/ruleset-engine/reference/phases-list/). `http_ratelimit` appears once, at its request position. The same phase is also listed among response phases because a counting expression that reads the response is counted after the response is sent ([rate limiting parameters](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/)). That is one ruleset, not two.

| Order | Phase | What runs |
| --- | --- | --- |
| 0 | `http_request_dynamic_redirect` | Single Redirects |
| 1 | `http_request_sanitize` | URL normalization |
| 2 | `http_request_transform` | URL Rewrite Rules |
| 3 | `http_config_settings` | Configuration Rules |
| 4 | `http_request_origin` | Origin Rules |
| 5 | `ddos_l7` | HTTP DDoS configuration. Rules are not executed at this stage |
| 6 | `http_request_firewall_custom` | Custom rules |
| 7 | `http_ratelimit` | Rate limiting rules |
| 8 | `http_request_firewall_managed` | WAF Managed Rules |
| 9 | `http_request_sbfm` | Super Bot Fight Mode |
| 10 | `http_request_redirect` | Bulk Redirects |
| 11 | `http_request_late_transform` | Request Header Transform Rules |
| 12 | `http_request_cache_settings` | Cache Rules |
| 13 | `http_request_snippets` | Snippets |
| 14 | `http_request_cloud_connector` | Cloud Connector |
| 15 | `http_response_firewall_custom` | Response firewall |
| 16 | `http_custom_errors` | Custom Errors |
| 17 | `http_response_headers_transform` | Response Header Transform Rules |
| 18 | `http_response_compression` | Compression Rules |
| 19 | `http_response_firewall_managed` | Sensitive Data Detection |
| 20 | `http_log_custom_fields` | Logpush custom fields |

The security slice inside that list is `ddos_l7`, custom rules, rate limiting, managed rules, then Super Bot Fight Mode ([feature interoperability](https://developers.cloudflare.com/waf/feature-interoperability/)). A terminating action stops later phases for that request.

`validate` also accepts names the provider publishes and the phases list does not order. They warn and are ignored for the order check:

- `http_response_cache_settings` is on [`cloudflare_ruleset`](https://registry.terraform.io/providers/cloudflare/cloudflare/latest/docs/resources/ruleset) and was not on the phases list.
- `http_request_snippets` and `http_request_cloud_connector` are on the phases list and were not in that provider enum.
- Network-layer names (`ddos_l4`, `magic_transit`, `magic_transit_managed`, `magic_transit_ratelimit`, `magic_transit_ids_managed`) warn that the HTTP engine does not simulate them.

Any other name is an error. Internal phases that the phases list leaves unnamed (Waiting Room, API Shield detection, API Shield mitigation, Access, Managed Transforms) cannot be represented until Cloudflare publishes stable names.

`ddos_l7` warns on every use: the phases list says the phase is for configuration and the rules are not executed there.

### Ruleset kind

Zone entry points are kind `zone`. Account entry points are kind `root`. That is what the Rulesets API returns for a zone entry point, and what the managed-ruleset Terraform sample uses ([Cloudflare Managed Ruleset](https://developers.cloudflare.com/waf/managed-rules/reference/cloudflare-managed-ruleset/), [WAF phases](https://developers.cloudflare.com/waf/reference/phases/)).

The provider's generic `cloudflare_ruleset` example pairs `kind = "root"` with a zone id. Firerunner does not follow that example. `validate` rejects a zone entry point whose kind is not `zone`, and an account entry point whose kind is not `root`. Omit `kind` to accept the default for the scope.

Custom rulesets (kind `custom`) are not entry points. They live in `spec.custom_rulesets` and are pulled in by an `execute` rule. Managed rulesets are a stub catalog, not an entry point.

## v1 YAML

Two documents, one or many files, YAML `---` separators allowed. `apiVersion` is `firerunner/v1`. `kind` is `Ruleset` or `TestSuite`.

The JSON Schema is generated from `internal/model` (`make schema`) and published at `schema/firerunner-v1.schema.json`. Its `$id` is `https://raw.githubusercontent.com/douglops/firerunner/main/schema/firerunner-v1.schema.json`, which returns that file. The loader validates each document against `#/$defs/Ruleset` or `#/$defs/TestSuite`, then runs the cross-field checks. Schema failures name the file, line, column, and JSON pointer:

```text
error: testdata/invalid/missing-action.yaml:15:15: /spec/phases/0/entrypoints/0/rules/0: missing property 'action'
```

Unknown fields fail. Warnings print and still exit 0. Errors exit 1.

### Ruleset

| Field | Required | Meaning |
| --- | --- | --- |
| `metadata.name` | yes | Name a TestSuite points at |
| `spec.zone.name` | yes | Zone hostname. Never used as an API call |
| `spec.zone.id` | no | Recorded zone id. Validate does not contact Cloudflare |
| `spec.phases` | yes, at least one | Phase blocks in Cloudflare order. A phase name may appear once |
| `spec.phases[].name` | yes | A phase from the table above |
| `spec.phases[].entrypoints` | yes, at least one | Account entry points first, then zone |
| `spec.phases[].entrypoints[].ref` | yes | Stable name of this entry point |
| `spec.phases[].entrypoints[].scope` | yes | `account` or `zone` |
| `spec.phases[].entrypoints[].kind` | no | `root` for account, `zone` for zone |
| `spec.phases[].entrypoints[].rules` | yes | Ordered rules. The array may be empty |
| `spec.custom_rulesets` | no | Kind `custom` rulesets referenced by `execute` |
| `spec.managed_rulesets` | no | Stub catalog. `complete: true` means every deployed rule is listed |
| `spec.skip.account_phases_propagate_to_zone` | no | Default false. An account `phases` skip stays at the account. `true` also skips that phase on the zone |

### Rule

| Field | Required | Meaning |
| --- | --- | --- |
| `ref` | yes | Stable id used by tests. Unique in the document |
| `id` | no | Cloudflare rule id when one is known |
| `description` | no | Human label |
| `expression` | yes | Cloudflare Rules language. `validate` parses it. A syntax error fails validation. A field or function outside the M1 subset evaluates as `unknown` |
| `action` | yes | `block`, `challenge`, `js_challenge`, `managed_challenge`, `log`, `skip`, `execute`, plus legacy `allow` and `bypass` |
| `enabled` | no | Omitted means enabled |
| `action_parameters` | when the action needs it | Skip targets, execute target, overrides, block response |
| `logging.enabled` | no | Skip logging. Omitted on a skip rule means enabled, which is Cloudflare's default ([skip options](https://developers.cloudflare.com/waf/custom-rules/skip/options/)) |
| `ratelimit` | on every rule in `http_ratelimit` | Counting and mitigation. Illegal on any other phase |
| `source.file`, `source.line`, `source.column` | filled by the loader when omitted | Location in the file being validated |
| `source.terraform` | no | Address such as `cloudflare_ruleset.zone_level_managed_waf.rules[1]` |
| `unresolved` | no | `{ref, marker: unknown, message}`. The only marker is `unknown` |

Legacy `allow` warns: it is a terminating firewall-rule action, and custom rules have no Allow ([phase interactions](https://developers.cloudflare.com/waf/troubleshooting/phase-interactions/)). Legacy `bypass` warns and requires `action_parameters.products`. The importer should emit `skip` instead. `ban` and `simulate` are not actions in v1; the importer maps them before it writes YAML.

`challenge` is Interactive Challenge, `js_challenge` is Non-Interactive Challenge, `managed_challenge` is Managed Challenge. Those are the API names ([actions reference](https://developers.cloudflare.com/ruleset-engine/rules-language/actions/)).

### Skip parameters

At least one of `ruleset`, `phase`, `phases`, `products`, `rulesets`, or `rules` is required.

| Field | Legal value | Effect, per Cloudflare |
| --- | --- | --- |
| `ruleset` | `current` | Skip the remaining rules in this entry point |
| `phase` | `current` | Skip the remaining rules in this phase, including rulesets executed later. Zone `http_request_firewall_custom` only |
| `phases` | `http_ratelimit`, `http_request_sbfm`, `http_request_firewall_managed` | Skip those phases |
| `products` | `zoneLockdown`, `uaBlock`, `bic`, `hot`, `securityLevel`, `rateLimit`, `waf` | Skip legacy products that are outside the Ruleset Engine. Names are case-sensitive |
| `rulesets` | ruleset ids | Skip those rulesets |
| `rules` | map of ruleset id to rule ids | Skip those rules inside an executed ruleset |

Incompatibilities enforced because the provider schema states them: `ruleset` with `rulesets`, `ruleset` with `rules`, `phases` with `rulesets`, `phase` with `rulesets`. `ruleset`, `phases`, and `products` may be combined ([skip API examples](https://developers.cloudflare.com/waf/custom-rules/skip/api-examples/)).

A skip rule in `http_request_firewall_managed` only skips `execute` rules listed after it ([Managed Rules](https://developers.cloudflare.com/waf/managed-rules/)). Place exceptions first.

`phase: current` is documented by Cloudflare and was not a field on the provider schema page fetched for this design (that page has `phases`, `ruleset`, `rulesets`, `rules`, and `products`). v1 YAML accepts it. The importer warns when the Terraform it is reading cannot represent it.

### Execute and overrides

`execute` requires `action_parameters.id` (a Cloudflare ruleset id) or `action_parameters.ruleset_ref` (a `custom_rulesets[].ref`; this key is Firerunner-only). An id that is not in the catalog warns: the engine result is `unknown`.

Override precedence, highest first, is rule, then category, then ruleset ([override a managed ruleset](https://developers.cloudflare.com/ruleset-engine/managed-rulesets/override-managed-ruleset/)). When one rule has several overridden tags, the last matching category in the list wins. Exceptions win over overrides ([managed rulesets](https://developers.cloudflare.com/waf/account/managed-rulesets/)).

Override actions are `block`, `log`, `challenge`, `js_challenge`, and `managed_challenge`. Ruleset and category overrides also apply to rules added to the managed ruleset later. Rule overrides do not.

A block `response` is optional and only legal on `action: block`. `status_code` is 400–499 (default 429 for rate limiting). `content_type` is `application/json`, `text/html`, `text/xml`, or `text/plain` ([rate limiting parameters](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/)).

### Rate limit object

Required on each rule in `http_ratelimit`. The rule action is `block`, `challenge`, `js_challenge`, `managed_challenge`, or `log`.

| Field | Required | Meaning |
| --- | --- | --- |
| `characteristics` | yes | Must include `cf.colo.id`. `ip.src` and `cf.unique_visitor_id` together are an error |
| `period` | yes | Window length in seconds, at least 1 |
| `requests_per_period` | one of these two | Request threshold |
| `score_per_period` | one of these two | Complexity threshold. Requires `score_response_header_name` |
| `mitigation_timeout` | yes | Seconds the action stays in force. `0` throttles |
| `counting_expression` | no | Defaults to the rule expression. `""` also means the default |
| `requests_to_origin` | no | `true` counts only requests that reach the origin |

`cf.colo.id` is mandatory in the API and must not be used inside an expression ([parameters](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/)). Setting both thresholds warns: the docs do not say which one wins.

`mitigation_timeout: 0` is request throttling. A positive value applies the action for that many seconds after it first fires, including while the rate drops. Free, Pro, and Business plans must use `0` with a challenge action; Enterprise may use either. Firerunner records the number and does not know the plan.

The dashboard option "also apply to cached assets" is the opposite of `requests_to_origin`. `requests_to_origin: true` counts origin requests only.

A counting expression that reads the response is evaluated after the response, so it cannot mitigate the request that produced that response. The rule expression itself cannot contain response fields. A custom counting expression does not automatically include the rule expression; authors who want both have to write both.

### Managed-rule stubs

```yaml
managed_rulesets:
  - id: efb7b8c949ac4650a09736fc376e9aee
    name: Cloudflare Managed Ruleset
    complete: false
    rules:
      - id: 5de7edfa648c4d6891dc3e7f84534ffa
        expression_status: unknown
```

`efb7b8c949ac4650a09736fc376e9aee` is the Cloudflare Managed Ruleset id, and `5de7edfa648c4d6891dc3e7f84534ffa` is the rule id in Cloudflare's Terraform sample. The sample does not publish that rule's expression or default action, so the stub sets `expression_status: unknown` and leaves `expression` empty. An override of a rule id that is missing from the catalog warns.

`complete` defaults to false. A partial catalog is not evidence that some unlisted rule does not match. When a request still executes that ruleset, the case result is `inconclusive`. That status is not a pass and not a wrong-action failure. `complete: true` is an assertion by the author that the catalog is exhaustive.

### TestSuite

| Field | Required | Meaning |
| --- | --- | --- |
| `spec.ruleset` | yes | `metadata.name` of a Ruleset loaded in the same run. YAML and Terraform are both loaded before this check. When the name matches none and exactly one ruleset was loaded, the suite is bound to that ruleset and the command warns. `firerunner test --ruleset NAME` binds every suite to NAME |
| `spec.cases[].name` | yes | Unique in the suite |
| `spec.cases[].skip` | no | When true, the runner records the case and does not evaluate it. `skip_reason` is the note `init` fills with a TODO |
| `request` or `sequence` | exactly one | A single request, or timestamped steps |
| `expect` | yes on a single request and on every step | The outcome |
| `sequence[].at` | yes | RFC3339. A later step must not go backwards. Equal timestamps keep document order |
| `spec.rate_limit.window` | no | `fixed` (default) or `sliding`, for every case |
| `spec.cases[].rate_limit.window` | no | Overrides the suite window for that case |

`expect.action` is `block`, `managed_challenge`, `js_challenge`, `challenge`, `log`, or `allow`. `allow` means no terminating action. It is the test outcome for "the request proceeds", including a request that matched `skip`.

`expect.rule` is the rule `ref`, or the id of a stubbed managed rule, that decides the outcome. `expect.matched` lists every match in evaluation order. `validate` checks that those refs exist, that entry-point refs are in document order, that a managed rule id is listed after the `execute` rule for its ruleset, and that the action agrees with a non-`execute` rule (`skip` agrees with `allow`). It does not evaluate expressions.

### Request

| Field | Required | Exposed to the engine as |
| --- | --- | --- |
| `method` | yes | `http.request.method`. `GET POST PUT PATCH DELETE HEAD OPTIONS` |
| `url` | yes | Absolute URL. The host should be `spec.zone.name` (warning otherwise) |
| `ip` | no | `ip.src`. Must parse as an IP |
| `country` | no | `ip.src.country`, two letters |
| `asn` | no | `ip.src.asnum` |
| `colo` | no | Synthetic `cf.colo.id`. Omitting it does not mean the counter is global |
| `bot_score` | no | `cf.bot_management.score`, integer 1–99 |
| `headers` | no | Lowercase names. `user-agent` feeds `http.user_agent` |
| `body` | no | Raw body |
| `response.code` | no | `http.response.code`, integer 100–599. Offline counting expressions read it. Omitting it leaves the field `unknown`. Live mode does not send this value; the hostname returns its own status |

A missing field that an expression reads evaluates as `unknown`, not as a default IP, score, or country.

## Example

`examples/shop.ruleset.yaml` and `examples/shop.tests.yaml` are the normative example. `firerunner validate examples` checks them. They are copied here so this document stands alone.

The managed ruleset runs only on WordPress paths. Homepage, `/admin`, `/login`, and `/healthz` therefore do not depend on the partial stub. A `true` execute expression would make those requests inconclusive until the catalog is complete.

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/douglops/firerunner/main/schema/firerunner-v1.schema.json
# Stacked zone WAF for shop.example.com.
# firerunner test evaluates these expressions offline.
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: shop-example
spec:
  zone:
    name: shop.example.com
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          name: Zone custom rules
          scope: zone
          kind: zone
          rules:
            - ref: skip-healthz
              description: Office probes to /healthz skip the rest of this ruleset, rate limiting, and managed rules.
              expression: 'http.request.uri.path eq "/healthz" and ip.src in {203.0.113.0/24}'
              action: skip
              enabled: true
              action_parameters:
                ruleset: current
                phases:
                  - http_ratelimit
                  - http_request_firewall_managed
              logging:
                enabled: true
            - ref: log-admin-probes
              description: Record admin paths and keep evaluating later rules.
              expression: 'starts_with(http.request.uri.path, "/admin")'
              action: log
              enabled: true
            - ref: block-scanners
              description: Block common scanner user agents.
              expression: 'http.user_agent contains "sqlmap" or http.user_agent contains "nikto"'
              action: block
              enabled: true
            - ref: challenge-login-bots
              description: Managed-challenge low bot scores that post to /login.
              expression: 'http.request.method eq "POST" and http.request.uri.path eq "/login" and cf.bot_management.score lt 30'
              action: managed_challenge
              enabled: true
    - name: http_ratelimit
      entrypoints:
        - ref: zone-rate-limit
          name: Zone rate limiting rules
          scope: zone
          kind: zone
          rules:
            - ref: login-rate-limit
              description: Challenge a client IP after the /login POST rate is exceeded, for 10 minutes.
              expression: 'http.request.method eq "POST" and http.request.uri.path eq "/login"'
              action: managed_challenge
              enabled: true
              ratelimit:
                characteristics:
                  - cf.colo.id
                  - ip.src
                period: 60
                requests_per_period: 5
                mitigation_timeout: 600
    - name: http_request_firewall_managed
      entrypoints:
        - ref: zone-managed
          name: Zone managed rules entry point
          scope: zone
          kind: zone
          rules:
            - ref: skip-wp-login-false-positive
              description: Skip one managed rule on wp-login. This rule is listed before the execute rule it skips.
              expression: 'http.request.uri.path eq "/wp-login.php"'
              action: skip
              enabled: true
              action_parameters:
                rules:
                  efb7b8c949ac4650a09736fc376e9aee:
                    - 5de7edfa648c4d6891dc3e7f84534ffa
            - ref: execute-cloudflare-managed
              description: Cloudflare Managed Ruleset on WordPress paths. WordPress-tagged rules log. One rule is overridden to log, using the rule id from Cloudflare's Terraform example. The expression is scoped so the tests for other paths do not depend on a partial managed-rule catalog.
              expression: 'starts_with(http.request.uri.path, "/wp-") or http.request.uri.path eq "/xmlrpc.php"'
              action: execute
              enabled: true
              action_parameters:
                id: efb7b8c949ac4650a09736fc376e9aee
                overrides:
                  categories:
                    - category: wordpress
                      action: log
                      enabled: true
                  rules:
                    - id: 5de7edfa648c4d6891dc3e7f84534ffa
                      action: log
                      enabled: true
              source:
                terraform: cloudflare_ruleset.zone_level_managed_waf.rules[1]
  managed_rulesets:
    - id: efb7b8c949ac4650a09736fc376e9aee
      name: Cloudflare Managed Ruleset
      description: Partial stub. complete is false, so unlisted managed rules must not be treated as non-matches.
      rules:
        - id: 5de7edfa648c4d6891dc3e7f84534ffa
          description: Stub for the rule id in Cloudflare's managed-ruleset Terraform example. The real expression and default action are not copied here.
          expression_status: unknown
```

```yaml
# yaml-language-server: $schema=https://raw.githubusercontent.com/douglops/firerunner/main/schema/firerunner-v1.schema.json
# Cases for examples/shop.ruleset.yaml.
# Fixed window is the default. The action trips when the count exceeds
# requests_per_period, so the 6th POST trips a threshold of 5.
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: shop-example-tests
spec:
  ruleset: shop-example
  cases:
    - name: healthcheck from the office range is skipped
      request:
        method: GET
        url: https://shop.example.com/healthz
        ip: 203.0.113.10
      expect:
        action: allow
        rule: skip-healthz
        matched:
          - skip-healthz
    - name: healthcheck from outside the office range is allowed
      request:
        method: GET
        url: https://shop.example.com/healthz
        ip: 198.51.100.10
      expect:
        action: allow
    - name: scanner user agent on an admin path is blocked after being logged
      request:
        method: GET
        url: https://shop.example.com/admin/config
        ip: 203.0.113.40
        headers:
          user-agent: sqlmap/1.8
      expect:
        action: block
        rule: block-scanners
        matched:
          - log-admin-probes
          - block-scanners
    - name: admin path without a scanner user agent is only logged
      request:
        method: GET
        url: https://shop.example.com/admin
        ip: 203.0.113.41
        headers:
          user-agent: Mozilla/5.0
      expect:
        action: log
        rule: log-admin-probes
        matched:
          - log-admin-probes
    - name: low bot score posting to login is challenged
      request:
        method: POST
        url: https://shop.example.com/login
        ip: 203.0.113.42
        bot_score: 10
        colo: test-colo
      expect:
        action: managed_challenge
        rule: challenge-login-bots
        matched:
          - challenge-login-bots
    - name: homepage is allowed
      request:
        method: GET
        url: https://shop.example.com/
        ip: 203.0.113.43
      expect:
        action: allow
    - name: sixth login POST in a minute is rate limited
      sequence:
        - at: "2026-11-17T00:00:00Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            bot_score: 80
            colo: test-colo
          expect:
            action: allow
        - at: "2026-11-17T00:00:10Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            bot_score: 80
            colo: test-colo
          expect:
            action: allow
        - at: "2026-11-17T00:00:20Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            bot_score: 80
            colo: test-colo
          expect:
            action: allow
        - at: "2026-11-17T00:00:30Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            bot_score: 80
            colo: test-colo
          expect:
            action: allow
        - at: "2026-11-17T00:00:40Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            bot_score: 80
            colo: test-colo
          expect:
            action: allow
        - at: "2026-11-17T00:00:50Z"
          request:
            method: POST
            url: https://shop.example.com/login
            ip: 203.0.113.44
            bot_score: 80
            colo: test-colo
          expect:
            action: managed_challenge
            rule: login-rate-limit
            matched:
              - login-rate-limit
```

The login sequence uses the default fixed window. The action trips when the counted requests in that window exceed `requests_per_period`, so the 6th POST trips a threshold of 5. The runner warns when that result would change under a sliding window or under a greater-or-equal comparison.

## Terraform import

M2 parses HCL with `hashicorp/hcl/v2`. It does not run Terraform and does not call the Cloudflare API. Provider v4 and v5 are both in scope. The v5 upgrade guide is [Upgrading to version 5](https://registry.terraform.io/providers/cloudflare/cloudflare/latest/docs/guides/version-5-upgrade).

| Source | What the file contains | Model |
| --- | --- | --- |
| `cloudflare_ruleset`, v4 | Repeated `rules { }` blocks, in source order. `action_parameters { }`, `ratelimit { }`, `logging { }`, `overrides { }` are blocks | One entry point per resource. Phase, kind, and scope come from `phase`, `kind`, and whether `zone_id` or `account_id` is set. Rule order is block order |
| `cloudflare_ruleset`, v5 | `rules = [ ... ]`. `action_parameters = { }` is one object | Same fields. List order is rule order |
| v5 `ratelimit` and `overrides` | The upgrade guide describes a list of objects. The resource schema and the managed-ruleset Terraform sample show one object | Accept a v4 block, a v5 object, or a one-element list. More than one list element warns and the value is `unknown`. Elements are not merged |
| `rules[].ref`, `rules[].id` | Provider `ref`, API id | `ref` and `id` |
| `rules[].enabled` | Boolean, default true when omitted | `enabled` |
| `rules[].expression` | Rules language, or an expression that interpolates Terraform values | Expression text kept. Unresolved references listed under `unresolved` |
| Skip `action_parameters` | `ruleset`, `phases`, `products`, `rulesets`, `rules` | The same keys. `phase = "current"` warns if the HCL cannot represent it |
| `execute` plus `overrides` | Ruleset id, category overrides, rule overrides. `score_threshold` is kept and not simulated | `action: execute` and `action_parameters.overrides` |
| `action_parameters.response`, or the flattened `content` / `content_type` / `status_code` | v4 nested block or v5 object | `action_parameters.response`. A block response is not dropped when it is the only parameter |
| `exposed_credential_check` | `username_expression` and `password_expression` on the rule, in v4 and v5 | Not simulated. Import warns. The rule action is unchanged, because the check does not replace the expression |
| `kind = "custom"` | A custom ruleset, not a phase entry point | `spec.custom_rulesets`, ref is the Terraform resource name. The API id is not in the HCL, so an `execute` id is not linked by guessing |
| `kind = "managed"` | The managed ruleset itself | Not an entry point and not a stub. Import warns and does not invent rule bodies |
| `action_parameters.phase` | API value `current`. Absent from the provider v4 and v5 schemas checked on 2026-11-17 | Kept, with a warning that Terraform may reject the attribute |
| `cloudflare_filter` plus `cloudflare_firewall_rule`, v4 | Filter expression is already Rules language. Rule action is `block`, `challenge`, `allow`, `js_challenge`, `managed_challenge`, `log`, or `bypass`. `products` on `bypass` uses the same product names as Skip. `priority`: a lower number is higher priority. Rules with a priority are sequenced before rules without one ([v4 firewall rule](https://registry.terraform.io/providers/cloudflare/cloudflare/4.52.7/docs/resources/firewall_rule)) | One rule in `http_request_firewall_custom`, ordered by priority. Equal priorities keep source order and warn, because the tie break is not documented. `paused` becomes `enabled: false`. `bypass` becomes `skip` with those products. `allow` stays `allow` and warns |
| `cloudflare_rate_limit`, v4 | `threshold`, `period`, `action.mode` (`simulate`, `ban`, `challenge`, `js_challenge`, `managed_challenge`), `action.timeout`, `match.request.url_pattern`, `correlate.by`. Deprecated on the [v4 page](https://registry.terraform.io/providers/cloudflare/cloudflare/4.52.7/docs/resources/rate_limit); the v5 upgrade guide section reviewed here does not show a conversion | A rule in `http_ratelimit`. `threshold` → `requests_per_period`, `period` → `period`, `timeout` → `mitigation_timeout`. `ban` → `block`. `simulate` → `log`. Challenge modes stay. Default correlation is client IP, so characteristics are `cf.colo.id` and `ip.src`. `correlate.by = "nat"` is `unknown` (it is not rewritten to `cf.unique_visitor_id`). `url_pattern` is a legacy glob, not Rules language, so the expression is left unresolved instead of being translated |

Unresolvable `var`, `local`, module output, or data source: the expression text stays as written, one `unresolved` entry is added with `marker: unknown`, and import prints a warning. The value is not guessed. A `dynamic` block or `for` expression that depends on an unresolved value makes that rule list `unknown` rather than a partial expansion.

A multi-element `action_parameters` list, and more than one `action_parameters` block, warn the same way a multi-element `ratelimit` list does. The elements are not merged and the parameters are not guessed. The rule is marked `unknown`, so a test that evaluates it is inconclusive.

`firerunner import` validates the normalized YAML against the schema and the semantic rules before it writes. Validation errors are printed and the command exits 1 without writing the document. Warnings are printed and the document is still written. Exit 2 is usage.

The v5 upgrade guide does not document `cloudflare_firewall_rule` or `cloudflare_rate_limit`. The importer treats them as v4 syntax when it sees them. M2 adds an optional `legacy` object if a raw field has nowhere to live; v1 does not have that object yet.

## Engine semantics

M1 implements this. M0 does not.

Evaluation order for one request:

1. Walk phases in the order above. Skip `ddos_l7` execution and network-layer phases.
2. Inside a phase, run the account entry point, then the zone entry point.
3. Inside an entry point, run enabled rules in list order. Disabled rules are skipped.
4. An expression that uses syntax outside the supported subset, or that reads a request field the case did not set, is `unknown`.

`unknown` is a third value. It does not match, and it does not prove a non-match. A test whose result depends on it is `inconclusive`, which is not a pass. `cf.threat_score` is always 0 in current Cloudflare docs ([field reference](https://developers.cloudflare.com/ruleset-engine/rules-language/fields/reference/cf.threat_score/)); the engine should expose 0 and the analysis should not treat it as a risk signal.

Terminating actions, from the actions reference, are `block`, `challenge`, `js_challenge`, `managed_challenge`, and legacy `allow`. They stop later phases. `log` records a match and continues, including a rate limiting rule whose action is `log`. `skip` records a match and continues, with the selected work removed:

| Target | What is removed |
| --- | --- |
| `ruleset: current` | The rest of the ruleset now running. In an entry point that is the entry point. Inside an executed custom ruleset it is that custom ruleset, not the entry point that called `execute` |
| `phase: current` | The rest of this phase, including later `execute` rules |
| `phases` | Those phases, for this request |
| `rulesets` | Those `execute` targets |
| `rules` | Those rule ids inside the named ruleset |
| `products` | Recorded only. Zone Lockdown, UA Block, Browser Integrity Check, Hotlink Protection, Security Level, legacy rate limiting, and legacy WAF are not simulated. A test that needs them to block is inconclusive |

Account scope, as decided: an account-level skip affects only account-level rules. An account exception does not skip zone managed rules ([WAF exceptions](https://developers.cloudflare.com/waf/managed-rules/waf-exceptions/), and the account sentence in the [actions reference](https://developers.cloudflare.com/ruleset-engine/rules-language/actions/)). The [skip options](https://developers.cloudflare.com/waf/custom-rules/skip/options/) page says something narrower and different: an account rule that uses the `phases` parameter skips those phases at the account and at the zone. That propagation is off unless `spec.skip.account_phases_propagate_to_zone` is true. When an account `phases` skip matches and the flag is false, `firerunner test` warns and names the conflict. The flag stays false until a live check confirms the skip-options page.

Legacy firewall `allow` is its own terminating action. It is not rewritten as `skip`. Custom rules still have no Allow action; a test outcome of `allow` means no terminating action fired.

`execute` runs the target with overrides applied at the position of the execute rule. A `rules` or `rulesets` skip applies to a custom ruleset the same way it applies to a managed ruleset: by ruleset id and rule id. A partial managed catalog makes the case `inconclusive` if the request was not skipped away from that ruleset. That status is not a pass. A skipped ruleset does not become inconclusive because of the rules that were skipped; other rules in a partial catalog still can.

A rule expression that evaluates to something other than a boolean is `unknown`. An array left behind by `[*]` without `any` or `all`, a bare string, and nil are all in that set. Only boolean true matches, and a non-boolean does not prove a non-match.

Rate-limit replay:

- One counter per rule, per colo, per the other characteristic values. The window is `fixed` unless the suite or the case sets `rate_limit.window: sliding`. A case value wins.
- The action trips when the count in that window is greater than `requests_per_period` (and the same for `score_per_period`). A threshold of 5 trips on the 6th counted request. [Rate limiting parameters](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/) says the rule runs when the rate exceeds the configured requests or score over the period, and it does not say whether the period is a fixed window or a sliding one. The strict greater-than reading follows the words "exceeds" and "over". The runner warns when the case result would differ under the other window, or if the threshold count itself (`count == requests_per_period`) would have been enough.
- The counting expression defaults to the rule expression.
- `requests_to_origin: true` counts only when the simulated request is marked as reaching the origin. M1 has no cache-status field, so every request is treated as reaching the origin, and the runner warns when the flag is true. Omitted and false count every request too.
- After the threshold is crossed, `mitigation_timeout > 0` applies the action to later matching requests until the timeout ends, from the first mitigated request. `mitigation_timeout: 0` throttles only the requests over the limit.
- A counting expression that reads the response increments only after that response, and does not mitigate the same step.
- Missing `colo` uses one synthetic colo for the whole sequence and warns that the test says nothing about per-colo counters.

The grammar is a pure-Go subset of the [Rules language](https://developers.cloudflare.com/ruleset-engine/rules-language/expressions/), in `internal/rules`. [wirefilter](https://github.com/cloudflare/wirefilter) is not linked. cgo would drop the static binary, so unsupported syntax evaluates as `unknown` instead.

`validate` parses every rule expression and every counting expression. A syntax error names the rule and the line and column inside the expression. Keywords and English operators are lowercase, matching the operator docs.

| Piece | What M1 accepts |
| --- | --- |
| Comparisons | `eq`/`==`, `ne`/`!=`, `lt`/`<`, `le`/`<=`, `gt`/`>`, `ge`/`>=`, on strings, integers, and bools. IP addresses support `eq` and `ne` only, which is what the operator table allows |
| Strings | `contains`, `matches`/`~` (Go `regexp`, RE2), `wildcard` (ASCII case-insensitive), `strict wildcard` (case-sensitive). `*` is the only metacharacter. `**` is a parse error. `?` is literal. A literal `*` is `\*` after string unescaping |
| Lists | `in { ... }` with spaces or commas. Strings, integers, inclusive integer ranges (`1..10`), IPs, inclusive IP ranges, and CIDRs. One element type per list. The right side of `in` must be that set, a list `$name`, or a bare CIDR (`ip.src in 203.0.113.0/24`, which the [operators](https://developers.cloudflare.com/ruleset-engine/rules-language/operators/) page shows). A bare string such as `in "GET"` is a validation error, not `eq`. `$list` parses and evaluates as `unknown` because Firerunner has no list catalog |
| Logic | `not`/`!`, then `and`/`&&`, then `xor`/`^^`, then `or`/`||`. `not a eq b` is `not (a eq b)`. `false and unknown` is false, and `true or unknown` is true |
| Calls | `lower`, `upper` (ASCII only), `len` (bytes, or array length), `starts_with`, `ends_with`, `concat`, `to_string`, `substring`, `coalesce`, `any`, `all`, plus `[*]` on the same value. Any other call parses and evaluates as `unknown` |
| Values | Quoted strings (`\"` and `\\` only) and raw strings (`r"..."`, `r#"..."#`). Integers. `true` and `false` |

Fields the request model can supply, plus two derived ones: `http.request.method`, `http.request.uri`, `http.request.uri.path`, `http.request.uri.query`, `http.request.uri.args`, `http.request.full_uri`, `http.host`, `http.request.headers` (values are arrays; lookup is case-insensitive), `http.request.headers.names`, `http.request.headers.values`, `http.user_agent`, `http.request.body.raw`, `ip.src`, `ip.src.country`, `ip.src.asnum`, `cf.colo.id`, `cf.bot_management.score`, `cf.threat_score` (always 0), `http.response.code`, and `ssl` (from the URL scheme). Any other field is `unknown`.

`http.user_agent` is the User-Agent header, or `""` when that header was not sent. A missing `http.request.headers` key is Cloudflare nil, not `unknown`. Nil comparisons for `eq`, `ne`, `lt`, `le`, `gt`, and `ge` follow the [values](https://developers.cloudflare.com/ruleset-engine/rules-language/values/) table, including `nil eq nil` being true. `contains`, `matches`, and `wildcard` are not in that table. A nil operand makes those operators `unknown`, and `firerunner test` warns. That choice keeps a test that depends on the operator inconclusive instead of treating nil as a failed string match. `nil in {literals}` is false, because nil is not equal to a literal. `not` applied to nil is not in the table either; the evaluator returns nil and warns, and a rule whose expression is not a boolean is inconclusive.

A request field the case did not set (`ip`, `country`, `asn`, `bot_score`, `colo`, `body`, or `response.code`) is `unknown`, not a default. An expression that contains an `unresolved` ref, and a rule the engine marks tainted because it carries unresolved entries, evaluates as `unknown`.

Integer and IP ranges are inclusive on both ends. The inline-list docs do not say inclusive. When a value matches because it is an endpoint, `firerunner test` warns. `substring` indexes outside the string yield nil, not `""`, and the test warns. The function docs show negative indexes and do not say what an out-of-range index returns; nil keeps `substring(field, 100) eq ""` false. `lower` and `upper` convert ASCII letters only, as the function docs say. `wildcard` folds ASCII case only. The operator page says case-insensitive and does not say ASCII. A pattern or value with a non-ASCII letter warns. `matches` uses Go's RE2 engine, not the Rust regex crate. `firerunner test` warns once per run that patterns which differ between those engines are not detected.

### What the runner decides

The deciding rule is the terminating action when one fires. Otherwise it is the last matched `log` rule, and the action is `log`. Otherwise it is the last matched `skip`, and the action is `allow`. Otherwise the action is `allow` and no rule is named. Legacy `allow` is terminating; it is not rewritten as `skip`.

Fixed windows are aligned to the Unix epoch (`unix / period`). TODO: Cloudflare does not document that alignment. A mitigation timeout starts at the first mitigated request of a stretch and is not extended by later hits. A later request is inside it while `now < start + timeout`. TODO: confirm that boundary. When the timeout is 0, only requests over the limit are mitigated.

`score_per_period`, and a rule that sets both thresholds, make the step inconclusive. The test model has no score response header, and the parameters page does not say which threshold wins.

A counting expression that reads `http.response.*` or `cf.response.*` increments after the action decision, so it cannot mitigate the same step. A case sets `http.response.code` with `response.code` (100–599) on the request or on a sequence step. Omitting it leaves the field `unknown`: the counter does not move, and a request whose rule expression matches is inconclusive. A request whose rule expression is conclusively false is a non-match even when the counting expression is `unknown`. The count still increments when the counting expression is conclusively true and the rule expression is false, so a later matching step sees it. Live mode does not send `response.code`. The offline verdict uses it, and the live request gets the status the hostname returns.

Missing `colo` uses one synthetic colo, `firerunner-synthetic-colo`, for that case and warns. Managed rules run in catalog order. TODO: a deployed ruleset may order them differently. A partial catalog is inconclusive whether or not a listed rule matched. Legacy products named by a skip are recorded and not simulated. v1 cannot turn a legacy product on, so that record alone is not inconclusive. `body` is a YAML string, so an omitted body and an empty body are both `""`. A case with one request is evaluated at 2026-01-01T00:00:00Z for the rate-limit clock. Each case has its own counters.

## Analysis

M3 labels every finding `proven` or `heuristic`. A heuristic is never reported as a proof.

| Check | Proven when | Heuristic otherwise |
| --- | --- | --- |
| Unreachable rule | The rule is disabled, or an earlier rule in the same entry point has expression `true` and `ruleset: current` or `phase: current`, and no `unknown` sits in between | The earlier skip looks broad but is not literally `true` |
| Shadowed rule | A previous terminating rule's expression covers this one for every assignment in the supported grammar, with no `unknown` | Syntactic overlap, sampled requests, or anything outside the grammar |
| Overlapping rules | The conjunction of two expressions is satisfiable and a second model shows a request that matches only one of them | The expressions share a field and the solver did not finish |
| Over-broad skip | Expression is `true`, or the skip names every skippable phase and every legacy product | The expression is only a method check, a wide CIDR, or another pattern the owner lists in the M3 PR |

`unknown` in an expression makes a shadow or an unreachable claim heuristic at best. Analysis must not treat `unknown` as true or false.

## Outputs

| Code | When |
| --- | --- |
| 0 | Validation succeeded, and every test case passed. Warnings may have been printed. `inconclusive` is not a pass. A live divergence is not a pass. `firerunner diff` also exits 0 when no verdict changed |
| 1 | A schema error, a semantic error, a failed test, an inconclusive test, a live divergence, a live run that could not be restored, or a lint finding the action is configured to fail on |
| 2 | Usage error, missing path, refused live-mode guardrail, or a command that is not implemented yet |
| 3 | `firerunner diff --fail-on-change` when a final action or deciding rule changed. Without the flag the same report exits 0 |

M0 prints diagnostics to stderr and a one-line summary to stdout. M4 adds:

- `--junit path` for test results
- `--sarif path` for lint findings, with `file:line` and the proven/heuristic flag in the rule id
- a composite GitHub Action that runs the binary, uploads both reports, and does not accept a live-mode input

The M0 GitHub workflow only builds and tests the Go module.

## Behavior diff

`firerunner diff` compares two snapshots of the same offline model. It does not call Cloudflare and it does not decide a new ruleset-engine behavior. The verdicts are whatever `firerunner test` would compute for those requests. A case changes when the final action or the deciding rule changes on any step, including when one side is inconclusive. The deciding rule is the one [the runner already records](#what-the-runner-decides): the terminating rule, otherwise the last `log`, otherwise the last `skip` with action `allow`.

`--base` and `--head` each name a filesystem path, a git revision, or `revision:path`. A path that exists wins over a revision of the same name. A bare revision reads the following paths from that commit with `git show` (`git ls-tree` plus `git show rev:path`). A worktree is used only when `git show` cannot list the tree, and it is removed before the command returns. YAML and `.tf` files are loaded. `scope.yaml` is still not a ruleset.

Rules match by `ref` inside a ruleset name. When each side has one ruleset and the names differ, they are one renamed pair. Expression, action (including skip and execute parameters), enabled, rate-limit parameters, and phase are compared as written. Order changes only when the sequence of refs that exist on both sides, inside the same phase and entry point, changes. A rule inserted at the top does not mark every later rule as reordered.

Shadowed and dead rules are the existing lint ids `shadowed-by-true`, `shadowed-same-expression`, `unreachable-disabled`, `unreachable-skip`, and `empty-expression`. A finding is listed when the head has it for that ref and the base does not. Overlap and over-broad skips are not part of this list.

Traffic is every non-skipped case in suites loaded with either snapshot, plus extra suite paths when base and head are not bare revisions. `--probes` adds the cases [`init --from`](#init) would write. Skipped TODO cases are not replayed; the placeholder request is not a claim that it matches. The rate-limit window is the case or suite window, otherwise fixed, which is the same choice `firerunner test` makes.

`--format markdown` is the pull-request comment: a count table, the verdict changes, and `<details>` for rule edits and new lint findings. `--trace` puts the offline trace in the text, the markdown details, the JSON, and the JUnit body. `--junit` failures are verdict changes. `--sarif` reuses the lint SARIF writer. Rule and verdict ids are heuristic. New lint findings keep their proven or heuristic label. The process exit stays 0 unless `--fail-on-change` is set, so a comment can show a change without failing the check.

The composite Action input `pr-summary: true` runs this on `pull_request` only. It writes the markdown to `$GITHUB_STEP_SUMMARY` and updates one issue comment whose body contains `<!-- firerunner-diff -->`, using `GITHUB_TOKEN`. A fork pull request, or a comment API error, leaves the step summary and does not fail the job for that reason. The Action still has no live-mode input.

## Init

`firerunner init` writes a directory a new user can test offline in one command. With no `--from`, that directory contains:

- `ruleset.yaml`, a commented custom rule, a skip of the current ruleset, and a login rate limit. `--free-plan` sets `period: 10`. The default period is 60.
- `tests.yaml`, cases that `firerunner test` passes, including a rate-limit sequence. The comparison is the engine's strict greater-than, so a threshold of 2 trips on the 3rd request.
- `scope.yaml`, a live-mode allowlist using the documentation zone id from the README. It is not a `firerunner/v1` document. The loader skips the filenames `scope.yaml` and `scope.yml`.
- `.github/workflows/firerunner.yml`, the composite Action pinned at `douglops/firerunner@v0.2.1`. The Action has no live input, so the workflow cannot send traffic. A comment shows `CLOUDFLARE_API_TOKEN` only as `${{ secrets.CLOUDFLARE_API_TOKEN }}`. The file does not set that variable.

`--force` is required to overwrite any of those files. The command does not read or write a token.

`firerunner init --from` loads a ruleset or Terraform (including a cf-terraforming HCL export) through the existing loader and importer. It does not guess a value the importer marked `unknown`. For each rule it tries to build a request from the expression fields the engine can set: method, path, query, host, user agent, headers, `ip.src`, country, ASN, colo, bot score, and body. The matching case expects that rule's action and ref. `skip` is expected as `allow`, which is the outcome the engine reports. A rate-limit rule with `requests_per_period` becomes a sequence inside one fixed window; the last step is the one that exceeds the threshold. Sequences longer than 16 steps are not generated.

A near miss is emitted when a different request makes that rule's expression false and the engine result is conclusive. When no request can be built, or every candidate is inconclusive (a partial managed catalog, a counting expression that reads the response, `score_per_period`), the case is written with `skip: true` and `skip_reason` starting with `TODO`. The placeholder request is not a claim that it matches. Removing `skip` without editing the request is expected to fail.

`--zone` and `--name` apply when init writes `ruleset.yaml`. They are not applied when the source is already inside the destination, because `firerunner test` on that directory reloads the original files. A directory that imports two copies of the same rules (provider v4 and v5 fixtures together) fails with duplicate refs and writes nothing.

## Free plan

A live deploy to a Cloudflare Free zone refused four things. Firerunner records those refusals and does not treat them as a complete plan matrix:

| Refusal | Check |
| --- | --- |
| `log` action | The rule action, or an override action, is `log` |
| `cf.bot_management.score` | The rule expression or counting expression reads that field. A string literal that merely contains the text is not a read |
| rate-limit `period` other than 10 | `ratelimit.period` is set and is not 10 |
| Managed ruleset `efb7b8c949ac4650a09736fc376e9aee` | An `execute` rule's id, or a `skip` / `bypass` rule's `rulesets` or `rules` map, names that ruleset |

`firerunner validate --plan free` prints these as warnings and still exits 0 when nothing else failed. `firerunner lint --plan free` reports the same checks as heuristic findings, so a finding still exits 1. The ids are `free-log-action`, `free-bot-score`, `free-rate-period`, and `free-managed-ruleset`. Other plan names are a usage error. `--plan` is off unless it is set.

`firerunner init --free-plan` writes a starter whose rules avoid the four refusals. Combined with `--from`, it does not rewrite the imported rules; it prints the same warnings and points at `lint --plan free`.

## Live mode

`firerunner test` stays offline unless `--live` is set. Live mode deploys the document's zone entry points to one zone, replays each test request at a hostname on that zone, and compares three actions: the case expectation, the offline verdict, and the outcome Cloudflare reported. The point is to show where the offline engine diverges, including managed rulesets (stubs offline) and Rules-language fields the evaluator marks `unknown`.

`firerunner init starter` writes `scope.yaml` with zone id `0123456789abcdef0123456789abcdef` and hostname `example.com`.

```sh
firerunner init starter
firerunner test starter \
  --live --dry-run \
  --zone 0123456789abcdef0123456789abcdef \
  --hostname example.com \
  --scope starter/scope.yaml

CLOUDFLARE_API_TOKEN=... firerunner test starter \
  --live --confirm-live \
  --zone 0123456789abcdef0123456789abcdef \
  --hostname example.com \
  --scope starter/scope.yaml
```

The scope file is not a `firerunner/v1` document. Hostnames are explicit. A wildcard, a port, or a hostname listed only on a different zone is refused.

```yaml
zones:
  - id: "0123456789abcdef0123456789abcdef"
    hostnames:
      - "example.com"
```

Zone entry points are written with `PUT /zones/{zone_id}/rulesets/phases/{phase}/entrypoint`, which creates the entry point when it is missing ([Update a zone entry point ruleset](https://developers.cloudflare.com/ruleset-engine/rulesets-api/update/)). That call replaces every rule in the phase, so the body is the document's zone rules for that phase and nothing else. A custom ruleset that has no Cloudflare id is created with `POST /zones/{zone_id}/rulesets` and deleted on restore. `ruleset_ref` is Firerunner-only and is not sent. An `execute` rule that already has a Cloudflare ruleset id is deployed as that execute rule, so the zone runs Cloudflare's managed ruleset. The stub catalog stays local.

Each case URL is rewritten to `https://<hostname>`. The path and query are kept. The case's host is not used as a destination. `X-Firerunner-Id` is set on the request so an operator can find it in their own logs. The response's `cf-ray` is the join key. Events come from `firewallEventsAdaptive` on `POST https://api.cloudflare.com/client/v4/graphql`, using the query shape in [Querying Firewall Events](https://developers.cloudflare.com/analytics/graphql-api/tutorials/querying-firewall-events/). The filter is the time window and `clientRequestPath`. Returned events are matched to the ray in the client. If that returns nothing, the query is repeated without the path filter and still matched by ray, because the dataset's path encoding is not specified. `rayName` is a selected field, not the only filter.

`cf-mitigated: challenge` means a challenge page of some type. The header's only documented value is `challenge`, for every challenge page type ([Detect a Challenge Page response](https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/)). Any other value is ignored. A block, a log, or a skip is taken from the firewall event, not from that header. A response with no `cf-ray` is not correlated and the step is inconclusive.

A response that has a `cf-ray`, no firewall event before `--event-wait`, and no block or challenge on the HTTP response is `allow` only when the expectation and the offline verdict are both a plain `allow`. Log and skip are not visible on that response. The offline engine reports a matched skip as `allow`, and live mode still treats that step as a skip. If the expectation or the offline verdict is `log` or `skip`, the live outcome is inconclusive and the note is `no event observed`. It is not a pass and it is not a divergence. A late event then cannot look like a match or a disagreement.

A firewall event action of `skip` is compared as `allow`. The offline engine reports a matched skip as `allow`. The report still shows the raw event. When one ray has several events, Firerunner keeps one, in this order: `block`, `managed_challenge`, `js_challenge`, `challenge`, `log`, `skip`, `allow`. Cloudflare does not document a single winner. Other event actions, including challenge-solved values, do not become a compared outcome. The step is inconclusive.

The expectation is compared with the live action. Offline versus live is a separate divergence. A case can fail its expectation, diverge, or both. The banners are `PASS`, `FAIL`, `DIVERGENCE`, `FAIL DIVERGENCE`, and `INCONCLUSIVE`. The summary line counts those exclusively, and `divergence flagged:` counts every case whose offline action differed from live, including failures. JUnit records `expected`, `offline`, `live`, and `divergence` properties. The failure type is `expectation`, `divergence`, or `inconclusive`. When a case has both an expectation miss and a divergence, the type is `expectation` and the body still contains the `divergence:` line.

An offline step that was inconclusive, but whose best-effort action matches live, passes with a warning that live confirmed it. That is how a partial managed stub can be checked without treating `unknown` as a miss.

### Safety

Live mode is the only path that opens a socket, and only after every check below has passed. `validate`, `import`, `lint`, and `test` without `--live` do not call it. The GitHub Action has no live input. CI does not call a zone.

- `--live` without `--zone`, `--hostname`, and `--scope` exits 2. `--confirm-live` is required for a run that sends traffic. `--dry-run` does not read the token and does not open a socket. It prints the API bodies and the rewritten requests.
- The zone id and the hostname must appear together in the scope file. The zone id is 32 hex characters. The hostname is an explicit ASCII host, with no scheme, port, path, or wildcard. A zone id in the ruleset YAML is not used.
- The token is `CLOUDFLARE_API_TOKEN`. It is not a flag, not a config field, and not read from a dotenv file. A file named `.env` is refused as a scope. The token is not written to stdout, stderr, JUnit, or the restore snapshot. API 401 and 403 responses are reported as authentication failures and their bodies are discarded. Any other error text is scrubbed of the token value.
- The API client and the target client are separate. The token is attached only by the API transport, and only when the request host is the API host. The target client has no Authorization header. Both clients refuse any other host and do not follow redirects.
- Test traffic defaults to 1 request per second and 40 requests total. `--rps` accepts 1 through 5. `--max-requests` accepts 1 through 100. A real run over the cap exits 2 before a socket opens. `--event-wait` defaults to 20s and accepts at most 60s. Event polls are not part of the hostname cap. They stop when the wait elapses.
- Before any write, live mode reads only the zone entry points it would replace. A phase the document does not use is not read and not written. A non-empty rules array on a phase this run would write refuses the run unless `--override-existing` is set. With that flag, those phases are replaced and then restored. A missing entry point is an empty snapshot. Cloudflare reports that as HTTP 404 and as `success: false` with error code 10003; both mean the phase has no rules yet. A phase the zone does not support (`unknown phase`) is skipped. Its rules are not deployed, cases the offline engine decided with one of those rules are inconclusive, and the run continues. That skip cannot leave a partial deploy behind: a phase is recorded for restore only after its PUT succeeds.
- Restore runs on success, on failure, and on SIGINT or SIGTERM. The restore calls use a new context, so the cancellation that stopped the replay does not cancel the restore. Each restore has a 30 second budget. SIGKILL cannot restore. If a restore call fails, the snapshot is written to `firerunner-snapshot-<zone id>.json` (mode 0600) in the current directory. That file is gitignored. It holds the rules that were read, not the token.
- Account entry points are not deployed. An enabled account rule exits 2. An account ruleset would apply to every zone on the account. `spec.skip.account_phases_propagate_to_zone: true` also exits 2, because this mode cannot check that flag. TODO: the flag stays false until a live check of an account `phases` skip against the zone exists.
- Network-layer phases are not deployed. Legacy `allow` and `bypass` are not deployed. A rule with an unresolved value is not deployed. A phase with more than one zone entry point is not deployed. Cloudflare has one zone entry point per phase, and the lists are not merged.
- The API base URL is `https://api.cloudflare.com/client/v4`. Tests in `internal/live` point the client at a loopback `httptest` server. An `http` base is accepted only for a loopback host. The CLI has no flag for the API base or the target base. Development and CI do not use a real token or a real zone.

Token permissions, from the ruleset update page and the permissions reference: scope the token to the test zone. Zone WAF Write is the permission that page lists for WAF entry points (the permissions reference also lists Zone WAF Edit). GraphQL firewall events need analytics read access; the permissions reference lists Account Analytics Read and zone Analytics Read. Do not grant Account WAF Write or Account Rulesets Edit. Live mode does not call `/accounts/`.

### Live mode guardrails

These are the checks a run must pass together. A partial path that skips one of them is a bug.

- Off unless `--live` is present. `--live` without the zone, hostname, and scope exits 2 before any socket opens.
- The zone id and hostname must match one scope entry, both listed explicitly.
- `--confirm-live` is required when `--dry-run` is absent. `--dry-run` sends nothing and does not read the token.
- Request URLs are rewritten to the scoped hostname. A request whose host is anything else exits 2. Redirects are not followed.
- The hostname request rate and the total are capped. The defaults are 1 per second and 40 requests.
- The token comes from the process environment. There is no token flag and no dotenv load.
- The zone entry points this run writes are snapshotted and restored, including after a failure or an interrupt. A phase this run would write that already has rules is refused unless `--override-existing` is set. If Cloudflare rejects a PUT, earlier successful writes are restored and the error names the phase, the rule refs, and Cloudflare's message. `--skip-unsupported` instead drops the refused rules, retries that phase once, and marks cases decided by a dropped rule inconclusive. It is off by default.
- Every live request is logged: time, method, URL, status, case name, and ray. Response bodies are not logged.
- Pull requests and the composite Action do not run live mode.

### What live mode does not decide

TODO: a phase entry point that did not exist is restored by putting an empty rules array. The update operation creates the entry point, and the public ruleset docs used here do not describe deleting a phase entry point. The empty entry point can remain after a successful restore.

TODO: fixture timestamps and rate-limit periods are not replayed. Steps are sent in order under `--rps`. A login sequence that trips on the 6th request offline can disagree live because the edge's window is not the fixture clock. The run warns when the ruleset has a rate-limit rule or the case is a sequence.

TODO: `ip`, `country`, `asn`, `colo`, and `bot_score` are not sent. The edge sees the client that connects. The run warns when a case sets them. `CF-Connecting-IP` is not set from the fixture.

TODO: security events are not guaranteed to be visible within `--event-wait`. The firewall-events tutorial does not state a propagation delay. A missing event is `allow` only when both sides already say `allow`. Log and skip stay inconclusive (`no event observed`) so a late event is not reported as a match or a divergence.

TODO: `account_phases_propagate_to_zone` is still unchecked. Live mode refuses the run when it is true.

A case that sets `Host` to something other than `--hostname`, or that sets `Authorization`, is refused before a request is built. The Go client's default User-Agent is not sent. An omitted User-Agent is an empty header, which the offline engine treats as `http.user_agent` `""`.

## Resolved decisions

1. Rate-limit boundary. The window is configurable per test (`rate_limit.window` on the suite or the case) and defaults to `fixed`. "Exceeds" means the count is greater than `requests_per_period`, so a threshold of 5 trips on the 6th counted request. The [parameters](https://developers.cloudflare.com/waf/rate-limiting-rules/parameters/) page does not define fixed versus sliding, and its "exceeds" / "over the period" wording is the reason for the strict comparison. When a result depends on the window or on that boundary, the runner warns.
2. Account-level skip. An account-level skip affects only account-level rules. An account exception does not skip zone managed rules. Propagation of an account `phases` skip onto the zone is behind `spec.skip.account_phases_propagate_to_zone`, default false, because the skip-options page conflicts with the actions reference and the WAF exceptions page. Live mode has a TODO to verify the flag.
3. A partial managed stub produces `inconclusive`, its own status, and that is not a pass. Legacy firewall `allow` stays a distinct terminating action.

## Open questions

1. Pure Go subset versus cgo to wirefilter. Resolved for M1: pure Go, in `internal/rules`. Unsupported syntax is `unknown`. The gaps that choice leaves are listed in the grammar section above.
2. `phase: current` is in the WAF skip docs and was absent from the provider schema page. Confirm the provider version that can import and export it.
3. Order of `http_response_cache_settings`, and whether `http_request_snippets` and `http_request_cloud_connector` are accepted by the provider version you pin.
4. Tie break for equal `cloudflare_firewall_rule` priorities.
5. Whether `requests_to_origin` should default to false in the simulator when the field is omitted. M1 counts every request either way, and warns when the flag is true, because the v1 request has no cache status. TODO: a later field can mark a request as not reaching the origin. The API default is not restated here because the parameters page describes plan-dependent dashboard behavior rather than one JSON default.
6. Which firewall event wins when one ray has several. Live mode's order is documented under Live mode. It is not a Cloudflare rule.
7. How long a firewall event takes to appear in `firewallEventsAdaptive`. Live mode waits `--event-wait` (default 20s). A ray with no event and no block or challenge on the response is `allow` only when the expectation and the offline verdict are both plain `allow`. Log and skip are inconclusive.
8. Whether a phase entry point created by the first PUT can be deleted. Restore writes an empty rules array instead.
