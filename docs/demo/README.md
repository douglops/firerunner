# Demos

Terminal recordings of the offline commands. Each GIF is about 10–12 seconds. The tapes live next to the GIFs. `make demos` rebuilds them from a `bin/firerunner` it has just built. Nothing in a tape calls Cloudflare, and no tape sets a token.

`.github/workflows/demos.yml` runs the same `make demos` on `workflow_dispatch` and uploads the GIFs as an artifact. It does not commit them.

## Test

<img src="test.gif" alt="Terminal recording of firerunner test on the shop ruleset. The office health check passes because skip-healthz skips the later rules. A sqlmap request on /admin passes because block-scanners blocks it. A homepage that was expected to be blocked fails, and the trace shows the request was allowed." width="880">

`skip-healthz` skips the rest of the custom ruleset, rate limiting, and managed rules. `block-scanners` terminates with block. The homepage expectation is wrong on purpose, so the run exits 1 and prints the trace.

```sh
firerunner test examples/shop.ruleset.yaml docs/demo/fixtures/stacked.tests.yaml
```

`firerunner test examples` is the full shop suite. It passes. This recording uses a short suite so the skip and the block stay on screen.

## Lint

<img src="lint.gif" alt="Terminal recording of firerunner lint on testdata/diff/head. Two rules share the /admin expression, and lint reports dead-admin as proven shadowed-same-expression because block-admin terminates." width="880">

`dead-admin` repeats `block-admin`. The block terminates, so the log rule is shadowed.

```sh
firerunner lint testdata/diff/head
```

## Init

<img src="init.gif" alt="Terminal recording of firerunner init writing a starter project, then init --from the shop ruleset drafting tests, then firerunner test on that directory. The generated suite ends with 12 passed and 2 skipped." width="880">

`init` writes a starter ruleset, tests, a scope template, and an offline workflow. `init --from examples/shop.ruleset.yaml` drafts a case per rule. The generated suite passes. Two cases stay skipped, with a TODO, because the drafter would not invent a request for them.

```sh
firerunner init docs/demo/.out/starter
firerunner init --from examples/shop.ruleset.yaml docs/demo/.out/shop
firerunner test docs/demo/.out/shop
```

## Diff

<img src="diff.gif" alt="Terminal recording of firerunner diff between testdata/diff/base and testdata/diff/head. Nikto and the admin path change from allow to block, block-scanners is modified, and dead-admin is newly shadowed." width="880">

Same traffic, two rulesets. Nikto and `/admin` change from allow to block. `dead-admin` is a new shadowed rule. Exit 0 here because `--fail-on-change` is off; with that flag a verdict change exits 3.

```sh
firerunner diff --base testdata/diff/base --head testdata/diff/head testdata/diff/traffic.yaml
```

## Terraform

<img src="terraform.gif" alt="Terminal recording of firerunner init --from a cf-terraforming custom ruleset, then firerunner test. The office health check is skipped and sqlmap is blocked. The traces name custom.v5.tf." width="880">

`init --from` reads `testdata/terraform/cf-terraforming/custom.v5.tf`, drafts the cases, and `firerunner test` runs them. The health check is skipped. sqlmap is blocked. The trace lines name `custom.v5.tf`.

```sh
firerunner init --from testdata/terraform/cf-terraforming/custom.v5.tf --zone shop.example.com docs/demo/.out/tf
firerunner test docs/demo/.out/tf
```

## Live dry-run

<img src="live.gif" alt="Terminal recording of firerunner test --live --dry-run for documentation zone 0123456789abcdef0123456789abcdef and hostname waf-test.example.com. The plan says no request will be sent and the token is not read. The sample request is rewritten to https://waf-test.example.com/." width="880">

`--dry-run` prints the plan and stops. The zone id is the documentation placeholder `0123456789abcdef0123456789abcdef`. The hostname is `waf-test.example.com`. The output says the token was not read and that no request will be sent. The sample URL is rewritten to that hostname.

```sh
firerunner test testdata/action --live --dry-run \
  --zone 0123456789abcdef0123456789abcdef \
  --hostname waf-test.example.com \
  --scope docs/demo/fixtures/scope.yaml
```
