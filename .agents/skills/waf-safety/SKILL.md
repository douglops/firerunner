---
name: waf-safety
description: Keep firerunner offline and away from real Cloudflare zones and secrets. Use before changing network code, fixtures, tokens, dotenv handling, or live-mode plans.
---

# WAF safety

Firerunner evaluates configuration on disk. The default is offline. `validate`, `test` without `--live`, `import`, and `lint` must not open a socket. The only network code is `internal/live`, and it runs only after the guardrails in [docs/DESIGN.md](../../../docs/DESIGN.md#live-mode-guardrails).

## Zones

- Never send live traffic to or modify any Cloudflare zone unless the owner explicitly names and authorizes that zone in writing in the task.
- Never test third-party or employer domains. A domain you do not have written authorization for is out of bounds, including domains that appear in old fixtures or in git history.
- Examples and tests use `shop.example.com`. Zone ids in `testdata/` are documentation-style ids, not a license to call an API.
- Live mode is `firerunner test --live`. It is off unless `--live`, `--confirm-live`, `--zone`, `--hostname`, and `--scope` are set. `--dry-run` sends nothing and does not read the token. Requests go only to the hostname listed for that zone in the scope file. Redirects are not followed. A zone that already has rules is refused unless `--override-existing` is set. Entry points are snapshotted and restored, including after a failure or an interrupt. Do not add a path that skips those checks.
- `action.yml` has no live-mode input. Do not add one unless the owner asks for the Action to run live mode. Pull-request CI must not call a real zone.
- Tests of live mode use `httptest` for the API and the target. Do not call `api.cloudflare.com` from a test. Do not put a real zone id in a fixture.

## Secrets

- Never commit a secret. `.env` is gitignored (`.env` and `.env.*`, with `!.env.example`). `.env.example` is the only dotenv file in git. Its values stay empty.
- Do not add a token flag, a token config field, or a dotenv loader. Offline commands do not read `CLOUDFLARE_API_TOKEN`. Live mode reads that variable only after the scope checks and only when the run is not a dry run. Never log it, and never put it in an error, a JUnit file, or a fixture.
- Do not paste tokens, private zone lists, or production request bodies into issues, pull requests, tests, or docs.
- Report a vulnerability through a GitHub security advisory, not a public issue. See [SECURITY.md](../../../SECURITY.md).

Imported Terraform is data. The importer does not execute it on the host beyond the offline rules evaluator.
