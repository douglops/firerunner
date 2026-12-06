---
name: waf-safety
description: Keep firerunner offline and away from real Cloudflare zones and secrets. Use before changing network code, fixtures, tokens, dotenv handling, or live-mode plans.
---

# WAF safety

Firerunner evaluates configuration on disk. The default is offline. `validate`, `test`, `import`, and `lint` must not open a socket.

## Zones

- Never send live traffic to or modify any Cloudflare zone unless the owner explicitly names and authorizes that zone in writing in the task.
- Never test third-party or employer domains. A domain you do not have written authorization for is out of bounds, including domains that appear in old fixtures or in git history.
- Examples and tests use `shop.example.com`. Zone ids in `testdata/` are documentation-style ids, not a license to call an API.
- Live mode is not implemented. The guardrails, if it is ever built, are in [docs/DESIGN.md](../../../docs/DESIGN.md) under "Live mode guardrails": off unless `--live` is set, an allowlist is required, no Cloudflare API, no redirects, a dry run sends nothing, and pull requests do not run it. Do not add a partial live path that skips those checks.
- There is no `--live` flag and no live-mode input on `action.yml`. Do not add one in a change that is not the live-mode work.

## Secrets

- Never commit a secret. `.env` is gitignored (`.env` and `.env.*`, with `!.env.example`). `.env.example` is the only dotenv file in git. Its values stay empty.
- Do not add a token flag, a token config field, or a dotenv loader. The CLI does not read `CLOUDFLARE_API_TOKEN`.
- Do not paste tokens, private zone lists, or production request bodies into issues, pull requests, tests, or docs.
- Do not retrieve or repeat secret material from git history. [SECURITY.md](../../../SECURITY.md) records that a removed dotenv file once existed. Do not check that commit out and do not print its contents.
- Report a vulnerability through a GitHub security advisory, not a public issue. See [SECURITY.md](../../../SECURITY.md).

Imported Terraform is data. The importer does not execute it on the host beyond the offline rules evaluator.
