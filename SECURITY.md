# Security

Firerunner does not take a Cloudflare token and does not read dotenv files. Do not send tokens, zone allowlists that you consider private, or request bodies from production traffic in an issue.

## Reporting a vulnerability

Report vulnerabilities privately through a [GitHub security advisory](https://github.com/nullniverse/firerunner/security/advisories/new).

Describe the impact and a way to reproduce it. Do not open a public issue for an unfixed vulnerability.

## What this tool will not do

There is no live mode. A future live mode, if it is built, must stay off unless an operator passes an allowlist, and it must not follow redirects or call the Cloudflare API. That work is specified in [docs/DESIGN.md](docs/DESIGN.md) and is not implemented.

Imported Terraform is data. The importer does not run Terraform and does not execute expressions as code on the host beyond the offline rules evaluator.

A scan of the full git history found a committed `.env` in commit `60ddec57c7d2` at path `.env`. That file was removed in a later commit. The values are not repeated here. If that file contained a real credential, rotate it. History was not rewritten.
