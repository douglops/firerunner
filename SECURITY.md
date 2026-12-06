# Security

Offline commands do not take a Cloudflare token and do not read dotenv files. `firerunner test --live` reads `CLOUDFLARE_API_TOKEN` from the environment after the scope checks, and only when the run is not a dry run. Do not send tokens, zone scope files that you consider private, or request bodies from production traffic in an issue.

## Reporting a vulnerability

Report vulnerabilities privately through a [GitHub security advisory](https://github.com/douglops/firerunner/security/advisories/new).

Describe the impact and a way to reproduce it. Do not open a public issue for an unfixed vulnerability.

## What this tool will not do

Live mode is off unless `--live`, `--confirm-live`, a zone id, a hostname, and a scope file are all set. It does not follow redirects. It does not send the API token to the hostname. It refuses a zone that already has rules unless `--override-existing` is set, and it restores the previous entry points afterwards. The Action does not run it. The rules are in [docs/DESIGN.md](docs/DESIGN.md#live-mode).

Imported Terraform is data. The importer does not run Terraform and does not execute expressions as code on the host beyond the offline rules evaluator.
