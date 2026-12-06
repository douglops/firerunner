---
name: gitbutler
description: The firerunner maintainer uses GitButler (but) on his own machine. Prefer a pull request, and do not rewrite branches he may already have locally.
---

# GitButler

The maintainer uses GitButler, the `but` CLI, on his own computer. Cloud and CI checkouts of this repository are ordinary git. They are not his GitButler workspace.

- Open a pull request. Do not push directly to `main`.
- Do not rebase, amend, or force-push a branch after it has been pushed. He may already have that branch applied locally, and rewriting it splits his history from the remote.
- Put follow-up work in new commits on the same pull request branch.
- Do not run `but` to move, rename, or reorder branches. There is no local GitButler workspace to operate on from a cloud checkout.
- Stacked pull requests cannot be merged with the plain REST merge endpoint (`POST /repos/{owner}/{repo}/pulls/{pull_number}/merge` returns 403). Use the async merge endpoint or the GitHub UI.
