// Package diff compares two firerunner rulesets and the verdicts they give
// the same test traffic.
//
// The comparison is offline. It does not call Cloudflare, read a token, or
// open a socket. Git revisions are read with local git show, and a worktree
// is used only when git show cannot list the tree.
//
// Exit codes, applied by the CLI: 0 when no verdict changed, 1 when a
// document is invalid, 2 for usage, and 3 when a verdict changed and the
// caller set --fail-on-change. Rule edits that do not change a verdict stay
// on exit 0. See docs/DESIGN.md.
package diff
