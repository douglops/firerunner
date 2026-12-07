// Package scaffold builds a firerunner project: a commented ruleset, a test
// suite, a live-mode scope template, and a GitHub Actions workflow.
//
// init --from derives one matching request per rule from the expression, and a
// near miss when that is feasible. A request it cannot synthesize is written
// as a skipped case with a TODO, not a guess. See docs/DESIGN.md#init.
package scaffold
