// Package lint reports unreachable rules, shadows, overlaps, and over-broad skips.
//
// Every finding is proven or heuristic. A heuristic is never reported as a proof.
// An expression Firerunner cannot decide (an unresolved reference, or a parse
// failure) blocks a proven claim about rules that depend on it.
package lint
