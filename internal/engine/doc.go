// Package engine evaluates a firerunner/v1 ruleset against test requests.
//
// It walks phases in document order, account entry points before zone entry
// points, then rules. Terminating actions stop later phases. Log and skip do
// not. A partial managed ruleset, an unknown expression, or an execute target
// that is not in the catalog makes the step inconclusive. Inconclusive is not
// a pass.
package engine
