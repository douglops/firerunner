// Package rules parses and evaluates a pure-Go subset of the Cloudflare
// Rules language (wirefilter).
//
// Unknown is a third result. It does not match, and it does not prove a
// non-match. A field or function outside the subset is unknown, as is a
// request field the case did not set (IP, country, ASN, bot score, colo,
// body, response code). That is not the same value as Cloudflare nil, which
// is what a missing map key or an out-of-bounds index produces.
//
// The comparison and function semantics that this package implements are
// noted next to the code when the public docs leave a gap. Those gaps stay
// unknown, or are called out as TODOs, rather than filled in quietly.
package rules
