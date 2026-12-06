// Package live is the opt-in Cloudflare check for firerunner test --live.
//
// Offline commands never import a code path that dials. Live mode reads
// CLOUDFLARE_API_TOKEN only after the scope file, zone id, and hostname have
// matched, and only when the run is not a dry run. Tests inject a loopback
// API and target. The CLI has no flag for either base URL.
//
// Gaps that Cloudflare does not document are called out in docs/DESIGN.md
// under Live mode.
package live
