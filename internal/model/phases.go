package model

// Phase order follows the Cloudflare phases list. Request phases are listed
// first, then response phases. http_ratelimit is listed once, at its request
// position. Counting that reads the response still happens after the response
// is sent; that is an engine concern, not a second ruleset.
//
// Sources:
// https://developers.cloudflare.com/ruleset-engine/reference/phases-list/
// https://developers.cloudflare.com/waf/reference/phases/
// https://developers.cloudflare.com/waf/feature-interoperability/

// PhaseClass tells validate how to treat a phase name.
type PhaseClass int

const (
	// PhaseOrdered is an HTTP phase with a documented position.
	PhaseOrdered PhaseClass = iota
	// PhaseUnordered is a name the provider schema publishes but the phases
	// list does not order. Validate accepts it and warns.
	PhaseUnordered
	// PhaseNetwork is a network-layer phase. The HTTP engine does not simulate it.
	PhaseNetwork
	// PhaseConfigOnly is present in the request order, but Cloudflare does not
	// execute its rules at that stage.
	PhaseConfigOnly
)

// Phase describes one accepted phase name.
type Phase struct {
	Name  string
	Class PhaseClass
	Order int
}

// Phases is the accepted set. Order values are comparable only for PhaseOrdered
// and PhaseConfigOnly; those two classes share one sequence.
var Phases = []Phase{
	{Name: "http_request_dynamic_redirect", Class: PhaseOrdered, Order: 0},
	{Name: "http_request_sanitize", Class: PhaseOrdered, Order: 1},
	{Name: "http_request_transform", Class: PhaseOrdered, Order: 2},
	{Name: "http_config_settings", Class: PhaseOrdered, Order: 3},
	{Name: "http_request_origin", Class: PhaseOrdered, Order: 4},
	{Name: "ddos_l7", Class: PhaseConfigOnly, Order: 5},
	{Name: "http_request_firewall_custom", Class: PhaseOrdered, Order: 6},
	{Name: "http_ratelimit", Class: PhaseOrdered, Order: 7},
	{Name: "http_request_firewall_managed", Class: PhaseOrdered, Order: 8},
	{Name: "http_request_sbfm", Class: PhaseOrdered, Order: 9},
	{Name: "http_request_redirect", Class: PhaseOrdered, Order: 10},
	{Name: "http_request_late_transform", Class: PhaseOrdered, Order: 11},
	{Name: "http_request_cache_settings", Class: PhaseOrdered, Order: 12},
	{Name: "http_request_snippets", Class: PhaseOrdered, Order: 13},
	{Name: "http_request_cloud_connector", Class: PhaseOrdered, Order: 14},
	{Name: "http_response_firewall_custom", Class: PhaseOrdered, Order: 15},
	{Name: "http_custom_errors", Class: PhaseOrdered, Order: 16},
	{Name: "http_response_headers_transform", Class: PhaseOrdered, Order: 17},
	{Name: "http_response_compression", Class: PhaseOrdered, Order: 18},
	{Name: "http_response_firewall_managed", Class: PhaseOrdered, Order: 19},
	{Name: "http_log_custom_fields", Class: PhaseOrdered, Order: 20},

	// Present on cloudflare_ruleset.phase in provider v5 and absent from the
	// phases-list page fetched for this design. Order is intentionally unknown.
	{Name: "http_response_cache_settings", Class: PhaseUnordered, Order: -1},

	{Name: "ddos_l4", Class: PhaseNetwork, Order: -1},
	{Name: "magic_transit", Class: PhaseNetwork, Order: -1},
	{Name: "magic_transit_managed", Class: PhaseNetwork, Order: -1},
	{Name: "magic_transit_ratelimit", Class: PhaseNetwork, Order: -1},
	{Name: "magic_transit_ids_managed", Class: PhaseNetwork, Order: -1},
}

// LookupPhase returns the description of a phase name.
func LookupPhase(name string) (Phase, bool) {
	for _, p := range Phases {
		if p.Name == name {
			return p, true
		}
	}
	return Phase{}, false
}

// PhaseNames returns accepted phase names in list order.
func PhaseNames() []string {
	out := make([]string, len(Phases))
	for i, p := range Phases {
		out[i] = p.Name
	}
	return out
}

// SkippablePhases are the phases a custom-rule Skip may name.
// https://developers.cloudflare.com/waf/custom-rules/skip/options/
var SkippablePhases = []string{
	"http_ratelimit",
	"http_request_sbfm",
	"http_request_firewall_managed",
}

// SkipProducts are the legacy products a Skip (or a legacy bypass) may name.
// Values are case-sensitive.
var SkipProducts = []string{
	"zoneLockdown",
	"uaBlock",
	"bic",
	"hot",
	"securityLevel",
	"rateLimit",
	"waf",
}
