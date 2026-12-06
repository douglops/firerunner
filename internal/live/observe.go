package live

import (
	"net/http"
	"strings"
)

// observation is what a hostname response and the firewall events for its ray
// support. Action is empty when the outcome was not observed.
type observation struct {
	Action    string
	Raw       string
	RuleID    string
	Ray       string
	Ambiguous bool
	Defaulted bool
	Warnings  []string
}

// prefer ranks one ray's events. Cloudflare can emit more than one event for
// a request and does not document which one is the outcome. The order is
// Firerunner's: block, then the challenge kinds, then log, skip, allow.
// See docs/DESIGN.md.
func prefer(events []fwEvent) fwEvent {
	best := events[0]
	bestRank := actionRank(best.Action)
	for _, ev := range events[1:] {
		if actionRank(ev.Action) > bestRank {
			best = ev
			bestRank = actionRank(ev.Action)
		}
	}
	return best
}

func actionRank(action string) int {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "block":
		return 50
	case "managed_challenge":
		return 40
	case "jschallenge", "js_challenge":
		return 30
	case "challenge":
		return 20
	case "log":
		return 10
	case "skip":
		return 5
	case "allow":
		return 1
	default:
		return 0
	}
}

// canonicalEvent maps a firewall-event action onto a firerunner action.
// skip is compared as allow because the offline engine reports a matched
// skip as allow. The raw value is kept for the report.
func canonicalEvent(action string) (string, string, bool) {
	raw := strings.TrimSpace(action)
	switch strings.ToLower(raw) {
	case "block":
		return "block", raw, true
	case "challenge":
		return "challenge", raw, true
	case "jschallenge", "js_challenge":
		return "js_challenge", raw, true
	case "managed_challenge":
		return "managed_challenge", raw, true
	case "log":
		return "log", raw, true
	case "skip":
		return "allow", raw, true
	case "allow":
		return "allow", raw, true
	default:
		return "", raw, false
	}
}

func canonicalAction(action string) string {
	canon, _, ok := canonicalEvent(action)
	if !ok {
		return ""
	}
	return canon
}

// observe combines the hostname response with events for its ray.
// cf-mitigated is documented as the value "challenge" only, for every
// challenge page type. A block is taken from a firewall event, not from
// that header. See docs/DESIGN.md.
func observe(resp *http.Response, events []fwEvent) observation {
	if resp == nil {
		return observation{Warnings: []string{"no response"}}
	}
	obs := observation{Ray: rayName(resp.Header.Get("Cf-Ray"))}
	if len(events) > 0 {
		ev := prefer(events)
		obs.RuleID = ev.RuleID
		canon, raw, ok := canonicalEvent(ev.Action)
		obs.Raw = raw
		if !ok {
			obs.Warnings = append(obs.Warnings, "security event action "+raw+" is not a compared outcome")
			return obs
		}
		obs.Action = canon
		return obs
	}
	mitigated := resp.Header.Get("Cf-Mitigated")
	if mitigated != "" && !strings.EqualFold(mitigated, "challenge") {
		obs.Warnings = append(obs.Warnings, "cf-mitigated value "+mitigated+" was ignored; the documented value is challenge")
	}
	if strings.EqualFold(mitigated, "challenge") {
		obs.Action = "challenge"
		obs.Raw = "challenge"
		obs.Ambiguous = true
		obs.Warnings = append(obs.Warnings, "cf-mitigated is challenge and no security event named the challenge type")
		return obs
	}
	if obs.Ray == "" {
		obs.Warnings = append(obs.Warnings, "response had no cf-ray, so it was not correlated with a security event")
		return obs
	}
	obs.Action = "allow"
	obs.Raw = "allow"
	obs.Defaulted = true
	return obs
}

func isChallengeFamily(action string) bool {
	switch canonicalAction(action) {
	case "challenge", "js_challenge", "managed_challenge":
		return true
	default:
		return action == "challenge" || action == "js_challenge" || action == "managed_challenge"
	}
}
