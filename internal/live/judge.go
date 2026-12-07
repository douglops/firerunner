package live

import (
	"fmt"
	"strings"

	"github.com/douglops/firerunner/internal/engine"
	"github.com/douglops/firerunner/internal/model"
)

type stepJudgment struct {
	Status     string
	Divergent  bool
	ExpectFail bool
	Live       string
	Notes      []string
	Warnings   []string
}

// judge compares one step. The expectation is checked against the live
// outcome. Offline versus live is a divergence even when the expectation
// matches one of them. An inconclusive offline result that names the same
// best-effort action as live is a confirmation, not a divergence.
func judge(exp model.Expectation, off engine.StepResult, obs observation, idToRef map[string]string) stepJudgment {
	j := stepJudgment{Warnings: append([]string{}, obs.Warnings...)}
	j.Live = displayLive(obs)
	// A missing firewall event looks like an origin response. Log and skip are
	// only visible in that event, so calling the outcome allow would turn a
	// late event into a false pass or a false divergence. A plain allow on
	// both sides can stay allow. See docs/DESIGN.md.
	if obs.Defaulted && eventOnlyVerdict(exp, off) {
		j.Status = statusInconclusive
		j.Live = "inconclusive"
		j.Notes = append(j.Notes, "no event observed")
		return j
	}
	if obs.Action == "" {
		j.Status = statusInconclusive
		j.Notes = append(j.Notes, "live outcome was not observed")
		return j
	}
	if obs.Ambiguous && isChallengeFamily(exp.Action) && exp.Action != "challenge" && isChallengeFamily(obs.Action) {
		j.Status = statusInconclusive
		j.Notes = append(j.Notes, "cf-mitigated is challenge and no security event named the challenge type")
		return j
	}
	offAction := canonicalAction(off.Action)
	liveAction := obs.Action
	sameChallenge := obs.Ambiguous && isChallengeFamily(off.Action) && isChallengeFamily(liveAction)
	diverges := offAction != liveAction && !sameChallenge
	if off.Inconclusive && offAction == liveAction {
		j.Warnings = append(j.Warnings, "offline was inconclusive; live confirmed "+liveAction)
		diverges = false
	}
	if exp.Action != "" && exp.Action != liveAction {
		j.ExpectFail = true
		j.Notes = append(j.Notes, fmt.Sprintf("expected %s, live %s", exp.Action, liveAction))
	}
	if exp.Rule != "" && obs.RuleID != "" {
		ref, known := idToRef[obs.RuleID]
		switch {
		case obs.RuleID == exp.Rule || ref == exp.Rule:
		case known:
			j.ExpectFail = true
			j.Notes = append(j.Notes, fmt.Sprintf("expected rule %s, live rule %s", exp.Rule, ref))
		default:
			j.Warnings = append(j.Warnings, fmt.Sprintf("security event rule id %s is not a rule this run deployed; it was not compared to expected rule %s", obs.RuleID, exp.Rule))
		}
	}
	if diverges {
		j.Divergent = true
		j.Notes = append(j.Notes, fmt.Sprintf("divergence: offline %s != live %s", displayOffline(off), liveAction))
	}
	switch {
	case j.ExpectFail:
		j.Status = statusFail
	case j.Divergent:
		j.Status = statusDivergence
	default:
		j.Status = statusPass
	}
	return j
}

// eventOnlyVerdict is true when the expectation or the offline result is log
// or skip, including an offline allow that was produced by a matched skip.
// Those outcomes are not visible on the HTTP response.
func eventOnlyVerdict(exp model.Expectation, off engine.StepResult) bool {
	return eventOnlyAction(exp.Action) || eventOnlyAction(off.Action) || offlineSkip(off)
}

func eventOnlyAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "log", "skip":
		return true
	default:
		return false
	}
}

func offlineSkip(st engine.StepResult) bool {
	if eventOnlyAction(st.Action) && strings.EqualFold(st.Action, "skip") {
		return true
	}
	for _, ev := range st.Events {
		if strings.EqualFold(ev.Action, "skip") {
			return true
		}
	}
	return false
}

func displayLive(obs observation) string {
	if obs.Action == "" {
		if obs.Raw != "" {
			return obs.Raw
		}
		return "unknown"
	}
	raw := strings.ToLower(obs.Raw)
	if raw != "" && raw != obs.Action && canonicalAction(obs.Raw) == obs.Action {
		return obs.Raw + " (compared as " + obs.Action + ")"
	}
	if obs.Ambiguous {
		return obs.Action + " (cf-mitigated does not name the challenge type)"
	}
	return obs.Action
}

func displayOffline(st engine.StepResult) string {
	label := st.Action
	if label == "" {
		label = "unknown"
	}
	if st.Rule != "" {
		label += " rule " + st.Rule
	}
	if st.Inconclusive {
		label += ", inconclusive"
	}
	return label
}

func caseBanner(status string, divergent bool) string {
	if status == statusFail && divergent {
		return "FAIL DIVERGENCE"
	}
	return strings.ToUpper(status)
}

const (
	statusPass         = "pass"
	statusFail         = "fail"
	statusInconclusive = "inconclusive"
	statusDivergence   = "divergence"
	statusSkip         = "skip"
)
