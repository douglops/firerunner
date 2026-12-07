package engine

import (
	"fmt"
	"strings"
	"time"

	"github.com/douglops/firerunner/internal/model"
	"github.com/douglops/firerunner/internal/rules"
)

type counters struct {
	byRule map[string]map[string]*bucket
}

type bucket struct {
	events []time.Time
	until  time.Time
}

func newCounters() *counters {
	return &counters{byRule: map[string]map[string]*bucket{}}
}

func (c *counters) get(rule, key string) *bucket {
	if c.byRule[rule] == nil {
		c.byRule[rule] = map[string]*bucket{}
	}
	b := c.byRule[rule][key]
	if b == nil {
		b = &bucket{}
		c.byRule[rule][key] = b
	}
	return b
}

func (b *bucket) add(t time.Time) {
	b.events = append(b.events, t)
}

func (b *bucket) count(now time.Time, period int, window string) int {
	if period < 1 {
		period = 1
	}
	if window == "sliding" {
		start := now.Add(-time.Duration(period) * time.Second)
		n := 0
		for _, t := range b.events {
			if !t.Before(start) && !t.After(now) {
				n++
			}
		}
		return n
	}
	// Fixed windows are aligned to the Unix epoch. Cloudflare does not
	// document the alignment. TODO: confirm it against a live zone.
	sec := now.Unix()
	start := sec - sec%int64(period)
	end := start + int64(period)
	n := 0
	for _, t := range b.events {
		u := t.Unix()
		if u >= start && u < end {
			n++
		}
	}
	return n
}

func (w *walker) rateRule(rule model.Rule) {
	rl := rule.RateLimit
	if rl == nil {
		w.inconclusive("rule %s in http_ratelimit has no ratelimit object", rule.Ref)
		return
	}
	if rl.RequestsPerPeriod != nil && rl.ScorePerPeriod != nil {
		// The parameters page does not say which threshold wins.
		w.inconclusive("rule %s sets both requests_per_period and score_per_period", rule.Ref)
		return
	}
	if rl.ScorePerPeriod != nil {
		// The score comes from a response header. v1 requests do not carry one.
		w.inconclusive("rule %s uses score_per_period, and the test request has no score response header", rule.Ref)
		return
	}
	if rl.RequestsPerPeriod == nil || rl.MitigationTimeout == nil {
		w.inconclusive("rule %s is missing a rate-limit threshold or mitigation_timeout", rule.Ref)
		return
	}
	ruleVal := w.truth(rule, rule.Ref)
	ruleMatch, ruleBad, ruleWhy := decide(ruleVal)
	if ruleBad {
		w.unknownRule(rule.Ref, w.where(rule), ruleWhy)
		return
	}
	countKeyName := rule.Ref
	readsResponse := false
	if p := w.im.prog[rule.Ref]; p != nil {
		readsResponse = p.ReadsResponse()
	}
	if _, ok := w.im.prog[countKey(rule.Ref)]; ok || w.im.perr[countKey(rule.Ref)] != "" {
		countKeyName = countKey(rule.Ref)
		if p := w.im.prog[countKeyName]; p != nil {
			readsResponse = p.ReadsResponse()
		}
	}
	countVal := w.evalKey(countKeyName, unresolvedRefs(rule))
	if len(rule.Unresolved) > 0 {
		countVal = rules.Unknown()
	}
	countMatch, countBad, countWhy := decide(countVal)
	// A conclusively false rule expression does not match. The counting
	// expression can still be unknown (for example http.response.code when
	// the case set no response) without making this request inconclusive.
	// A conclusively true counting expression falls through and increments.
	if !ruleMatch && !countMatch {
		w.event(Event{Kind: "nomatch", Rule: rule.Ref, Where: w.where(rule)})
		return
	}

	key, ok := w.counterKey(rule, rl)
	if !ok {
		w.inconclusive("rule %s has a rate-limit characteristic this request does not define", rule.Ref)
		return
	}
	if rl.RequestsToOrigin != nil && *rl.RequestsToOrigin {
		// M1 has no cache/origin distinction. Every request reaches the origin.
		w.warnOrigin = true
	}
	b := w.ctr.get(rule.Ref, key)
	timeout := *rl.MitigationTimeout
	threshold := *rl.RequestsPerPeriod
	inSticky := timeout > 0 && !b.until.IsZero() && w.at.Before(b.until)

	if !readsResponse && countMatch {
		b.add(w.at)
	}
	n := b.count(w.at, rl.Period, w.window)
	tripped := over(n, threshold, w.greater)
	if countBad && !inSticky {
		msg := "counting expression is unknown"
		if countWhy != "" {
			msg = "counting " + countWhy
		}
		w.inconclusive("rule %s %s", rule.Ref, msg)
		w.event(Event{Kind: "unknown", Rule: rule.Ref, Detail: "counting expression"})
		return
	}

	detail := fmt.Sprintf("count %d", n)
	if w.greater {
		detail += fmt.Sprintf(" > %d", threshold)
	} else {
		detail += fmt.Sprintf(" >= %d", threshold)
	}
	if inSticky {
		detail += " mitigation"
	}
	if !tripped && !inSticky {
		detail += " below"
	}

	if ruleMatch && (inSticky || tripped) {
		w.matched = append(w.matched, rule.Ref)
		w.event(Event{Kind: "rate", Rule: rule.Ref, Action: rule.Action, Detail: detail, Where: w.where(rule)})
		// Start the mitigation clock on the first mitigated request of a
		// stretch. An expired clock can start again. A live clock is not extended.
		if timeout > 0 && tripped && (b.until.IsZero() || !w.at.Before(b.until)) {
			b.until = w.at.Add(time.Duration(timeout) * time.Second)
		}
		// log records the match and continues. A rate-limit log must not
		// stop a later rule or a later phase.
		if rule.Action == "log" {
			w.lastLog = rule.Ref
		} else if terminatingRateAction(rule.Action) {
			w.terminate(rule.Ref, rule.Action)
		} else {
			w.inconclusive("rule %s has action %s, which this engine does not apply", rule.Ref, rule.Action)
		}
	} else if ruleMatch {
		w.event(Event{Kind: "rate", Rule: rule.Ref, Detail: detail, Where: w.where(rule)})
	} else {
		w.event(Event{Kind: "nomatch", Rule: rule.Ref, Detail: detail, Where: w.where(rule)})
	}

	// A counting expression that reads the response increments after the
	// decision, so this step is not mitigated by its own response.
	if readsResponse && countMatch {
		b.add(w.at)
	}
}

func terminatingRateAction(action string) bool {
	switch action {
	case "block", "challenge", "js_challenge", "managed_challenge", "allow":
		return true
	default:
		return false
	}
}

func over(n, threshold int, greater bool) bool {
	if greater {
		return n > threshold
	}
	return n >= threshold
}

func (w *walker) counterKey(rule model.Rule, rl *model.RateLimit) (string, bool) {
	colo := ""
	if w.req.Colo != nil {
		colo = *w.req.Colo
	}
	if colo == "" {
		colo = syntheticColo
		w.warnColo = true
	}
	parts := []string{colo}
	for _, c := range rl.Characteristics {
		if c == "cf.colo.id" {
			continue
		}
		val, ok := w.characteristic(c)
		if !ok {
			return "", false
		}
		parts = append(parts, c+"="+val)
	}
	_ = rule
	return strings.Join(parts, "|"), true
}

func (w *walker) characteristic(field string) (string, bool) {
	p, err := rules.Parse(field)
	if err != nil {
		return "", false
	}
	v := p.Eval(rules.Env{Request: w.req})
	if v.Unknown() || v.Kind == rules.KindNil {
		return "", false
	}
	return v.String(), true
}
