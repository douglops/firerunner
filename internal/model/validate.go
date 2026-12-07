package model

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/douglops/firerunner/internal/rules"
)

// ValidateBundle checks rulesets and the test suites that reference them.
// JSON Schema validation is a separate step performed by the loader.
func ValidateBundle(rulesets []*Ruleset, suites []*TestSuite) []Diagnostic {
	return ValidateLoaded(rulesets, suites, "")
}

// ValidateLoaded checks rulesets and suites after every ruleset for the run
// is in hand, including rulesets imported from Terraform.
// override, when set, binds every suite to that ruleset name. An empty
// override binds a suite to the only loaded ruleset when the name does not
// match, and warns. More than one loaded ruleset still requires the name.
func ValidateLoaded(rulesets []*Ruleset, suites []*TestSuite, override string) []Diagnostic {
	var c checker
	byName := map[string]*Ruleset{}
	for _, rs := range rulesets {
		if rs == nil {
			continue
		}
		if rs.Metadata.Name == "" {
			c.errorf(rs.Pos, "metadata.name is required")
		} else if prev, ok := byName[rs.Metadata.Name]; ok {
			c.errorf(rs.Metadata.Pos, "duplicate ruleset name %q; the other copy is %s", rs.Metadata.Name, location(prev.Metadata.Pos))
		}
		byName[rs.Metadata.Name] = rs
		c.ruleset(rs)
	}
	for _, ts := range suites {
		if ts == nil {
			continue
		}
		c.suite(ts, byName, override)
	}
	return c.diags
}

type placedRule struct {
	rule  Rule
	phase string
	scope string
	order int
}

type ruleCatalog struct {
	byRef       map[string]placedRule
	managed     map[string]*ManagedRuleset
	managedRule map[string]managedHit
	customRef   map[string]*CustomRuleset
	customID    map[string]*CustomRuleset
}

type managedHit struct {
	rulesetID string
	rule      ManagedRule
}

func (c *checker) ruleset(rs *Ruleset) {
	if rs.Spec.Zone.Name == "" {
		c.errorf(rs.Spec.Zone.Pos, "spec.zone.name is required")
	}
	if len(rs.Spec.Phases) == 0 {
		c.errorf(rs.Spec.Pos, "spec.phases must contain at least one phase")
	}
	cat := ruleCatalog{
		byRef:       map[string]placedRule{},
		managed:     map[string]*ManagedRuleset{},
		managedRule: map[string]managedHit{},
		customRef:   map[string]*CustomRuleset{},
		customID:    map[string]*CustomRuleset{},
	}
	c.phases(rs, &cat)
	c.customRulesets(rs, &cat)
	c.managedCatalog(rs, &cat)
	c.ruleBodies(rs, &cat)
}

func (c *checker) phases(rs *Ruleset, cat *ruleCatalog) {
	seen := map[string]bool{}
	last := -1
	order := 0
	for i := range rs.Spec.Phases {
		ph := &rs.Spec.Phases[i]
		name := string(ph.Name)
		if name == "" {
			c.errorf(ph.Pos, "phase name is required")
			continue
		}
		if seen[name] {
			c.errorf(ph.Pos, "duplicate phase %s", name)
			continue
		}
		seen[name] = true
		info, ok := LookupPhase(name)
		if !ok {
			c.errorf(ph.Pos, "unknown phase %s", name)
			continue
		}
		switch info.Class {
		case PhaseUnordered:
			c.warnf(ph.Pos, "phase %s is accepted because the Terraform provider lists it, but the Cloudflare phases list does not give it an order", name)
		case PhaseNetwork:
			c.warnf(ph.Pos, "phase %s is a network-layer phase; the HTTP engine does not simulate it", name)
		case PhaseConfigOnly:
			c.warnf(ph.Pos, "phase %s is configuration-only at this point in the request; its rules are not executed here", name)
			if info.Order < last {
				c.errorf(ph.Pos, "phase %s is out of Cloudflare order", name)
			}
			last = info.Order
		default:
			if info.Order < last {
				c.errorf(ph.Pos, "phase %s is out of Cloudflare order", name)
			}
			last = info.Order
		}
		c.entrypoints(ph, &order, cat)
	}
}

func (c *checker) entrypoints(ph *PhaseBlock, order *int, cat *ruleCatalog) {
	if len(ph.Entrypoints) == 0 {
		c.errorf(ph.Pos, "phase %s needs at least one entrypoint", ph.Name)
		return
	}
	seenZone := false
	for i := range ph.Entrypoints {
		ep := &ph.Entrypoints[i]
		if ep.Ref == "" {
			c.errorf(ep.Pos, "entrypoint ref is required")
		}
		switch ep.Scope {
		case "account":
			if seenZone {
				c.errorf(ep.Pos, "account entrypoint %s is listed after a zone entrypoint; account rules run first", ep.Ref)
			}
			if ep.Kind != "" && ep.Kind != "root" {
				c.errorf(ep.Pos, "account entrypoint %s has kind %s; account entry points are kind root", ep.Ref, ep.Kind)
			}
		case "zone":
			seenZone = true
			if ep.Kind != "" && ep.Kind != "zone" {
				c.errorf(ep.Pos, "zone entrypoint %s has kind %s; zone entry points are kind zone", ep.Ref, ep.Kind)
			}
		case "":
			c.errorf(ep.Pos, "entrypoint %s needs scope account or zone", ep.Ref)
		default:
			c.errorf(ep.Pos, "entrypoint %s has unknown scope %s", ep.Ref, ep.Scope)
		}
		for j := range ep.Rules {
			rule := &ep.Rules[j]
			*order++
			if rule.Ref == "" {
				c.errorf(rule.Pos, "rule ref is required")
				continue
			}
			if prev, ok := cat.byRef[rule.Ref]; ok {
				c.errorf(rule.Pos, "duplicate rule ref %q; the other copy is %s", rule.Ref, location(prev.rule.Pos))
				continue
			}
			cat.byRef[rule.Ref] = placedRule{
				rule:  *rule,
				phase: string(ph.Name),
				scope: ep.Scope,
				order: *order,
			}
		}
	}
}

func (c *checker) customRulesets(rs *Ruleset, cat *ruleCatalog) {
	for i := range rs.Spec.CustomRulesets {
		cr := &rs.Spec.CustomRulesets[i]
		if cr.Ref == "" {
			c.errorf(cr.Pos, "custom ruleset ref is required")
			continue
		}
		if _, ok := cat.customRef[cr.Ref]; ok {
			c.errorf(cr.Pos, "duplicate custom ruleset ref %q", cr.Ref)
			continue
		}
		cat.customRef[cr.Ref] = cr
		if cr.ID != "" {
			if _, ok := cat.customID[cr.ID]; ok {
				c.errorf(cr.Pos, "duplicate custom ruleset id %q", cr.ID)
			} else {
				cat.customID[cr.ID] = cr
			}
		}
		for j := range cr.Rules {
			rule := &cr.Rules[j]
			if rule.Ref == "" {
				c.errorf(rule.Pos, "rule ref is required")
				continue
			}
			if prev, ok := cat.byRef[rule.Ref]; ok {
				c.errorf(rule.Pos, "duplicate rule ref %q; the other copy is %s", rule.Ref, location(prev.rule.Pos))
				continue
			}
			cat.byRef[rule.Ref] = placedRule{rule: *rule, phase: "custom:" + cr.Ref}
		}
	}
}

func (c *checker) managedCatalog(rs *Ruleset, cat *ruleCatalog) {
	for i := range rs.Spec.ManagedRulesets {
		ms := &rs.Spec.ManagedRulesets[i]
		if ms.ID == "" {
			c.errorf(ms.Pos, "managed ruleset id is required")
			continue
		}
		if _, ok := cat.managed[ms.ID]; ok {
			c.errorf(ms.Pos, "duplicate managed ruleset id %q", ms.ID)
			continue
		}
		cat.managed[ms.ID] = ms
		seen := map[string]bool{}
		for j := range ms.Rules {
			mr := &ms.Rules[j]
			if mr.ID == "" {
				c.errorf(mr.Pos, "managed rule id is required")
				continue
			}
			if seen[mr.ID] {
				c.errorf(mr.Pos, "duplicate managed rule id %q in ruleset %s", mr.ID, ms.ID)
				continue
			}
			seen[mr.ID] = true
			if prev, ok := cat.byRef[mr.ID]; ok {
				c.errorf(mr.Pos, "managed rule id %q collides with rule ref %s", mr.ID, location(prev.rule.Pos))
			}
			if prev, ok := cat.managedRule[mr.ID]; ok {
				c.errorf(mr.Pos, "managed rule id %q is already catalogued on ruleset %s", mr.ID, prev.rulesetID)
				continue
			}
			cat.managedRule[mr.ID] = managedHit{rulesetID: ms.ID, rule: *mr}
			switch mr.ExpressionStatus {
			case "":
				if mr.Expression == "" {
					c.errorf(mr.Pos, "managed rule %s needs an expression or expression_status: unknown", mr.ID)
				}
			case "known":
				if mr.Expression == "" {
					c.errorf(mr.Pos, "managed rule %s has expression_status known and an empty expression", mr.ID)
				}
			case "unknown":
				if mr.Expression != "" {
					c.errorf(mr.Pos, "managed rule %s has expression_status unknown and also sets an expression; delete one of them", mr.ID)
				}
			default:
				c.errorf(mr.Pos, "managed rule %s has unknown expression_status %q", mr.ID, mr.ExpressionStatus)
			}
			if mr.Expression != "" {
				c.expression(mr.Pos, mr.ID, "expression", mr.Expression)
			}
		}
	}
}

func (c *checker) ruleBodies(rs *Ruleset, cat *ruleCatalog) {
	for i := range rs.Spec.Phases {
		for j := range rs.Spec.Phases[i].Entrypoints {
			for k := range rs.Spec.Phases[i].Entrypoints[j].Rules {
				rule := rs.Spec.Phases[i].Entrypoints[j].Rules[k]
				placed, ok := cat.byRef[rule.Ref]
				if !ok || rule.Ref == "" {
					continue
				}
				c.oneRule(rule.Ref, placed, cat)
			}
		}
	}
	for i := range rs.Spec.CustomRulesets {
		for k := range rs.Spec.CustomRulesets[i].Rules {
			rule := rs.Spec.CustomRulesets[i].Rules[k]
			placed, ok := cat.byRef[rule.Ref]
			if !ok || rule.Ref == "" {
				continue
			}
			c.oneRule(rule.Ref, placed, cat)
		}
	}
}

func (c *checker) oneRule(ref string, placed placedRule, cat *ruleCatalog) {
	rule := placed.rule
	if rule.Expression == "" {
		c.errorf(rule.Pos, "rule %s needs an expression", ref)
	} else {
		c.expression(rule.Pos, ref, "expression", rule.Expression)
	}
	if rule.Action == "" {
		c.errorf(rule.Pos, "rule %s needs an action", ref)
	}
	switch rule.Action {
	case "allow":
		c.warnf(rule.Pos, "rule %s uses legacy action allow, which is terminating; custom rules have no allow action", ref)
	case "bypass":
		c.warnf(rule.Pos, "rule %s uses legacy action bypass; the importer should emit skip, and products are required", ref)
		if rule.ActionParameters == nil || len(rule.ActionParameters.Products) == 0 {
			c.errorf(rule.Pos, "rule %s bypass needs action_parameters.products", ref)
		}
	}
	for _, u := range rule.Unresolved {
		if u.Marker != MarkerUnknown {
			c.errorf(u.Pos, "rule %s unresolved ref %s has marker %q; the only marker is unknown", ref, u.Ref, u.Marker)
		}
		if u.Ref == "" {
			c.errorf(u.Pos, "rule %s has an unresolved entry with an empty ref", ref)
		}
		c.warnf(u.Pos, "rule %s depends on unresolved reference %s and evaluates as unknown", ref, u.Ref)
	}
	if rule.RateLimit != nil && placed.phase != "http_ratelimit" {
		c.errorf(rule.RateLimit.Pos, "rule %s sets ratelimit outside phase http_ratelimit", ref)
	}
	if placed.phase == "http_ratelimit" {
		c.rateLimitRule(ref, rule)
	}
	switch rule.Action {
	case "skip", "bypass":
		c.skip(ref, placed, rule)
	case "execute":
		c.execute(ref, rule, cat)
	}
	if rule.ActionParameters != nil && rule.ActionParameters.Response != nil && rule.Action != "block" {
		c.errorf(rule.ActionParameters.Response.Pos, "rule %s sets a custom response, which is only valid for action block", ref)
	}
	if rule.Action == "block" && rule.ActionParameters != nil && rule.ActionParameters.Response != nil {
		c.blockResponse(ref, rule.ActionParameters.Response)
	}
}

func (c *checker) rateLimitRule(ref string, rule Rule) {
	switch rule.Action {
	case "block", "challenge", "js_challenge", "managed_challenge", "log":
	case "":
	default:
		c.errorf(rule.Pos, "rule %s in http_ratelimit has action %s; rate limiting actions are block, challenge, js_challenge, managed_challenge, and log", ref, rule.Action)
	}
	if rule.RateLimit == nil {
		c.errorf(rule.Pos, "rule %s in http_ratelimit needs a ratelimit object", ref)
		return
	}
	rl := rule.RateLimit
	if rl.Period < 1 {
		c.errorf(rl.Pos, "rule %s ratelimit.period must be at least 1 second", ref)
	}
	if len(rl.Characteristics) == 0 {
		c.errorf(rl.Pos, "rule %s ratelimit.characteristics is required", ref)
	}
	if !contains(rl.Characteristics, "cf.colo.id") {
		c.errorf(rl.Pos, "rule %s ratelimit.characteristics must include cf.colo.id", ref)
	}
	if contains(rl.Characteristics, "ip.src") && contains(rl.Characteristics, "cf.unique_visitor_id") {
		c.errorf(rl.Pos, "rule %s uses both ip.src and cf.unique_visitor_id; those characteristics are incompatible", ref)
	}
	if rl.MitigationTimeout == nil {
		c.errorf(rl.Pos, "rule %s ratelimit.mitigation_timeout is required (0 throttles, a positive value keeps the action in force)", ref)
	} else if *rl.MitigationTimeout < 0 {
		c.errorf(rl.Pos, "rule %s ratelimit.mitigation_timeout must be zero or positive", ref)
	}
	switch {
	case rl.RequestsPerPeriod == nil && rl.ScorePerPeriod == nil:
		c.errorf(rl.Pos, "rule %s needs ratelimit.requests_per_period or ratelimit.score_per_period", ref)
	case rl.RequestsPerPeriod != nil && rl.ScorePerPeriod != nil:
		c.warnf(rl.Pos, "rule %s sets both requests_per_period and score_per_period; which threshold wins is not specified", ref)
	}
	if rl.RequestsPerPeriod != nil && *rl.RequestsPerPeriod < 1 {
		c.errorf(rl.Pos, "rule %s ratelimit.requests_per_period must be at least 1", ref)
	}
	if rl.ScorePerPeriod != nil && *rl.ScorePerPeriod < 1 {
		c.errorf(rl.Pos, "rule %s ratelimit.score_per_period must be at least 1", ref)
	}
	if rl.ScoreResponseHeaderName != "" && rl.ScorePerPeriod == nil {
		c.errorf(rl.Pos, "rule %s sets score_response_header_name without score_per_period", ref)
	}
	if rl.ScorePerPeriod != nil && rl.ScoreResponseHeaderName == "" {
		c.errorf(rl.Pos, "rule %s sets score_per_period without score_response_header_name", ref)
	}
	if rl.CountingExpression != nil && strings.TrimSpace(*rl.CountingExpression) != "" {
		c.expression(rl.Pos, ref, "counting_expression", *rl.CountingExpression)
	}
	if p, err := rules.Parse(rule.Expression); err == nil && p.ReadsResponse() {
		c.errorf(rule.Pos, "rule %s expression reads a response field; only counting_expression may, and that count happens after the response", ref)
	}
}

func (c *checker) expression(pos Position, ref, field, expr string) {
	if _, err := rules.Parse(expr); err != nil {
		c.errorf(pos, "rule %s %s: %s", ref, field, err.Error())
	}
}

func (c *checker) skip(ref string, placed placedRule, rule Rule) {
	ap := rule.ActionParameters
	if ap == nil {
		c.errorf(rule.Pos, "rule %s needs action_parameters naming what to skip", ref)
		return
	}
	if rule.Action == "bypass" {
		c.products(ref, ap)
		return
	}
	targets := 0
	if ap.Ruleset != "" {
		targets++
		if ap.Ruleset != "current" {
			c.errorf(ap.Pos, "rule %s action_parameters.ruleset must be current", ref)
		}
	}
	if ap.Phase != "" {
		targets++
		if ap.Phase != "current" {
			c.errorf(ap.Pos, "rule %s action_parameters.phase must be current", ref)
		}
		if placed.phase != "http_request_firewall_custom" || placed.scope != "zone" {
			c.errorf(ap.Pos, "rule %s uses phase current, which Cloudflare documents only for zone entry points in http_request_firewall_custom", ref)
		}
	}
	if len(ap.Phases) > 0 {
		targets++
		seen := map[string]bool{}
		for _, name := range ap.Phases {
			if seen[name] {
				c.errorf(ap.Pos, "rule %s lists phase %s more than once", ref, name)
			}
			seen[name] = true
			if !contains(SkippablePhases, name) {
				c.errorf(ap.Pos, "rule %s skips phase %s; custom rules can skip http_ratelimit, http_request_sbfm, and http_request_firewall_managed", ref, name)
			}
		}
	}
	if len(ap.Products) > 0 {
		targets++
		c.products(ref, ap)
	}
	if len(ap.Rulesets) > 0 {
		targets++
	}
	if len(ap.Rules) > 0 {
		targets++
	}
	if targets == 0 {
		c.errorf(ap.Pos, "rule %s skip needs ruleset, phase, phases, products, rulesets, or rules", ref)
	}
	if ap.Ruleset != "" && len(ap.Rulesets) > 0 {
		c.errorf(ap.Pos, "rule %s sets both ruleset and rulesets, which Cloudflare rejects", ref)
	}
	if ap.Ruleset != "" && len(ap.Rules) > 0 {
		c.errorf(ap.Pos, "rule %s sets both ruleset and rules, which the Terraform schema marks incompatible", ref)
	}
	if len(ap.Phases) > 0 && len(ap.Rulesets) > 0 {
		c.errorf(ap.Pos, "rule %s sets both phases and rulesets, which the Terraform schema marks incompatible", ref)
	}
	if ap.Phase != "" && len(ap.Rulesets) > 0 {
		c.errorf(ap.Pos, "rule %s sets both phase and rulesets", ref)
	}
}

func (c *checker) products(ref string, ap *ActionParameters) {
	for _, p := range ap.Products {
		if !contains(SkipProducts, p) {
			c.errorf(ap.Pos, "rule %s skips unknown product %q", ref, p)
		}
	}
}

func (c *checker) execute(ref string, rule Rule, cat *ruleCatalog) {
	ap := rule.ActionParameters
	if ap == nil || (ap.ID == "" && ap.RulesetRef == "") {
		c.errorf(rule.Pos, "rule %s execute needs action_parameters.id or action_parameters.ruleset_ref", ref)
		return
	}
	if ap.RulesetRef != "" {
		if _, ok := cat.customRef[ap.RulesetRef]; !ok {
			c.errorf(ap.Pos, "rule %s ruleset_ref %q does not match a custom_rulesets entry", ref, ap.RulesetRef)
		}
	}
	var stub *ManagedRuleset
	if ap.ID != "" {
		ms, managed := cat.managed[ap.ID]
		_, custom := cat.customID[ap.ID]
		switch {
		case managed:
			stub = ms
		case custom:
		default:
			c.warnf(ap.Pos, "rule %s executes %s, which is not in the catalog; the engine result is unknown", ref, ap.ID)
		}
	}
	if ap.Overrides == nil || stub == nil {
		return
	}
	known := map[string]bool{}
	for _, mr := range stub.Rules {
		known[mr.ID] = true
	}
	for _, ov := range ap.Overrides.Rules {
		if ov.ID == "" {
			c.errorf(ov.Pos, "rule %s override needs a rule id", ref)
			continue
		}
		if !known[ov.ID] {
			c.warnf(ov.Pos, "rule %s overrides managed rule %s, which is not in the stub catalog", ref, ov.ID)
		}
	}
}

func (c *checker) blockResponse(ref string, resp *CustomResponse) {
	if resp.StatusCode != 0 && (resp.StatusCode < 400 || resp.StatusCode > 499) {
		c.errorf(resp.Pos, "rule %s response status_code must be between 400 and 499", ref)
	}
	switch resp.ContentType {
	case "", "application/json", "text/html", "text/xml", "text/plain":
	default:
		c.errorf(resp.Pos, "rule %s response content_type %q is not one of application/json, text/html, text/xml, text/plain", ref, resp.ContentType)
	}
}

func (c *checker) suite(ts *TestSuite, rulesets map[string]*Ruleset, override string) {
	if ts.Metadata.Name == "" {
		c.errorf(ts.Pos, "metadata.name is required")
	}
	if ts.Spec.Ruleset == "" {
		c.errorf(ts.Spec.Pos, "spec.ruleset is required")
		return
	}
	rs, ok := c.bindRuleset(ts, rulesets, override)
	if !ok {
		c.errorf(ts.Spec.Pos, "ruleset %q was not loaded in this validate run", ts.Spec.Ruleset)
		return
	}
	if len(ts.Spec.Cases) == 0 {
		c.errorf(ts.Spec.Pos, "spec.cases must contain at least one case")
	}
	cat := indexCatalog(rs)
	seen := map[string]bool{}
	for i := range ts.Spec.Cases {
		cs := &ts.Spec.Cases[i]
		if cs.Name == "" {
			c.errorf(cs.Pos, "case name is required")
		} else if seen[cs.Name] {
			c.errorf(cs.Pos, "duplicate case name %q", cs.Name)
		}
		seen[cs.Name] = true
		switch {
		case cs.Request != nil && len(cs.Sequence) > 0:
			c.errorf(cs.Pos, "case %q sets both request and sequence", cs.Name)
		case cs.Request == nil && len(cs.Sequence) == 0:
			c.errorf(cs.Pos, "case %q needs a request or a sequence", cs.Name)
		case cs.Request != nil:
			if cs.Expect == nil {
				c.errorf(cs.Pos, "case %q needs expect", cs.Name)
			}
			c.request(cs.Request.Pos, cs.Name, cs.Request, rs.Spec.Zone.Name)
			if cs.Expect != nil {
				c.expect(cs.Expect.Pos, cs.Name, *cs.Expect, cat)
			}
		default:
			if cs.Expect != nil {
				c.errorf(cs.Expect.Pos, "case %q sets expect on the sequence; put expect on each step", cs.Name)
			}
			c.sequence(cs, rs.Spec.Zone.Name, cat)
		}
	}
}

// bindRuleset resolves spec.ruleset. A matching name wins. Otherwise an
// explicit override, or the only loaded ruleset, is used and the suite's
// ruleset field is rewritten so later evaluation sees the same name.
func (c *checker) bindRuleset(ts *TestSuite, rulesets map[string]*Ruleset, override string) (*Ruleset, bool) {
	if override != "" {
		rs, ok := rulesets[override]
		if !ok {
			c.errorf(ts.Spec.Pos, "ruleset %q was not loaded in this validate run", override)
			return nil, false
		}
		if ts.Spec.Ruleset != override {
			if _, exists := rulesets[ts.Spec.Ruleset]; exists {
				c.warnf(ts.Spec.Pos, "suite %q names ruleset %q; this run binds the suite to %q", ts.Metadata.Name, ts.Spec.Ruleset, override)
			} else {
				c.warnf(ts.Spec.Pos, "suite %q names ruleset %q, which was not loaded; this run binds the suite to %q", ts.Metadata.Name, ts.Spec.Ruleset, override)
			}
			ts.Spec.Ruleset = override
		}
		return rs, true
	}
	if rs, ok := rulesets[ts.Spec.Ruleset]; ok {
		return rs, true
	}
	if len(rulesets) == 1 {
		var name string
		var only *Ruleset
		for n, rs := range rulesets {
			name, only = n, rs
		}
		c.warnf(ts.Spec.Pos, "suite %q names ruleset %q, which was not loaded; exactly one ruleset %q is loaded, so the suite is bound to it", ts.Metadata.Name, ts.Spec.Ruleset, name)
		ts.Spec.Ruleset = name
		return only, true
	}
	return nil, false
}

func indexCatalog(rs *Ruleset) ruleCatalog {
	cat := ruleCatalog{
		byRef:       map[string]placedRule{},
		managed:     map[string]*ManagedRuleset{},
		managedRule: map[string]managedHit{},
		customRef:   map[string]*CustomRuleset{},
		customID:    map[string]*CustomRuleset{},
	}
	order := 0
	for i := range rs.Spec.Phases {
		ph := &rs.Spec.Phases[i]
		for j := range ph.Entrypoints {
			ep := &ph.Entrypoints[j]
			for k := range ep.Rules {
				order++
				rule := ep.Rules[k]
				if rule.Ref == "" {
					continue
				}
				if _, ok := cat.byRef[rule.Ref]; ok {
					continue
				}
				cat.byRef[rule.Ref] = placedRule{rule: rule, phase: string(ph.Name), scope: ep.Scope, order: order}
			}
		}
	}
	for i := range rs.Spec.ManagedRulesets {
		ms := &rs.Spec.ManagedRulesets[i]
		cat.managed[ms.ID] = ms
		for _, mr := range ms.Rules {
			cat.managedRule[mr.ID] = managedHit{rulesetID: ms.ID, rule: mr}
		}
	}
	for i := range rs.Spec.CustomRulesets {
		cr := &rs.Spec.CustomRulesets[i]
		if cr.Ref != "" {
			cat.customRef[cr.Ref] = cr
		}
		if cr.ID != "" {
			cat.customID[cr.ID] = cr
		}
		for _, rule := range cr.Rules {
			if rule.Ref == "" {
				continue
			}
			if _, ok := cat.byRef[rule.Ref]; ok {
				continue
			}
			cat.byRef[rule.Ref] = placedRule{rule: rule, phase: "custom:" + cr.Ref}
		}
	}
	return cat
}

func (c *checker) sequence(cs *Case, zone string, cat ruleCatalog) {
	var prev time.Time
	var have bool
	for i := range cs.Sequence {
		step := &cs.Sequence[i]
		at, err := time.Parse(time.RFC3339, step.At)
		if err != nil {
			c.errorf(step.Pos, "case %q step %d has timestamp %q; use RFC3339", cs.Name, i+1, step.At)
		} else {
			if have && at.Before(prev) {
				c.errorf(step.Pos, "case %q step %d goes backwards in time", cs.Name, i+1)
			}
			prev = at
			have = true
		}
		c.request(step.Request.Pos, fmt.Sprintf("%s step %d", cs.Name, i+1), &step.Request, zone)
		c.expect(step.Expect.Pos, fmt.Sprintf("%s step %d", cs.Name, i+1), step.Expect, cat)
	}
}

func (c *checker) request(pos Position, name string, req *Request, zone string) {
	if req == nil {
		c.errorf(pos, "case %q needs a request", name)
		return
	}
	if pos.Line == 0 {
		pos = req.Pos
	}
	switch req.Method {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
	case "":
		c.errorf(pos, "case %q needs a method", name)
	default:
		c.errorf(pos, "case %q has unsupported method %s", name, req.Method)
	}
	u, err := url.Parse(req.URL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		c.errorf(pos, "case %q needs an absolute URL", name)
	} else if zone != "" && !strings.EqualFold(u.Hostname(), zone) {
		c.warnf(pos, "case %q URL host %s does not match zone %s", name, u.Hostname(), zone)
	}
	if req.IP != "" && net.ParseIP(req.IP) == nil {
		c.errorf(pos, "case %q has IP %q", name, req.IP)
	}
	if req.BotScore != nil && (*req.BotScore < 1 || *req.BotScore > 99) {
		c.errorf(pos, "case %q bot_score must be from 1 to 99", name)
	}
	if req.ASN != nil && *req.ASN < 0 {
		c.errorf(pos, "case %q asn must be zero or positive", name)
	}
	if req.Country != "" && !countryCode(req.Country) {
		c.errorf(pos, "case %q country must be two letters", name)
	}
	if req.Response != nil && req.Response.Code != nil {
		code := *req.Response.Code
		if code < 100 || code > 599 {
			rpos := req.Response.Pos
			if rpos.Line == 0 {
				rpos = pos
			}
			c.errorf(rpos, "case %q response.code must be between 100 and 599", name)
		}
	}
	headers := make([]string, 0, len(req.Headers))
	for header := range req.Headers {
		headers = append(headers, header)
	}
	sort.Strings(headers)
	for _, header := range headers {
		if header != strings.ToLower(header) {
			c.warnf(pos, "case %q header %q is not lowercase; the engine matches on the lowercase name", name, header)
		}
	}
}

func (c *checker) expect(pos Position, name string, exp Expectation, cat ruleCatalog) {
	if pos.Line == 0 {
		pos = exp.Pos
	}
	switch exp.Action {
	case "block", "managed_challenge", "js_challenge", "challenge", "log", "allow":
	case "":
		c.errorf(pos, "case %q needs expect.action", name)
	default:
		c.errorf(pos, "case %q has expect.action %s", name, exp.Action)
	}
	if exp.Rule != "" {
		if _, ok := cat.byRef[exp.Rule]; !ok {
			if _, ok := cat.managedRule[exp.Rule]; !ok {
				c.errorf(pos, "case %q expect.rule %q does not match a rule ref or a stubbed managed rule id", name, exp.Rule)
			}
		}
	}
	term := 0
	termRef := ""
	lastOrder := 0
	haveOrder := false
	seenExec := map[string]int{}
	for i, ref := range exp.Matched {
		placed, isRule := cat.byRef[ref]
		hit, isManaged := cat.managedRule[ref]
		if !isRule && !isManaged {
			c.errorf(pos, "case %q matched ref %q does not match a rule ref or a stubbed managed rule id", name, ref)
			continue
		}
		if isRule {
			if haveOrder && placed.order != 0 && placed.order < lastOrder {
				c.errorf(pos, "case %q lists matched rule %s before an earlier rule", name, ref)
			}
			if placed.order != 0 {
				lastOrder = placed.order
				haveOrder = true
			}
			if terminating(placed.rule.Action) {
				term++
				termRef = ref
			}
			if placed.rule.Action == "execute" && placed.rule.ActionParameters != nil && placed.rule.ActionParameters.ID != "" {
				seenExec[placed.rule.ActionParameters.ID] = i
			}
		}
		if isManaged {
			execAt, ok := seenExec[hit.rulesetID]
			if !ok || execAt > i {
				c.errorf(pos, "case %q lists managed rule %s before the execute rule that runs ruleset %s", name, ref, hit.rulesetID)
			}
		}
	}
	if term > 1 {
		c.errorf(pos, "case %q matched lists more than one terminating rule", name)
	}
	if term == 1 {
		action := cat.byRef[termRef].rule.Action
		if exp.Action != "" && exp.Action != action {
			c.errorf(pos, "case %q expect.action is %s but matched terminating rule %s has action %s", name, exp.Action, termRef, action)
		}
		if exp.Rule != "" && exp.Rule != termRef {
			c.errorf(pos, "case %q expect.rule is %s but the terminating matched rule is %s", name, exp.Rule, termRef)
		}
	}
	if exp.Rule != "" && len(exp.Matched) > 0 && !contains(exp.Matched, exp.Rule) {
		c.errorf(pos, "case %q expect.rule %s is missing from matched", name, exp.Rule)
	}
	if exp.Rule != "" {
		if placed, ok := cat.byRef[exp.Rule]; ok && !actionAgrees(placed.rule.Action, exp.Action) {
			c.errorf(pos, "case %q expect.action %s does not agree with rule %s action %s", name, exp.Action, exp.Rule, placed.rule.Action)
		}
		if hit, ok := cat.managedRule[exp.Rule]; ok && hit.rule.Action != "" && !actionAgrees(hit.rule.Action, exp.Action) {
			c.errorf(pos, "case %q expect.action %s does not agree with managed rule %s action %s", name, exp.Action, exp.Rule, hit.rule.Action)
		}
	}
}

func terminating(action string) bool {
	switch action {
	case "block", "challenge", "js_challenge", "managed_challenge", "allow":
		return true
	default:
		return false
	}
}

func actionAgrees(ruleAction, expectAction string) bool {
	switch ruleAction {
	case "skip", "bypass":
		return expectAction == "allow"
	case "execute":
		return true
	case "":
		return true
	default:
		return ruleAction == expectAction
	}
}

func countryCode(s string) bool {
	if len(s) != 2 {
		return false
	}
	for _, r := range s {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

func contains(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

func location(pos Position) string {
	if pos.File == "" && pos.Line == 0 {
		return "another rule"
	}
	if pos.Line > 0 {
		col := pos.Column
		if col <= 0 {
			col = 1
		}
		if pos.File == "" {
			return fmt.Sprintf("line %d", pos.Line)
		}
		return fmt.Sprintf("%s:%d:%d", pos.File, pos.Line, col)
	}
	if pos.File != "" {
		return pos.File
	}
	return "another rule"
}
