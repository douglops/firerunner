package live

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/douglops/firerunner/internal/model"
)

// Watched phases are read before any write. A non-empty entry point in one of
// them refuses the run unless --override-existing is set. Phases the document
// does not mention are not modified.
var watchedPhases = []string{
	"http_request_firewall_custom",
	"http_ratelimit",
	"http_request_firewall_managed",
	"http_request_sbfm",
}

const (
	noteSynthetic = "live requests cannot set ip, country, asn, colo, or bot score; the edge sees the client that sends them"
	noteRate      = "live mode does not replay fixture timestamps or wait out rate-limit periods; steps are sent in order under --rps"
	noteHeader    = "live requests set X-Firerunner-Id; a rule that matches that header can diverge from an offline run"
	noteEvents    = "a security event that arrives after --event-wait is missed. Log and skip are inconclusive when no event arrives, not allow"
	caseHeader    = "X-Firerunner-Id"
)

type deployment struct {
	Customs  []customSpec
	Phases   []phaseSpec
	Requests []plannedRequest
	Notes    []string
}

type phaseSpec struct {
	Phase string
	Rules []apiRule
}

type customSpec struct {
	Ref        string
	Name       string
	Phase      string
	Rules      []apiRule
	ExistingID string
}

type plannedRequest struct {
	CaseName    string
	SuiteName   string
	Method      string
	URL         string
	HeaderLines []string
	BodyBytes   int
	Request     model.Request
	Expect      model.Expectation
}

type apiRule struct {
	Ref              string     `json:"ref,omitempty"`
	Description      string     `json:"description,omitempty"`
	Expression       string     `json:"expression"`
	Action           string     `json:"action"`
	Enabled          *bool      `json:"enabled,omitempty"`
	ActionParameters *apiParams `json:"action_parameters,omitempty"`
	Logging          *apiLog    `json:"logging,omitempty"`
	RateLimit        *apiLimit  `json:"ratelimit,omitempty"`
}

type apiParams struct {
	ID        string              `json:"id,omitempty"`
	Version   string              `json:"version,omitempty"`
	Ruleset   string              `json:"ruleset,omitempty"`
	Phase     string              `json:"phase,omitempty"`
	Phases    []string            `json:"phases,omitempty"`
	Products  []string            `json:"products,omitempty"`
	Rulesets  []string            `json:"rulesets,omitempty"`
	Rules     map[string][]string `json:"rules,omitempty"`
	Overrides *apiOverrides       `json:"overrides,omitempty"`
	Response  *apiResponse        `json:"response,omitempty"`
	CreateRef string              `json:"-"`
}

type apiOverrides struct {
	Action     string        `json:"action,omitempty"`
	Enabled    *bool         `json:"enabled,omitempty"`
	Categories []apiCategory `json:"categories,omitempty"`
	Rules      []apiRuleOver `json:"rules,omitempty"`
}

type apiCategory struct {
	Category string `json:"category"`
	Action   string `json:"action,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
}

type apiRuleOver struct {
	ID             string `json:"id"`
	Action         string `json:"action,omitempty"`
	Enabled        *bool  `json:"enabled,omitempty"`
	ScoreThreshold *int   `json:"score_threshold,omitempty"`
}

type apiResponse struct {
	StatusCode  int    `json:"status_code,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	Content     string `json:"content,omitempty"`
}

type apiLog struct {
	Enabled bool `json:"enabled"`
}

type apiLimit struct {
	Characteristics         []string `json:"characteristics"`
	Period                  int      `json:"period"`
	RequestsPerPeriod       *int     `json:"requests_per_period,omitempty"`
	MitigationTimeout       *int     `json:"mitigation_timeout,omitempty"`
	CountingExpression      string   `json:"counting_expression,omitempty"`
	RequestsToOrigin        *bool    `json:"requests_to_origin,omitempty"`
	ScorePerPeriod          *int     `json:"score_per_period,omitempty"`
	ScoreResponseHeaderName string   `json:"score_response_header_name,omitempty"`
}

type rulesDocument struct {
	Rules []apiRule `json:"rules"`
}

type customDocument struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Kind        string    `json:"kind"`
	Phase       string    `json:"phase"`
	Rules       []apiRule `json:"rules"`
}

func buildDeployment(rs *model.Ruleset, suites []*model.TestSuite, hostname, targetBase string) (*deployment, error) {
	if err := validateLiveRuleset(rs); err != nil {
		return nil, err
	}
	if len(suites) == 0 {
		return nil, usagef("no test suites")
	}
	dep := &deployment{Notes: []string{noteHeader, noteEvents}}
	customs := map[string]*model.CustomRuleset{}
	for i := range rs.Spec.CustomRulesets {
		c := &rs.Spec.CustomRulesets[i]
		customs[c.Ref] = c
	}
	referenced := map[string]string{}
	for _, ph := range rs.Spec.Phases {
		var zone *model.Entrypoint
		for i := range ph.Entrypoints {
			ep := &ph.Entrypoints[i]
			if ep.Scope != "zone" {
				continue
			}
			zone = ep
		}
		if zone == nil {
			continue
		}
		spec := phaseSpec{Phase: string(ph.Name)}
		for _, rule := range zone.Rules {
			api, err := toAPIRule(rs, customs, rule)
			if err != nil {
				return nil, err
			}
			if rule.ActionParameters != nil && rule.ActionParameters.RulesetRef != "" {
				ref := rule.ActionParameters.RulesetRef
				if prev, ok := referenced[ref]; ok && prev != spec.Phase {
					return nil, usagef("custom ruleset %s is executed from %s and %s; a Cloudflare custom ruleset has one phase", ref, prev, spec.Phase)
				}
				referenced[ref] = spec.Phase
			}
			spec.Rules = append(spec.Rules, api)
		}
		dep.Phases = append(dep.Phases, spec)
	}
	for ref, phase := range referenced {
		c := customs[ref]
		rules, err := convertRules(rs, customs, c.Rules)
		if err != nil {
			return nil, err
		}
		item := customSpec{
			Ref:   ref,
			Name:  customName(ref),
			Phase: phase,
			Rules: rules,
		}
		if c.ID != "" {
			item.ExistingID = c.ID
		}
		dep.Customs = append(dep.Customs, item)
	}
	sort.Slice(dep.Customs, func(i, j int) bool { return dep.Customs[i].Ref < dep.Customs[j].Ref })
	for _, c := range rs.Spec.CustomRulesets {
		if _, ok := referenced[c.Ref]; !ok {
			dep.Notes = append(dep.Notes, fmt.Sprintf("custom ruleset %s is not executed by a zone rule and is not created", c.Ref))
		}
	}
	for _, id := range executeIDs(rs) {
		if !knownRulesetID(rs, id) {
			dep.Notes = append(dep.Notes, fmt.Sprintf("execute ruleset %s is not in the local managed or custom catalog; offline evaluation can be inconclusive while the zone runs Cloudflare's ruleset", id))
		}
	}
	var synthetic, rate, sequence bool
	if rulesetHasRateLimit(rs) {
		rate = true
	}
	for _, suite := range suites {
		if suite == nil {
			continue
		}
		if suite.Spec.Ruleset != rs.Metadata.Name {
			return nil, usagef("suite %s references ruleset %s, not %s", suite.Metadata.Name, suite.Spec.Ruleset, rs.Metadata.Name)
		}
		for _, cs := range suite.Spec.Cases {
			steps := plannedSteps(cs)
			if len(cs.Sequence) > 0 {
				sequence = true
			}
			for _, st := range steps {
				if st.req.IP != "" || st.req.Country != "" || st.req.ASN != nil || st.req.Colo != "" || st.req.BotScore != nil {
					synthetic = true
				}
				u, err := rewriteURL(st.req.URL, hostname, targetBase)
				if err != nil {
					return nil, usagef("case %s: %s", cs.Name, err.Error())
				}
				if err := refuseForeignHost(u, hostname, targetBase); err != nil {
					return nil, usagef("case %s: %s", cs.Name, err.Error())
				}
				if err := checkHeaders(st.req.Headers, hostname); err != nil {
					return nil, usagef("case %s: %s", cs.Name, err.Error())
				}
				dep.Requests = append(dep.Requests, plannedRequest{
					CaseName:    cs.Name,
					SuiteName:   suite.Metadata.Name,
					Method:      st.req.Method,
					URL:         u.String(),
					HeaderLines: headerLines(st.req.Headers),
					BodyBytes:   len(st.req.Body),
					Request:     st.req,
					Expect:      st.exp,
				})
			}
		}
	}
	if len(dep.Requests) == 0 {
		return nil, usagef("the suites have no requests")
	}
	if synthetic {
		dep.Notes = append(dep.Notes, noteSynthetic)
	}
	if rate || sequence {
		dep.Notes = append(dep.Notes, noteRate)
	}
	return dep, nil
}

type stepPlan struct {
	req model.Request
	exp model.Expectation
}

func plannedSteps(cs model.Case) []stepPlan {
	if cs.Request != nil {
		exp := model.Expectation{}
		if cs.Expect != nil {
			exp = *cs.Expect
		}
		return []stepPlan{{req: *cs.Request, exp: exp}}
	}
	out := make([]stepPlan, len(cs.Sequence))
	for i, st := range cs.Sequence {
		out[i] = stepPlan{req: st.Request, exp: st.Expect}
	}
	return out
}

func validateLiveRuleset(rs *model.Ruleset) error {
	if rs == nil {
		return usagef("no ruleset")
	}
	if rs.Metadata.Name == "" {
		return usagef("ruleset has no name")
	}
	if rs.Spec.Skip != nil && rs.Spec.Skip.AccountPhasesPropagateToZone != nil && *rs.Spec.Skip.AccountPhasesPropagateToZone {
		return usagef("spec.skip.account_phases_propagate_to_zone is true. Live mode does not deploy account entry points, so it cannot check an account phases skip against the zone. The flag stays false until that check exists (docs/DESIGN.md)")
	}
	for _, ph := range rs.Spec.Phases {
		info, ok := model.LookupPhase(string(ph.Name))
		if !ok {
			return usagef("unknown phase %s", ph.Name)
		}
		if info.Class == model.PhaseNetwork {
			return usagef("live mode does not deploy network-layer phase %s", ph.Name)
		}
		zoneCount := 0
		for _, ep := range ph.Entrypoints {
			switch ep.Scope {
			case "account":
				for _, rule := range ep.Rules {
					if rule.IsEnabled() {
						return usagef("live mode does not deploy account entry points (enabled rule %s). An account ruleset would apply to every zone on the account", rule.Ref)
					}
				}
			case "zone":
				zoneCount++
			default:
				return usagef("entrypoint %s has scope %q", ep.Ref, ep.Scope)
			}
		}
		if zoneCount > 1 {
			return usagef("phase %s has %d zone entry points. Cloudflare has one zone entry point per phase, and live mode does not merge them", ph.Name, zoneCount)
		}
	}
	for _, rule := range allRules(rs) {
		if err := checkRule(rs, rule); err != nil {
			return err
		}
	}
	return nil
}

func allRules(rs *model.Ruleset) []model.Rule {
	var out []model.Rule
	for _, ph := range rs.Spec.Phases {
		for _, ep := range ph.Entrypoints {
			out = append(out, ep.Rules...)
		}
	}
	for _, c := range rs.Spec.CustomRulesets {
		out = append(out, c.Rules...)
	}
	return out
}

func checkRule(rs *model.Ruleset, rule model.Rule) error {
	if len(rule.Unresolved) > 0 {
		return usagef("rule %s has unresolved values and cannot be deployed", rule.Ref)
	}
	switch rule.Action {
	case "allow", "bypass":
		return usagef("rule %s uses legacy action %s. Live mode does not deploy it; rewrite it as skip", rule.Ref, rule.Action)
	case "execute":
		if rule.ActionParameters == nil || (rule.ActionParameters.ID == "" && rule.ActionParameters.RulesetRef == "") {
			return usagef("rule %s executes a ruleset but has no id or ruleset_ref", rule.Ref)
		}
		if ref := rule.ActionParameters.RulesetRef; ref != "" {
			c := customByRef(rs, ref)
			if c == nil {
				return usagef("rule %s references custom ruleset %s, which is not in the document", rule.Ref, ref)
			}
			if rule.ActionParameters.ID != "" && c.ID != "" && rule.ActionParameters.ID != c.ID {
				return usagef("rule %s id %s does not match custom ruleset %s id %s", rule.Ref, rule.ActionParameters.ID, ref, c.ID)
			}
		}
	}
	return nil
}

func customByRef(rs *model.Ruleset, ref string) *model.CustomRuleset {
	for i := range rs.Spec.CustomRulesets {
		if rs.Spec.CustomRulesets[i].Ref == ref {
			return &rs.Spec.CustomRulesets[i]
		}
	}
	return nil
}

func convertRules(rs *model.Ruleset, customs map[string]*model.CustomRuleset, rules []model.Rule) ([]apiRule, error) {
	out := make([]apiRule, 0, len(rules))
	for _, rule := range rules {
		api, err := toAPIRule(rs, customs, rule)
		if err != nil {
			return nil, err
		}
		out = append(out, api)
	}
	return out, nil
}

func toAPIRule(rs *model.Ruleset, customs map[string]*model.CustomRuleset, rule model.Rule) (apiRule, error) {
	if strings.TrimSpace(rule.Expression) == "" {
		return apiRule{}, usagef("rule %s has an empty expression", rule.Ref)
	}
	out := apiRule{
		Ref:         rule.Ref,
		Description: rule.Description,
		Expression:  rule.Expression,
		Action:      rule.Action,
	}
	if rule.Enabled != nil {
		v := *rule.Enabled
		out.Enabled = &v
	}
	params, err := toParams(rs, customs, rule)
	if err != nil {
		return apiRule{}, err
	}
	if params != nil && !params.blank() {
		out.ActionParameters = params
	}
	if rule.Logging != nil && rule.Logging.Enabled != nil {
		out.Logging = &apiLog{Enabled: *rule.Logging.Enabled}
	}
	if rule.RateLimit != nil {
		rl := rule.RateLimit
		out.RateLimit = &apiLimit{
			Characteristics:         append([]string{}, rl.Characteristics...),
			Period:                  rl.Period,
			RequestsPerPeriod:       rl.RequestsPerPeriod,
			MitigationTimeout:       rl.MitigationTimeout,
			RequestsToOrigin:        rl.RequestsToOrigin,
			ScorePerPeriod:          rl.ScorePerPeriod,
			ScoreResponseHeaderName: rl.ScoreResponseHeaderName,
		}
		if rl.CountingExpression != nil && strings.TrimSpace(*rl.CountingExpression) != "" {
			out.RateLimit.CountingExpression = *rl.CountingExpression
		}
	}
	return out, nil
}

func toParams(rs *model.Ruleset, customs map[string]*model.CustomRuleset, rule model.Rule) (*apiParams, error) {
	ap := rule.ActionParameters
	if ap == nil {
		return nil, nil
	}
	p := &apiParams{
		Version:  ap.Version,
		Ruleset:  ap.Ruleset,
		Phase:    ap.Phase,
		Phases:   append([]string{}, ap.Phases...),
		Products: append([]string{}, ap.Products...),
		Rulesets: append([]string{}, ap.Rulesets...),
	}
	if len(ap.Rules) > 0 {
		p.Rules = map[string][]string{}
		for id, rules := range ap.Rules {
			p.Rules[id] = append([]string{}, rules...)
		}
	}
	if ap.Response != nil && (ap.Response.StatusCode != 0 || ap.Response.ContentType != "" || ap.Response.Content != "") {
		p.Response = &apiResponse{
			StatusCode:  ap.Response.StatusCode,
			ContentType: ap.Response.ContentType,
			Content:     ap.Response.Content,
		}
	}
	if ap.Overrides != nil {
		ov, err := toOverrides(ap.Overrides)
		if err != nil {
			return nil, err
		}
		p.Overrides = ov
	}
	switch {
	case ap.ID != "":
		p.ID = ap.ID
	case ap.RulesetRef != "":
		c := customs[ap.RulesetRef]
		if c == nil {
			c = customByRef(rs, ap.RulesetRef)
		}
		if c == nil {
			return nil, usagef("rule %s references custom ruleset %s, which is not in the document", rule.Ref, ap.RulesetRef)
		}
		if c.ID != "" {
			p.ID = c.ID
		} else {
			p.CreateRef = ap.RulesetRef
		}
	}
	if p.blank() {
		return nil, nil
	}
	return p, nil
}

func toOverrides(ov *model.Overrides) (*apiOverrides, error) {
	out := &apiOverrides{Action: ov.Action}
	if ov.Enabled != nil {
		v := *ov.Enabled
		out.Enabled = &v
	}
	for _, cat := range ov.Categories {
		if cat.Category == "" {
			return nil, usagef("a category override is missing its category")
		}
		item := apiCategory{Category: cat.Category, Action: cat.Action}
		if cat.Enabled != nil {
			v := *cat.Enabled
			item.Enabled = &v
		}
		out.Categories = append(out.Categories, item)
	}
	for _, rule := range ov.Rules {
		if rule.ID == "" {
			return nil, usagef("a rule override is missing its id")
		}
		item := apiRuleOver{ID: rule.ID, Action: rule.Action, ScoreThreshold: rule.ScoreThreshold}
		if rule.Enabled != nil {
			v := *rule.Enabled
			item.Enabled = &v
		}
		out.Rules = append(out.Rules, item)
	}
	return out, nil
}

func (p *apiParams) blank() bool {
	if p == nil {
		return true
	}
	return p.ID == "" && p.CreateRef == "" && p.Version == "" && p.Ruleset == "" && p.Phase == "" &&
		len(p.Phases) == 0 && len(p.Products) == 0 && len(p.Rulesets) == 0 && len(p.Rules) == 0 &&
		p.Overrides == nil && p.Response == nil
}

func (r apiRule) withIDs(ids map[string]string) (apiRule, error) {
	if r.ActionParameters == nil || r.ActionParameters.CreateRef == "" {
		return r, nil
	}
	cp := *r.ActionParameters
	id := ids[cp.CreateRef]
	if id == "" {
		return apiRule{}, fmt.Errorf("custom ruleset %s has no id", cp.CreateRef)
	}
	cp.ID = id
	cp.CreateRef = ""
	r.ActionParameters = &cp
	return r, nil
}

func marshalRules(rules []apiRule, ids map[string]string) ([]byte, error) {
	out := make([]apiRule, 0, len(rules))
	for _, rule := range rules {
		resolved, err := rule.withIDs(ids)
		if err != nil {
			return nil, err
		}
		out = append(out, resolved)
	}
	return json.Marshal(rulesDocument{Rules: out})
}

func customName(ref string) string {
	name := "firerunner-" + ref
	if len(name) > 120 {
		name = name[:120]
	}
	return name
}

func executeIDs(rs *model.Ruleset) []string {
	var ids []string
	seen := map[string]struct{}{}
	for _, rule := range allRules(rs) {
		if rule.Action != "execute" || rule.ActionParameters == nil {
			continue
		}
		id := rule.ActionParameters.ID
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	return ids
}

func knownRulesetID(rs *model.Ruleset, id string) bool {
	for _, m := range rs.Spec.ManagedRulesets {
		if m.ID == id {
			return true
		}
	}
	for _, c := range rs.Spec.CustomRulesets {
		if c.ID == id {
			return true
		}
	}
	return false
}

func rulesetHasRateLimit(rs *model.Ruleset) bool {
	for _, rule := range allRules(rs) {
		if rule.RateLimit != nil {
			return true
		}
	}
	return false
}

func (d *deployment) phaseNames() []string {
	out := make([]string, len(d.Phases))
	for i, ph := range d.Phases {
		out[i] = ph.Phase
	}
	return out
}

func (d *deployment) hasPhase(name string) bool {
	for _, ph := range d.Phases {
		if ph.Phase == name {
			return true
		}
	}
	return false
}

func (d *deployment) readPhases() []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(name string) {
		if _, ok := seen[name]; ok {
			return
		}
		if !phaseRe.MatchString(name) {
			return
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	for _, name := range watchedPhases {
		add(name)
	}
	for _, name := range d.phaseNames() {
		add(name)
	}
	return out
}

func placeholderIDs(dep *deployment) map[string]string {
	ids := map[string]string{}
	for _, c := range dep.Customs {
		if c.ExistingID != "" {
			ids[c.Ref] = c.ExistingID
		} else {
			ids[c.Ref] = "<create custom ruleset " + c.Ref + ">"
		}
	}
	return ids
}

func headerLines(h map[string]string) []string {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+": "+h[k])
	}
	return out
}

func checkHeaders(h map[string]string, hostname string) error {
	for k, v := range h {
		if strings.ContainsAny(k, "\r\n") || strings.ContainsAny(v, "\r\n") {
			return fmt.Errorf("header %q contains a newline", k)
		}
		if strings.EqualFold(k, "host") && !strings.EqualFold(strings.TrimSpace(v), hostname) {
			return fmt.Errorf("request sets Host to %q; live mode only sends %s", v, hostname)
		}
		if strings.EqualFold(k, "authorization") {
			return fmt.Errorf("request sets Authorization; live mode does not send credentials to the hostname")
		}
	}
	return nil
}

func rewriteURL(raw, hostname, targetBase string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("URL scheme %q is not http or https", u.Scheme)
	}
	if u.User != nil {
		return nil, fmt.Errorf("URL userinfo is not allowed")
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("URL has no host")
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if targetBase != "" {
		base, err := url.Parse(targetBase)
		if err != nil || base.Scheme == "" || base.Host == "" {
			return nil, fmt.Errorf("invalid test target")
		}
		out := *base
		out.Path = u.Path
		if out.Path == "" {
			out.Path = "/"
		}
		out.RawPath = ""
		out.RawQuery = u.RawQuery
		out.Fragment = ""
		out.User = nil
		return &out, nil
	}
	return &url.URL{Scheme: "https", Host: hostname, Path: u.Path, RawQuery: u.RawQuery}, nil
}

func refuseForeignHost(u *url.URL, hostname, targetBase string) error {
	if u == nil {
		return fmt.Errorf("refusing request with no URL")
	}
	if targetBase != "" {
		base, err := url.Parse(targetBase)
		if err != nil {
			return fmt.Errorf("invalid test target")
		}
		if !strings.EqualFold(u.Host, base.Host) {
			return fmt.Errorf("refusing request to %s", u.Host)
		}
		return nil
	}
	if !strings.EqualFold(u.Hostname(), hostname) {
		return fmt.Errorf("refusing request to %s", u.Hostname())
	}
	if port := u.Port(); port != "" && port != "443" {
		return fmt.Errorf("refusing request to port %s", port)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("refusing request scheme %s", u.Scheme)
	}
	return nil
}
