// Package model is the Firerunner v1 configuration model.
//
// A zone contains phases in Cloudflare's order. Each phase contains entry point
// rulesets (account before zone). Each entry point contains ordered rules.
// Grouping rules into entry points is what makes "skip the current ruleset"
// distinct from "skip the current phase".
package model

// APIVersion is the only document version M0 accepts.
const APIVersion = "firerunner/v1"

// KindRuleset and KindTestSuite are the two v1 documents.
const (
	KindRuleset   = "Ruleset"
	KindTestSuite = "TestSuite"
)

// MarkerUnknown is the only unresolved-value marker. Importers emit it when a
// Terraform variable or local cannot be reduced to a literal. Callers must not
// substitute a guessed value.
const MarkerUnknown = "unknown"

// Position is a location in the file being validated.
type Position struct {
	File   string `json:"-" yaml:"-"`
	Line   int    `json:"-" yaml:"-"`
	Column int    `json:"-" yaml:"-"`
}

// Ruleset is a firerunner/v1 Ruleset document.
type Ruleset struct {
	APIVersion string      `json:"apiVersion" yaml:"apiVersion" jsonschema:"required,enum=firerunner/v1" jsonschema_description:"Document version. Only firerunner/v1 is accepted."`
	Kind       string      `json:"kind" yaml:"kind" jsonschema:"required,enum=Ruleset"`
	Metadata   Metadata    `json:"metadata" yaml:"metadata" jsonschema:"required"`
	Spec       RulesetSpec `json:"spec" yaml:"spec" jsonschema:"required"`
	Pos        Position    `json:"-" yaml:"-"`
}

// TestSuite is a firerunner/v1 TestSuite document.
type TestSuite struct {
	APIVersion string        `json:"apiVersion" yaml:"apiVersion" jsonschema:"required,enum=firerunner/v1"`
	Kind       string        `json:"kind" yaml:"kind" jsonschema:"required,enum=TestSuite"`
	Metadata   Metadata      `json:"metadata" yaml:"metadata" jsonschema:"required"`
	Spec       TestSuiteSpec `json:"spec" yaml:"spec" jsonschema:"required"`
	Pos        Position      `json:"-" yaml:"-"`
}

// Metadata names a document. Other documents refer to Metadata.Name.
type Metadata struct {
	Name string   `json:"name" yaml:"name" jsonschema:"required,minLength=1" jsonschema_description:"Stable name. A TestSuite selects a Ruleset by this name."`
	Pos  Position `json:"-" yaml:"-"`
}

// RulesetSpec is the body of a Ruleset.
type RulesetSpec struct {
	Zone            Zone             `json:"zone" yaml:"zone" jsonschema:"required"`
	Phases          []PhaseBlock     `json:"phases" yaml:"phases" jsonschema:"required,minItems=1"`
	CustomRulesets  []CustomRuleset  `json:"custom_rulesets,omitempty" yaml:"custom_rulesets,omitempty" jsonschema_description:"Custom rulesets executed by an execute rule. These are not phase entry points."`
	ManagedRulesets []ManagedRuleset `json:"managed_rulesets,omitempty" yaml:"managed_rulesets,omitempty" jsonschema_description:"Stub catalog for managed rulesets. A partial catalog must not be treated as proof that some other managed rule does not match."`
	Skip            *SkipPolicy      `json:"skip,omitempty" yaml:"skip,omitempty"`
	Pos             Position         `json:"-" yaml:"-"`
}

// SkipPolicy controls skip behavior the Cloudflare docs describe in more than one way.
// The default matches the narrow reading: an account skip stays at the account.
type SkipPolicy struct {
	AccountPhasesPropagateToZone *bool    `json:"account_phases_propagate_to_zone,omitempty" yaml:"account_phases_propagate_to_zone,omitempty" jsonschema_description:"When true, an account-level phases skip also skips that phase at the zone. Default false. Live mode must confirm this before anyone relies on true."`
	Pos                          Position `json:"-" yaml:"-"`
}

// Zone is the zone under test. ID is optional and is never used to call Cloudflare.
type Zone struct {
	Name string   `json:"name" yaml:"name" jsonschema:"required,minLength=1" jsonschema_description:"Hostname of the zone, such as shop.example.com."`
	ID   string   `json:"id,omitempty" yaml:"id,omitempty" jsonschema_description:"Cloudflare zone id, recorded for import provenance. Validate never contacts the API."`
	Pos  Position `json:"-" yaml:"-"`
}

// PhaseBlock is one phase and the entry point rulesets that run in it.
type PhaseBlock struct {
	Name        PhaseName    `json:"name" yaml:"name" jsonschema:"required"`
	Entrypoints []Entrypoint `json:"entrypoints" yaml:"entrypoints" jsonschema:"required,minItems=1" jsonschema_description:"Account entry points must be listed before zone entry points."`
	Pos         Position     `json:"-" yaml:"-"`
}

// PhaseName is a Cloudflare ruleset phase.
type PhaseName string

// Entrypoint is one phase entry point ruleset. Account entry points use kind
// root. Zone entry points use kind zone.
type Entrypoint struct {
	Ref         string   `json:"ref" yaml:"ref" jsonschema:"required,minLength=1"`
	Name        string   `json:"name,omitempty" yaml:"name,omitempty"`
	Scope       string   `json:"scope" yaml:"scope" jsonschema:"required,enum=account,enum=zone"`
	Kind        string   `json:"kind,omitempty" yaml:"kind,omitempty" jsonschema:"enum=root,enum=zone" jsonschema_description:"Cloudflare ruleset kind. Account entry points are root. Zone entry points are zone. Omit to accept that default."`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Source      Source   `json:"source,omitempty" yaml:"source,omitempty"`
	Rules       []Rule   `json:"rules" yaml:"rules" jsonschema:"required" jsonschema_description:"Rules run in list order inside this entry point."`
	Pos         Position `json:"-" yaml:"-"`
}

// CustomRuleset is a ruleset of kind custom, referenced by an execute rule.
type CustomRuleset struct {
	Ref         string   `json:"ref" yaml:"ref" jsonschema:"required,minLength=1"`
	ID          string   `json:"id,omitempty" yaml:"id,omitempty"`
	Name        string   `json:"name,omitempty" yaml:"name,omitempty"`
	Description string   `json:"description,omitempty" yaml:"description,omitempty"`
	Rules       []Rule   `json:"rules" yaml:"rules" jsonschema:"required"`
	Pos         Position `json:"-" yaml:"-"`
}

// Rule is one ruleset rule.
type Rule struct {
	Ref              string            `json:"ref" yaml:"ref" jsonschema:"required,minLength=1" jsonschema_description:"Stable author or import ref. Test expectations use this value."`
	ID               string            `json:"id,omitempty" yaml:"id,omitempty" jsonschema_description:"Cloudflare rule id when one is known."`
	Description      string            `json:"description,omitempty" yaml:"description,omitempty"`
	Expression       string            `json:"expression" yaml:"expression" jsonschema:"required,minLength=1" jsonschema_description:"Cloudflare Rules language. Parsed by the M1 subset; a field or function outside that subset evaluates as unknown."`
	Action           string            `json:"action" yaml:"action" jsonschema:"required,enum=block,enum=challenge,enum=js_challenge,enum=managed_challenge,enum=log,enum=skip,enum=execute,enum=allow,enum=bypass"`
	ActionParameters *ActionParameters `json:"action_parameters,omitempty" yaml:"action_parameters,omitempty"`
	Enabled          *bool             `json:"enabled,omitempty" yaml:"enabled,omitempty" jsonschema_description:"Defaults to true when omitted."`
	Logging          *Logging          `json:"logging,omitempty" yaml:"logging,omitempty"`
	RateLimit        *RateLimit        `json:"ratelimit,omitempty" yaml:"ratelimit,omitempty"`
	Source           Source            `json:"source,omitempty" yaml:"source,omitempty"`
	Unresolved       []Unresolved      `json:"unresolved,omitempty" yaml:"unresolved,omitempty" jsonschema_description:"References the importer could not reduce. Marker is always unknown."`
	Pos              Position          `json:"-" yaml:"-"`
}

// IsEnabled reports whether the rule runs. A missing flag means enabled.
func (r Rule) IsEnabled() bool {
	return r.Enabled == nil || *r.Enabled
}

// ActionParameters configures skip, execute, and custom block responses.
type ActionParameters struct {
	ID         string              `json:"id,omitempty" yaml:"id,omitempty" jsonschema_description:"Ruleset id to execute."`
	RulesetRef string              `json:"ruleset_ref,omitempty" yaml:"ruleset_ref,omitempty" jsonschema_description:"Firerunner ref of a custom_rulesets entry. Not a Cloudflare API field."`
	Version    string              `json:"version,omitempty" yaml:"version,omitempty"`
	Ruleset    string              `json:"ruleset,omitempty" yaml:"ruleset,omitempty" jsonschema:"enum=current" jsonschema_description:"Skip the rest of the current ruleset."`
	Phase      string              `json:"phase,omitempty" yaml:"phase,omitempty" jsonschema:"enum=current" jsonschema_description:"Skip the rest of the current phase. Zone custom rules only."`
	Phases     []string            `json:"phases,omitempty" yaml:"phases,omitempty"`
	Products   []string            `json:"products,omitempty" yaml:"products,omitempty"`
	Rulesets   []string            `json:"rulesets,omitempty" yaml:"rulesets,omitempty" jsonschema_description:"Ruleset ids to skip."`
	Rules      map[string][]string `json:"rules,omitempty" yaml:"rules,omitempty" jsonschema_description:"Map of ruleset id to rule ids to skip."`
	Overrides  *Overrides          `json:"overrides,omitempty" yaml:"overrides,omitempty"`
	Response   *CustomResponse     `json:"response,omitempty" yaml:"response,omitempty"`
	Pos        Position            `json:"-" yaml:"-"`
}

// Logging configures Skip logging. Cloudflare's default for a skip rule is enabled.
type Logging struct {
	Enabled *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Pos     Position `json:"-" yaml:"-"`
}

// Overrides customizes an executed managed or custom ruleset.
// Precedence, highest first: rule, category, ruleset.
type Overrides struct {
	Action     string             `json:"action,omitempty" yaml:"action,omitempty" jsonschema:"enum=block,enum=challenge,enum=js_challenge,enum=managed_challenge,enum=log"`
	Enabled    *bool              `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Categories []CategoryOverride `json:"categories,omitempty" yaml:"categories,omitempty"`
	Rules      []RuleOverride     `json:"rules,omitempty" yaml:"rules,omitempty"`
	Pos        Position           `json:"-" yaml:"-"`
}

// CategoryOverride overrides every rule that carries a tag.
type CategoryOverride struct {
	Category string   `json:"category" yaml:"category" jsonschema:"required,minLength=1"`
	Action   string   `json:"action,omitempty" yaml:"action,omitempty" jsonschema:"enum=block,enum=challenge,enum=js_challenge,enum=managed_challenge,enum=log"`
	Enabled  *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Pos      Position `json:"-" yaml:"-"`
}

// RuleOverride overrides one rule id inside an executed ruleset.
type RuleOverride struct {
	ID             string   `json:"id" yaml:"id" jsonschema:"required,minLength=1"`
	Action         string   `json:"action,omitempty" yaml:"action,omitempty" jsonschema:"enum=block,enum=challenge,enum=js_challenge,enum=managed_challenge,enum=log"`
	Enabled        *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	ScoreThreshold *int     `json:"score_threshold,omitempty" yaml:"score_threshold,omitempty"`
	Pos            Position `json:"-" yaml:"-"`
}

// CustomResponse is the block response body for a rate limiting or custom rule.
type CustomResponse struct {
	StatusCode  int      `json:"status_code,omitempty" yaml:"status_code,omitempty" jsonschema:"minimum=400,maximum=499"`
	ContentType string   `json:"content_type,omitempty" yaml:"content_type,omitempty" jsonschema:"enum=application/json,enum=text/html,enum=text/xml,enum=text/plain"`
	Content     string   `json:"content,omitempty" yaml:"content,omitempty"`
	Pos         Position `json:"-" yaml:"-"`
}

// RateLimit is the ratelimit object on a rule in http_ratelimit.
type RateLimit struct {
	Characteristics         []string `json:"characteristics" yaml:"characteristics" jsonschema:"required,minItems=1"`
	Period                  int      `json:"period" yaml:"period" jsonschema:"required,minimum=1" jsonschema_description:"Window length in seconds."`
	RequestsPerPeriod       *int     `json:"requests_per_period,omitempty" yaml:"requests_per_period,omitempty" jsonschema:"minimum=1"`
	MitigationTimeout       *int     `json:"mitigation_timeout,omitempty" yaml:"mitigation_timeout,omitempty" jsonschema:"minimum=0" jsonschema_description:"Seconds the action stays in force. Zero means throttle."`
	CountingExpression      *string  `json:"counting_expression,omitempty" yaml:"counting_expression,omitempty" jsonschema_description:"Defaults to the rule expression. An empty string also means the default."`
	RequestsToOrigin        *bool    `json:"requests_to_origin,omitempty" yaml:"requests_to_origin,omitempty" jsonschema_description:"When true, only requests that reach the origin are counted."`
	ScorePerPeriod          *int     `json:"score_per_period,omitempty" yaml:"score_per_period,omitempty" jsonschema:"minimum=1"`
	ScoreResponseHeaderName string   `json:"score_response_header_name,omitempty" yaml:"score_response_header_name,omitempty"`
	Pos                     Position `json:"-" yaml:"-"`
}

// Unresolved records one Terraform reference that was not reduced.
type Unresolved struct {
	Ref     string   `json:"ref" yaml:"ref" jsonschema:"required,minLength=1" jsonschema_description:"Source reference, such as var.office_cidr or local.expr."`
	Marker  string   `json:"marker" yaml:"marker" jsonschema:"required,enum=unknown"`
	Message string   `json:"message,omitempty" yaml:"message,omitempty"`
	Pos     Position `json:"-" yaml:"-"`
}

// Source is where a rule or entry point was authored.
type Source struct {
	File      string   `json:"file,omitempty" yaml:"file,omitempty"`
	Line      int      `json:"line,omitempty" yaml:"line,omitempty" jsonschema:"minimum=1"`
	Column    int      `json:"column,omitempty" yaml:"column,omitempty" jsonschema:"minimum=1"`
	Terraform string   `json:"terraform,omitempty" yaml:"terraform,omitempty" jsonschema_description:"Terraform resource address, such as cloudflare_ruleset.zone_custom.rules[0]."`
	Pos       Position `json:"-" yaml:"-"`
}

// ManagedRuleset is a stub of a Cloudflare-managed ruleset.
type ManagedRuleset struct {
	ID          string        `json:"id" yaml:"id" jsonschema:"required,minLength=1"`
	Name        string        `json:"name,omitempty" yaml:"name,omitempty"`
	Description string        `json:"description,omitempty" yaml:"description,omitempty"`
	Complete    bool          `json:"complete,omitempty" yaml:"complete,omitempty" jsonschema_description:"True only when every rule in the deployed ruleset is listed. A partial catalog cannot prove a request is allowed."`
	Rules       []ManagedRule `json:"rules,omitempty" yaml:"rules,omitempty"`
	Pos         Position      `json:"-" yaml:"-"`
}

// ManagedRule is one rule inside a stub catalog.
type ManagedRule struct {
	ID               string   `json:"id" yaml:"id" jsonschema:"required,minLength=1"`
	Description      string   `json:"description,omitempty" yaml:"description,omitempty"`
	Categories       []string `json:"categories,omitempty" yaml:"categories,omitempty"`
	Action           string   `json:"action,omitempty" yaml:"action,omitempty" jsonschema:"enum=block,enum=challenge,enum=js_challenge,enum=managed_challenge,enum=log"`
	Enabled          *bool    `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Expression       string   `json:"expression,omitempty" yaml:"expression,omitempty"`
	ExpressionStatus string   `json:"expression_status,omitempty" yaml:"expression_status,omitempty" jsonschema:"enum=known,enum=unknown"`
	Pos              Position `json:"-" yaml:"-"`
}

// TestSuiteSpec binds cases to a Ruleset name.
type TestSuiteSpec struct {
	Ruleset   string        `json:"ruleset" yaml:"ruleset" jsonschema:"required,minLength=1"`
	RateLimit *RateLimitSim `json:"rate_limit,omitempty" yaml:"rate_limit,omitempty" jsonschema_description:"Default rate-limit simulation for every case. A case can override it."`
	Cases     []Case        `json:"cases" yaml:"cases" jsonschema:"required,minItems=1"`
	Pos       Position      `json:"-" yaml:"-"`
}

// RateLimitSim chooses how a test counts requests. Omitted window means fixed.
type RateLimitSim struct {
	Window string   `json:"window,omitempty" yaml:"window,omitempty" jsonschema:"enum=fixed,enum=sliding" jsonschema_description:"fixed (default) or sliding. The runner warns when the case outcome depends on this choice."`
	Pos    Position `json:"-" yaml:"-"`
}

// Case is one request or one timestamped sequence.
type Case struct {
	Name       string        `json:"name" yaml:"name" jsonschema:"required,minLength=1"`
	Skip       bool          `json:"skip,omitempty" yaml:"skip,omitempty" jsonschema_description:"When true, firerunner test records the case and does not evaluate it. init sets this when it cannot synthesize a request. A skipped case does not fail the run."`
	SkipReason string        `json:"skip_reason,omitempty" yaml:"skip_reason,omitempty" jsonschema_description:"Why the case is skipped. init starts this with TODO."`
	Request    *Request      `json:"request,omitempty" yaml:"request,omitempty"`
	Sequence   []Step        `json:"sequence,omitempty" yaml:"sequence,omitempty"`
	Expect     *Expectation  `json:"expect,omitempty" yaml:"expect,omitempty" jsonschema_description:"Required when request is set. Sequence steps carry their own expectations."`
	RateLimit  *RateLimitSim `json:"rate_limit,omitempty" yaml:"rate_limit,omitempty" jsonschema_description:"Overrides the suite rate-limit simulation for this case."`
	Pos        Position      `json:"-" yaml:"-"`
}

// Step is one request in a sequence.
type Step struct {
	At      string      `json:"at" yaml:"at" jsonschema:"required,minLength=1" jsonschema_description:"RFC3339 timestamp. Later steps must not go backwards."`
	Request Request     `json:"request" yaml:"request" jsonschema:"required"`
	Expect  Expectation `json:"expect" yaml:"expect" jsonschema:"required"`
	Pos     Position    `json:"-" yaml:"-"`
}

// Expectation is the outcome a request must produce.
// allow means no terminating action. It is not a custom-rule action.
type Expectation struct {
	Action  string   `json:"action" yaml:"action" jsonschema:"required,enum=block,enum=managed_challenge,enum=js_challenge,enum=challenge,enum=log,enum=allow"`
	Rule    string   `json:"rule,omitempty" yaml:"rule,omitempty" jsonschema_description:"Ref of the rule that decides the outcome, or the id of a stubbed managed rule."`
	Matched []string `json:"matched,omitempty" yaml:"matched,omitempty" jsonschema_description:"Every matched rule ref, in evaluation order."`
	Pos     Position `json:"-" yaml:"-"`
}

// Request is the subset of an HTTP request the engine will eventually read.
type Request struct {
	Method   string            `json:"method" yaml:"method" jsonschema:"required,enum=GET,enum=POST,enum=PUT,enum=PATCH,enum=DELETE,enum=HEAD,enum=OPTIONS"`
	URL      string            `json:"url" yaml:"url" jsonschema:"required,minLength=1"`
	IP       string            `json:"ip,omitempty" yaml:"ip,omitempty" jsonschema_description:"Value the engine exposes as ip.src."`
	Country  string            `json:"country,omitempty" yaml:"country,omitempty"`
	ASN      *int              `json:"asn,omitempty" yaml:"asn,omitempty" jsonschema:"minimum=0"`
	Colo     string            `json:"colo,omitempty" yaml:"colo,omitempty" jsonschema_description:"Synthetic cf.colo.id. Omitting it does not mean the request was counted globally."`
	BotScore *int              `json:"bot_score,omitempty" yaml:"bot_score,omitempty" jsonschema:"minimum=1,maximum=99" jsonschema_description:"Value the engine exposes as cf.bot_management.score."`
	Headers  map[string]string `json:"headers,omitempty" yaml:"headers,omitempty" jsonschema_description:"Header names should already be lowercase."`
	Body     string            `json:"body,omitempty" yaml:"body,omitempty"`
	Response *SimResponse      `json:"response,omitempty" yaml:"response,omitempty" jsonschema_description:"Simulated origin response for offline counting expressions. Live mode still uses the response from the hostname."`
	Pos      Position          `json:"-" yaml:"-"`
}

// SimResponse is the origin response a counting expression can read.
// It is not a block-page body. Omitting code leaves http.response.code unknown.
type SimResponse struct {
	Code *int     `json:"code,omitempty" yaml:"code,omitempty" jsonschema:"minimum=100,maximum=599" jsonschema_description:"http.response.code. Omitted leaves that field unknown."`
	Pos  Position `json:"-" yaml:"-"`
}

// ResponseCode is http.response.code when the case set response.code.
func (r Request) ResponseCode() *int {
	if r.Response == nil {
		return nil
	}
	return r.Response.Code
}
