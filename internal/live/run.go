package live

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/douglops/firerunner/internal/engine"
	"github.com/douglops/firerunner/internal/model"
)

// Options is one live run. APIBase, targetBase, and the clock hooks are set
// by tests in this package. The CLI leaves them empty.
type Options struct {
	Ruleset          *model.Ruleset
	Suites           []*model.TestSuite
	ZoneID           string
	Hostname         string
	ScopePath        string
	Confirm          bool
	DryRun           bool
	OverrideExisting bool
	RPS              int
	MaxRequests      int
	EventWait        time.Duration
	SkipUnsupported  bool
	Version          string
	Stdout           io.Writer
	Stderr           io.Writer

	apiBase     string
	targetBase  string
	token       func() string
	now         func() time.Time
	sleep       func(context.Context, time.Duration) error
	snapshotDir string
}

// CaseResult is one live case. Status is pass, fail, inconclusive,
// divergence, or skip. Divergent is set when any step's offline action
// differs from the live action, including when the case also failed its
// expectation. Skip means the case was marked skip and no request was sent.
type CaseResult struct {
	Name      string
	Suite     string
	Status    string
	Detail    string
	Divergent bool
	Steps     []StepView
	Warnings  []string
	Offline   engine.CaseResult
}

// StepView is the expected, offline, and live action for one request.
type StepView struct {
	Expected string
	Offline  string
	Live     string
	Notes    []string
}

// Report is the live comparison. DryRun is set when nothing was sent.
// Divergence counts cases whose only problem is offline versus live.
// DivergenceFlags counts every case that diverged, including failures.
type Report struct {
	DryRun          bool
	Cases           []CaseResult
	Passed          int
	Failed          int
	Inconclusive    int
	Divergence      int
	DivergenceFlags int
	Skipped         int
	Warnings        []string
}

// OK reports whether every case passed and nothing diverged.
func (r Report) OK() bool {
	if r.DryRun {
		return true
	}
	return r.Failed == 0 && r.Inconclusive == 0 && r.Divergence == 0
}

// Run evaluates suites offline, and when DryRun is false deploys the zone
// entry points, replays the requests, and restores the zone.
func Run(ctx context.Context, opts Options) (Report, error) {
	if err := opts.prepare(); err != nil {
		return Report{}, err
	}
	scope, err := LoadScope(opts.ScopePath)
	if err != nil {
		return Report{}, err
	}
	zoneID, host, err := scope.Authorize(opts.ZoneID, opts.Hostname)
	if err != nil {
		return Report{}, err
	}
	dep, err := buildDeployment(opts.Ruleset, opts.Suites, host, opts.targetBase)
	if err != nil {
		return Report{}, err
	}
	if opts.DryRun {
		if len(dep.Requests) > opts.MaxRequests {
			dep.Notes = append(dep.Notes, fmt.Sprintf("request count %d is over --max-requests %d; a real run refuses before any socket", len(dep.Requests), opts.MaxRequests))
		}
		if _, err := fmt.Fprint(opts.Stdout, formatPlan(opts, zoneID, host, dep)); err != nil {
			return Report{}, err
		}
		return Report{DryRun: true, Warnings: dep.Notes}, nil
	}
	if len(dep.Requests) > opts.MaxRequests {
		return Report{}, usagef("this run has %d requests and --max-requests is %d", len(dep.Requests), opts.MaxRequests)
	}
	if !opts.Confirm {
		return Report{}, usagef("--confirm-live is required. Pass --dry-run to print the plan without sending it")
	}
	token, err := opts.lookupToken()
	if err != nil {
		return Report{}, err
	}
	base := opts.apiBase
	if base == "" {
		base = DefaultAPIBase
	}
	api, err := newCFClient(base, token)
	if err != nil {
		return Report{}, usagef("%s", err.Error())
	}
	targetHost := host
	if opts.targetBase != "" {
		if err := checkBase(opts.targetBase); err != nil {
			return Report{}, usagef("%s", err.Error())
		}
		u, parseErr := url.Parse(opts.targetBase)
		if parseErr != nil || u.Host == "" {
			return Report{}, usagef("invalid test target")
		}
		targetHost = u.Host
	}
	target, err := newTargetClient(targetHost)
	if err != nil {
		return Report{}, err
	}
	r := &runner{
		opts:       opts,
		zoneID:     zoneID,
		hostname:   host,
		token:      token,
		api:        api,
		target:     target,
		targetHost: targetHost,
		dep:        dep,
		snaps:      map[string]phaseSnap{},
		idToRef:    map[string]string{},
		refused:    map[string]string{},
		now:        opts.now,
		sleep:      opts.sleep,
	}
	if r.now == nil {
		r.now = time.Now
	}
	if r.sleep == nil {
		r.sleep = defaultSleep
	}
	return r.run(ctx)
}

func (o *Options) prepare() error {
	if o.Stdout == nil {
		o.Stdout = io.Discard
	}
	if o.Stderr == nil {
		o.Stderr = io.Discard
	}
	if o.RPS < 1 || o.RPS > MaxRPS {
		return usagef("--rps must be from 1 to %d", MaxRPS)
	}
	if o.MaxRequests < 1 || o.MaxRequests > HardMaxRequests {
		return usagef("--max-requests must be from 1 to %d", HardMaxRequests)
	}
	if o.EventWait < 0 || o.EventWait > MaxEventWait {
		return usagef("--event-wait must be from 0 to %s", MaxEventWait)
	}
	return nil
}

func (o Options) lookupToken() (string, error) {
	fn := o.token
	if fn == nil {
		fn = func() string { return os.Getenv(TokenEnv) }
	}
	tok := strings.TrimSpace(fn())
	if tok == "" {
		return "", usagef("%s is empty", TokenEnv)
	}
	if strings.ContainsAny(tok, "\r\n") {
		return "", usagef("%s contains a newline", TokenEnv)
	}
	return tok, nil
}

type runner struct {
	opts       Options
	zoneID     string
	hostname   string
	token      string
	api        *cfClient
	target     *http.Client
	targetHost string
	dep        *deployment
	snaps      map[string]phaseSnap
	wrote      []string
	created    []string
	idToRef    map[string]string
	refused    map[string]string
	restored   bool
	sent       int
	now        func() time.Time
	sleep      func(context.Context, time.Duration) error
}

func (r *runner) run(ctx context.Context) (rep Report, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			_ = r.restore()
			err = &Exit{Code: 1, Message: "firerunner test --live: panic during live mode; restore was attempted"}
			return
		}
		if rerr := r.restore(); rerr != nil && err == nil {
			err = rerr
		}
	}()
	if err = r.snapshot(ctx); err != nil {
		return Report{}, r.fail(err)
	}
	if err = r.deploy(ctx); err != nil {
		return Report{}, r.fail(err)
	}
	rep, err = r.replay(ctx)
	rep.Warnings = append(append([]string{}, r.dep.Notes...), rep.Warnings...)
	if err != nil {
		return rep, r.fail(err)
	}
	return rep, nil
}

func (r *runner) snapshot(ctx context.Context) error {
	var blocked []string
	for _, phase := range r.dep.readPhases() {
		snap, err := r.api.getEntrypoint(ctx, r.zoneID, phase)
		if err != nil {
			return err
		}
		r.snaps[phase] = snap
		if snap.Unsupported {
			r.dropPhase(phase, snap.UnsupportedWhy)
			continue
		}
		if snap.empty() {
			continue
		}
		if !r.opts.OverrideExisting {
			blocked = append(blocked, fmt.Sprintf("%s (%d rules)", phase, snap.Count))
			continue
		}
		if !r.dep.hasPhase(phase) {
			r.dep.Notes = append(r.dep.Notes, fmt.Sprintf("phase %s already has %d rules; this run does not change that phase", phase, snap.Count))
		}
	}
	if len(blocked) > 0 {
		return &Exit{Code: 2, Message: "firerunner test --live: zone already has rules in " + strings.Join(blocked, ", ") + "; pass --override-existing to replace entry points this run writes and restore them afterwards"}
	}
	return nil
}

func (r *runner) deploy(ctx context.Context) error {
	ids := map[string]string{}
	for _, c := range r.dep.Customs {
		if c.ExistingID != "" {
			ids[c.Ref] = c.ExistingID
		}
	}
	pending := append([]customSpec{}, r.dep.Customs...)
	var waiting []customSpec
	for _, c := range pending {
		if c.ExistingID == "" {
			waiting = append(waiting, c)
		}
	}
	for len(waiting) > 0 {
		var next []customSpec
		progress := false
		for _, c := range waiting {
			if !rulesReady(c.Rules, ids) {
				next = append(next, c)
				continue
			}
			bodyRules, err := resolveRules(c.Rules, ids)
			if err != nil {
				return err
			}
			doc := customDocument{
				Name:        c.Name,
				Description: "Created by firerunner live mode for this run. Deleted when the run restores the zone.",
				Kind:        "custom",
				Phase:       c.Phase,
				Rules:       bodyRules,
			}
			id, ruleMap, err := r.api.createCustom(ctx, r.zoneID, doc)
			if err != nil {
				return err
			}
			r.created = append(r.created, id)
			ids[c.Ref] = id
			for ruleID, ref := range ruleMap {
				r.idToRef[ruleID] = ref
			}
			progress = true
		}
		if !progress {
			return fmt.Errorf("custom rulesets could not be created; a ruleset_ref cycle or a missing ruleset is in the document")
		}
		waiting = next
	}
	for _, ph := range r.dep.Phases {
		if r.snaps[ph.Phase].Unsupported {
			continue
		}
		body, err := marshalRules(ph.Rules, ids)
		if err != nil {
			return err
		}
		if isEmptyRules(body) && r.snaps[ph.Phase].empty() {
			continue
		}
		got, err := r.api.putRules(ctx, r.zoneID, ph.Phase, body)
		if err != nil {
			if unknownPhaseMessage(err.Error()) {
				r.dropPhase(ph.Phase, err.Error())
				continue
			}
			if r.opts.SkipUnsupported {
				if err := r.retryWithoutRefused(ctx, ph, ids, err); err != nil {
					return err
				}
				continue
			}
			return phaseRefuse(ph, err)
		}
		r.noteWrote(ph.Phase, got)
	}
	return nil
}

func (r *runner) noteWrote(phase string, ids map[string]string) {
	r.wrote = append(r.wrote, phase)
	for ruleID, ref := range ids {
		r.idToRef[ruleID] = ref
	}
}

func (r *runner) dropPhase(phase, why string) {
	why = scrub(r.token, why)
	r.dep.Notes = append(r.dep.Notes, fmt.Sprintf("phase %s is not available on this zone (%s); its rules were not deployed", phase, why))
	for _, ph := range r.dep.Phases {
		if ph.Phase != phase {
			continue
		}
		for _, rule := range ph.Rules {
			r.refused[rule.Ref] = why
		}
	}
}

func (r *runner) retryWithoutRefused(ctx context.Context, ph phaseSpec, ids map[string]string, putErr error) error {
	why := scrub(r.token, putErr.Error())
	drop := citedRuleIndexes(ph.Rules, why)
	if len(drop) == 0 {
		for i := range ph.Rules {
			drop = append(drop, i)
		}
	}
	skip := map[int]bool{}
	for _, i := range drop {
		skip[i] = true
	}
	var remain []apiRule
	var dropped []string
	for i, rule := range ph.Rules {
		if skip[i] {
			r.refused[rule.Ref] = why
			dropped = append(dropped, rule.Ref)
			continue
		}
		remain = append(remain, rule)
	}
	r.dep.Notes = append(r.dep.Notes, fmt.Sprintf("phase %s dropped rules %s after Cloudflare refused the update: %s", ph.Phase, strings.Join(dropped, ", "), why))
	if len(remain) == 0 {
		return nil
	}
	body, err := marshalRules(remain, ids)
	if err != nil {
		return err
	}
	got, err := r.api.putRules(ctx, r.zoneID, ph.Phase, body)
	if err != nil {
		return phaseRefuse(ph, err)
	}
	r.noteWrote(ph.Phase, got)
	return nil
}

func phaseRefuse(ph phaseSpec, err error) error {
	msg := err.Error()
	named := citedRuleRefs(ph.Rules, msg)
	which := strings.Join(named, ", ")
	if which == "" {
		refs := make([]string, 0, len(ph.Rules))
		for _, rule := range ph.Rules {
			if rule.Ref != "" {
				refs = append(refs, rule.Ref)
			}
		}
		which = strings.Join(refs, ", ")
	}
	return fmt.Errorf("cloudflare refused phase %s (rules %s): %s", ph.Phase, which, msg)
}

var ruleIndexRE = regexp.MustCompile(`rules\[(\d+)\]`)

func citedRuleRefs(rules []apiRule, msg string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ref string) {
		if ref == "" || seen[ref] {
			return
		}
		seen[ref] = true
		out = append(out, ref)
	}
	for _, match := range ruleIndexRE.FindAllStringSubmatch(msg, -1) {
		n, err := strconv.Atoi(match[1])
		if err != nil || n < 0 || n >= len(rules) {
			continue
		}
		add(rules[n].Ref)
	}
	lower := strings.ToLower(msg)
	for _, rule := range rules {
		if rule.Expression != "" && strings.Contains(lower, strings.ToLower(rule.Expression)) {
			add(rule.Ref)
		}
	}
	return out
}

func citedRuleIndexes(rules []apiRule, msg string) []int {
	refs := citedRuleRefs(rules, msg)
	if len(refs) == 0 {
		return nil
	}
	want := map[string]bool{}
	for _, ref := range refs {
		want[ref] = true
	}
	var idx []int
	for i, rule := range rules {
		if want[rule.Ref] {
			idx = append(idx, i)
		}
	}
	return idx
}

func unknownPhaseMessage(msg string) bool {
	return strings.Contains(strings.ToLower(msg), "unknown phase")
}

func rulesReady(rules []apiRule, ids map[string]string) bool {
	for _, rule := range rules {
		if rule.ActionParameters == nil || rule.ActionParameters.CreateRef == "" {
			continue
		}
		if ids[rule.ActionParameters.CreateRef] == "" {
			return false
		}
	}
	return true
}

func resolveRules(rules []apiRule, ids map[string]string) ([]apiRule, error) {
	out := make([]apiRule, 0, len(rules))
	for _, rule := range rules {
		resolved, err := rule.withIDs(ids)
		if err != nil {
			return nil, err
		}
		out = append(out, resolved)
	}
	return out, nil
}

func isEmptyRules(body []byte) bool {
	var doc rulesDocument
	if json.Unmarshal(body, &doc) != nil {
		return false
	}
	return len(doc.Rules) == 0
}

func (r *runner) replay(ctx context.Context) (Report, error) {
	offline := engine.Run([]*model.Ruleset{r.opts.Ruleset}, r.opts.Suites)
	rep := Report{Warnings: append([]string{}, offline.Warnings...)}
	pacer := pace{every: time.Second / time.Duration(r.opts.RPS), now: r.now, sleep: r.sleep}
	caseIndex := 0
	for _, suite := range r.opts.Suites {
		if suite == nil {
			continue
		}
		for _, cs := range suite.Spec.Cases {
			if caseIndex >= len(offline.Cases) {
				return rep, fmt.Errorf("offline report did not cover case %s", cs.Name)
			}
			off := offline.Cases[caseIndex]
			caseIndex++
			if cs.Skip {
				rep.Cases = append(rep.Cases, CaseResult{
					Name:    cs.Name,
					Suite:   suite.Metadata.Name,
					Status:  statusSkip,
					Detail:  cs.SkipReason,
					Offline: off,
				})
				continue
			}
			steps := plannedSteps(cs)
			views := make([]stepJudgment, 0, len(steps))
			stepViews := make([]StepView, 0, len(steps))
			for i, st := range steps {
				if err := ctx.Err(); err != nil {
					return rep, err
				}
				if err := pacer.wait(ctx); err != nil {
					return rep, err
				}
				if r.sent >= r.opts.MaxRequests {
					return rep, fmt.Errorf("request cap %d reached", r.opts.MaxRequests)
				}
				r.sent++
				view, judged, err := r.one(ctx, cs.Name, st, off.Steps, i)
				if err != nil {
					return rep, err
				}
				stepViews = append(stepViews, view)
				views = append(views, judged)
			}
			rep.Cases = append(rep.Cases, finishCase(cs.Name, suite.Metadata.Name, off, stepViews, views))
		}
	}
	for _, cs := range rep.Cases {
		switch cs.Status {
		case statusPass:
			rep.Passed++
		case statusFail:
			rep.Failed++
		case statusInconclusive:
			rep.Inconclusive++
		case statusDivergence:
			rep.Divergence++
		case statusSkip:
			rep.Skipped++
		}
		if cs.Divergent {
			rep.DivergenceFlags++
		}
	}
	return rep, nil
}

func (r *runner) one(ctx context.Context, caseName string, st stepPlan, offlineSteps []engine.StepResult, i int) (StepView, stepJudgment, error) {
	var off engine.StepResult
	if i < len(offlineSteps) {
		off = offlineSteps[i]
	}
	id, err := newID()
	if err != nil {
		return StepView{}, stepJudgment{}, err
	}
	req, err := buildTargetRequest(ctx, st.req, r.hostname, r.opts.targetBase, id)
	if err != nil {
		return StepView{}, stepJudgment{}, err
	}
	if !strings.EqualFold(req.URL.Host, r.targetHost) {
		return StepView{}, stepJudgment{}, fmt.Errorf("refusing request to %s", req.URL.Host)
	}
	started := r.now()
	resp, err := r.target.Do(req)
	if err != nil {
		return StepView{}, stepJudgment{}, err
	}
	defer closeBody(resp.Body)
	_, _ = fmt.Fprintf(r.opts.Stderr, "live %s %s %s %d case %q ray %s\n",
		started.UTC().Format(time.RFC3339), req.Method, req.URL.String(), resp.StatusCode, caseName, rayName(resp.Header.Get("Cf-Ray")))
	events, err := r.poll(ctx, req.URL.Path, rayName(resp.Header.Get("Cf-Ray")))
	if err != nil {
		return StepView{}, stepJudgment{}, err
	}
	obs := observe(resp, events)
	judged := judge(st.exp, off, obs, r.idToRef)
	if ref, reason, ok := r.refusedRule(off); ok {
		judged = stepJudgment{
			Status:   statusInconclusive,
			Live:     "inconclusive",
			Notes:    []string{fmt.Sprintf("rule %s was not deployed: %s", ref, reason)},
			Warnings: judged.Warnings,
		}
	}
	view := StepView{
		Expected: expectedLabel(st.exp),
		Offline:  displayOffline(off),
		Live:     judged.Live,
		Notes:    judged.Notes,
	}
	return view, judged, nil
}

func (r *runner) refusedRule(st engine.StepResult) (string, string, bool) {
	if reason, ok := r.refused[st.Rule]; ok {
		return st.Rule, reason, true
	}
	for _, ev := range st.Events {
		if ev.Kind != "match" && ev.Kind != "rate" {
			continue
		}
		if reason, ok := r.refused[ev.Rule]; ok {
			return ev.Rule, reason, true
		}
	}
	return "", "", false
}

func (r *runner) poll(ctx context.Context, path, ray string) ([]fwEvent, error) {
	if ray == "" {
		return nil, nil
	}
	start := r.now().Add(-2 * time.Minute)
	deadline := r.now().Add(r.opts.EventWait)
	for {
		events, err := r.api.events(ctx, r.zoneID, path, start, r.now().Add(time.Minute), ray)
		if err != nil {
			return nil, err
		}
		if len(events) > 0 {
			return events, nil
		}
		if !r.now().Before(deadline) {
			return nil, nil
		}
		step := 2 * time.Second
		remain := deadline.Sub(r.now())
		if step > remain {
			step = remain
		}
		if step <= 0 {
			return nil, nil
		}
		if err := r.sleep(ctx, step); err != nil {
			return nil, err
		}
	}
}

func expectedLabel(exp model.Expectation) string {
	if exp.Action == "" {
		return "unknown"
	}
	if exp.Rule != "" {
		return exp.Action + " rule " + exp.Rule
	}
	return exp.Action
}

func finishCase(name, suite string, off engine.CaseResult, views []StepView, judged []stepJudgment) CaseResult {
	cs := CaseResult{Name: name, Suite: suite, Steps: views, Offline: off, Warnings: append([]string{}, off.Warnings...)}
	if len(judged) == 0 {
		cs.Status = statusInconclusive
		cs.Warnings = append(cs.Warnings, "case has no requests")
		return cs
	}
	inconclusive := false
	expectFail := false
	for _, j := range judged {
		cs.Warnings = append(cs.Warnings, j.Warnings...)
		if j.Status == statusInconclusive {
			inconclusive = true
		}
		if j.ExpectFail {
			expectFail = true
		}
		if j.Divergent {
			cs.Divergent = true
		}
	}
	switch {
	case inconclusive:
		cs.Status = statusInconclusive
	case expectFail:
		cs.Status = statusFail
	case cs.Divergent:
		cs.Status = statusDivergence
	default:
		cs.Status = statusPass
	}
	return cs
}

func (r *runner) fail(err error) error {
	if err == nil {
		return nil
	}
	var ex *Exit
	if errors.As(err, &ex) && ex.Code == 2 {
		return ex
	}
	rerr := r.restore()
	msg := scrub(r.token, err.Error())
	if errors.Is(err, context.Canceled) {
		if len(r.wrote) == 0 && len(r.created) == 0 {
			return &Exit{Code: 2, Message: "firerunner test --live: interrupted"}
		}
		if rerr != nil {
			return &Exit{Code: 1, Message: "firerunner test --live: interrupted, and restore failed: " + rerr.Error()}
		}
		return &Exit{Code: 1, Message: "firerunner test --live: interrupted; zone entry points were restored"}
	}
	if rerr != nil {
		return &Exit{Code: 1, Message: "firerunner test --live: " + msg + "; restore failed: " + rerr.Error()}
	}
	return &Exit{Code: 1, Message: "firerunner test --live: " + msg}
}

func (r *runner) restore() error {
	if r.restored {
		return nil
	}
	if len(r.wrote) == 0 && len(r.created) == 0 {
		r.restored = true
		return nil
	}
	r.restored = true
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var problems []string
	for i := len(r.wrote) - 1; i >= 0; i-- {
		phase := r.wrote[i]
		snap, ok := r.snaps[phase]
		rules := json.RawMessage("[]")
		if ok && len(snap.Rules) > 0 {
			rules = snap.Rules
		}
		body, err := json.Marshal(struct {
			Rules json.RawMessage `json:"rules"`
		}{Rules: rules})
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if _, err := r.api.putRules(ctx, r.zoneID, phase, body); err != nil {
			problems = append(problems, scrub(r.token, err.Error()))
		}
	}
	for _, id := range r.created {
		if err := r.api.deleteRuleset(ctx, r.zoneID, id); err != nil {
			problems = append(problems, scrub(r.token, err.Error()))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	path, werr := r.writeSnapshot()
	msg := "restore failed: " + strings.Join(problems, "; ")
	if werr != nil {
		msg += "; snapshot was not written: " + werr.Error()
	} else if path != "" {
		msg += "; wrote " + path
	}
	return &Exit{Code: 1, Message: "firerunner test --live: " + scrub(r.token, msg)}
}

func (r *runner) writeSnapshot() (string, error) {
	dir := r.opts.snapshotDir
	if dir == "" {
		dir = "."
	}
	type phase struct {
		Phase   string          `json:"phase"`
		Existed bool            `json:"existed"`
		Rules   json.RawMessage `json:"rules"`
	}
	doc := struct {
		ZoneID  string   `json:"zone_id"`
		Phases  []phase  `json:"phases"`
		Created []string `json:"created_custom_ruleset_ids,omitempty"`
	}{ZoneID: r.zoneID, Created: append([]string{}, r.created...)}
	for _, name := range r.wrote {
		snap := r.snaps[name]
		rules := snap.Rules
		if len(rules) == 0 {
			rules = json.RawMessage("[]")
		}
		doc.Phases = append(doc.Phases, phase{Phase: name, Existed: snap.Existed, Rules: rules})
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	path := filepath.Join(dir, "firerunner-snapshot-"+r.zoneID+".json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func defaultSleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
