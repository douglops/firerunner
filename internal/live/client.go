package live

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// errNotFound is a missing phase entry point. Cloudflare returns HTTP 404 for
// that, and also success=false with error code 10003 while the entry point
// does not exist yet.
var errNotFound = errors.New("entrypoint not found")

// errCodeMissingEntrypoint is Cloudflare's "could not find entrypoint ruleset".
const errCodeMissingEntrypoint = 10003

type phaseSnap struct {
	Phase          string
	Existed        bool
	Rules          json.RawMessage
	Count          int
	Unsupported    bool
	UnsupportedWhy string
}

func (s phaseSnap) empty() bool { return s.Count == 0 }

type cfClient struct {
	base  string
	host  string
	http  *http.Client
	token string
	scrub func(string) string
}

type fwEvent struct {
	Action   string `json:"action"`
	RayName  string `json:"rayName"`
	RuleID   string `json:"ruleId"`
	Source   string `json:"source"`
	Path     string `json:"clientRequestPath"`
	Datetime string `json:"datetime"`
}

type apiEnvelope struct {
	Success bool            `json:"success"`
	Errors  []apiError      `json:"errors"`
	Result  json.RawMessage `json:"result"`
}

type apiError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e apiEnvelope) message() string {
	if len(e.Errors) == 0 {
		return ""
	}
	parts := make([]string, 0, len(e.Errors))
	for _, item := range e.Errors {
		if item.Message != "" {
			parts = append(parts, item.Message)
		}
	}
	return strings.Join(parts, "; ")
}

func newCFClient(base, token string) (*cfClient, error) {
	if err := checkBase(base); err != nil {
		return nil, err
	}
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	c := &cfClient{
		base:  strings.TrimRight(base, "/"),
		host:  u.Host,
		token: token,
		http: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &pinned{host: u.Host, token: token, base: http.DefaultTransport},
		},
		scrub: func(s string) string { return scrub(token, s) },
	}
	return c, nil
}

func checkBase(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("invalid API base")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if isLoopback(u.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("API base must be https")
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// pinned refuses any host other than the one the client was built for and
// attaches the token only on that host. Redirects are not followed.
type pinned struct {
	host  string
	token string
	base  http.RoundTripper
}

func (p *pinned) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || !strings.EqualFold(req.URL.Host, p.host) {
		host := ""
		if req.URL != nil {
			host = req.URL.Host
		}
		return nil, fmt.Errorf("refusing request to %s", host)
	}
	if p.token != "" {
		cloned := req.Clone(req.Context())
		cloned.Header.Set("Authorization", "Bearer "+p.token)
		req = cloned
	}
	base := p.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(req)
}

func (c *cfClient) getEntrypoint(ctx context.Context, zone, phase string) (phaseSnap, error) {
	path, err := entrypointPath(zone, phase)
	if err != nil {
		return phaseSnap{}, err
	}
	status, body, err := c.do(ctx, http.MethodGet, path, nil)
	snap := phaseSnap{Phase: phase, Rules: json.RawMessage("[]")}
	if missingEntrypoint(status, body) || errors.Is(err, errNotFound) {
		return snap, nil
	}
	if why, ok := unknownPhase(body, err); ok {
		return phaseSnap{Phase: phase, Unsupported: true, UnsupportedWhy: c.scrub(why)}, nil
	}
	if err != nil {
		return phaseSnap{}, err
	}
	var env apiEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return phaseSnap{}, fmt.Errorf("cloudflare GET %s: response was not JSON", path)
	}
	if !env.Success {
		return phaseSnap{}, fmt.Errorf("cloudflare GET %s: %s", path, c.scrub(env.message()))
	}
	var result struct {
		Rules json.RawMessage `json:"rules"`
	}
	if len(env.Result) > 0 && string(env.Result) != "null" {
		if err := json.Unmarshal(env.Result, &result); err != nil {
			return phaseSnap{}, fmt.Errorf("cloudflare GET %s: result was not a ruleset", path)
		}
	}
	rules, count, err := normalizeRules(result.Rules)
	if err != nil {
		return phaseSnap{}, fmt.Errorf("cloudflare GET %s: %s", path, err.Error())
	}
	return phaseSnap{Phase: phase, Existed: true, Rules: rules, Count: count}, nil
}

func (c *cfClient) putRules(ctx context.Context, zone, phase string, body []byte) (map[string]string, error) {
	path, err := entrypointPath(zone, phase)
	if err != nil {
		return nil, err
	}
	_, raw, err := c.do(ctx, http.MethodPut, path, body)
	if err != nil {
		return nil, err
	}
	return ruleIDs(raw)
}

func (c *cfClient) createCustom(ctx context.Context, zone string, doc customDocument) (string, map[string]string, error) {
	if !zoneIDRe.MatchString(zone) {
		return "", nil, fmt.Errorf("refusing zone id")
	}
	if !phaseRe.MatchString(doc.Phase) {
		return "", nil, fmt.Errorf("refusing phase %s", doc.Phase)
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return "", nil, err
	}
	_, raw, err := c.do(ctx, http.MethodPost, "/zones/"+zone+"/rulesets", body)
	if err != nil {
		return "", nil, err
	}
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", nil, fmt.Errorf("cloudflare POST ruleset: response was not JSON")
	}
	var result struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(env.Result, &result); err != nil || !objectIDRe.MatchString(result.ID) {
		return "", nil, fmt.Errorf("cloudflare POST ruleset: response had no ruleset id")
	}
	ids, err := ruleIDs(raw)
	if err != nil {
		return result.ID, nil, err
	}
	return result.ID, ids, nil
}

func (c *cfClient) deleteRuleset(ctx context.Context, zone, id string) error {
	if !zoneIDRe.MatchString(zone) || !objectIDRe.MatchString(id) {
		return fmt.Errorf("refusing to delete ruleset %q", id)
	}
	_, _, err := c.do(ctx, http.MethodDelete, "/zones/"+zone+"/rulesets/"+id, nil)
	return err
}

func (c *cfClient) events(ctx context.Context, zone, path string, start, end time.Time, ray string) ([]fwEvent, error) {
	got, err := c.queryEvents(ctx, zone, path, start, end, true)
	if err != nil {
		return nil, err
	}
	matched := pickEvents(got, ray)
	if len(matched) > 0 || ray == "" {
		return matched, nil
	}
	// Path filters miss when the dataset stores a different encoding.
	// Retry on the time window and keep only this ray. See docs/DESIGN.md.
	got, err = c.queryEvents(ctx, zone, path, start, end, false)
	if err != nil {
		return nil, err
	}
	return pickEvents(got, ray), nil
}

func (c *cfClient) queryEvents(ctx context.Context, zone, path string, start, end time.Time, withPath bool) ([]fwEvent, error) {
	filter := map[string]string{
		"datetime_geq": start.UTC().Format(time.RFC3339),
		"datetime_leq": end.UTC().Format(time.RFC3339),
	}
	if withPath {
		filter["clientRequestPath"] = path
	}
	payload := map[string]any{
		"query": `query ListFirewallEvents($zoneTag: string, $filter: FirewallEventsAdaptiveFilter_InputObject) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(filter: $filter, limit: 20, orderBy: [datetime_DESC]) {
        action
        rayName
        ruleId
        source
        clientRequestPath
        datetime
      }
    }
  }
}`,
		"variables": map[string]any{
			"zoneTag": zone,
			"filter":  filter,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	_, raw, err := c.do(ctx, http.MethodPost, "/graphql", body)
	if err != nil {
		return nil, err
	}
	var parsed struct {
		Data struct {
			Viewer struct {
				Zones []struct {
					Events []fwEvent `json:"firewallEventsAdaptive"`
				} `json:"zones"`
			} `json:"viewer"`
		} `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("cloudflare graphql: response was not JSON")
	}
	if len(parsed.Errors) > 0 {
		parts := make([]string, 0, len(parsed.Errors))
		for _, item := range parsed.Errors {
			if item.Message != "" {
				parts = append(parts, item.Message)
			}
		}
		return nil, fmt.Errorf("cloudflare graphql: %s", c.scrub(strings.Join(parts, "; ")))
	}
	if len(parsed.Data.Viewer.Zones) == 0 {
		return nil, nil
	}
	return parsed.Data.Viewer.Zones[0].Events, nil
}

func (c *cfClient) do(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "..") {
		return 0, nil, fmt.Errorf("refusing API path")
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if req.URL.Host != c.host && !strings.EqualFold(req.URL.Host, c.host) {
		return 0, nil, fmt.Errorf("refusing request to %s", req.URL.Host)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("User-Agent", "firerunner")
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%s %s: %s", method, path, c.scrub(err.Error()))
	}
	defer closeBody(resp.Body)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%s %s: %s", method, path, c.scrub(err.Error()))
	}
	if resp.StatusCode == http.StatusNotFound {
		return resp.StatusCode, raw, errNotFound
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return resp.StatusCode, nil, fmt.Errorf("cloudflare API authentication failed (HTTP %d)", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := apiMessage(raw)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return resp.StatusCode, raw, fmt.Errorf("cloudflare %s %s: %s", method, path, c.scrub(msg))
	}
	var env apiEnvelope
	if json.Unmarshal(raw, &env) == nil && len(env.Errors) > 0 && !env.Success {
		return resp.StatusCode, raw, fmt.Errorf("cloudflare %s %s: %s", method, path, c.scrub(env.message()))
	}
	return resp.StatusCode, raw, nil
}

func missingEntrypoint(status int, raw []byte) bool {
	if status == http.StatusNotFound {
		return true
	}
	env, ok := decodeEnvelope(raw)
	if !ok {
		return false
	}
	for _, item := range env.Errors {
		if item.Code == errCodeMissingEntrypoint {
			return true
		}
	}
	return false
}

func unknownPhase(raw []byte, err error) (string, bool) {
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	if env, ok := decodeEnvelope(raw); ok && env.message() != "" {
		msg = env.message()
	}
	if strings.Contains(strings.ToLower(msg), "unknown phase") {
		return msg, true
	}
	return "", false
}

func decodeEnvelope(raw []byte) (apiEnvelope, bool) {
	var env apiEnvelope
	if len(raw) == 0 || json.Unmarshal(raw, &env) != nil {
		return apiEnvelope{}, false
	}
	return env, true
}

func apiMessage(raw []byte) string {
	var env apiEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return ""
	}
	return env.message()
}

func entrypointPath(zone, phase string) (string, error) {
	if !zoneIDRe.MatchString(zone) {
		return "", fmt.Errorf("refusing zone id")
	}
	if !phaseRe.MatchString(phase) {
		return "", fmt.Errorf("refusing phase %s", phase)
	}
	return "/zones/" + zone + "/rulesets/phases/" + phase + "/entrypoint", nil
}

func normalizeRules(raw json.RawMessage) (json.RawMessage, int, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return json.RawMessage("[]"), 0, nil
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil {
		return nil, 0, fmt.Errorf("rules were not an array")
	}
	compact, err := json.Marshal(arr)
	if err != nil {
		return nil, 0, err
	}
	return compact, len(arr), nil
}

func ruleIDs(raw []byte) (map[string]string, error) {
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("cloudflare response was not JSON")
	}
	var result struct {
		Rules []struct {
			ID  string `json:"id"`
			Ref string `json:"ref"`
		} `json:"rules"`
	}
	if len(env.Result) == 0 || string(env.Result) == "null" {
		return map[string]string{}, nil
	}
	if err := json.Unmarshal(env.Result, &result); err != nil {
		return nil, fmt.Errorf("cloudflare response had no rules")
	}
	out := map[string]string{}
	for _, rule := range result.Rules {
		if rule.ID != "" && rule.Ref != "" {
			out[rule.ID] = rule.Ref
		}
	}
	return out, nil
}

func pickEvents(events []fwEvent, ray string) []fwEvent {
	ray = rayName(ray)
	if ray == "" {
		return nil
	}
	var matched []fwEvent
	for _, ev := range events {
		if strings.EqualFold(ev.RayName, ray) {
			matched = append(matched, ev)
		}
	}
	return matched
}

func rayName(cfRay string) string {
	cfRay = strings.TrimSpace(cfRay)
	if i := strings.IndexByte(cfRay, '-'); i >= 0 {
		return cfRay[:i]
	}
	return cfRay
}

func closeBody(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 1<<20))
	_ = body.Close()
}
