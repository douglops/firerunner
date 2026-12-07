package scaffold

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"text/template"

	"github.com/douglops/firerunner/internal/model"
)

// File is one path init writes, relative to the project directory.
type File struct {
	RelPath string
	Body    []byte
}

// DocZoneID is the documentation zone id from the README. It is not a zone
// firerunner will call. Replace it before a live run.
const DocZoneID = "0123456789abcdef0123456789abcdef"

// ActionRef is the composite Action pin init writes. It matches the README.
const ActionRef = "douglops/firerunner@v0.2.2"

// CheckoutRef is the actions/checkout pin used by this repository's CI.
const CheckoutRef = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4"

type starterData struct {
	Name   string
	Zone   string
	Period int
	Free   bool
}

// Blank returns the commented starter project. free avoids the features a
// Cloudflare Free plan refused: log, cf.bot_management.score, a rate-limit
// period other than 10, and the Cloudflare Managed Ruleset.
func Blank(name, zone string, free bool) ([]File, error) {
	if err := cleanToken(name, "name"); err != nil {
		return nil, err
	}
	if err := cleanHost(zone); err != nil {
		return nil, err
	}
	period := 60
	if free {
		period = 10
	}
	data := starterData{Name: name, Zone: zone, Period: period, Free: free}
	ruleset, err := render(rulesetTmpl, data)
	if err != nil {
		return nil, err
	}
	tests, err := render(testsTmpl, data)
	if err != nil {
		return nil, err
	}
	scope, err := render(scopeTmpl, data)
	if err != nil {
		return nil, err
	}
	workflow, err := render(workflowTmpl, data)
	if err != nil {
		return nil, err
	}
	line := []byte(model.SchemaModeline() + "\n")
	return []File{
		{RelPath: "ruleset.yaml", Body: append(append([]byte{}, line...), ruleset...)},
		{RelPath: "tests.yaml", Body: append(append([]byte{}, line...), tests...)},
		{RelPath: "scope.yaml", Body: scope},
		{RelPath: ".github/workflows/firerunner.yml", Body: workflow},
	}, nil
}

func render(src string, data starterData) ([]byte, error) {
	t, err := template.New("starter").Funcs(template.FuncMap{
		"q": strconv.Quote,
	}).Parse(src)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func cleanToken(value, label string) error {
	if strings.TrimSpace(value) == "" || strings.ContainsAny(value, "\r\n") {
		return fmt.Errorf("%s is empty", label)
	}
	return nil
}

func cleanHost(zone string) error {
	if err := cleanToken(zone, "zone"); err != nil {
		return err
	}
	if strings.Contains(zone, "://") || strings.Contains(zone, "/") || strings.Contains(zone, "*") || strings.ContainsAny(zone, " \t") {
		return fmt.Errorf("zone %q must be a hostname, without a scheme, path, or wildcard", zone)
	}
	return nil
}

const rulesetTmpl = `# Starter ruleset from firerunner init.
# Edit the zone and the expressions, then run: firerunner test .
#
# This file is offline configuration. It does not contain a token.
# scope.yaml is the allowlist for a future "firerunner test --live" run.
# Live mode stays off until you pass --live and --confirm-live yourself.
#
# A Cloudflare Free plan refuses the log action, the field
# cf.bot_management.score, a rate-limit period other than 10, and executing
# or skipping managed ruleset efb7b8c949ac4650a09736fc376e9aee.
# Those are observed refusals, not a complete plan matrix.
# "firerunner lint --plan free" reports them.
{{if .Free}}# This ruleset uses period 10 and does not use the other three.
{{else}}# This ruleset uses period 60. "firerunner init --free-plan" writes period 10.
{{end}}
apiVersion: firerunner/v1
kind: Ruleset
metadata:
  name: {{q .Name}}
spec:
  zone:
    name: {{q .Zone}}
  phases:
    - name: http_request_firewall_custom
      entrypoints:
        - ref: zone-custom
          name: Zone custom rules
          scope: zone
          kind: zone
          rules:
            - ref: skip-healthz
              description: Office probes to /healthz skip the rest of this ruleset.
              expression: 'http.request.uri.path eq "/healthz" and ip.src in {203.0.113.0/24}'
              action: skip
              action_parameters:
                ruleset: current
            - ref: block-scanners
              description: Block a scanner user agent and stop later rules.
              expression: 'http.user_agent contains "sqlmap"'
              action: block
    - name: http_ratelimit
      entrypoints:
        - ref: zone-rate-limit
          name: Zone rate limiting rules
          scope: zone
          kind: zone
          rules:
            - ref: login-rate-limit
              description: Challenge a client after repeated POSTs to /login.
              expression: 'http.request.method eq "POST" and http.request.uri.path eq "/login"'
              action: managed_challenge
              ratelimit:
                characteristics:
                  - cf.colo.id
                  - ip.src
                period: {{.Period}}
                requests_per_period: 2
                mitigation_timeout: 60
`

const testsTmpl = `# Cases for ruleset.yaml. Generated by firerunner init.
# The rate-limit case trips when the count is greater than requests_per_period,
# so the 3rd POST trips a threshold of 2.
apiVersion: firerunner/v1
kind: TestSuite
metadata:
  name: {{q (print .Name "-tests")}}
spec:
  ruleset: {{q .Name}}
  cases:
    - name: healthcheck from the office range is skipped
      request:
        method: GET
        url: {{q (printf "https://%s/healthz" .Zone)}}
        ip: 203.0.113.10
        headers:
          user-agent: Mozilla/5.0
      expect:
        action: allow
        rule: skip-healthz
        matched:
          - skip-healthz
    - name: healthcheck from outside the office range is allowed
      request:
        method: GET
        url: {{q (printf "https://%s/healthz" .Zone)}}
        ip: 198.51.100.10
        headers:
          user-agent: Mozilla/5.0
      expect:
        action: allow
    - name: scanner is blocked
      request:
        method: GET
        url: {{q (printf "https://%s/" .Zone)}}
        ip: 203.0.113.20
        headers:
          user-agent: sqlmap/1.8
      expect:
        action: block
        rule: block-scanners
        matched:
          - block-scanners
    - name: browser is allowed
      request:
        method: GET
        url: {{q (printf "https://%s/" .Zone)}}
        ip: 203.0.113.21
        headers:
          user-agent: Mozilla/5.0
      expect:
        action: allow
    - name: third login POST in the window is rate limited
      sequence:
        - at: "2026-01-01T00:00:00Z"
          request:
            method: POST
            url: {{q (printf "https://%s/login" .Zone)}}
            ip: 203.0.113.30
            colo: test-colo
            headers:
              user-agent: Mozilla/5.0
          expect:
            action: allow
        - at: "2026-01-01T00:00:01Z"
          request:
            method: POST
            url: {{q (printf "https://%s/login" .Zone)}}
            ip: 203.0.113.30
            colo: test-colo
            headers:
              user-agent: Mozilla/5.0
          expect:
            action: allow
        - at: "2026-01-01T00:00:02Z"
          request:
            method: POST
            url: {{q (printf "https://%s/login" .Zone)}}
            ip: 203.0.113.30
            colo: test-colo
            headers:
              user-agent: Mozilla/5.0
          expect:
            action: managed_challenge
            rule: login-rate-limit
            matched:
              - login-rate-limit
`

const scopeTmpl = `# Live-mode allowlist for: firerunner test --live --scope scope.yaml
# validate, test, and lint do not load a file named scope.yaml.
# Replace the documentation zone id and the hostname before any live run.
# Do not put a token in this file. Live mode reads CLOUDFLARE_API_TOKEN from
# the environment only, and only after you pass --confirm-live.
zones:
  - id: "` + DocZoneID + `"
    hostnames:
      - {{q .Zone}}
`

const workflowTmpl = `# Generated by firerunner init.
# Offline test and lint. The composite Action has no live-mode input, so this
# workflow cannot send traffic. Live mode stays off.
# A token belongs in the environment, never in this file. If you add a
# workflow_dispatch job later, read it only as:
#   CLOUDFLARE_API_TOKEN: ${{ "{{" }} secrets.CLOUDFLARE_API_TOKEN {{ "}}" }}
# and do not run that job from pull_request.
name: firerunner

on:
  pull_request:
  push:

permissions:
  contents: read

jobs:
  offline:
    runs-on: ubuntu-latest
    steps:
      - uses: ` + CheckoutRef + `
      - uses: ` + ActionRef + `
        with:
          command: test
          paths: ruleset.yaml tests.yaml
          junit: firerunner-junit.xml
      - uses: ` + ActionRef + `
        with:
          command: lint
          paths: ruleset.yaml tests.yaml
          sarif: firerunner.sarif
`
