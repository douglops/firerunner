package live

import (
	"net/http"
	"strings"
	"testing"

	"github.com/douglops/firerunner/internal/engine"
	"github.com/douglops/firerunner/internal/model"
)

func TestJudgeTable(t *testing.T) {
	exp := func(action, rule string) model.Expectation {
		return model.Expectation{Action: action, Rule: rule}
	}
	off := func(action string, inconclusive bool) engine.StepResult {
		return engine.StepResult{Action: action, Inconclusive: inconclusive}
	}
	cases := []struct {
		name       string
		exp        model.Expectation
		off        engine.StepResult
		obs        observation
		ids        map[string]string
		status     string
		divergent  bool
		expectFail bool
	}{
		{
			name:   "pass",
			exp:    exp("block", ""),
			off:    off("block", false),
			obs:    observation{Action: "block", Raw: "block"},
			status: statusPass,
		},
		{
			name:   "expectation only",
			exp:    exp("allow", ""),
			off:    off("block", false),
			obs:    observation{Action: "block", Raw: "block"},
			status: statusFail,
		},
		{
			name:      "fail and diverge",
			exp:       exp("allow", ""),
			off:       off("allow", false),
			obs:       observation{Action: "block", Raw: "block"},
			status:    statusFail,
			divergent: true,
		},
		{
			name:      "engine wrong reality right",
			exp:       exp("block", ""),
			off:       off("allow", false),
			obs:       observation{Action: "block", Raw: "block"},
			status:    statusDivergence,
			divergent: true,
		},
		{
			name:   "offline inconclusive confirmed",
			exp:    exp("allow", ""),
			off:    off("allow", true),
			obs:    observation{Action: "allow", Raw: "allow"},
			status: statusPass,
		},
		{
			name:   "skip compares as allow",
			exp:    exp("allow", ""),
			off:    off("allow", false),
			obs:    observation{Action: "allow", Raw: "skip"},
			status: statusPass,
		},
		{
			name:   "no ray",
			exp:    exp("allow", ""),
			off:    off("allow", false),
			obs:    observation{},
			status: statusInconclusive,
		},
		{
			name:   "default allow stays allow",
			exp:    exp("allow", ""),
			off:    off("allow", false),
			obs:    observation{Action: "allow", Raw: "allow", Defaulted: true},
			status: statusPass,
		},
		{
			name:   "missing event expected log",
			exp:    exp("log", ""),
			off:    off("allow", false),
			obs:    observation{Action: "allow", Raw: "allow", Defaulted: true},
			status: statusInconclusive,
		},
		{
			name:   "missing event offline log",
			exp:    exp("allow", ""),
			off:    off("log", false),
			obs:    observation{Action: "allow", Raw: "allow", Defaulted: true},
			status: statusInconclusive,
		},
		{
			name: "missing event offline skip",
			exp:  exp("allow", ""),
			off: engine.StepResult{
				Action: "allow",
				Rule:   "skip-rest",
				Events: []engine.Event{{Kind: "match", Rule: "skip-rest", Action: "skip"}},
			},
			obs:    observation{Action: "allow", Raw: "allow", Defaulted: true},
			status: statusInconclusive,
		},
		{
			name:   "ambiguous managed challenge",
			exp:    exp("managed_challenge", ""),
			off:    off("managed_challenge", false),
			obs:    observation{Action: "challenge", Raw: "challenge", Ambiguous: true},
			status: statusInconclusive,
		},
		{
			name:   "known rule",
			exp:    exp("block", "block-admin"),
			off:    off("block", false),
			obs:    observation{Action: "block", Raw: "block", RuleID: "abc"},
			ids:    map[string]string{"abc": "block-admin"},
			status: statusPass,
		},
		{
			name:       "wrong known rule",
			exp:        exp("block", "block-admin"),
			off:        off("block", false),
			obs:        observation{Action: "block", Raw: "block", RuleID: "abc"},
			ids:        map[string]string{"abc": "other"},
			status:     statusFail,
			expectFail: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := judge(tc.exp, tc.off, tc.obs, tc.ids)
			if got.Status != tc.status || got.Divergent != tc.divergent {
				t.Fatalf("status %s divergent %v want %s %v notes %v", got.Status, got.Divergent, tc.status, tc.divergent, got.Notes)
			}
			if tc.name == "engine wrong reality right" && got.ExpectFail {
				t.Fatalf("%+v", got)
			}
			if tc.name == "expectation only" && got.Divergent {
				t.Fatal("expectation miss was also flagged as divergence")
			}
			if tc.name == "wrong known rule" && !got.ExpectFail {
				t.Fatal(got.Notes)
			}
			if tc.name == "skip compares as allow" && got.Live != "skip (compared as allow)" {
				t.Fatal(got.Live)
			}
			if strings.Contains(tc.name, "missing event") {
				if got.Divergent || got.ExpectFail || got.Live != "inconclusive" {
					t.Fatalf("%+v", got)
				}
				if len(got.Notes) != 1 || got.Notes[0] != "no event observed" {
					t.Fatal(got.Notes)
				}
			}
		})
	}
}

func TestPreferAndObserve(t *testing.T) {
	got := prefer([]fwEvent{{Action: "log", RayName: "a"}, {Action: "block", RayName: "a"}})
	if got.Action != "block" {
		t.Fatal(got.Action)
	}
	resp := responseWith("abcdabcdabcdabcd-EWR", "challenge")
	obs := observe(resp, nil)
	if !obs.Ambiguous || obs.Action != "challenge" || obs.Ray != "abcdabcdabcdabcd" {
		t.Fatalf("%+v", obs)
	}
	resp.Header.Set("Cf-Mitigated", "block")
	obs = observe(resp, nil)
	if !obs.Defaulted || obs.Action != "allow" {
		t.Fatalf("block header was not ignored: %+v", obs)
	}
	if len(obs.Warnings) == 0 || !strings.Contains(obs.Warnings[0], "ignored") {
		t.Fatal(obs.Warnings)
	}
	obs = observe(resp, []fwEvent{{Action: "skip", RayName: "abcdabcdabcdabcd", RuleID: "r"}})
	if obs.Action != "allow" || obs.Raw != "skip" || obs.RuleID != "r" {
		t.Fatalf("%+v", obs)
	}
	obs = observe(resp, []fwEvent{{Action: "challenge_solved", RayName: "abcdabcdabcdabcd"}})
	if obs.Action != "" {
		t.Fatalf("unmapped action became %s", obs.Action)
	}
	if got := pickEvents([]fwEvent{{Action: "block", RayName: "other"}}, "abcd"); len(got) != 0 {
		t.Fatal("picked a different ray")
	}
}

func responseWith(ray, mitigated string) *http.Response {
	return &http.Response{Header: http.Header{
		"Cf-Ray":       {ray},
		"Cf-Mitigated": {mitigated},
	}, StatusCode: 403}
}
