package live

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Format renders the live comparison. Dry-run plans are written by Run
// itself and are not repeated here.
func Format(rep Report) string {
	if rep.DryRun || len(rep.Cases) == 0 && len(rep.Warnings) == 0 {
		return ""
	}
	var b strings.Builder
	for _, cs := range rep.Cases {
		fmt.Fprintf(&b, "%s  %s\n", caseBanner(cs.Status, cs.Divergent), cs.Name)
		if cs.Status == statusSkip {
			if cs.Detail != "" {
				fmt.Fprintf(&b, "  %s\n", cs.Detail)
			}
			continue
		}
		if len(cs.Steps) == 1 {
			writeStep(&b, "  ", cs.Steps[0])
		} else {
			for i, st := range cs.Steps {
				fmt.Fprintf(&b, "  step %d\n", i+1)
				writeStep(&b, "    ", st)
			}
		}
		if len(cs.Offline.Steps) > 0 {
			b.WriteString("  offline trace:\n")
			for _, st := range cs.Offline.Steps {
				for _, ev := range st.Events {
					fmt.Fprintf(&b, "    %s\n", ev.String())
				}
			}
		}
		for _, warning := range cs.Warnings {
			fmt.Fprintf(&b, "  warning: %s\n", warning)
		}
	}
	for _, warning := range rep.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", warning)
	}
	summary := fmt.Sprintf("%d passed, %d failed, %d inconclusive, %d divergence", rep.Passed, rep.Failed, rep.Inconclusive, rep.Divergence)
	if rep.Skipped > 0 {
		summary += fmt.Sprintf(", %d skipped", rep.Skipped)
	}
	fmt.Fprintf(&b, "%s\n", summary)
	fmt.Fprintf(&b, "divergence flagged: %d\n", rep.DivergenceFlags)
	return b.String()
}

func writeStep(b *strings.Builder, indent string, st StepView) {
	fmt.Fprintf(b, "%sexpected: %s\n", indent, st.Expected)
	fmt.Fprintf(b, "%soffline:  %s\n", indent, st.Offline)
	fmt.Fprintf(b, "%slive:     %s\n", indent, st.Live)
	for _, note := range st.Notes {
		fmt.Fprintf(b, "%s%s\n", indent, note)
	}
}

// Warnings returns run-level and per-case warnings, without a prefix.
func Warnings(rep Report) []string {
	out := append([]string{}, rep.Warnings...)
	for _, cs := range rep.Cases {
		out = append(out, cs.Warnings...)
	}
	return out
}

func formatPlan(opts Options, zoneID, hostname string, dep *deployment) string {
	var b strings.Builder
	b.WriteString("dry-run: no request will be sent\n")
	fmt.Fprintf(&b, "zone: %s\n", zoneID)
	fmt.Fprintf(&b, "hostname: %s\n", hostname)
	fmt.Fprintf(&b, "scope: %s\n", opts.ScopePath)
	fmt.Fprintf(&b, "override existing: %t\n", opts.OverrideExisting)
	fmt.Fprintf(&b, "requests: %d (max %d, %d per second)\n", len(dep.Requests), opts.MaxRequests, opts.RPS)
	fmt.Fprintf(&b, "event wait: %s\n", opts.EventWait)
	b.WriteString("token: not read\n")
	for _, note := range dep.Notes {
		fmt.Fprintf(&b, "note: %s\n", note)
	}
	ids := placeholderIDs(dep)
	for _, c := range dep.Customs {
		if c.ExistingID != "" {
			fmt.Fprintf(&b, "custom ruleset %s already has id %s and is not created\n", c.Ref, c.ExistingID)
			continue
		}
		fmt.Fprintf(&b, "POST /zones/%s/rulesets\n", zoneID)
		rules, err := resolveRules(c.Rules, ids)
		body := customDocument{
			Name:        c.Name,
			Description: "Created by firerunner live mode for this run. Deleted when the run restores the zone.",
			Kind:        "custom",
			Phase:       c.Phase,
			Rules:       rules,
		}
		if err != nil {
			fmt.Fprintf(&b, "  error: %s\n", err.Error())
			continue
		}
		raw, err := json.MarshalIndent(body, "", "  ")
		if err != nil {
			fmt.Fprintf(&b, "  error: %s\n", err.Error())
			continue
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	for _, ph := range dep.Phases {
		fmt.Fprintf(&b, "PUT /zones/%s/rulesets/phases/%s/entrypoint\n", zoneID, ph.Phase)
		raw, err := marshalRules(ph.Rules, ids)
		if err != nil {
			fmt.Fprintf(&b, "  error: %s\n", err.Error())
			continue
		}
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, raw, "", "  "); err != nil {
			b.Write(raw)
		} else {
			b.Write(pretty.Bytes())
		}
		b.WriteByte('\n')
	}
	if len(dep.Phases) == 0 {
		b.WriteString("no zone entry points to write\n")
	}
	for i, req := range dep.Requests {
		fmt.Fprintf(&b, "request %d %s %s\n", i+1, req.Method, req.URL)
		fmt.Fprintf(&b, "  case: %s\n", req.CaseName)
		fmt.Fprintf(&b, "  header: %s: <generated per request>\n", caseHeader)
		for _, line := range req.HeaderLines {
			fmt.Fprintf(&b, "  header: %s\n", line)
		}
		if req.BodyBytes > 0 {
			fmt.Fprintf(&b, "  body: %d bytes\n", req.BodyBytes)
		}
	}
	b.WriteString("dry-run does not read the zone. A real run refuses when an entry point already has rules unless --override-existing is set, then restores the snapshot, including after a failure or interruption.\n")
	return b.String()
}
