package scaffold

import (
	"sort"
	"strconv"
	"strings"

	"github.com/douglops/firerunner/internal/model"
)

func renderSuite(name, ruleset string, cases []builtCase) string {
	var b strings.Builder
	b.WriteString("apiVersion: firerunner/v1\n")
	b.WriteString("kind: TestSuite\n")
	b.WriteString("metadata:\n")
	b.WriteString("  name: " + yq(name) + "\n")
	b.WriteString("spec:\n")
	b.WriteString("  ruleset: " + yq(ruleset) + "\n")
	b.WriteString("  cases:\n")
	used := map[string]int{}
	for _, c := range cases {
		c.Case.Name = uniqueName(used, c.Case.Name)
		if c.Comment != "" {
			for _, line := range strings.Split(c.Comment, "\n") {
				b.WriteString("    # " + oneLine(line) + "\n")
			}
		}
		writeCase(&b, c.Case)
	}
	return b.String()
}

func uniqueName(used map[string]int, name string) string {
	used[name]++
	if used[name] == 1 {
		return name
	}
	return name + " " + strconv.Itoa(used[name])
}

func writeCase(b *strings.Builder, cs model.Case) {
	b.WriteString("    - name: " + yq(cs.Name) + "\n")
	if cs.Skip {
		b.WriteString("      skip: true\n")
	}
	if cs.SkipReason != "" {
		b.WriteString("      skip_reason: " + yq(cs.SkipReason) + "\n")
	}
	if cs.Request != nil {
		b.WriteString("      request:\n")
		writeRequest(b, "        ", *cs.Request)
	}
	if len(cs.Sequence) > 0 {
		b.WriteString("      sequence:\n")
		for _, step := range cs.Sequence {
			b.WriteString("        - at: " + yq(step.At) + "\n")
			b.WriteString("          request:\n")
			writeRequest(b, "            ", step.Request)
			b.WriteString("          expect:\n")
			writeExpect(b, "            ", step.Expect)
		}
	}
	if cs.Expect != nil {
		b.WriteString("      expect:\n")
		writeExpect(b, "        ", *cs.Expect)
	}
}

func writeRequest(b *strings.Builder, indent string, req model.Request) {
	b.WriteString(indent + "method: " + yq(req.Method) + "\n")
	b.WriteString(indent + "url: " + yq(req.URL) + "\n")
	if req.IP != "" {
		b.WriteString(indent + "ip: " + yq(req.IP) + "\n")
	}
	if req.Country != "" {
		b.WriteString(indent + "country: " + yq(req.Country) + "\n")
	}
	if req.ASN != nil {
		b.WriteString(indent + "asn: " + strconv.Itoa(*req.ASN) + "\n")
	}
	if req.Colo != "" {
		b.WriteString(indent + "colo: " + yq(req.Colo) + "\n")
	}
	if req.BotScore != nil {
		b.WriteString(indent + "bot_score: " + strconv.Itoa(*req.BotScore) + "\n")
	}
	if len(req.Headers) > 0 {
		keys := make([]string, 0, len(req.Headers))
		for k := range req.Headers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(indent + "headers:\n")
		for _, k := range keys {
			b.WriteString(indent + "  " + yq(k) + ": " + yq(req.Headers[k]) + "\n")
		}
	}
	if req.Body != "" {
		b.WriteString(indent + "body: " + yq(req.Body) + "\n")
	}
}

func writeExpect(b *strings.Builder, indent string, exp model.Expectation) {
	b.WriteString(indent + "action: " + yq(exp.Action) + "\n")
	if exp.Rule != "" {
		b.WriteString(indent + "rule: " + yq(exp.Rule) + "\n")
	}
	if len(exp.Matched) > 0 {
		b.WriteString(indent + "matched:\n")
		for _, ref := range exp.Matched {
			b.WriteString(indent + "  - " + yq(ref) + "\n")
		}
	}
}

func yq(s string) string {
	return strconv.Quote(s)
}
