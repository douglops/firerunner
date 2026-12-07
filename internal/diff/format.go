package diff

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Format renders a report as text, markdown, or json.
func Format(rep Report, kind string) (string, error) {
	switch kind {
	case "", "text":
		return formatText(rep), nil
	case "markdown":
		return formatMarkdown(rep), nil
	case "json":
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return "", err
		}
		return string(raw) + "\n", nil
	default:
		return "", fmt.Errorf("unknown format %q", kind)
	}
}

func formatText(rep Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "base: %s\nhead: %s\n", rep.Base, rep.Head)
	for _, rn := range rep.Renames {
		fmt.Fprintf(&b, "ruleset renamed: %s -> %s\n", rn.Base, rn.Head)
	}
	fmt.Fprintf(&b, "rules: %d added, %d removed, %d modified\n", rep.RulesAdded, rep.RulesRemoved, rep.RulesModified)
	for _, ch := range rep.Rules {
		fmt.Fprintf(&b, "  %s  %s  %s  %s\n", ch.Kind, ch.Ref, emptyDash(ch.Phase), ch.summary())
	}
	fmt.Fprintf(&b, "lint: %d newly shadowed or dead\n", len(rep.Lint))
	for _, note := range rep.Lint {
		fmt.Fprintf(&b, "  %s %s %s: %s\n", note.Label, note.ID, emptyDash(note.Rule), note.Message)
	}
	unchanged := rep.CasesCompared - rep.CasesChanged
	if unchanged < 0 {
		unchanged = 0
	}
	fmt.Fprintf(&b, "behavior: %d verdicts changed, %d unchanged\n", rep.CasesChanged, unchanged)
	if rep.ProbesSkipped > 0 {
		fmt.Fprintf(&b, "probes: %d skipped TODO cases were not replayed\n", rep.ProbesSkipped)
	}
	if rep.Unbound > 0 {
		fmt.Fprintf(&b, "unbound: %d cases named a ruleset that is not loaded on either side\n", rep.Unbound)
	}
	for _, cs := range rep.Cases {
		for _, st := range cs.Steps {
			label := cs.title()
			if len(cs.Steps) > 1 || st.Step > 1 {
				label = fmt.Sprintf("%s step %d", label, st.Step)
			}
			fmt.Fprintf(&b, "  %s  %s -> %s\n", label, verdictText(st, true), verdictText(st, false))
			if st.BaseTrace != "" || st.HeadTrace != "" {
				writeTrace(&b, "base", st.BaseTrace)
				writeTrace(&b, "head", st.HeadTrace)
			}
		}
	}
	if !rep.BehaviorChanged {
		b.WriteString("no behavior change\n")
	}
	return b.String()
}

func writeTrace(b *strings.Builder, side, text string) {
	if text == "" {
		return
	}
	fmt.Fprintf(b, "    %s trace:\n", side)
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		fmt.Fprintf(b, "      %s\n", line)
	}
}

func formatMarkdown(rep Report) string {
	var b strings.Builder
	b.WriteString("<!-- firerunner-diff -->\n")
	b.WriteString("## Firerunner diff\n\n")
	fmt.Fprintf(&b, "Offline comparison of `%s` and `%s`. No Cloudflare request was sent.\n\n", cell(rep.Base), cell(rep.Head))
	for _, rn := range rep.Renames {
		fmt.Fprintf(&b, "Ruleset renamed `%s` to `%s`.\n\n", cell(rn.Base), cell(rn.Head))
	}
	b.WriteString("| | |\n| --- | ---: |\n")
	fmt.Fprintf(&b, "| Rules added | %d |\n", rep.RulesAdded)
	fmt.Fprintf(&b, "| Rules removed | %d |\n", rep.RulesRemoved)
	fmt.Fprintf(&b, "| Rules modified | %d |\n", rep.RulesModified)
	fmt.Fprintf(&b, "| Newly shadowed or dead | %d |\n", len(rep.Lint))
	fmt.Fprintf(&b, "| Cases compared | %d |\n", rep.CasesCompared)
	fmt.Fprintf(&b, "| Verdicts changed | %d |\n\n", rep.CasesChanged)
	switch {
	case rep.BehaviorChanged:
		b.WriteString("| Case | Base | Head |\n| --- | --- | --- |\n")
		for _, cs := range rep.Cases {
			for _, st := range cs.Steps {
				label := cs.title()
				if len(cs.Steps) > 1 || st.Step > 1 {
					label = fmt.Sprintf("%s step %d", label, st.Step)
				}
				fmt.Fprintf(&b, "| %s | %s | %s |\n", cell(label), cell(verdictText(st, true)), cell(verdictText(st, false)))
			}
		}
		b.WriteByte('\n')
	case rep.RulesAdded+rep.RulesRemoved+rep.RulesModified+len(rep.Lint) == 0:
		b.WriteString("No rule changes and no verdict changes.\n\n")
	default:
		b.WriteString("Rule edits did not change the verdict of the traffic that was run.\n\n")
	}
	if rep.ProbesSkipped > 0 {
		fmt.Fprintf(&b, "%d init `--from` TODO cases were not replayed.\n\n", rep.ProbesSkipped)
	}
	if len(rep.Rules) > 0 {
		b.WriteString("<details><summary>Rule changes</summary>\n\n")
		b.WriteString("| Change | Rule | Phase | What |\n| --- | --- | --- | --- |\n")
		for _, ch := range rep.Rules {
			fmt.Fprintf(&b, "| %s | `%s` | `%s` | %s |\n", ch.Kind, cell(ch.Ref), cell(ch.Phase), cell(ch.summary()))
		}
		b.WriteString("\n</details>\n\n")
	}
	if len(rep.Lint) > 0 {
		b.WriteString("<details><summary>Newly shadowed or dead</summary>\n\n")
		for _, note := range rep.Lint {
			fmt.Fprintf(&b, "- `%s` `%s` %s\n", note.Label, note.ID, cell(note.Message))
		}
		b.WriteString("\n</details>\n\n")
	}
	if traceCount(rep) > 0 {
		b.WriteString("<details><summary>Offline traces</summary>\n\n")
		for _, cs := range rep.Cases {
			for _, st := range cs.Steps {
				if st.BaseTrace == "" && st.HeadTrace == "" {
					continue
				}
				fmt.Fprintf(&b, "### %s\n\n", cell(cs.title()))
				if st.BaseTrace != "" {
					b.WriteString("**Base**\n\n```text\n")
					b.WriteString(st.BaseTrace)
					if !strings.HasSuffix(st.BaseTrace, "\n") {
						b.WriteByte('\n')
					}
					b.WriteString("```\n\n")
				}
				if st.HeadTrace != "" {
					b.WriteString("**Head**\n\n```text\n")
					b.WriteString(st.HeadTrace)
					if !strings.HasSuffix(st.HeadTrace, "\n") {
						b.WriteByte('\n')
					}
					b.WriteString("```\n\n")
				}
			}
		}
		b.WriteString("</details>\n")
	}
	return b.String()
}

func traceCount(rep Report) int {
	n := 0
	for _, cs := range rep.Cases {
		for _, st := range cs.Steps {
			if st.BaseTrace != "" || st.HeadTrace != "" {
				n++
			}
		}
	}
	return n
}

func (c CaseDiff) title() string {
	if c.Suite == "" {
		return c.Name
	}
	return c.Suite + " / " + c.Name
}

func (ch RuleChange) summary() string {
	if ch.Kind == "added" {
		return strings.TrimSpace(ch.HeadAction + " " + shorten(ch.HeadExpression, 60))
	}
	if ch.Kind == "removed" {
		return strings.TrimSpace(ch.BaseAction + " " + shorten(ch.BaseExpression, 60))
	}
	var parts []string
	for _, field := range ch.Fields {
		switch field {
		case "order":
			parts = append(parts, fmt.Sprintf("order %d -> %d", ch.BaseIndex, ch.HeadIndex))
		case "phase":
			parts = append(parts, fmt.Sprintf("phase %s -> %s", ch.BasePhase, ch.HeadPhase))
		case "expression":
			parts = append(parts, "expression "+shorten(ch.BaseExpression, 40)+" -> "+shorten(ch.HeadExpression, 40))
		default:
			parts = append(parts, field)
		}
	}
	return strings.Join(parts, ", ")
}

func verdictText(st StepDiff, base bool) string {
	missing := st.BaseMissing
	action := st.BaseAction
	rule := st.BaseRule
	inconclusive := st.BaseInconclusive
	if !base {
		missing = st.HeadMissing
		action = st.HeadAction
		rule = st.HeadRule
		inconclusive = st.HeadInconclusive
	}
	if missing {
		return "not loaded"
	}
	if action == "" {
		action = "allow"
	}
	text := action
	if inconclusive {
		text += " (inconclusive)"
	}
	if rule != "" {
		text += " by " + rule
	}
	return text
}

func shorten(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	if n < 4 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func cell(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "\\|")
	s = strings.ReplaceAll(s, "`", "'")
	return s
}
