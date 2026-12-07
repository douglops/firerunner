package engine

import (
	"fmt"
	"strings"
)

// Format renders a human-readable report. The summary counts are the last line.
func Format(rep Report) string {
	var b strings.Builder
	for _, cs := range rep.Cases {
		fmt.Fprintf(&b, "%s  %s\n", strings.ToUpper(cs.Status), cs.Name)
		if cs.Status == StatusSkip && cs.Detail != "" {
			fmt.Fprintf(&b, "  %s\n", cs.Detail)
		}
		for i, st := range cs.Steps {
			fmt.Fprintf(&b, "  %s  %s\n", stepLabel(i, len(cs.Steps)), st.summary())
			b.WriteString("  trace:\n")
			for _, ev := range st.Events {
				fmt.Fprintf(&b, "    %s\n", ev.String())
			}
			if st.Inconclusive {
				for _, reason := range st.Reasons {
					fmt.Fprintf(&b, "    inconclusive  %s\n", reason)
				}
			}
		}
		for _, fail := range cs.Failures {
			fmt.Fprintf(&b, "  %s\n", fail)
		}
		for _, warning := range cs.Warnings {
			fmt.Fprintf(&b, "  warning: %s\n", warning)
		}
	}
	for _, warning := range rep.Warnings {
		fmt.Fprintf(&b, "warning: %s\n", warning)
	}
	if rep.Skipped > 0 {
		fmt.Fprintf(&b, "%d passed, %d failed, %d inconclusive, %d skipped\n", rep.Passed, rep.Failed, rep.Inconclusive, rep.Skipped)
	} else {
		fmt.Fprintf(&b, "%d passed, %d failed, %d inconclusive\n", rep.Passed, rep.Failed, rep.Inconclusive)
	}
	return b.String()
}

// Warnings returns the warning lines, without the "warning:" prefix.
func Warnings(rep Report) []string {
	var out []string
	out = append(out, rep.Warnings...)
	for _, cs := range rep.Cases {
		out = append(out, cs.Warnings...)
	}
	return out
}
