package diff

import (
	"encoding/xml"
	"fmt"
	"os"
	"strings"

	"github.com/douglops/firerunner/internal/lint"
)

// WriteJUnitFile writes one suite. A changed verdict is a failure. An
// unchanged verdict is a pass. The process exit code is separate: a failure
// here does not by itself fail the command unless --fail-on-change is set.
func WriteJUnitFile(path string, rep Report) error {
	if path == "" {
		return fmt.Errorf("junit path is empty")
	}
	var buf strings.Builder
	if err := writeJUnit(&buf, rep); err != nil {
		return err
	}
	body := buf.String()
	if !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	return os.WriteFile(path, []byte(body), 0o644)
}

func writeJUnit(buf *strings.Builder, rep Report) error {
	type failure struct {
		Message string `xml:"message,attr"`
		Body    string `xml:",chardata"`
	}
	type testcase struct {
		Name    string   `xml:"name,attr"`
		Class   string   `xml:"classname,attr"`
		Failure *failure `xml:"failure,omitempty"`
	}
	type suite struct {
		Name     string     `xml:"name,attr"`
		Tests    int        `xml:"tests,attr"`
		Failures int        `xml:"failures,attr"`
		Cases    []testcase `xml:"testcase"`
	}
	doc := suite{Name: "firerunner-diff", Tests: len(rep.evaluated), Cases: []testcase{}}
	for _, ev := range rep.evaluated {
		tc := testcase{Name: ev.title(), Class: "firerunner-diff"}
		if ev.Changed {
			doc.Failures++
			var lines []string
			for _, st := range ev.Steps {
				line := fmt.Sprintf("%s -> %s", verdictText(st, true), verdictText(st, false))
				if len(ev.Steps) > 1 || st.Step > 1 {
					line = fmt.Sprintf("step %d: %s", st.Step, line)
				}
				lines = append(lines, line)
				if st.BaseTrace != "" {
					lines = append(lines, "base trace:\n"+st.BaseTrace)
				}
				if st.HeadTrace != "" {
					lines = append(lines, "head trace:\n"+st.HeadTrace)
				}
			}
			tc.Failure = &failure{Message: strings.Join(lines, "; "), Body: strings.Join(lines, "\n")}
		}
		doc.Cases = append(doc.Cases, tc)
	}
	wrapped := struct {
		XMLName xml.Name `xml:"testsuites"`
		Suites  []suite  `xml:"testsuite"`
	}{Suites: []suite{doc}}
	if _, err := buf.WriteString(xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(buf)
	enc.Indent("", "  ")
	if err := enc.Encode(wrapped); err != nil {
		return err
	}
	return enc.Flush()
}

// WriteSARIFFile writes rule changes, verdict changes, and newly shadowed or
// dead rules in the same SARIF 2.1.0 shape as firerunner lint.
func WriteSARIFFile(path string, rep Report) error {
	return lint.WriteSARIFFile(path, sarifFindings(rep))
}

func sarifFindings(rep Report) []lint.Finding {
	var out []lint.Finding
	for _, ch := range rep.Rules {
		out = append(out, lint.Finding{
			ID:      "rule-" + ch.Kind,
			Label:   lint.LabelHeuristic,
			RuleRef: ch.Ref,
			File:    ch.File,
			Line:    ch.Line,
			Column:  ch.Column,
			Message: fmt.Sprintf("rule %s %s in %s: %s", ch.Ref, ch.Kind, emptyDash(ch.Phase), ch.summary()),
		})
	}
	for _, note := range rep.Lint {
		out = append(out, lint.Finding{
			ID:      note.ID,
			Label:   note.Label,
			RuleRef: note.Rule,
			File:    note.File,
			Line:    note.Line,
			Column:  note.Column,
			Message: note.Message,
		})
	}
	for _, cs := range rep.Cases {
		var parts []string
		for _, st := range cs.Steps {
			parts = append(parts, fmt.Sprintf("%s -> %s", verdictText(st, true), verdictText(st, false)))
		}
		out = append(out, lint.Finding{
			ID:      "behavior-changed",
			Label:   lint.LabelHeuristic,
			RuleRef: cs.Name,
			File:    cs.File,
			Line:    cs.Line,
			Message: cs.title() + ": " + strings.Join(parts, "; "),
		})
	}
	if out == nil {
		out = []lint.Finding{}
	}
	return out
}
