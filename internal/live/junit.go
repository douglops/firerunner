package live

import (
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"strings"
)

type junitSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Suites  []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Skipped  int         `xml:"skipped,attr,omitempty"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name       string        `xml:"name,attr"`
	Classname  string        `xml:"classname,attr"`
	Properties *junitProps   `xml:"properties,omitempty"`
	Skipped    *junitSkipped `xml:"skipped,omitempty"`
	Failure    *junitFailure `xml:"failure,omitempty"`
	SystemOut  *junitSystem  `xml:"system-out,omitempty"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}

type junitProps struct {
	Props []junitProp `xml:"property"`
}

type junitProp struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Body    string `xml:",chardata"`
}

type junitSystem struct {
	Body string `xml:",chardata"`
}

// WriteJUnit writes expected, offline, and live on every case.
// A divergence is a failure of type "divergence". An expectation miss is
// type "expectation". When a case has both, the type is "expectation" and
// the body still contains the divergence line.
func WriteJUnit(w io.Writer, rep Report) error {
	bySuite := map[string][]CaseResult{}
	var order []string
	for _, cs := range rep.Cases {
		name := cs.Suite
		if name == "" {
			name = "firerunner"
		}
		if _, ok := bySuite[name]; !ok {
			order = append(order, name)
		}
		bySuite[name] = append(bySuite[name], cs)
	}
	doc := junitSuites{}
	for _, name := range order {
		cases := bySuite[name]
		suite := junitSuite{Name: name, Tests: len(cases)}
		for _, cs := range cases {
			tc := junitCase{
				Name:       cs.Name,
				Classname:  name,
				Properties: caseProps(cs),
				SystemOut:  &junitSystem{Body: caseText(cs)},
			}
			if cs.Status == statusSkip {
				suite.Skipped++
				tc.Skipped = &junitSkipped{Message: cs.Detail}
			} else if cs.Status != statusPass {
				suite.Failures++
				tc.Failure = &junitFailure{
					Message: failureMessage(cs),
					Type:    failureType(cs),
					Body:    caseText(cs),
				}
			}
			suite.Cases = append(suite.Cases, tc)
		}
		doc.Suites = append(doc.Suites, suite)
	}
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return err
	}
	if err := enc.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}

// WriteJUnitFile writes JUnit XML to path.
func WriteJUnitFile(path string, rep Report) error {
	if path == "" {
		return fmt.Errorf("junit path is empty")
	}
	var buf strings.Builder
	if err := WriteJUnit(&buf, rep); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(buf.String()), 0o644)
}

func caseProps(cs CaseResult) *junitProps {
	return &junitProps{Props: []junitProp{
		{Name: "expected", Value: joinStep(cs, func(st StepView) string { return st.Expected })},
		{Name: "offline", Value: joinStep(cs, func(st StepView) string { return st.Offline })},
		{Name: "live", Value: joinStep(cs, func(st StepView) string { return st.Live })},
		{Name: "divergence", Value: boolString(cs.Divergent)},
	}}
}

func joinStep(cs CaseResult, pick func(StepView) string) string {
	parts := make([]string, len(cs.Steps))
	for i, st := range cs.Steps {
		parts[i] = pick(st)
	}
	return strings.Join(parts, " | ")
}

func boolString(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func failureType(cs CaseResult) string {
	switch cs.Status {
	case statusInconclusive:
		return "inconclusive"
	case statusDivergence:
		return "divergence"
	default:
		return "expectation"
	}
}

func failureMessage(cs CaseResult) string {
	var notes []string
	for _, st := range cs.Steps {
		notes = append(notes, st.Notes...)
	}
	if len(notes) == 0 {
		return cs.Status
	}
	return strings.Join(notes, "; ")
}

func caseText(cs CaseResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s  %s\n", caseBanner(cs.Status, cs.Divergent), cs.Name)
	for _, st := range cs.Steps {
		fmt.Fprintf(&b, "expected: %s\n", st.Expected)
		fmt.Fprintf(&b, "offline: %s\n", st.Offline)
		fmt.Fprintf(&b, "live: %s\n", st.Live)
		for _, note := range st.Notes {
			fmt.Fprintf(&b, "%s\n", note)
		}
	}
	return b.String()
}
