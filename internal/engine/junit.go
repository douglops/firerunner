package engine

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// JUnit is a minimal JUnit XML document for one test run.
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
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Skipped   *junitSkipped `xml:"skipped,omitempty"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitSkipped struct {
	Message string `xml:"message,attr,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Body    string `xml:",chardata"`
}

// WriteJUnit writes the report as JUnit XML. Failed and inconclusive cases
// are failures. Skipped cases are not failures. The case name is the testcase name attribute.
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
			tc := junitCase{Name: cs.Name, Classname: name}
			if cs.Status == StatusSkip {
				suite.Skipped++
				tc.Skipped = &junitSkipped{Message: cs.Detail}
			} else if cs.Status != StatusPass {
				suite.Failures++
				msg := cs.Status
				if len(cs.Failures) > 0 {
					msg = strings.Join(cs.Failures, "; ")
				}
				tc.Failure = &junitFailure{Message: msg, Body: Format(caseReport(cs))}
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
	return enc.Flush()
}

// caseReport is the one-case report stored in a failure body.
// The summary line counts that case, so a failure does not read as
// "0 passed, 0 failed".
func caseReport(cs CaseResult) Report {
	rep := Report{Cases: []CaseResult{cs}}
	switch cs.Status {
	case StatusPass:
		rep.Passed = 1
	case StatusInconclusive:
		rep.Inconclusive = 1
	case StatusSkip:
		rep.Skipped = 1
	default:
		rep.Failed = 1
	}
	return rep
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
	return writeFile(path, buf.String())
}
