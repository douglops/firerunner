package engine

import (
	"fmt"
	"strings"
	"time"
)

// Status values for a case. JUnit in M4 can map these without re-running.
const (
	StatusPass         = "pass"
	StatusFail         = "fail"
	StatusInconclusive = "inconclusive"
	StatusSkip         = "skip"
)

// Report is the result of one test run.
// Warnings are run-level notes, printed once. Case warnings stay on CaseResult.
type Report struct {
	Cases        []CaseResult
	Passed       int
	Failed       int
	Inconclusive int
	Skipped      int
	Warnings     []string
}

// CaseResult is one test case. Failures and Warnings are display strings.
// Steps keep the structured trace M4 will render.
type CaseResult struct {
	Name     string
	Suite    string
	Status   string
	Detail   string
	Steps    []StepResult
	Failures []string
	Warnings []string
}

// StepResult is one request. Action is the best-effort outcome. Inconclusive
// means that outcome is not something a test can pass on.
type StepResult struct {
	Index        int
	At           time.Time
	Action       string
	Rule         string
	Matched      []string
	Events       []Event
	Inconclusive bool
	Reasons      []string
}

// Event is one trace line: a match, a skip, a rate-limit decision, or the final action.
type Event struct {
	Kind   string
	Phase  string
	Scope  string
	Rule   string
	Action string
	Detail string
	Where  string
}

func (e Event) String() string {
	var b strings.Builder
	b.WriteString(e.Kind)
	if e.Rule == "" && e.Phase != "" {
		b.WriteByte(' ')
		b.WriteString(e.Phase)
	}
	if e.Rule != "" {
		b.WriteByte(' ')
		b.WriteString(e.Rule)
	}
	if e.Where != "" {
		b.WriteByte(' ')
		b.WriteString(e.Where)
	}
	if e.Action != "" {
		b.WriteByte(' ')
		b.WriteString(e.Action)
	}
	if e.Detail != "" {
		b.WriteByte(' ')
		b.WriteString(e.Detail)
	}
	return b.String()
}

func (s StepResult) summary() string {
	text := s.Action
	if s.Rule != "" {
		text += " rule " + s.Rule
	}
	if s.Inconclusive {
		text += " inconclusive"
	}
	return text
}

func stepLabel(i int, n int) string {
	if n > 1 {
		return fmt.Sprintf("step %d", i+1)
	}
	return "request"
}
