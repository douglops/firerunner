package model

import "fmt"

// Severity is a diagnostic level.
type Severity int

const (
	// SevError fails validation.
	SevError Severity = iota
	// SevWarning is reported and does not fail validation.
	SevWarning
)

// Diagnostic is one validation finding.
type Diagnostic struct {
	Severity Severity
	File     string
	Line     int
	Column   int
	Message  string
}

func (d Diagnostic) String() string {
	level := "error"
	if d.Severity == SevWarning {
		level = "warning"
	}
	loc := d.File
	if loc == "" {
		loc = "<input>"
	}
	if d.Line > 0 {
		col := d.Column
		if col <= 0 {
			col = 1
		}
		loc = fmt.Sprintf("%s:%d:%d", loc, d.Line, col)
	}
	return fmt.Sprintf("%s: %s: %s", level, loc, d.Message)
}

// HasErrors reports whether any diagnostic is an error.
func HasErrors(ds []Diagnostic) bool {
	for _, d := range ds {
		if d.Severity == SevError {
			return true
		}
	}
	return false
}

type checker struct {
	diags []Diagnostic
}

func (c *checker) errorf(pos Position, format string, args ...any) {
	c.add(SevError, pos, format, args...)
}

func (c *checker) warnf(pos Position, format string, args ...any) {
	c.add(SevWarning, pos, format, args...)
}

func (c *checker) add(sev Severity, pos Position, format string, args ...any) {
	c.diags = append(c.diags, Diagnostic{
		Severity: sev,
		File:     pos.File,
		Line:     pos.Line,
		Column:   pos.Column,
		Message:  fmt.Sprintf(format, args...),
	})
}
