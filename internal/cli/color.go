package cli

import (
	"io"
	"os"
	"strings"
)

const (
	colorRed    = "\x1b[31m"
	colorGreen  = "\x1b[32m"
	colorYellow = "\x1b[33m"
	colorReset  = "\x1b[0m"
)

// useColor reports whether w is a terminal and color has not been turned off.
// NO_COLOR disables color when it is set to a non-empty value, which is the
// no-color.org rule.
func useColor(w io.Writer, disabled bool) bool {
	if disabled || os.Getenv("NO_COLOR") != "" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// colorizeReport paints PASS, FAIL, INCONCLUSIVE, and warning lines.
// The engine's plain text stays the source of truth; color is applied here.
func colorizeReport(text string, on bool) string {
	if !on || text == "" {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, line := range lines {
		lines[i] = paintLine(line)
	}
	return strings.Join(lines, "\n")
}

func paintLine(line string) string {
	switch {
	case strings.HasPrefix(line, "PASS"):
		return colorGreen + "PASS" + colorReset + line[len("PASS"):]
	case strings.HasPrefix(line, "FAIL DIVERGENCE"):
		rest := line[len("FAIL DIVERGENCE"):]
		return colorRed + "FAIL" + colorReset + " " + colorYellow + "DIVERGENCE" + colorReset + rest
	case strings.HasPrefix(line, "DIVERGENCE"):
		return colorYellow + "DIVERGENCE" + colorReset + line[len("DIVERGENCE"):]
	case strings.HasPrefix(line, "FAIL"):
		return colorRed + "FAIL" + colorReset + line[len("FAIL"):]
	case strings.HasPrefix(line, "INCONCLUSIVE"):
		return colorYellow + "INCONCLUSIVE" + colorReset + line[len("INCONCLUSIVE"):]
	case strings.HasPrefix(line, "SKIP"):
		return colorYellow + "SKIP" + colorReset + line[len("SKIP"):]
	case strings.HasPrefix(line, "  warning:"):
		return colorYellow + line + colorReset
	default:
		return line
	}
}

func paintWarning(line string, on bool) string {
	if !on {
		return line
	}
	return colorYellow + line + colorReset
}
