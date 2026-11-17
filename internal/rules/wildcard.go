package rules

import (
	"fmt"
	"strings"
)

// validateWildcard rejects patterns the Rules language forbids.
// `*` matches any sequence. `**` is invalid. `\*` is a literal star and `\\`
// is a literal backslash. `?` is a literal question mark: the operator docs
// do not give it metacharacter meaning.
func validateWildcard(pattern string) error {
	_, err := splitWildcard(pattern)
	return err
}

func matchWildcard(pattern, value string, fold bool) (bool, error) {
	segs, err := splitWildcard(pattern)
	if err != nil {
		return false, err
	}
	if fold {
		for i := range segs {
			segs[i] = asciiLower(segs[i])
		}
		value = asciiLower(value)
	}
	return matchSegments(segs, value), nil
}

// matchSegments matches literals separated by `*`. The first segment is a
// prefix (it is empty when the pattern starts with `*`). The last segment is
// a suffix (it is empty when the pattern ends with `*`). Middle segments are
// found in order. The final literal is anchored before the search, so an
// earlier `*` cannot consume the characters the suffix needs.
func matchSegments(segs []string, value string) bool {
	if len(segs) == 0 {
		return value == ""
	}
	if len(segs) == 1 {
		return segs[0] == value
	}
	if !strings.HasPrefix(value, segs[0]) {
		return false
	}
	value = value[len(segs[0]):]
	rest := segs[1:]
	last := rest[len(rest)-1]
	rest = rest[:len(rest)-1]
	if len(last) > len(value) || !strings.HasSuffix(value, last) {
		return false
	}
	value = value[:len(value)-len(last)]
	for _, seg := range rest {
		if seg == "" {
			continue
		}
		i := strings.Index(value, seg)
		if i < 0 {
			return false
		}
		value = value[i+len(seg):]
	}
	return true
}

func splitWildcard(pattern string) ([]string, error) {
	var segs []string
	var cur strings.Builder
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '\\':
			if i+1 >= len(pattern) {
				return nil, fmt.Errorf("wildcard escape at end of pattern")
			}
			n := pattern[i+1]
			if n != '*' && n != '\\' {
				return nil, fmt.Errorf("invalid wildcard escape \\%c", n)
			}
			cur.WriteByte(n)
			i++
		case '*':
			if i+1 < len(pattern) && pattern[i+1] == '*' {
				return nil, fmt.Errorf("wildcard pattern contains **")
			}
			segs = append(segs, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(pattern[i])
		}
	}
	segs = append(segs, cur.String())
	return segs, nil
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func asciiUpper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}
