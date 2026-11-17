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
	if len(segs) == 1 {
		return segs[0] == value, nil
	}
	if !strings.HasPrefix(value, segs[0]) {
		return false, nil
	}
	value = value[len(segs[0]):]
	last := segs[len(segs)-1]
	for _, mid := range segs[1 : len(segs)-1] {
		i := strings.Index(value, mid)
		if i < 0 {
			return false, nil
		}
		value = value[i+len(mid):]
	}
	return strings.HasSuffix(value, last), nil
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
