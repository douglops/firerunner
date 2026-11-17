package rules

import (
	"bytes"
	"net"
	"regexp"
	"strings"
)

var ipv4Lead = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,3})?`)

// leadingIP parses an IP or CIDR at the start of s.
// looked is true when the text has IP shape, even if it is not a valid address.
func leadingIP(s string) (n int, ip net.IP, network *net.IPNet, looked bool, ok bool) {
	if m := ipv4Lead.FindString(s); m != "" {
		looked = true
		if strings.Contains(m, "/") {
			parsed, cidr, err := net.ParseCIDR(m)
			if err != nil {
				return 0, nil, nil, true, false
			}
			return len(m), parsed, cidr, true, true
		}
		parsed := net.ParseIP(m)
		if parsed == nil {
			return 0, nil, nil, true, false
		}
		return len(m), parsed, nil, true, true
	}
	// Longest prefix of hex, colons, and dots that parses. Dots cover
	// IPv4-mapped addresses such as ::ffff:192.0.2.1. Shrinking avoids
	// swallowing a following operator when its letters are also hex.
	max := 0
	for max < len(s) {
		c := s[max]
		if isHex(c) || c == ':' || c == '.' {
			max++
			continue
		}
		break
	}
	bestN := 0
	var bestIP net.IP
	for end := max; end > 0; end-- {
		cand := s[:end]
		if !strings.Contains(cand, ":") {
			continue
		}
		if ip := net.ParseIP(cand); ip != nil {
			bestN = end
			bestIP = ip
			break
		}
	}
	if bestN > 0 && bestN < len(s) && s[bestN] == '/' {
		j := bestN + 1
		for j < len(s) && isDigit(s[j]) {
			j++
		}
		if j > bestN+1 {
			if parsed, cidr, err := net.ParseCIDR(s[:j]); err == nil {
				return j, parsed, cidr, true, true
			}
		}
	}
	if bestN > 0 {
		return bestN, bestIP, nil, true, true
	}
	return 0, nil, nil, false, false
}

func cidrContains(n *net.IPNet, ip net.IP) bool {
	if n == nil || ip == nil {
		return false
	}
	if n.IP.To4() != nil {
		v4 := ip.To4()
		if v4 == nil {
			return false
		}
		return n.Contains(v4)
	}
	v6 := ip.To16()
	if v6 == nil || ip.To4() != nil {
		return false
	}
	return n.Contains(v6)
}

func ipInRange(ip, start, end net.IP) bool {
	if ip == nil || start == nil || end == nil {
		return false
	}
	if ip.To4() != nil {
		if start.To4() == nil || end.To4() == nil {
			return false
		}
		ip, start, end = ip.To4(), start.To4(), end.To4()
	} else {
		if start.To4() != nil || end.To4() != nil {
			return false
		}
		ip, start, end = ip.To16(), start.To16(), end.To16()
	}
	return bytes.Compare(ip, start) >= 0 && bytes.Compare(ip, end) <= 0
}
