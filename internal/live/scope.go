package live

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Scope is the operator's list of zones live mode may change.
// It is not a firerunner/v1 document and the ruleset loader does not read it.
type Scope struct {
	Zones []ScopeZone `yaml:"zones"`
}

// ScopeZone is one zone id and the hostnames live traffic may use.
type ScopeZone struct {
	ID        string   `yaml:"id"`
	Hostnames []string `yaml:"hostnames"`
}

// LoadScope reads a scope file. A missing file, an empty zone list, a wildcard
// hostname, or a zone id that is not 32 hex characters is an error.
// Files named .env are refused so a dotenv cannot be passed as a scope.
func LoadScope(path string) (*Scope, error) {
	if path == "" {
		return nil, usagef("a scope file is required (--scope)")
	}
	base := filepath.Base(path)
	if base == ".env" || strings.HasPrefix(base, ".env.") {
		return nil, usagef("refusing to read %s as a live scope", base)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, usagef("scope file: %s", err.Error())
	}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	var doc Scope
	if err := dec.Decode(&doc); err != nil {
		return nil, usagef("scope file: %s", err.Error())
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, usagef("scope file: only one document is allowed")
		}
		return nil, usagef("scope file: %s", err.Error())
	}
	if len(doc.Zones) == 0 {
		return nil, usagef("scope file has no zones")
	}
	seenZone := map[string]struct{}{}
	seenHost := map[string]string{}
	for i := range doc.Zones {
		z := &doc.Zones[i]
		id := strings.ToLower(strings.TrimSpace(z.ID))
		if !zoneIDRe.MatchString(id) {
			return nil, usagef("scope zone id %q must be 32 hex characters", z.ID)
		}
		if _, ok := seenZone[id]; ok {
			return nil, usagef("scope lists zone %s more than once", id)
		}
		seenZone[id] = struct{}{}
		z.ID = id
		if len(z.Hostnames) == 0 {
			return nil, usagef("scope zone %s has no hostnames", id)
		}
		for j, rawHost := range z.Hostnames {
			host, err := normalizeHost(rawHost)
			if err != nil {
				return nil, usagef("scope zone %s: %s", id, err.Error())
			}
			if prev, ok := seenHost[host]; ok {
				return nil, usagef("hostname %s is listed more than once (zones %s and %s)", host, prev, id)
			}
			seenHost[host] = id
			z.Hostnames[j] = host
		}
	}
	return &doc, nil
}

// Authorize reports whether zoneID and hostname are paired in the scope.
// The hostname has to be listed on that zone, not only on some other entry.
// The returned zone id is the normalized id from the file.
func (s *Scope) Authorize(zoneID, hostname string) (string, string, error) {
	if s == nil {
		return "", "", usagef("scope file has no zones")
	}
	id := strings.ToLower(strings.TrimSpace(zoneID))
	if !zoneIDRe.MatchString(id) {
		return "", "", usagef("zone id %q must be 32 hex characters", zoneID)
	}
	host, err := normalizeHost(hostname)
	if err != nil {
		return "", "", usagef("%s", err.Error())
	}
	for _, z := range s.Zones {
		if z.ID != id {
			continue
		}
		for _, listed := range z.Hostnames {
			if listed == host {
				return z.ID, host, nil
			}
		}
		return "", "", usagef("hostname %s is not listed for zone %s in the scope file", host, id)
	}
	return "", "", usagef("zone %s is not listed in the scope file", id)
}

func normalizeHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", fmt.Errorf("hostname is empty")
	}
	if strings.Contains(h, "://") || strings.Contains(h, "/") || strings.Contains(h, "\\") ||
		strings.Contains(h, "*") || strings.Contains(h, ":") || strings.ContainsAny(h, " \t?#") {
		return "", fmt.Errorf("hostname %q must be an explicit host, without a scheme, port, path, or wildcard", raw)
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || strings.Contains(h, "..") {
		return "", fmt.Errorf("hostname %q is not allowed", raw)
	}
	for _, r := range h {
		if r > unicode.MaxASCII {
			return "", fmt.Errorf("hostname %q must be ASCII", raw)
		}
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.String(), nil
	}
	if strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return "", fmt.Errorf("hostname %q is not allowed", raw)
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", fmt.Errorf("hostname %q is not allowed", raw)
		}
	}
	return h, nil
}
