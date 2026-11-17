package rules

import "testing"

func FuzzParse(f *testing.F) {
	seeds := []string{
		`true`,
		`http.request.uri.path eq "/healthz" and ip.src in {203.0.113.0/24}`,
		`starts_with(http.request.uri.path, "/admin")`,
		`http.user_agent contains "sqlmap" or http.user_agent contains "nikto"`,
		`http.request.method eq "POST" and http.request.uri.path eq "/login" and cf.bot_management.score lt 30`,
		`not (http.host eq "a" and ip.src in {203.0.113.0/24})`,
		`any(http.request.headers["accept"][*] == "application/json")`,
		`http.host wildcard "https://*.example.com/*"`,
		`http.host strict wildcard r"Example\*"`,
		`(`,
		`http.host eq`,
		``,
		"\x00",
		`ip.src in {2001:db8::/32}`,
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, src string) {
		p, err := Parse(src)
		if err != nil {
			if _, ok := err.(*Error); !ok {
				t.Fatalf("parse error is %T", err)
			}
			return
		}
		_ = p.Eval(Env{})
		_ = p.ReadsResponse()
	})
}
