package rules

import (
	"errors"
	"net"
	"net/url"
	"strings"
	"testing"
)

func TestEvalTable(t *testing.T) {
	req := sampleRequest(t)
	tests := []struct {
		expr string
		want string
	}{
		{`true`, "true"},
		{`false`, "false"},
		{`not false`, "true"},
		{`!false`, "true"},
		{`not not true`, "true"},
		{`http.request.method eq "POST"`, "true"},
		{`http.request.method == "POST"`, "true"},
		{`http.request.method ne "GET"`, "true"},
		{`http.request.method != "GET"`, "true"},
		{`not http.request.method eq "GET"`, "true"},
		{`http.request.uri.path eq "/admin/config"`, "true"},
		{`http.request.uri.path eq "/admin"`, "false"},
		{`starts_with(http.request.uri.path, "/admin")`, "true"},
		{`ends_with(http.request.uri.path, ".html")`, "false"},
		{`http.request.uri.query eq "x=1&x=2"`, "true"},
		{`http.request.uri eq "/admin/config?x=1&x=2"`, "true"},
		{`http.host eq "shop.example.com"`, "true"},
		{`ssl`, "true"},
		{`http.user_agent contains "sqlmap"`, "true"},
		{`http.user_agent contains "nikto"`, "false"},
		{`lower(http.host) eq "shop.example.com"`, "true"},
		{`upper(http.host) eq "SHOP.EXAMPLE.COM"`, "true"},
		{`len(http.host) eq 16`, "true"},
		{`len(http.request.uri.path) gt 1`, "true"},
		{`cf.bot_management.score lt 30`, "true"},
		{`cf.bot_management.score le 10`, "true"},
		{`cf.bot_management.score gt 30`, "false"},
		{`cf.bot_management.score ge 10`, "true"},
		{`ip.src in {203.0.113.0/24}`, "true"},
		{`ip.src in 203.0.113.0/24`, "true"},
		{`ip.src in {198.51.100.0/24}`, "false"},
		{`ip.src eq 203.0.113.10`, "true"},
		{`ip.src ne 198.51.100.10`, "true"},
		{`ip.src in {203.0.113.10 198.51.100.1}`, "true"},
		{`ip.src in {203.0.113.8..203.0.113.12}`, "true"},
		{`ip.src in {2001:db8::/32}`, "false"},
		{`ip.src.country eq "US"`, "true"},
		{`ip.src.asnum eq 64500`, "true"},
		{`cf.colo.id eq "test-colo"`, "true"},
		{`cf.threat_score eq 0`, "true"},
		{`http.request.method in {"GET" "POST"}`, "true"},
		{`http.request.method in {"GET", "PUT"}`, "false"},
		{`cf.bot_management.score in {1..10 30}`, "true"},
		{`cf.bot_management.score in {11..20}`, "false"},
		{`false and cf.waf.score gt 1`, "false"},
		{`true or cf.waf.score gt 1`, "true"},
		{`true and cf.waf.score gt 1`, "unknown"},
		{`false or cf.waf.score gt 1`, "unknown"},
		{`cf.waf.score eq 1`, "unknown"},
		{`not cf.waf.score eq 1`, "unknown"},
		{`true and true or false`, "true"},
		{`false and true or true`, "true"},
		{`true or false and false`, "true"},
		{`true xor false`, "true"},
		{`true xor true`, "false"},
		{`(false or true) and true`, "true"},
		{`false or true and false`, "false"},
		{`http.request.uri.path eq "/admin/config" and ip.src in {203.0.113.0/24}`, "true"},
		{`http.user_agent contains "sqlmap" or http.user_agent contains "nikto"`, "true"},
		{`http.request.uri.path matches "/admin/.+"`, "true"},
		{`http.request.uri.path ~ "^/admin"`, "true"},
		{`http.request.uri.path matches r"/admin/.+"`, "true"},
		{`http.host wildcard "SHOP.*"`, "true"},
		{`http.host strict wildcard "SHOP.*"`, "false"},
		{`http.host strict wildcard "shop.*"`, "true"},
		{`http.request.full_uri wildcard "https://shop.example.com/*"`, "true"},
		{`concat(http.host, http.request.uri.path) eq "shop.example.com/admin/config"`, "true"},
		{`to_string(cf.bot_management.score) eq "10"`, "true"},
		{`to_string(ip.src) eq "203.0.113.10"`, "true"},
		{`substring(http.request.uri.path, 0, 6) eq "/admin"`, "true"},
		{`substring(http.request.uri.path, -6) eq "config"`, "true"},
		{`coalesce(http.request.headers["missing"][0], http.host) eq "shop.example.com"`, "true"},
		{`any(http.request.headers["accept"][*] == "application/json")`, "true"},
		{`all(http.request.headers["accept"][*] == "application/json")`, "false"},
		{`any(lower(http.request.headers.names[*])[*] == "user-agent")`, "true"},
		{`len(http.request.uri.args["x"]) eq 2`, "true"},
		{`http.request.uri.args["x"][1] eq "2"`, "true"},
		{`len(http.request.uri.args["missing"]) ge 0`, "false"},
		{`not len(http.request.uri.args["missing"]) ge 0`, "true"},
		{`http.request.headers["nope"][0] eq http.request.uri.args["nope"][0]`, "true"},
		{`http.request.headers["nope"][0] eq "x"`, "false"},
		{`http.request.headers["no-such"][0] contains "a"`, "unknown"},
		{`ip.src in $office_network`, "unknown"},
		{`http.request.body.raw eq "hello"`, "true"},
		{`http.response.code eq 401`, "true"},
		{`"b" gt "a"`, "true"},
		{`ip.src lt 203.0.113.10`, "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			p, err := Parse(tt.expr)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			got := p.Eval(Env{Request: req})
			if got.String() != tt.want {
				t.Fatalf("got %s, want %s", got.String(), tt.want)
			}
		})
	}
}

func TestMissingFieldsAreUnknown(t *testing.T) {
	u, err := url.Parse("https://shop.example.com/healthz")
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Method: "GET", URL: u}
	tests := []struct {
		expr string
		want string
	}{
		{`ip.src in {203.0.113.0/24}`, "unknown"},
		{`ip.src.country eq "US"`, "unknown"},
		{`ip.src.asnum eq 1`, "unknown"},
		{`cf.bot_management.score lt 30`, "unknown"},
		{`cf.colo.id eq "x"`, "unknown"},
		{`http.request.body.raw eq ""`, "unknown"},
		{`http.response.code eq 200`, "unknown"},
		{`http.user_agent contains "sqlmap"`, "false"},
		{`http.request.method eq "POST" and cf.bot_management.score lt 30`, "false"},
		{`cf.threat_score eq 0`, "true"},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			got := mustParse(t, tt.expr).Eval(Env{Request: req})
			if got.String() != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestShopExpressions(t *testing.T) {
	u, err := url.Parse("https://shop.example.com/healthz")
	if err != nil {
		t.Fatal(err)
	}
	ip := net.ParseIP("203.0.113.10")
	outside := Request{Method: "GET", URL: u, IP: net.ParseIP("198.51.100.10")}
	office := Request{Method: "GET", URL: u, IP: ip}
	expr := `http.request.uri.path eq "/healthz" and ip.src in {203.0.113.0/24}`
	if got := mustParse(t, expr).Eval(Env{Request: office}); !got.Matches() {
		t.Fatalf("office healthz: %s", got)
	}
	if got := mustParse(t, expr).Eval(Env{Request: outside}); got.String() != "false" {
		t.Fatalf("outside healthz: %s", got)
	}
}

func TestUnresolvedIsUnknown(t *testing.T) {
	p := mustParse(t, `http.request.uri.path eq "/healthz" or len("var.office_cidr") eq 0`)
	got := p.Eval(Env{Unresolved: []string{"var.office_cidr"}})
	if !got.Unknown() {
		t.Fatalf("mention: %s", got)
	}
	plain := mustParse(t, `true`)
	if !plain.Eval(Env{Tainted: true}).Unknown() {
		t.Fatal("tainted expression was not unknown")
	}
	if plain.Eval(Env{}).String() != "true" {
		t.Fatal("untainted true")
	}
}

func TestInBareStringIsNotEquality(t *testing.T) {
	_, err := Parse(`http.request.method in "GET"`)
	if err == nil || !strings.Contains(err.Error(), "set {...}") {
		t.Fatal(err)
	}
	var pe *Error
	if !errors.As(err, &pe) || pe.Line < 1 {
		t.Fatalf("error %v", err)
	}
	p := &Program{Root: &Binary{
		Op:    "in",
		Left:  &Field{Path: []string{"http", "request", "method"}},
		Right: &Literal{Kind: LitString, Str: "GET"},
	}}
	var notes []string
	got := p.Eval(Env{Request: sampleRequest(t), Notes: &notes})
	if !got.Unknown() {
		t.Fatalf("got %s, notes %v", got, notes)
	}
}

func TestReadsResponse(t *testing.T) {
	if !mustParse(t, `http.response.code eq 401`).ReadsResponse() {
		t.Fatal("expected response read")
	}
	if mustParse(t, `http.request.uri.path eq "/"`).ReadsResponse() {
		t.Fatal("request field was treated as a response field")
	}
	if !mustParse(t, `http.request.uri.path eq "/" or cf.response.something eq 1`).ReadsResponse() {
		t.Fatal("expected cf.response read")
	}
}

func TestIPv6(t *testing.T) {
	u, err := url.Parse("https://shop.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Method: "GET", URL: u, IP: net.ParseIP("2001:db8::1")}
	got := mustParse(t, `ip.src in {2001:db8::/32}`).Eval(Env{Request: req})
	if !got.Matches() {
		t.Fatalf("cidr: %s", got)
	}
	got = mustParse(t, `ip.src in {2001:db8::1..2001:db8::9}`).Eval(Env{Request: req})
	if !got.Matches() {
		t.Fatalf("range: %s", got)
	}
	got = mustParse(t, `ip.src eq 2001:db8::1`).Eval(Env{Request: req})
	if !got.Matches() {
		t.Fatalf("eq: %s", got)
	}
}

func TestASCIICaseFold(t *testing.T) {
	u, err := url.Parse("https://shop.example.com/")
	if err != nil {
		t.Fatal(err)
	}
	body := "ÁB"
	req := Request{Method: "GET", URL: u, Body: &body}
	got := mustParse(t, `lower(http.request.body.raw) eq "Áb"`).Eval(Env{Request: req})
	if !got.Matches() {
		t.Fatalf("lower: %s", got)
	}
	got = mustParse(t, `upper(http.request.body.raw) eq "ÁB"`).Eval(Env{Request: req})
	if !got.Matches() {
		t.Fatalf("upper: %s", got)
	}
}

func TestValueString(t *testing.T) {
	ip := net.ParseIP("203.0.113.10")
	values := []Value{
		Unknown(),
		nilVal(),
		boolVal(true),
		boolVal(false),
		strVal("a"),
		intVal(3),
		ipVal(ip),
		{Kind: KindArray, Elems: []Value{strVal("a")}, unpacked: true},
		{Kind: KindMap, Map: map[string]Value{}},
		{Kind: 99},
	}
	var b strings.Builder
	for _, v := range values {
		b.WriteString(v.String())
		b.WriteByte('\n')
	}
	text := b.String()
	for _, want := range []string{"unknown", "nil", "true", "false", "str:a", "int:3", "ip:", "array*", "map:0", "invalid"} {
		if !strings.Contains(text, want) {
			t.Fatalf("missing %q\n%s", want, text)
		}
	}
}

func TestWildcardFindsALaterStar(t *testing.T) {
	// The first `*` must not consume the suffix. `*a*bc` matches `abcabc`
	// by using the second `a`.
	cases := []struct {
		expr string
		want bool
	}{
		{`"abcabc" wildcard "*a*bc"`, true},
		{`"abcabc" strict wildcard "*a*bc"`, true},
		{`"ab" wildcard "*a*bc"`, false},
		{`"https://example.com/images/toast" wildcard "https://example.com/*/t*st"`, true},
		{`"https://example.com/en/test" wildcard "https://example.com/*/t*st"`, true},
		{`"https://example.com/ab/" wildcard "http*://example.com/a/*"`, false},
		{`"*literal" wildcard "\\*"`, false},
		{`"*" wildcard r"\*"`, true},
	}
	for _, tt := range cases {
		t.Run(tt.expr, func(t *testing.T) {
			got := mustParse(t, tt.expr).Eval(Env{})
			if got.Matches() != tt.want {
				t.Fatalf("got %s, want match=%v", got, tt.want)
			}
		})
	}
}

func TestAmbiguousEvaluationNotes(t *testing.T) {
	req := sampleRequest(t)
	var notes []string
	mustParse(t, `http.request.headers["no-such"][0] contains "a"`).Eval(Env{Request: req, Notes: &notes})
	mustParse(t, `substring(http.request.body.raw, 100)`).Eval(Env{Request: req, Notes: &notes})
	mustParse(t, `http.request.uri.path matches "/admin"`).Eval(Env{Request: req, Notes: &notes})
	mustParse(t, `cf.bot_management.score in {10..20}`).Eval(Env{Request: req, Notes: &notes})
	mustParse(t, `not http.request.headers["no-such"][0]`).Eval(Env{Request: req, Notes: &notes})
	body := "Ä"
	req.Body = &body
	mustParse(t, `http.request.body.raw wildcard "*ä*"`).Eval(Env{Request: req, Notes: &notes})
	text := strings.Join(notes, "\n")
	for _, want := range []string{
		"nil operand evaluates as unknown",
		"substring indexes outside the string",
		"Go RE2",
		"inclusive",
		"not applied to nil",
		"ASCII-only",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("notes missing %q:\n%s", want, text)
		}
	}
}

func sampleRequest(t *testing.T) Request {
	t.Helper()
	u, err := url.Parse("https://shop.example.com/admin/config?x=1&x=2")
	if err != nil {
		t.Fatal(err)
	}
	country := "US"
	asn := 64500
	colo := "test-colo"
	score := 10
	body := "hello"
	code := 401
	return Request{
		Method:   "POST",
		URL:      u,
		IP:       net.ParseIP("203.0.113.10"),
		Country:  &country,
		ASN:      &asn,
		Colo:     &colo,
		BotScore: &score,
		Headers: map[string][]string{
			"user-agent": {"sqlmap/1.8"},
			"accept":     {"application/json", "text/plain"},
		},
		Body:         &body,
		ResponseCode: &code,
	}
}

func mustParse(t *testing.T, src string) *Program {
	t.Helper()
	p, err := Parse(src)
	if err != nil {
		t.Fatalf("parse %q: %v", src, err)
	}
	return p
}
