package rules

import (
	"strings"
	"testing"
)

func TestParseErrors(t *testing.T) {
	tests := []struct {
		expr string
		want string
	}{
		{``, "end of expression"},
		{`http.request.uri.path eq`, "end of expression"},
		{`(http.host eq "a"`, "expected )"},
		{`http.host eq "unterminated`, "unterminated string"},
		{`http.host eq "\n"`, "unknown string escape"},
		{`http.host matches "("`, "invalid regular expression"},
		{`http.host wildcard "a**b"`, "**"},
		{`http.host wildcard r"a\q"`, "invalid wildcard escape"},
		{`starts_with("foo", "f")`, "string literal"},
		{`cf.bot_management.score in {1 "a"}`, "mixes"},
		{`http.host eq "a" eq "b" garbage`, "unexpected"},
		{"http.host eq \"a\"\n and", "end of expression"},
		{`len()`, "1 argument"},
		{`1..2`, "unexpected"},
		{`ip.src in {999.1.1.1}`, "invalid IP"},
		{`cf.bot_management.score in {10..1}`, "reversed"},
		{`http.request.method in "GET"`, `set {...}`},
		{`http.request.method in http.host`, `set {...}`},
	}
	for _, tt := range tests {
		t.Run(tt.expr, func(t *testing.T) {
			_, err := Parse(tt.expr)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q, want substring %q", err.Error(), tt.want)
			}
			var pe *Error
			if !asError(err, &pe) || pe.Line < 1 || pe.Column < 1 {
				t.Fatalf("error %q has no position", err)
			}
		})
	}
}

func TestParseErrorLine(t *testing.T) {
	_, err := Parse("http.host eq \"a\"\n garbage")
	if err == nil {
		t.Fatal("expected an error")
	}
	pe, ok := err.(*Error)
	if !ok {
		t.Fatalf("%T", err)
	}
	if pe.Line != 2 {
		t.Fatalf("line %d, want 2 (%v)", pe.Line, pe)
	}
}

func TestWildcardLiteralStar(t *testing.T) {
	// Quoted strings only unescape \\ and \". The wildcard matcher then
	// treats \* as a literal star, so the quoted form is "\\*".
	p := mustParse(t, `http.host wildcard "shop.example.com\\*"`)
	if err := validateWildcard(`shop.example.com\*`); err != nil {
		t.Fatal(err)
	}
	_ = p
	ok, err := matchWildcard(`shop.example.com\*`, "shop.example.com*", true)
	if err != nil || !ok {
		t.Fatalf("literal star: ok=%v err=%v", ok, err)
	}
	ok, err = matchWildcard(`shop.example.com\*`, "shop.example.com/a", true)
	if err != nil || ok {
		t.Fatalf("literal star matched a glob: ok=%v err=%v", ok, err)
	}
}

func asError(err error, dst **Error) bool {
	pe, ok := err.(*Error)
	if ok {
		*dst = pe
	}
	return ok
}
