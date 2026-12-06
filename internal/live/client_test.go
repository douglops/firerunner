package live

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/douglops/firerunner/internal/model"
)

func TestPinnedRefusesOtherHost(t *testing.T) {
	called := false
	client := &http.Client{Transport: &pinned{
		host: "127.0.0.1:9",
		base: roundTripFunc(func(*http.Request) (*http.Response, error) {
			called = true
			return nil, io.EOF
		}),
	}}
	req, err := http.NewRequest(http.MethodGet, "http://evil.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Do(req)
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatal(err)
	}
	if called {
		t.Fatal("foreign host was dialed")
	}
}

func TestCheckBase(t *testing.T) {
	if err := checkBase("https://api.cloudflare.com/client/v4"); err != nil {
		t.Fatal(err)
	}
	if err := checkBase("http://127.0.0.1:9"); err != nil {
		t.Fatal(err)
	}
	if err := checkBase("http://evil.example"); err == nil {
		t.Fatal("http to a public host was accepted")
	}
}

func TestAPIAuthFailureDoesNotEchoToken(t *testing.T) {
	const token = "super-secret-token-value"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"success":false,"errors":[{"message":"`+token+`"}]}`)
	}))
	t.Cleanup(srv.Close)
	client, err := newCFClient(srv.URL, token)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.getEntrypoint(context.Background(), "0123456789abcdef0123456789abcdef", "http_request_firewall_custom")
	if err == nil || strings.Contains(err.Error(), token) || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("%v", err)
	}
}

func TestTargetDoesNotFollowRedirects(t *testing.T) {
	var otherHits int
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		otherHits++
	}))
	t.Cleanup(other.Close)
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("token header on the target: %s", r.Header.Get("Authorization"))
		}
		http.Redirect(w, r, other.URL+"/stolen", http.StatusFound)
	}))
	t.Cleanup(edge.Close)
	client, err := newTargetClient(mustHost(t, edge.URL))
	if err != nil {
		t.Fatal(err)
	}
	req, err := buildTargetRequest(context.Background(), model.Request{Method: "GET", URL: "https://shop.example.com/admin"}, "shop.example.com", edge.URL, "abc")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	closeBody(resp.Body)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if otherHits != 0 {
		t.Fatalf("redirect was followed: %d", otherHits)
	}
	if req.URL.Host != mustHost(t, edge.URL) {
		t.Fatal(req.URL.Host)
	}
}

func TestPace(t *testing.T) {
	now := time.Unix(0, 0)
	var slept time.Duration
	p := pace{
		every: time.Second,
		now:   func() time.Time { return now },
		sleep: func(context.Context, time.Duration) error {
			slept += time.Second
			now = now.Add(time.Second)
			return nil
		},
	}
	if err := p.wait(context.Background()); err != nil || slept != 0 {
		t.Fatalf("first %v %v", err, slept)
	}
	if err := p.wait(context.Background()); err != nil || slept != time.Second {
		t.Fatalf("second %v %v", err, slept)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustHost(t *testing.T, raw string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req.URL.Host
}
