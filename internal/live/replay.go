package live

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/douglops/firerunner/internal/model"
)

func newTargetClient(host string) (*http.Client, error) {
	if host == "" {
		return nil, fmt.Errorf("target host is empty")
	}
	return &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &pinned{host: host, base: http.DefaultTransport},
	}, nil
}

type pace struct {
	every time.Duration
	last  time.Time
	now   func() time.Time
	sleep func(context.Context, time.Duration) error
}

func (p *pace) wait(ctx context.Context) error {
	if p.every <= 0 {
		return ctx.Err()
	}
	if p.last.IsZero() {
		p.last = p.now()
		return ctx.Err()
	}
	next := p.last.Add(p.every)
	p.last = next
	wait := next.Sub(p.now())
	if wait <= 0 {
		return ctx.Err()
	}
	return p.sleep(ctx, wait)
}

func buildTargetRequest(ctx context.Context, raw model.Request, hostname, targetBase, caseID string) (*http.Request, error) {
	u, err := rewriteURL(raw.URL, hostname, targetBase)
	if err != nil {
		return nil, err
	}
	if err := refuseForeignHost(u, hostname, targetBase); err != nil {
		return nil, err
	}
	var body io.Reader
	if raw.Body != "" {
		body = strings.NewReader(raw.Body)
	}
	req, err := http.NewRequestWithContext(ctx, raw.Method, u.String(), body)
	if err != nil {
		return nil, err
	}
	for k, v := range raw.Headers {
		if strings.EqualFold(k, "host") || strings.EqualFold(k, "user-agent") || strings.EqualFold(k, "authorization") {
			continue
		}
		req.Header.Add(k, v)
	}
	if ua, ok := headerValue(raw.Headers, "user-agent"); ok {
		req.Header.Set("User-Agent", ua)
	} else {
		// An absent User-Agent makes net/http send Go-http-client/1.1.
		// An empty value is http.user_agent "" in the offline engine.
		req.Header["User-Agent"] = []string{""}
	}
	req.Header.Set(caseHeader, caseID)
	return req, nil
}

func headerValue(h map[string]string, name string) (string, bool) {
	for k, v := range h {
		if strings.EqualFold(k, name) {
			return v, true
		}
	}
	return "", false
}
