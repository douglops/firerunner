package live

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// TokenEnv is the only place live mode reads an API token.
// There is no token flag and the loader does not read dotenv files.
const TokenEnv = "CLOUDFLARE_API_TOKEN"

const (
	// DefaultAPIBase is the Cloudflare API v4 root. Tests point the client at
	// a loopback server; the CLI does not expose that override.
	DefaultAPIBase = "https://api.cloudflare.com/client/v4"
	// DefaultRPS is the cap on test requests sent to the hostname.
	DefaultRPS = 1
	// MaxRPS is the highest --rps live mode accepts.
	MaxRPS = 5
	// DefaultMaxRequests is the default total cap on hostname requests.
	DefaultMaxRequests = 40
	// HardMaxRequests is the highest --max-requests live mode accepts.
	HardMaxRequests = 100
	// DefaultEventWait is how long a request waits for a security event.
	DefaultEventWait = 20 * time.Second
	// MaxEventWait is the highest --event-wait live mode accepts.
	MaxEventWait = 60 * time.Second
)

// Exit is a live-mode failure that maps to a process exit code.
// Code 2 is a guardrail or usage refusal. Code 1 is a run that started
// and then failed, diverged, or could not be restored.
type Exit struct {
	Code    int
	Message string
}

func (e *Exit) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("exit %d", e.Code)
}

func usagef(format string, args ...any) error {
	return &Exit{Code: 2, Message: "firerunner test --live: " + fmt.Sprintf(format, args...)}
}

var zoneIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
var phaseRe = regexp.MustCompile(`^[a-z0-9_]+$`)
var objectIDRe = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)

func scrub(token, msg string) string {
	if token == "" || msg == "" || !strings.Contains(msg, token) {
		return msg
	}
	return strings.ReplaceAll(msg, token, "[redacted]")
}
