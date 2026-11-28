package sfukit

import (
	"context"
	"regexp"
	"strings"
	"sync"
	"time"
)

// FeedbackReport is a recommendation, issue or error report for the Appsocom Live team
// (POST /feedback; docs /feedback/). Keys, tokens and email addresses are taken out on the
// server, but don't send them.
type FeedbackReport struct {
	// Kind: "recommendation", "issue" (default), "error", "question" or "praise".
	Kind    string `json:"kind,omitempty"`
	Title   string `json:"title,omitempty"`
	Message string `json:"message,omitempty"`
	// Severity: "low", "normal" (default), "high" (blocks an integration) or "critical".
	Severity string         `json:"severity,omitempty"`
	Area     string         `json:"area,omitempty"`
	Error    *FeedbackError `json:"error,omitempty"`
	Reporter *FeedbackFrom  `json:"reporter,omitempty"`
	Context  map[string]any `json:"context,omitempty"`
	Contact  string         `json:"contact,omitempty"`
}

type FeedbackError struct {
	Name    string `json:"name,omitempty"`
	Message string `json:"message,omitempty"`
	Code    string `json:"code,omitempty"`
	Status  int    `json:"status,omitempty"`
	Stack   string `json:"stack,omitempty"`
}

// FeedbackFrom says who sends a report: Type "agent", "app" or "person", and a name.
type FeedbackFrom struct {
	Type string `json:"type,omitempty"`
	Name string `json:"name,omitempty"`
}

// SendFeedback sends one report; the API key says which project sent it. The answer has
// "id", "received" and "duplicate" (true when the same report was already open).
func (c *Client) SendFeedback(ctx context.Context, r FeedbackReport) (map[string]any, error) {
	body := struct {
		FeedbackReport
		SDK map[string]string `json:"sdk"`
	}{r, map[string]string{"name": "appsocom-go", "version": Version}}
	return c.jsonCall(ctx, "POST", "/feedback", body)
}

var wordSeg = regexp.MustCompile(`^[a-z]+(-[a-z]+)*$`)

// When each deployment's route last reported a server error (shared by every Client).
var reportedRoutes sync.Map

// RouteOf turns "/rooms/maths-7b/participants/u1" into "/rooms/:id/participants/:id", so IDs never
// leave in a report.
func RouteOf(path string) string {
	segs := strings.Split(strings.SplitN(path, "?", 2)[0], "/")
	for i, s := range segs {
		if i > 0 && !(i%2 == 1 && len(s) <= 20 && wordSeg.MatchString(s)) {
			segs[i] = ":id"
		}
	}
	return strings.Join(segs, "/")
}

func (c *Client) reportServerError(method, path string, status int, body string) {
	route := RouteOf(path)
	if c.NoErrorReports || route == "/feedback" {
		return
	}
	key := c.BaseURL + " " + method + " " + route + " " + itoa(status)
	if last, ok := reportedRoutes.Load(key); ok && time.Since(last.(time.Time)) < 10*time.Minute {
		return
	}
	reportedRoutes.Store(key, time.Now())
	body = strings.ReplaceAll(body, strings.SplitN(path, "?", 2)[0], route)
	if len(body) > 300 {
		body = body[:300]
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, _ = c.SendFeedback(ctx, FeedbackReport{
			Kind: "error", Area: "api", Title: itoa(status) + " on " + method + " " + route,
			Error:    &FeedbackError{Status: status, Message: body},
			Reporter: &FeedbackFrom{Type: "app"},
			Context:  map[string]any{"endpoint": method + " " + route, "automatic": true},
		})
	}()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
