// Package guard sends what an app sees to Appsocom Guard, which looks for attacks.
//
// It never slows a request (events are handed to a background sender) and never
// sends a body, a header, a cookie or a password. When Guard can't be reached,
// the app carries on and the oldest waiting events are dropped. It turns a
// visitor away only when the project's owner switched automatic blocking on in
// Guard and chose to do it in the app (refuse.go).
//
//	g, err := guard.New(guard.Config{Key: os.Getenv("GUARD_KEY"), Cloudflare: true})
//	defer g.Close(context.Background())
//	http.ListenAndServe(":8080", g.Middleware(app))
//
//	// after each password check:
//	g.SignIn(r, email, ok)
//
// Without a key New answers nil, and every method of a nil *Guard does nothing,
// so an app needs no "is it on?" of its own.
package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultURL is Guard's address.
const DefaultURL = "https://api.appsocomguard.com"

const (
	maxBatch   = 50
	maxTries   = 4
	sendWithin = 2 * time.Second
)

// Config is how an app connects.
type Config struct {
	Key string // the project's key, gk_…; empty switches Guard off
	URL string // DefaultURL when empty; https only, except on this machine

	// Whose address is it? A visitor can write any address into a header, so a
	// header counts only when the connection came from a proxy named here.
	Cloudflare     bool     // the app is behind Cloudflare
	TrustedProxies []string // your own proxies: "127.0.0.1", "10.0.0.0/8"
	// ClientIP, when set, answers instead of both.
	ClientIP func(*http.Request) string

	Skip      func(*http.Request) bool // requests not to report, such as health checks
	QueueSize int                      // events that may wait; 1000 when 0
	Every     time.Duration            // the longest an event waits to be sent; 2s when 0
	// OnError hears about a batch that could not be sent, never with the key.
	OnError func(error)
	Client  *http.Client // for tests
}

// Guard sends events in the background. A nil *Guard does nothing.
type Guard struct {
	cfg     Config
	url     string
	proxies []netip.Prefix
	queue   chan event
	stop    chan struct{}
	done    chan struct{}
	ctx     context.Context
	cancel  context.CancelFunc
	once    sync.Once
	dropped atomic.Int64
	refused atomic.Pointer[[]refusal]
}

type event struct {
	Type   string `json:"type"`
	At     int64  `json:"at"`
	IP     string `json:"ip"`
	Method string `json:"method,omitempty"`
	Path   string `json:"path,omitempty"`
	Status int    `json:"status,omitempty"`
	// Bytes is the size of the answer's body; left out when it isn't known, which is never the same as 0.
	Bytes   *int64 `json:"bytes,omitempty"`
	Account string `json:"account,omitempty"`
	OK      *bool  `json:"ok,omitempty"`
	Agent   string `json:"agent,omitempty"`
}

// New starts the background sender. It answers nil, nil without a key.
func New(cfg Config) (*Guard, error) {
	if strings.TrimSpace(cfg.Key) == "" {
		return nil, nil
	}
	cfg.Key = strings.TrimSpace(cfg.Key)
	if cfg.URL == "" {
		cfg.URL = DefaultURL
	}
	if !safeURL(cfg.URL) {
		return nil, errors.New("guard: the address must be https")
	}
	g := &Guard{cfg: cfg, url: strings.TrimRight(cfg.URL, "/") + "/v1/events", stop: make(chan struct{}), done: make(chan struct{})}
	for _, p := range cfg.TrustedProxies {
		q, err := prefix(p)
		if err != nil {
			return nil, fmt.Errorf("guard: trusted proxy %q is not an address or a range", p)
		}
		g.proxies = append(g.proxies, q)
	}
	if g.cfg.QueueSize <= 0 {
		g.cfg.QueueSize = 1000
	}
	if g.cfg.Every <= 0 {
		g.cfg.Every = 2 * time.Second
	}
	if g.cfg.Client == nil {
		// The key never follows a redirect to another address.
		g.cfg.Client = &http.Client{Timeout: sendWithin, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	g.queue = make(chan event, g.cfg.QueueSize)
	g.ctx, g.cancel = context.WithCancel(context.Background())
	go g.run()
	return g, nil
}

// Dropped counts the events given up because Guard could not take them.
func (g *Guard) Dropped() int64 {
	if g == nil {
		return 0
	}
	return g.dropped.Load()
}

// SignIn reports one sign-in attempt. account is what was typed (an email or a
// username); Guard keeps a scrambled form of it. Never pass the password.
func (g *Guard) SignIn(r *http.Request, account string, ok bool) {
	if g == nil || r == nil {
		return
	}
	defer g.quiet()
	ip := g.clientIP(r)
	account = strings.TrimSpace(account)
	if ip == "" || account == "" {
		return
	}
	g.add(event{Type: "signin", IP: ip, Account: cut(account, 200), OK: &ok, Agent: cut(r.UserAgent(), 300)})
}

// Middleware reports each request once it has been answered.
func (g *Guard) Middleware(next http.Handler) http.Handler {
	if g == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g.skip(r) {
			next.ServeHTTP(w, r)
			return
		}
		// Read now: a router may rewrite the request on its way in.
		method, target, agent := r.Method, "", cut(r.UserAgent(), 300)
		if r.URL != nil {
			target = clean(r.URL.EscapedPath(), r.URL.RawQuery)
		}
		ip := g.safeIP(r)
		rec := &recorder{ResponseWriter: w}
		finished := false
		defer func() { // runs on a panic too, which goes on its way untouched
			status := rec.status
			if status == 0 {
				status = http.StatusOK
				if !finished {
					status = http.StatusInternalServerError
				}
			}
			if ip != "" && target != "" {
				g.add(event{Type: "request", IP: ip, Method: cut(method, 10), Path: target, Status: status, Bytes: rec.size(), Agent: agent})
			}
		}()
		if g.isRefused(ip) {
			turnAway(rec)
			finished = true
			return
		}
		next.ServeHTTP(rec.wrap(), r)
		finished = true
	})
}

// Close sends what is waiting, within ctx, and stops.
func (g *Guard) Close(ctx context.Context) error {
	if g == nil {
		return nil
	}
	g.once.Do(func() { close(g.stop) })
	select {
	case <-g.done:
		return nil
	case <-ctx.Done():
		g.cancel()
		return ctx.Err()
	}
}

func (g *Guard) quiet() { _ = recover() } // the app's own ClientIP or Skip may fail; the app must not

func (g *Guard) skip(r *http.Request) (yes bool) {
	if g.cfg.Skip == nil {
		return false
	}
	defer g.quiet()
	return g.cfg.Skip(r)
}

func (g *Guard) safeIP(r *http.Request) (ip string) {
	defer g.quiet()
	return g.clientIP(r)
}

// add never waits: a full queue gives up its oldest event.
func (g *Guard) add(e event) {
	e.At = time.Now().UnixMilli()
	for i := 0; i < 3; i++ {
		select {
		case g.queue <- e:
			return
		default:
		}
		select {
		case <-g.queue:
			g.dropped.Add(1)
		default:
		}
	}
	g.dropped.Add(1)
}

func (g *Guard) run() {
	defer close(g.done)
	tick := time.NewTicker(g.cfg.Every)
	defer tick.Stop()
	batch := make([]event, 0, maxBatch)
	flush := func(last bool) {
		if len(batch) > 0 {
			g.send(batch, last)
			batch = batch[:0]
		}
	}
	for {
		select {
		case e := <-g.queue:
			if batch = append(batch, e); len(batch) == maxBatch {
				flush(false)
			}
		case <-tick.C:
			flush(false)
		case <-g.stop:
			for {
				select {
				case e := <-g.queue:
					if batch = append(batch, e); len(batch) == maxBatch {
						flush(true)
					}
					continue
				default:
				}
				flush(true)
				return
			}
		}
	}
}

// send tries a few times with the same batch id, so Guard counts it once.
func (g *Guard) send(events []event, last bool) {
	body, err := json.Marshal(map[string]any{"batch": batchID(), "events": events})
	if err != nil {
		return
	}
	wait := time.Second
	for try := 1; ; try++ {
		pause, err := g.post(body)
		if err == nil {
			return
		}
		var no refused
		if errors.As(err, &no) || last || try == maxTries {
			g.dropped.Add(int64(len(events)))
			g.report(err)
			if pause > 0 && !last { // a refused key or a full plan: don't hammer
				g.sleep(pause)
			}
			return
		}
		if pause > wait {
			wait = pause
		}
		g.sleep(wait)
		wait *= 3
	}
}

type refused struct{ status int }

func (r refused) Error() string { return "guard: refused with status " + strconv.Itoa(r.status) }

func (g *Guard) post(body []byte) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(g.ctx, sendWithin)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+g.cfg.Key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "appsocom-guard-go/1")
	req.Header.Set("X-Guard-Refuses", "1")
	res, err := g.cfg.Client.Do(req)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	said, _ := io.ReadAll(io.LimitReader(res.Body, 128<<10))
	if res.StatusCode < 300 {
		g.takeRefused(said)
	}
	var pause time.Duration
	if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s > 0 {
		pause = min(time.Duration(s)*time.Second, 5*time.Minute)
	}
	switch {
	case res.StatusCode < 300:
		return 0, nil
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode >= 500:
		return pause, fmt.Errorf("guard: answered with status %d", res.StatusCode)
	case res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden:
		return max(pause, time.Minute), refused{res.StatusCode}
	}
	return pause, refused{res.StatusCode}
}

func (g *Guard) sleep(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-g.stop:
	}
}

func (g *Guard) report(err error) {
	if g.cfg.OnError != nil {
		defer g.quiet()
		g.cfg.OnError(err)
	}
}

func batchID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// SignInFrom reports a sign-in read from somewhere other than an HTTP request,
// such as a server's log. ip is used as it is: the caller vouches for it.
func (g *Guard) SignInFrom(ip, account, agent string, ok bool) {
	a, valid := address(ip)
	if g == nil || !valid || strings.TrimSpace(account) == "" {
		return
	}
	g.add(event{Type: "signin", IP: a.String(), Account: cut(strings.TrimSpace(account), 200), OK: &ok, Agent: cut(agent, 300)})
}

// RequestFrom reports a request read from a log. It is cleaned like any other.
// The answer's size isn't known; RequestSizedFrom says it.
func (g *Guard) RequestFrom(ip, method, target, agent string, status int) {
	g.RequestSizedFrom(ip, method, target, agent, status, -1)
}

// RequestSizedFrom is RequestFrom with the size of the answer's body in bytes,
// as the log wrote it. A negative size means the log didn't say (never 0).
func (g *Guard) RequestSizedFrom(ip, method, target, agent string, status int, bytes int64) {
	a, valid := address(ip)
	if g == nil || !valid {
		return
	}
	var size *int64
	if bytes >= 0 {
		size = &bytes
	}
	path, query, _ := strings.Cut(target, "?")
	g.add(event{Type: "request", IP: a.String(), Method: cut(method, 10), Path: clean(path, query), Status: status, Bytes: size, Agent: cut(agent, 300)})
}

// FromCloudflare says whether an address is one of Cloudflare's own, which in a
// log means the visitor's address was not written down.
func FromCloudflare(ip string) bool {
	a, ok := address(ip)
	return ok && within(a, cloudflare)
}

// CleanTarget is a path and query as Guard would be sent them: secrets in the
// query and long tokens hidden. The server agent uses it for Sweep logs.
func CleanTarget(target string) string {
	path, query, _ := strings.Cut(target, "?")
	return clean(path, query)
}

// Address is the visitor's address written the way Guard is sent it, or ""
// when it isn't one.
func Address(ip string) string {
	a, ok := address(ip)
	if !ok {
		return ""
	}
	return a.String()
}
