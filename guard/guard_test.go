package guard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type fake struct {
	sync.Mutex
	batches []string
	events  []map[string]any
	raw     string
	auth    string
	status  func(n int) int
	calls   int
	srv     *httptest.Server
}

func newFake(t *testing.T, status func(int) int) *fake {
	f := &fake{status: status}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.Lock()
		defer f.Unlock()
		f.calls++
		s := 202
		if f.status != nil {
			s = f.status(f.calls)
		}
		var body struct {
			Batch  string
			Events []map[string]any
		}
		_ = json.Unmarshal(b, &body)
		f.batches = append(f.batches, body.Batch)
		if s < 300 {
			f.events = append(f.events, body.Events...)
		}
		f.raw += string(b)
		f.auth = r.Header.Get("Authorization")
		w.WriteHeader(s)
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) count() int {
	f.Lock()
	defer f.Unlock()
	return f.calls
}

func start(t *testing.T, f *fake, c Config) *Guard {
	c.Key, c.URL = "gk_test", f.srv.URL
	g, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func finish(t *testing.T, g *Guard) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := g.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestReportsRequestsAndSignInsWithoutSecrets(t *testing.T) {
	f := newFake(t, nil)
	g := start(t, f, Config{Skip: func(r *http.Request) bool { return r.URL.Path == "/readyz" }})
	app := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			g.SignIn(r, "ada@example.com", false)
			w.WriteHeader(401)
		}
	}))
	for _, u := range []string{"/readyz", "/reset/9f8a7b6c5d4e3f2a1b0c9d8e7f?token=TOPSECRET1", "/find?q=' OR 1=1--&password=hun'ter2&name=Ada"} {
		r := httptest.NewRequest("GET", "http://x/", nil)
		r.URL.Path, r.URL.RawQuery, _ = strings.Cut(u, "?")
		r.Header.Set("Cookie", "sid=COOKIEVALUE")
		r.RemoteAddr = "203.0.113.9:5555"
		app.ServeHTTP(httptest.NewRecorder(), r)
	}
	r := httptest.NewRequest("POST", "/login", strings.NewReader("password=BODYSECRET"))
	r.RemoteAddr = "[2001:db8::1]:44"
	app.ServeHTTP(httptest.NewRecorder(), r)
	finish(t, g)
	if len(f.events) != 4 || f.auth != "Bearer gk_test" {
		t.Fatalf("events %v auth %q", f.events, f.auth)
	}
	for _, s := range []string{"TOPSECRET1", "9f8a7b6c", "hun", "COOKIEVALUE", "BODYSECRET", "Ada", "readyz"} {
		if strings.Contains(f.raw, s) {
			t.Errorf("%q left the app: %s", s, f.raw)
		}
	}
	if p := f.events[1]["path"].(string); p != "/find?q=' OR 1=1--&password=[removed]" {
		t.Errorf("path %q", p)
	}
	in, req := f.events[2], f.events[3]
	if in["type"] != "signin" || in["ok"] != false || in["ip"] != "2001:db8::1" || req["status"] != 401.0 || req["method"] != "POST" {
		t.Errorf("%v %v", in, req)
	}
}

func TestQueryStaysBehindUnlessItLooksLikeAnAttack(t *testing.T) {
	for in, want := range map[string]string{
		"":                               "",
		"q=red+shoes&page=2":             "",
		"next=%2Fhome":                   "",
		"file=../../etc/passwd":          "file=../../etc/passwd",
		"file=%252e%252e%252fetc":        "file=%252e%252e%252fetc",
		"q=%3Cscript%3E":                 "q=%3Cscript%3E",
		"code=abc'def":                   "code=[removed]",
		"q=<b>ada@example.com":           "q=<b>[email]",
		"q=<b>eyJhbGciOiJIUzI1NiJ9.eyJz": "q=<b>[id]",
		"a=%zz":                          "a=%zz",
	} {
		if got := cleanQuery(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
	if got := clean("/.env", ""); got != "/.env" {
		t.Error(got)
	}
	if n := len(clean("/"+strings.Repeat("é", 5000), "")); n > 2000 {
		t.Error(n)
	}
}

func TestHeadersCountOnlyFromKnownProxies(t *testing.T) {
	for _, c := range []struct{ peer, xff, cf, want string }{
		{"198.51.100.1:1", "1.1.1.1", "2.2.2.2", "198.51.100.1"},            // a visitor's own headers
		{"104.16.0.5:1", "", "203.0.113.7", "203.0.113.7"},                  // Cloudflare
		{"10.0.0.2:1", "6.6.6.6, 203.0.113.8", "2.2.2.2", "203.0.113.8"},    // our proxy; the left entry is invented
		{"10.0.0.2:1", "6.6.6.6, 104.16.0.5", "203.0.113.7", "203.0.113.7"}, // Cloudflare, then our proxy
		{"10.0.0.2:1", "203.0.113.8, 10.0.0.9", "", "203.0.113.8"},
		{"10.0.0.2:1", "junk", "", "10.0.0.2"},
	} {
		f := newFake(t, nil)
		g := start(t, f, Config{Cloudflare: true, TrustedProxies: []string{"10.0.0.0/8"}})
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		r.Header.Set("X-Forwarded-For", c.xff)
		r.Header.Set("CF-Connecting-IP", c.cf)
		if got := g.clientIP(r); got != c.want {
			t.Errorf("%+v: got %s", c, got)
		}
		finish(t, g)
	}
}

func TestAnUnreachableGuardNeverSlowsTheApp(t *testing.T) {
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hang }))
	defer srv.Close()
	defer close(hang)
	g, _ := New(Config{Key: "gk_x", URL: srv.URL, QueueSize: 20})
	app := g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := httptest.NewRequest("GET", "/", nil)
	from := time.Now()
	for i := 0; i < 5000; i++ {
		app.ServeHTTP(httptest.NewRecorder(), r)
	}
	if d := time.Since(from); d > time.Second {
		t.Errorf("5000 requests took %s", d)
	}
	if g.Dropped() < 4000 || len(g.queue) > 20 {
		t.Errorf("dropped %d, waiting %d", g.Dropped(), len(g.queue))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if g.Close(ctx) == nil {
		t.Error("Close waited past its limit")
	}
	<-g.done
}

func TestTriesAgainWithTheSameBatch(t *testing.T) {
	f := newFake(t, func(n int) int {
		if n == 1 {
			return 503
		}
		return 202
	})
	g := start(t, f, Config{Every: 10 * time.Millisecond})
	g.SignIn(httptest.NewRequest("GET", "/", nil), "a", true)
	time.Sleep(1300 * time.Millisecond)
	finish(t, g)
	if f.calls != 2 || f.batches[0] == "" || f.batches[0] != f.batches[1] || len(f.events) != 1 {
		t.Errorf("%d calls %v", f.calls, f.batches)
	}
}

func TestARefusedKeyIsNotHammered(t *testing.T) {
	f := newFake(t, func(int) int { return 401 })
	errs := make(chan error, 9)
	g := start(t, f, Config{Every: 5 * time.Millisecond, OnError: func(e error) { errs <- e; panic("the app's own bug") }})
	for i := 0; i < 5; i++ {
		g.SignIn(httptest.NewRequest("GET", "/", nil), "a", true)
		time.Sleep(20 * time.Millisecond)
	}
	if n := f.count(); n != 1 {
		t.Errorf("%d calls", n)
	}
	if e := <-errs; strings.Contains(e.Error(), "gk_") {
		t.Error("the key is in the error")
	}
	finish(t, g)
}

func TestOffAndMistakes(t *testing.T) {
	var g *Guard
	g, err := New(Config{})
	if g != nil || err != nil {
		t.Fatal(g, err)
	}
	h := http.NotFoundHandler()
	if g.Middleware(h) == nil {
		t.Error("no handler")
	}
	g.SignIn(nil, "a", true)
	_ = g.Close(context.Background())
	if g.Dropped() != 0 {
		t.Error("dropped")
	}
	for _, c := range []Config{{Key: "k", URL: "http://example.com"}, {Key: "k", TrustedProxies: []string{"x"}}} {
		if _, err := New(c); err == nil {
			t.Errorf("%+v accepted", c)
		}
	}
}

func TestAPanicPassesThroughAndStreamingStays(t *testing.T) {
	f := newFake(t, nil)
	g := start(t, f, Config{Skip: func(*http.Request) bool { panic("oops") }})
	srv := httptest.NewServer(g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, fl := w.(http.Flusher)
		_, hj := w.(http.Hijacker)
		_, rf := w.(io.ReaderFrom)
		if !fl || !hj || !rf {
			t.Error("the writer lost something")
		}
		if r.URL.Path == "/panic" {
			panic(http.ErrAbortHandler)
		}
		w.(http.Flusher).Flush()
	})))
	defer srv.Close()
	if _, err := http.Get(srv.URL + "/panic"); err == nil {
		t.Error("the panic was swallowed")
	}
	if _, err := http.Get(srv.URL + "/ok"); err != nil {
		t.Error(err)
	}
	srv.Close()
	finish(t, g)
	if len(f.events) != 2 || f.events[0]["status"] != 500.0 || f.events[1]["status"] != 200.0 {
		t.Errorf("%v", f.events)
	}
}

func BenchmarkMiddleware(b *testing.B) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(202) }))
	defer srv.Close()
	g, _ := New(Config{Key: "k", URL: srv.URL})
	h := g.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	r := httptest.NewRequest("GET", "/v1/admin/brands?page=2", nil)
	for i := 0; i < b.N; i++ {
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
}

func TestTheAnswersSizeGoesWithEachRequest(t *testing.T) {
	f := newFake(t, nil)
	g := start(t, f, Config{})
	app := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/placeholder.svg":
			_, _ = w.Write([]byte(strings.Repeat("x", 561)))
		case "/empty":
			w.WriteHeader(204)
		}
	}))
	for _, u := range []string{"/placeholder.svg", "/empty"} {
		r := httptest.NewRequest("GET", "http://x"+u, nil)
		r.RemoteAddr = "203.0.113.9:5555"
		app.ServeHTTP(httptest.NewRecorder(), r)
	}
	g.RequestFrom("198.51.100.7", "GET", "/x", "curl", 200)
	g.RequestSizedFrom("198.51.100.7", "GET", "/y", "curl", 200, 0)
	finish(t, g)
	if len(f.events) != 4 {
		t.Fatalf("events %v", f.events)
	}
	if f.events[0]["bytes"] != 561.0 || f.events[1]["bytes"] != 0.0 || f.events[3]["bytes"] != 0.0 {
		t.Errorf("sizes %v", f.events)
	}
	if _, said := f.events[2]["bytes"]; said {
		t.Errorf("a log line without a size said one: %v", f.events[2])
	}
}
