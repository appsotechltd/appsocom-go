package guard

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTurnsAwayOnlyWhomGuardNames(t *testing.T) {
	soon, past, far := time.Now().Add(time.Minute).UnixMilli(), time.Now().Add(-time.Minute).UnixMilli(), time.Now().Add(100*time.Hour).UnixMilli()
	g := &Guard{}
	g.takeRefused([]byte(`{"accepted":1}`))
	if g.isRefused("198.51.100.7") {
		t.Fatal("an older Guard names nobody")
	}
	g.takeRefused([]byte(fmt.Sprintf(`{"refuse":[{"range":"198.51.100.7","until":%d},{"range":"0.0.0.0/0","until":%d},{"range":"::/0","until":%d},{"range":"198.51.100.9","until":%d},{"range":"198.51.100.10","until":%d},{"range":"2001:db8:1:2::/64","until":%d},{"range":"x","until":%d}]}`, soon, soon, soon, past, far, soon, soon)))
	for ip, want := range map[string]bool{"198.51.100.7": true, "198.51.100.8": false, "198.51.100.9": false, "198.51.100.10": false, "2001:db8:1:2::5": true, "2001:db8:1:3::5": false, "": false} {
		if g.isRefused(ip) != want {
			t.Errorf("%q: got %v", ip, !want)
		}
	}
	g.takeRefused([]byte(`{"refuse":[]}`))
	if g.isRefused("198.51.100.7") {
		t.Fatal("let back in")
	}
}

func TestARefusedVisitorNeverReachesTheApp(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Guard-Refuses") != "1" {
			t.Error("Guard isn't told this package can do it")
		}
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"refuse":[{"range":"192.0.2.1","until":%d}]}`, time.Now().Add(time.Minute).UnixMilli())
	}))
	defer srv.Close()
	g, err := New(Config{Key: "gk_x", URL: srv.URL, Every: 5 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer g.Close(context.Background())
	seen := 0
	h := g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { seen++ }))
	ask := func() int {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/", nil)) // from 192.0.2.1
		return w.Code
	}
	if ask() != 200 {
		t.Fatal("the first request goes through")
	}
	for i := 0; i < 400 && !g.isRefused("192.0.2.1"); i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if code := ask(); code != 403 || seen != 1 {
		t.Fatalf("got %d, the app saw %d", code, seen)
	}
}
