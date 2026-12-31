package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeGz(t *testing.T, path, text string) {
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	_, _ = io.WriteString(z, text)
	z.Close()
	f.Close()
}

func TestSweepFindsOnlyAttackLinesOnTheAttacksPaths(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	line := func(ip, path, status, size string) string {
		return ip + ` - - [29/Dec/2026:10:00:00 +0000] "GET ` + path + ` HTTP/1.1" ` + status + " " + size + ` "-" "curl/8"` + "\n"
	}
	os.WriteFile(log, []byte(line("203.0.113.9", "/files/..%2f..%2fetc/passwd", "200", "1832")+line("203.0.113.9", "/files/report.pdf", "200", "5000")), 0o600)
	os.WriteFile(log+".1", []byte(line("198.51.100.4", "/files/../.env?token=abcdef", "200", "-")+line("198.51.100.4", "/other/../x", "200", "9")+strings.Repeat("x", 100_000)+"\n"), 0o600)
	writeGz(t, log+".2.gz", line("192.0.2.7", "/files/%2e%2e/secret", "403", "120")+line("104.16.0.1", "/files/../a", "200", "3"))

	got := sweepFiles(context.Background(), []string{log}, sweepAsk{Prefixes: []string{"/files/..%2f..%2fetc", "/files/..", "/files/%2e%2e"}}, time.Now().Add(time.Minute))
	if got.Files != 3 || got.Cut || got.TimedOut {
		t.Fatalf("files %d cut %v timed out %v", got.Files, got.Cut, got.TimedOut)
	}
	if len(got.Lines) != 3 {
		t.Fatalf("want 3 lines (ordinary pages, other paths and Cloudflare's own addresses left out), got %+v", got.Lines)
	}
	if got.Lines[0].At != "2026-12-29T10:00:00Z" || *got.Lines[0].Bytes != 1832 {
		t.Fatalf("time or size lost: %+v", got.Lines[0])
	}
	if got.Lines[1].Bytes != nil || strings.Contains(got.Lines[1].Path, "abcdef") {
		t.Fatalf("an unknown size must stay unknown, a token must be hidden: %+v", got.Lines[1])
	}
	if got.Lines[2].Status != 403 {
		t.Fatalf("the gzip copy wasn't read: %+v", got.Lines[2])
	}
}

func TestSweepStopsAtItsLimits(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	var b strings.Builder
	for i := 0; i < mostSwept+5; i++ {
		b.WriteString(`203.0.113.9 - - [29/Dec/2026:10:00:00 +0000] "GET /a/../b HTTP/1.1" 404 10 "-" "x"` + "\n")
	}
	os.WriteFile(log, []byte(b.String()), 0o600)
	if got := sweepFiles(context.Background(), []string{log}, sweepAsk{Prefixes: []string{"/a/.."}}, time.Now().Add(time.Minute)); !got.Cut || len(got.Lines) != mostSwept {
		t.Fatalf("want cut at %d, got %d cut %v", mostSwept, len(got.Lines), got.Cut)
	}
	if got := sweepFiles(context.Background(), []string{log}, sweepAsk{Prefixes: []string{"/a/.."}}, time.Now().Add(-time.Second)); !got.TimedOut {
		t.Fatal("a sweep past its time must say so")
	}
}

func TestSweepAsksGuardAndAnswersOnce(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "access.log")
	os.WriteFile(log, []byte(`203.0.113.9 - - [29/Dec/2026:10:00:00 +0000] "GET /files/../etc HTTP/1.1" 200 77 "-" "x"`+"\n"), 0o600)
	var mu sync.Mutex
	var answers []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer gk_test" {
			w.WriteHeader(401)
			return
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/v1/sweep/asks":
			if len(answers) == 0 {
				w.Write([]byte(`{"sweeps":[{"id":"sw_test1234","prefixes":["/files/.."],"markers":[".."]}]}`))
			} else {
				w.Write([]byte(`{"sweeps":[]}`))
			}
		case "/v1/sweep/lines":
			answers = append(answers, body)
			w.WriteHeader(202)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go sweeps(ctx, newQuiet(), srv.URL, "gk_test", "web-1", []string{log})
	for ctx.Err() == nil {
		mu.Lock()
		n := len(answers)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(answers) != 1 || answers[0]["sweep"] != "sw_test1234" || answers[0]["server"] != "web-1" || len(answers[0]["lines"].([]any)) != 1 {
		t.Fatalf("answers: %+v", answers)
	}
}

func TestPrefixOfMatchesGuards(t *testing.T) {
	for in, want := range map[string]string{"/files/../x?y=1": "/files/..", "/": "/", "//a//b/c": "/a/b", "/.env": "/.env"} {
		if got := prefixOf(in); got != want {
			t.Errorf("prefixOf(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSweepSetsItsOwnLimits(t *testing.T) {
	// A sign Guard didn't ship, or "/" alone, can't widen a sweep into reading every line.
	if _, ok := tidyAsk(sweepAsk{ID: "sw_abcdefgh12", Prefixes: []string{"/", "", "nope", "/a b", "/a/b/c"}}); ok {
		t.Fatal("no allowed path should mean no sweep")
	}
	a, ok := tidyAsk(sweepAsk{ID: "sw_abcdefgh12", Prefixes: []string{"/files/..", "/files/..", "/x", "/y", "/z", "/w", "/v"}, Markers: []string{"/", "e", "%2E"}})
	if !ok || len(a.Prefixes) != mostPrefixes || a.Prefixes[0] != "/files/.." || len(a.Markers) != 1 || a.Markers[0] != "%2e" {
		t.Fatalf("tidied: %+v %v", a, ok)
	}
	if a, _ := tidyAsk(sweepAsk{ID: "sw_abcdefgh12", Prefixes: []string{"/x"}, Markers: []string{"a"}}); len(a.Markers) != len(ownMarkers) {
		t.Fatalf("unknown signs fall back to the agent's own: %v", a.Markers)
	}
	if _, ok := tidyAsk(sweepAsk{ID: "../../etc", Prefixes: []string{"/x"}}); ok {
		t.Fatal("an odd id must be refused")
	}
	var b sweepBudget
	now := time.Now()
	if !b.take("sw_1", now) || b.take("sw_1", now) {
		t.Fatal("a sweep runs once")
	}
	for i := 0; i < mostSweepsDay+3; i++ {
		b.take(fmt.Sprintf("sw_n%d", i), now)
	}
	if b.n != mostSweepsDay || b.take("sw_late", now) || !b.take("sw_late", now.Add(24*time.Hour)) {
		t.Fatalf("daily limit: %d", b.n)
	}
}
