package main

// Sweep logs. Only when an owner asks for it in Guard (by pressing Sweep logs on
// an attack, or by letting Guard ask by itself when the leak check can't clear
// one), the agent searches its own access logs, old and turned-over ones too,
// for attack-like lines on that attack's paths. It only reads the files, has a
// time limit, and sends back only the lines that match: the time, the address,
// the method, the path (secrets hidden), the status and the size. Nothing is
// sent to the site or to the attacker.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	guard "github.com/appsotechltd/appsocom-go/guard"
)

const (
	sweepEvery = time.Minute
	sweepFor   = 2 * time.Minute // the most one sweep may read for
	mostSwept  = 1000            // the most lines one answer may hold (Guard's MOST_SWEPT)
	mostLine   = 64 << 10

	// The agent's own limits, whatever Guard asks for (Guard keeps the same ones on its side).
	mostAsksAPoll = 5  // sweeps answered in one look
	mostSweepsDay = 10 // sweeps answered in a day (Guard's SWEEPS_A_DAY)
	mostPrefixes  = 5  // paths one sweep may look under (Guard sends at most 5)
	mostPrefixLen = 200
)

// ownMarkers are the only attack signs a sweep may look for (Guard's SWEEP_MARKERS). A sign Guard sends that is
// not on this list is ignored, so a sweep can never be widened into reading every line.
var ownMarkers = []string{"..", "%2e", "%2f", "%5c", "%00", ".env"}

// tidyAsk keeps only what the agent itself allows of a sweep Guard asks for. ok is false when nothing safe is left.
func tidyAsk(a sweepAsk) (sweepAsk, bool) {
	if len(a.ID) < 11 || len(a.ID) > 43 || !strings.HasPrefix(a.ID, "sw_") || strings.Trim(a.ID[3:], "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
		return sweepAsk{}, false
	}
	out := sweepAsk{ID: a.ID}
	seen := map[string]bool{}
	for _, p := range a.Prefixes {
		if len(out.Prefixes) == mostPrefixes {
			break
		}
		if len(p) < 2 || len(p) > mostPrefixLen || p[0] != '/' || seen[p] || strings.IndexFunc(p, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 || prefixOf(p) != p {
			continue
		}
		seen[p] = true
		out.Prefixes = append(out.Prefixes, p)
	}
	if len(out.Prefixes) == 0 {
		return sweepAsk{}, false
	}
	for _, m := range a.Markers {
		for _, own := range ownMarkers {
			if strings.EqualFold(m, own) {
				out.Markers = append(out.Markers, own)
				break
			}
		}
	}
	if len(out.Markers) == 0 {
		out.Markers = ownMarkers
	}
	return out, true
}

// sweepBudget counts the sweeps answered today and remembers which were answered or refused, so none runs twice.
type sweepBudget struct {
	day  string
	n    int
	done map[string]bool
}

func (b *sweepBudget) take(id string, now time.Time) bool {
	if day := now.UTC().Format("2006-01-02"); day != b.day {
		b.day, b.n = day, 0
	}
	if b.done == nil || len(b.done) > 1000 {
		b.done = map[string]bool{}
	}
	if b.done[id] || b.n >= mostSweepsDay {
		return false
	}
	b.done[id] = true
	b.n++
	return true
}

type sweepAsk struct {
	ID       string   `json:"id"`
	Prefixes []string `json:"prefixes"`
	Markers  []string `json:"markers"`
}

type sweptLine struct {
	At     string `json:"at,omitempty"`
	IP     string `json:"ip"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Bytes  *int64 `json:"bytes,omitempty"`
}

type swept struct {
	Files    int         `json:"files"`
	Lines    []sweptLine `json:"lines"`
	Cut      bool        `json:"cut"`
	TimedOut bool        `json:"timed_out"`
}

// prefixOf is the first two parts of a path, as Guard's leak check groups attacks (guard/src/leak.ts).
func prefixOf(target string) string {
	path, _, _ := strings.Cut(target, "?")
	path, _, _ = strings.Cut(path, "#")
	var parts []string
	for _, p := range strings.Split(path, "/") {
		if p != "" {
			parts = append(parts, p)
			if len(parts) == 2 {
				break
			}
		}
	}
	return "/" + strings.Join(parts, "/")
}

// logFiles is each log with its turned-over copies: access.log, access.log.1, access.log.2.gz, access.log-20261229.gz.
func logFiles(logs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range logs {
		found, _ := filepath.Glob(p + "*")
		sort.Strings(found)
		for _, f := range found {
			if st, err := os.Stat(f); err == nil && st.Mode().IsRegular() && !seen[f] {
				seen[f] = true
				out = append(out, f)
			}
		}
	}
	return out
}

func sweepFiles(ctx context.Context, logs []string, a sweepAsk, until time.Time) swept {
	var out swept
	prefixes := map[string]bool{}
	for _, p := range a.Prefixes {
		prefixes[p] = true
	}
	markers := a.Markers
	if len(markers) == 0 {
		markers = ownMarkers
	}
	attackLike := func(target string) bool {
		low := strings.ToLower(target)
		for _, m := range markers {
			if m != "" && strings.Contains(low, strings.ToLower(m)) {
				return true
			}
		}
		return false
	}
	for _, f := range logFiles(logs) {
		if ctx.Err() != nil || time.Now().After(until) {
			out.TimedOut = true
			return out
		}
		out.Files++
		err := eachLine(f, func(line string) bool {
			if time.Now().After(until) {
				out.TimedOut = true
				return false
			}
			l, ok := parse(line)
			if !ok || !prefixes[prefixOf(l.target)] || !attackLike(l.target) || guard.FromCloudflare(l.ip) {
				return true
			}
			ip := guard.Address(l.ip)
			if ip == "" {
				return true
			}
			if len(out.Lines) >= mostSwept {
				out.Cut = true
				return false
			}
			s := sweptLine{IP: ip, Method: l.method, Path: guard.CleanTarget(l.target), Status: l.status}
			if !l.at.IsZero() {
				s.At = l.at.UTC().Format(time.RFC3339)
			}
			if l.size >= 0 {
				size := l.size
				s.Bytes = &size
			}
			out.Lines = append(out.Lines, s)
			return true
		})
		if err == nil && (out.Cut || out.TimedOut) {
			return out
		}
	}
	return out
}

// eachLine reads a file (gzip too) line by line, only reading. A line longer than any real one is skipped.
func eachLine(path string, each func(string) bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(path, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return err
		}
		defer z.Close()
		r = z
	}
	b := bufio.NewReaderSize(r, mostLine)
	skip := false
	for {
		chunk, err := b.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			skip = true
			continue
		}
		if len(chunk) > 0 && !skip {
			if !each(strings.TrimRight(string(chunk), "\r\n")) {
				return nil
			}
		}
		skip = false
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// sweeps asks Guard every minute whether an owner wants this server's logs swept, and answers each sweep once.
func sweeps(ctx context.Context, q *quiet, url, key, name string, logs []string) {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	var budget sweepBudget
	for {
		var asks struct {
			Sweeps []sweepAsk `json:"sweeps"`
		}
		if err := ask(ctx, url, key, "/v1/sweep/asks", map[string]any{"server": name}, &asks); err != nil {
			q.say("sweep", err.Error())
		}
		for i, raw := range asks.Sweeps {
			if i == mostAsksAPoll {
				break
			}
			a, ok := tidyAsk(raw)
			if !ok {
				q.say("sweep", "a sweep asked for paths the agent doesn't allow, so it was left out")
				continue
			}
			if !budget.take(a.ID, time.Now()) {
				continue
			}
			got := sweepFiles(ctx, logs, a, time.Now().Add(sweepFor))
			if got.Lines == nil {
				got.Lines = []sweptLine{}
			}
			if err := ask(ctx, url, key, "/v1/sweep/lines", map[string]any{"sweep": a.ID, "server": name, "files": got.Files, "lines": got.Lines, "cut": got.Cut, "timed_out": got.TimedOut}, nil); err != nil {
				q.say("sweep", err.Error())
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func ask(ctx context.Context, url, key, path string, body any, into any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(url, "/")+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "appsocom-guard-agent/1 ("+version+")")
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode != http.StatusConflict && res.StatusCode != http.StatusNotFound {
		return fmt.Errorf("sweep logs: Guard answered with status %d", res.StatusCode)
	}
	if into != nil && res.StatusCode < 300 {
		return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(into)
	}
	return nil
}
