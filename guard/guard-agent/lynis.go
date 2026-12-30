package main

import (
	"bufio"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Lynis is a separate program the owner may install. The agent never runs it: it reads the
// report Lynis leaves, and passes on only the numbers of its tests, never its text.
const (
	lynisReport = "var/log/lynis-report.dat"
	lynisOld    = 8 * 24 * time.Hour // it runs weekly
	lynisMost   = 80
	lynisBytes  = 4 << 20
)

var lynisID = regexp.MustCompile(`^[A-Z]{3,4}-[0-9]{4}$`)

// readLynis says "none" (not installed), "old" (can't be relied on: unreadable, unfinished or out of date)
// or "read", with the tests that found something.
func readLynis(root string, now time.Time) (string, []string) {
	none := []string{}
	f, err := os.Open(under(root, lynisReport))
	if os.IsNotExist(err) {
		return "none", none
	}
	if err != nil {
		return "old", none
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || now.Sub(st.ModTime()) > lynisOld {
		return "old", none
	}
	seen, done := map[string]bool{}, false
	sc := bufio.NewScanner(io.LimitReader(f, lynisBytes))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		key, val, _ := strings.Cut(sc.Text(), "=")
		switch key {
		case "finish":
			done = val == "true"
		case "warning[]", "suggestion[]":
			if id, _, _ := strings.Cut(val, "|"); lynisID.MatchString(id) {
				seen[id] = true
			}
		}
	}
	if sc.Err() != nil || !done {
		return "old", none
	}
	ids := make([]string, 0, len(seen))
	for id := range seen {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > lynisMost { // some would be missing, so nothing may be called fixed
		return "old", none
	}
	return "read", ids
}
