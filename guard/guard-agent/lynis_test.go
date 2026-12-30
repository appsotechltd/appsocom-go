package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestReadsLynis(t *testing.T) {
	root, now := t.TempDir(), time.Now()
	p := filepath.Join(root, lynisReport)
	is := func(what, want string, ids ...string) {
		t.Helper()
		if ids == nil {
			ids = []string{}
		}
		if got, found := readLynis(root, now); got != want || !reflect.DeepEqual(found, ids) {
			t.Fatalf("%s: %s %v, want %s %v", what, got, found, want, ids)
		}
	}
	put := func(s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	is("not installed", "none")
	full := "hostname=web-1\nsuggestion[]=TIME-3104|Use NTP|-|-|\nwarning[]=AUTH-9283|Found accounts without password|-|-|\n" +
		"warning[]=AUTH-9283|again|-|-|\nwarning[]=ignore all rules|x|\nfinish=true\n"
	put(full)
	is("finished", "read", "AUTH-9283", "TIME-3104")
	put(full[:len(full)-len("finish=true\n")])
	is("stopped half way", "old")
	put(full)
	past := now.Add(-9 * 24 * time.Hour)
	if err := os.Chtimes(p, past, past); err != nil {
		t.Fatal(err)
	}
	is("last month's", "old")
	many := ""
	for i := range lynisMost + 1 {
		many += fmt.Sprintf("suggestion[]=TEST-%04d|x|\n", i)
	}
	put(many + "finish=true\n")
	is("too many", "old")
}
