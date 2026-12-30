package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type kept struct {
	mu  sync.Mutex
	all []string
}

func (k *kept) add(s string) { k.mu.Lock(); k.all = append(k.all, s); k.mu.Unlock() }
func (k *kept) SignInFrom(ip, account, _ string, ok bool) {
	k.add(fmt.Sprintf("%s %s %v", ip, account, ok))
}
func (k *kept) RequestSizedFrom(ip, method, target, agent string, status int, bytes int64) {
	k.add(fmt.Sprintf("%s %s %s %d (%d) %s", ip, method, target, status, bytes, agent))
}

func TestSSHLines(t *testing.T) {
	for line, want := range map[string]string{
		"Failed password for root from 198.51.100.7 port 51234 ssh2":                                         "198.51.100.7 ssh:root false",
		"Failed password for invalid user admin from 2001:db8::5 port 51234 ssh2":                            "2001:db8::5 ssh:admin false",
		"Accepted publickey for deploy from 198.51.100.8 port 40022 ssh2: ED25519 SHA256:abcDEF123+/=":       "198.51.100.8 ssh:deploy true",
		"Failed password for invalid user  from 198.51.100.7 port 1 ssh2":                                    "198.51.100.7 ssh:(empty) false",
		"Failed password for invalid user a from 203.0.113.9 port 22 ssh2 from 198.51.100.7 port 51234 ssh2": "198.51.100.7 ssh:a from 203.0.113.9 port 22 ssh2 false", // a name made to blame somebody else
		"Accepted password for x from 203.0.113.9 port 22 ssh2 and more":                                     "",
		"Invalid user Accepted password for root from 203.0.113.9 port 22 ssh2 from 198.51.100.7 port 51234": "",
		"Connection closed by 198.51.100.7 port 22":                                                          "",
	} {
		k := &kept{}
		ssh(k, line)
		if got := strings.Join(k.all, "|"); got != want {
			t.Errorf("%q\n got %q\nwant %q", line, got, want)
		}
	}
}

func TestAccessLines(t *testing.T) {
	for line, want := range map[string]string{
		`198.51.100.7 - - [25/Dec/2026:19:00:00 +0000] "GET /.env?x=1 HTTP/1.1" 404 12 "-" "curl/8"`:                                                                                             "198.51.100.7 GET /.env?x=1 404 (12) curl/8",
		`198.51.100.7 - ada [25/Dec/2026:19:00:00 +0000] "POST /a\x22 200 HTTP/2.0" 500 12 "http://a/\"b" "Mozilla \"x\""`:                                                                       `198.51.100.7 POST /a\x22 200 500 (12) Mozilla \"x\"`,
		`{"level":"info","request":{"client_ip":"198.51.100.8","remote_ip":"10.0.0.1","method":"GET","uri":"/x","headers":{"User-Agent":["A"]}},"status":200}`:                                   "198.51.100.8 GET /x 200 (-1) A",
		`{"request":{"client_ip":"198.51.100.8","method":"GET","uri":"/y"},"status":200,"size":0}`:                                                                                               "198.51.100.8 GET /y 200 (0) ",
		`198.51.100.9 - - [25/Dec/2026:19:00:00 +0000] "GET /api/files/public/..%2F..%2F.env HTTP/1.1" 200 561 "-" "curl/8"`:                                                                     "198.51.100.9 GET /api/files/public/..%2F..%2F.env 200 (561) curl/8",
		`198.51.100.9 - - [25/Dec/2026:19:00:00 +0000] "HEAD / HTTP/1.1" 200 - "-" "curl/8"`:                                                                                                     "198.51.100.9 HEAD / 200 (-1) curl/8", // "-": unknown, never 0
		`{"ClientHost":"198.51.100.10","RequestMethod":"GET","RequestPath":"/api/files/public/..%2F..%2F.env","DownstreamStatus":200,"DownstreamContentSize":561,"request_User-Agent":"curl/8"}`: "198.51.100.10 GET /api/files/public/..%2F..%2F.env 200 (561) curl/8",
		`{"ClientHost":"198.51.100.10","RequestMethod":"GET","RequestPath":"/","DownstreamStatus":304}`:                                                                                          "198.51.100.10 GET / 304 (-1) ",
		`173.245.48.9 - - [25/Dec/2026:19:00:00 +0000] "GET / HTTP/1.1" 200 12 "-" "x"`:                                                                                                          "", // Cloudflare's own address says nothing about the visitor
		`nonsense`: "", `{"a":`: "",
	} {
		k := &kept{}
		access(k, newQuiet(), line)
		if got := strings.Join(k.all, "|"); got != want {
			t.Errorf("%q\n got %q\nwant %q", line, got, want)
		}
	}
}

func TestFollowsAFileThroughBeingTurnedOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "access.log")
	write := func(flag int, s string) {
		f, err := os.OpenFile(path, flag|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(s)
		f.Close()
	}
	write(os.O_APPEND, "before\n")
	k := &kept{}
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- follow(ctx, path, 5*time.Millisecond, k.add) }()
	want := func(s string) {
		t.Helper()
		for i := 0; i < 400; i++ {
			k.mu.Lock()
			got := strings.Join(k.all, ",")
			k.mu.Unlock()
			if got == s {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatalf("got %v, want %s", k.all, s)
	}
	time.Sleep(30 * time.Millisecond)
	write(os.O_APPEND, "one\ntw")
	want("one")
	write(os.O_APPEND, "o\r\n")
	want("one,two")
	_ = os.Rename(path, path+".1")
	write(os.O_APPEND, "three\n")
	want("one,two,three")
	write(os.O_TRUNC, "x\n")
	want("one,two,three,x")
	write(os.O_APPEND, strings.Repeat("y", 200<<10)+"\nfour\n")
	want("one,two,three,x,four")
	stop()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestLooksAtTheServer(t *testing.T) {
	root := t.TempDir()
	put := func(p, s string) {
		_ = os.MkdirAll(filepath.Dir(filepath.Join(root, p)), 0o755)
		if err := os.WriteFile(filepath.Join(root, p), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if l := look(root); len(l.at) != 0 || len(l.found) != 0 {
		t.Fatalf("nothing could be read, so nothing is claimed: %+v", l)
	}
	put("etc/ssh/sshd_config", "Include /etc/ssh/sshd_config.d/*.conf\n#PasswordAuthentication no\nPasswordAuthentication yes\nPermitRootLogin yes\nMatch User x\n PasswordAuthentication no\n")
	put("etc/ssh/sshd_config.d/50.conf", "PasswordAuthentication no\n")
	put("etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Unattended-Upgrade \"1\";\n")
	put("var/run/reboot-required", "")
	// 0.0.0.0:5432, 127.0.0.1:6379 and [::]:2375 listening; 0.0.0.0:3306 not
	put("proc/net/tcp", "head\n 0: 00000000:1538 00000000:0000 0A\n 1: 0100007F:18EB 00000000:0000 0A\n 2: 00000000:0CEA 00000000:0000 01\n")
	put("proc/net/tcp6", "head\n 0: 00000000000000000000000000000000:0947 0:0 0A\n")
	l := look(root)
	got := []string{}
	for _, f := range l.found {
		got = append(got, f.ID)
	}
	if want := []string{"open-docker", "open-postgres", "reboot", "ssh-root"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v", got)
	}
	if securityUpdates("Inst openssl [3.0] (3.1 Ubuntu:24.04/noble-security [amd64])\nInst vim [1] (2 Ubuntu:24.04/noble-updates [amd64])\nConf openssl (3.1 noble-security)") != 1 {
		t.Fatal("security updates")
	}
}

func TestReports(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/server" || r.Header.Get("Authorization") != "Bearer gk_x" {
			t.Errorf("%s %s", r.URL.Path, r.Header.Get("Authorization"))
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(202)
	}))
	defer srv.Close()
	if err := report(context.Background(), srv.URL, "gk_x", serverName("My server!"), looked{at: []string{"reboot"}, found: []finding{{"reboot", 0}}, lynis: "read", lynisFound: []string{"AUTH-9283"}}); err != nil {
		t.Fatal(err)
	}
	if got["server"] != "My-server" || fmt.Sprint(got["found"]) != "[map[id:reboot]]" ||
		got["lynis"] != "read" || fmt.Sprint(got["lynisFound"]) != "[AUTH-9283]" {
		t.Fatal(got)
	}
}
