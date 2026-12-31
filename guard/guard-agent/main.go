// Command guard-agent watches one Linux server for Appsocom Guard.
//
// It reads: who tried to sign in over SSH (the system journal), and the access
// logs you name. Once a day it looks at a few settings of the server. It only
// reads. It never changes a setting, blocks anybody, runs what Guard says or
// opens a port, and it needs no root: a user in the groups systemd-journal and
// adm is enough. Guard can't send it anything but "whom the app should turn
// away", which it ignores.
//
//	GUARD_KEY=gk_… GUARD_LOGS=/var/log/nginx/access.log guard-agent
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/appsotechltd/appsocom-go/guard"
)

// version is set when Guard builds the agent (guard/scripts/agent.sh); "dev" otherwise.
var version = "dev"

func main() {
	log.SetFlags(0)
	if len(os.Args) > 1 && (os.Args[1] == "-version" || os.Args[1] == "--version") {
		fmt.Println("guard-agent", version)
		return
	}
	key, url := strings.TrimSpace(os.Getenv("GUARD_KEY")), os.Getenv("GUARD_URL")
	if key == "" {
		log.Fatal("guard-agent: set GUARD_KEY to the project's key")
	}
	if url == "" {
		url = guard.DefaultURL
	}
	name := serverName(os.Getenv("GUARD_NAME"))
	quiet := newQuiet()
	g, err := guard.New(guard.Config{Key: key, URL: url, OnError: func(e error) { quiet.say("send", e.Error()) }})
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if os.Getenv("GUARD_SSH") != "off" {
		go again(ctx, quiet, "the journal", func() error { return journal(ctx, func(line string) { ssh(g, line) }) })
	}
	var logs []string
	for _, p := range strings.Split(os.Getenv("GUARD_LOGS"), ",") {
		if p = strings.TrimSpace(p); p != "" {
			logs = append(logs, p)
			go again(ctx, quiet, p, func() error { return follow(ctx, p, time.Second, func(line string) { access(g, quiet, line) }) })
		}
	}
	// Sweep logs reads the logs only when an owner asked for it in Guard. GUARD_SWEEP=off leaves it out.
	if len(logs) > 0 && os.Getenv("GUARD_SWEEP") != "off" {
		go sweeps(ctx, quiet, url, key, name, logs)
	}
	if os.Getenv("GUARD_CHECKS") != "off" {
		go daily(ctx, func() {
			if err := report(ctx, url, key, name, look("/")); err != nil {
				quiet.say("report", err.Error())
			}
		})
	}
	log.Printf("guard-agent: watching %s", name)
	<-ctx.Done()
	last, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = g.Close(last)
}

var badName = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func serverName(s string) string {
	if s == "" {
		s, _ = os.Hostname()
	}
	if s = strings.Trim(badName.ReplaceAllString(s, "-"), "-."); s == "" {
		s = "server"
	}
	return s[:min(len(s), 50)]
}

// again keeps something going for as long as the agent runs.
func again(ctx context.Context, q *quiet, what string, f func() error) {
	for ctx.Err() == nil {
		err := f()
		if ctx.Err() != nil {
			return
		}
		q.say(what, fmt.Sprintf("%s: %v (trying again)", what, err))
		select {
		case <-ctx.Done():
		case <-time.After(30 * time.Second):
		}
	}
}

func daily(ctx context.Context, f func()) {
	for wait := time.Minute; ; wait = 24 * time.Hour {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
			f()
		}
	}
}

// ---- SSH ----

// journal follows what the SSH server itself wrote. _UID=0 matters: any user of
// the machine can write a line that calls itself sshd, but not as root.
func journal(ctx context.Context, each func(string)) error {
	c := exec.CommandContext(ctx, "journalctl", "-f", "-n", "0", "-o", "cat", "--no-pager", "_UID=0", "-t", "sshd", "-t", "sshd-session")
	out, err := c.StdoutPipe()
	if err != nil {
		return err
	}
	if err := c.Start(); err != nil {
		return err
	}
	in := bufio.NewScanner(out)
	in.Buffer(make([]byte, 8<<10), 64<<10)
	for in.Scan() {
		each(in.Text())
	}
	return errors.Join(in.Err(), c.Wait(), errors.New("journalctl ended"))
}

// The name in these lines is typed by the visitor and may hold anything, even
// " from 6.6.6.6 port 22 ssh2". So the address is the last one in the line, and
// the line must end the way sshd ends it.
var (
	sshFailed = regexp.MustCompile(`^Failed (?:password|keyboard-interactive/pam|publickey|none) for (?:invalid user )?(.*) from ([0-9a-fA-F.:]+) port \d+(?: ssh2)?(?:: [A-Z0-9-]+ SHA256:[A-Za-z0-9+/=]+)?$`)
	sshOpened = regexp.MustCompile(`^Accepted [a-z/-]+ for (.*) from ([0-9a-fA-F.:]+) port \d+(?: ssh2)?(?:: [A-Z0-9-]+ SHA256:[A-Za-z0-9+/=]+)?$`)
)

type sink interface {
	SignInFrom(ip, account, agent string, ok bool)
	RequestSizedFrom(ip, method, target, agent string, status int, bytes int64)
}

func ssh(g sink, line string) {
	if m := sshFailed.FindStringSubmatch(line); m != nil {
		g.SignInFrom(m[2], "ssh:"+orNobody(m[1]), "SSH", false)
	} else if m := sshOpened.FindStringSubmatch(line); m != nil {
		g.SignInFrom(m[2], "ssh:"+orNobody(m[1]), "SSH", true)
	}
}

func orNobody(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(empty)"
	}
	return s
}

// ---- access logs ----

// nginx's and Apache's "combined" format. Both write a quote inside a field as
// \x22 or \", so a field ends at the first bare one.
// The field after the status is the body's size ($body_bytes_sent, Apache's %b), "-" when none was sent or it is unknown.
var combined = regexp.MustCompile(`^([0-9a-fA-F.:]+) \S+ .*? \[[^\]]+\] "([A-Z]{1,10}) ((?:[^"\\]|\\.)*) HTTP/[0-9.]+" (\d{3}) (\d+|-)(?: "(?:[^"\\]|\\.)*" "((?:[^"\\]|\\.)*)")?`)

// Caddy's JSON access log. A size missing from the line stays unknown.
type caddyLine struct {
	TS      float64 `json:"ts"`
	Status  int     `json:"status"`
	Size    *int64  `json:"size"`
	Request struct {
		ClientIP string              `json:"client_ip"`
		RemoteIP string              `json:"remote_ip"`
		Method   string              `json:"method"`
		URI      string              `json:"uri"`
		Headers  map[string][]string `json:"headers"`
	} `json:"request"`
}

// Traefik's JSON access log (accessLog.format: json). User-Agent is there only
// when headers are kept (accessLog.fields.headers.names.User-Agent: keep).
type traefikLine struct {
	ClientHost            string `json:"ClientHost"`
	RequestMethod         string `json:"RequestMethod"`
	RequestPath           string `json:"RequestPath"`
	DownstreamStatus      int    `json:"DownstreamStatus"`
	DownstreamContentSize *int64 `json:"DownstreamContentSize"`
	Agent                 string `json:"request_User-Agent"`
	StartUTC              string `json:"StartUTC"`
}

// logLine is one line of an access log, read. at is zero when the line has no time Guard can read.
type logLine struct {
	at                        time.Time
	ip, method, target, agent string
	status                    int
	size                      int64
}

// The time in a combined line: [10/Oct/2026:13:55:36 +0000].
var combinedTime = regexp.MustCompile(`\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]`)

func parse(line string) (logLine, bool) {
	l := logLine{size: -1}
	if strings.HasPrefix(line, "{") {
		var t traefikLine
		if json.Unmarshal([]byte(line), &t) == nil && t.RequestPath != "" {
			l.ip, l.method, l.target, l.status, l.agent = t.ClientHost, t.RequestMethod, t.RequestPath, t.DownstreamStatus, t.Agent
			if t.DownstreamContentSize != nil {
				l.size = *t.DownstreamContentSize
			}
			l.at, _ = time.Parse(time.RFC3339Nano, t.StartUTC)
		} else {
			var c caddyLine
			if json.Unmarshal([]byte(line), &c) != nil || c.Request.URI == "" {
				return l, false
			}
			if l.ip = c.Request.ClientIP; l.ip == "" {
				l.ip = c.Request.RemoteIP
			}
			l.method, l.target, l.status = c.Request.Method, c.Request.URI, c.Status
			if a := c.Request.Headers["User-Agent"]; len(a) > 0 {
				l.agent = a[0]
			}
			if c.Size != nil {
				l.size = *c.Size
			}
			if c.TS > 0 {
				l.at = time.Unix(0, int64(c.TS*1e9))
			}
		}
		return l, true
	}
	m := combined.FindStringSubmatch(line)
	if m == nil {
		return l, false
	}
	l.ip, l.method, l.target, l.agent = m[1], m[2], m[3], m[6]
	_, _ = fmt.Sscan(m[4], &l.status)
	if m[5] != "-" {
		_, _ = fmt.Sscan(m[5], &l.size)
	}
	if t := combinedTime.FindStringSubmatch(line); t != nil {
		l.at, _ = time.Parse("02/Jan/2006:15:04:05 -0700", t[1])
	}
	return l, true
}

func access(g sink, q *quiet, line string) {
	l, ok := parse(line)
	if !ok {
		return
	}
	if guard.FromCloudflare(l.ip) {
		q.say("cloudflare", "the access log holds Cloudflare's addresses instead of the visitors': set the real address in your web server first (nginx: real_ip_header CF-Connecting-IP)")
		return
	}
	g.RequestSizedFrom(l.ip, l.method, l.target, l.agent, l.status, l.size)
}

// follow reads what is added to a file, also after it is turned over. What was
// there before the agent started is left alone.
func follow(ctx context.Context, path string, every time.Duration, each func(string)) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { f.Close() }()
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		return err
	}
	const most = 64 << 10
	var part []byte
	skip, buf := false, make([]byte, 64<<10)
	read := func() (int64, error) {
		var total int64
		for ctx.Err() == nil {
			n, err := f.Read(buf)
			total += int64(n)
			for b := buf[:n]; len(b) > 0; {
				i := bytes.IndexByte(b, '\n')
				if i < 0 {
					if len(part)+len(b) > most { // no real line is this long
						part, skip = part[:0], true
					} else if !skip {
						part = append(part, b...)
					}
					break
				}
				if !skip && len(part)+i <= most {
					each(strings.TrimRight(string(append(part, b[:i]...)), "\r"))
				}
				part, skip, b = part[:0], false, b[i+1:]
			}
			if err == io.EOF || n == 0 {
				return total, nil
			}
			if err != nil {
				return total, err
			}
		}
		return total, nil
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		if _, err := read(); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		at, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		mine, err := f.Stat()
		if err != nil {
			return err
		}
		now, err := os.Stat(path)
		if err != nil {
			continue // between the old file and the new one
		}
		if !os.SameFile(mine, now) {
			if _, err := read(); err != nil { // the old one's last lines
				return err
			}
			next, err := os.Open(path)
			if err != nil {
				continue
			}
			f.Close()
			f, part, skip = next, part[:0], false
		} else if now.Size() < at {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			part, skip = part[:0], false
		}
	}
}

// ---- telling Guard about the server ----

func report(ctx context.Context, url, key, name string, l looked) error {
	body, err := json.Marshal(map[string]any{"server": name, "looked": l.at, "found": l.found, "lynis": l.lynis, "lynisFound": l.lynisFound})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(url, "/")+"/v1/server", bytes.NewReader(body))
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
	if res.StatusCode >= 300 {
		return fmt.Errorf("the server's check-up: Guard answered with status %d", res.StatusCode)
	}
	return nil
}

func under(root string, parts ...string) string {
	return filepath.Join(append([]string{root}, parts...)...)
}
