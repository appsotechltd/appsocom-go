package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// looked says which settings could be read (at) and which need somebody
// (found). Guard has the words; only these short names leave the server.
type looked struct {
	at         []string
	found      []finding
	lynis      string
	lynisFound []string
}

type finding struct {
	ID string `json:"id"`
	N  int    `json:"n,omitempty"`
}

func (l *looked) add(id string, read, bad bool, n int) {
	if !read {
		return
	}
	l.at = append(l.at, id)
	if bad {
		l.found = append(l.found, finding{id, n})
	}
}

// Services that should never answer the whole internet.
var private = map[int]string{2375: "docker", 3306: "mysql", 5432: "postgres", 6379: "redis", 9200: "elasticsearch", 11211: "memcached", 27017: "mongodb"}

func look(root string) looked {
	l := looked{at: []string{}, found: []finding{}}
	conf, read := sshConfig(root)
	l.add("ssh-password", read, conf["passwordauthentication"] != "no", 0)
	// OpenSSH's own default lets root in with a key only
	l.add("ssh-root", read, conf["permitrootlogin"] == "yes", 0)

	open, read := listening(root)
	for port, name := range private {
		l.add("open-"+name, read, open[port], 0)
	}
	_, err := os.Stat(under(root, "var/run/reboot-required"))
	_, apt := os.Stat(under(root, "etc/apt"))
	l.add("reboot", apt == nil, err == nil, 0)
	auto, _ := os.ReadFile(under(root, "etc/apt/apt.conf.d/20auto-upgrades"))
	l.add("auto-updates", apt == nil, !strings.Contains(strings.ReplaceAll(string(auto), " ", ""), `Unattended-Upgrade"1"`), 0)
	if root == "/" && apt == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		c := exec.CommandContext(ctx, "apt-get", "-s", "-o", "Debug::NoLocking=true", "upgrade")
		c.Env = append(os.Environ(), "LC_ALL=C")
		out, err := c.Output()
		n := securityUpdates(string(out))
		l.add("updates", err == nil, n > 0, n)
	}
	state, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":")
	changes(&l, root, state, time.Now())
	l.lynis, l.lynisFound = readLynis(root, time.Now())
	sort.Strings(l.at)
	sort.Slice(l.found, func(i, j int) bool { return l.found[i].ID < l.found[j].ID })
	return l
}

func securityUpdates(simulated string) (n int) {
	for _, line := range strings.Split(simulated, "\n") {
		if strings.HasPrefix(line, "Inst ") && strings.Contains(strings.ToLower(line), "security") {
			n++
		}
	}
	return n
}

// sshConfig answers the settings that hold for everybody: the first value wins,
// files named by Include are read where they are named, and Match blocks are for
// some people only.
func sshConfig(root string) (map[string]string, bool) {
	out := map[string]string{}
	var read func(path string, depth int) bool
	read = func(path string, depth int) bool {
		f, err := os.Open(path)
		if err != nil {
			return false
		}
		defer f.Close()
		in := bufio.NewScanner(f)
		for in.Scan() {
			line, _, _ := strings.Cut(in.Text(), "#")
			w := strings.Fields(strings.Replace(line, "=", " ", 1))
			if len(w) < 2 {
				continue
			}
			k := strings.ToLower(w[0])
			if k == "match" {
				break
			}
			if k == "include" && depth < 4 {
				for _, p := range w[1:] {
					if !filepath.IsAbs(p) {
						p = "/etc/ssh/" + p
					}
					files, _ := filepath.Glob(under(root, p))
					for _, x := range files {
						if !read(x, depth+1) {
							return false // a file we may not read could say anything
						}
					}
				}
				continue
			}
			if _, had := out[k]; !had {
				out[k] = strings.ToLower(strings.Trim(w[1], `"`))
			}
		}
		return in.Err() == nil
	}
	return out, read(under(root, "etc/ssh/sshd_config"), 0)
}

// listening answers the ports open on an address the internet could reach. A
// firewall may still stand before them, which Guard's words say.
func listening(root string) (map[int]bool, bool) {
	out, any := map[int]bool{}, false
	for _, name := range []string{"tcp", "tcp6"} {
		b, err := os.ReadFile(under(root, "proc/net", name))
		if err != nil {
			continue
		}
		any = true
		for _, line := range strings.Split(string(b), "\n")[1:] {
			w := strings.Fields(line)
			if len(w) < 4 || w[3] != "0A" { // 0A: listening
				continue
			}
			host, port, _ := strings.Cut(w[1], ":")
			n, err := strconv.ParseInt(port, 16, 32)
			a, ok := procAddr(host)
			if err != nil || !ok {
				continue
			}
			if a.IsUnspecified() || !(a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()) {
				out[int(n)] = true
			}
		}
	}
	return out, any
}

// procAddr reads the kernel's way of writing an address: words of four bytes,
// each back to front.
func procAddr(s string) (netip.Addr, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 4 && len(b) != 16 {
		return netip.Addr{}, false
	}
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = b[i+3], b[i+2], b[i+1], b[i]
	}
	a, ok := netip.AddrFromSlice(b)
	return a.Unmap(), ok
}
