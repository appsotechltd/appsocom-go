package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Files that an attacker changes to stay: who may sign in, what runs on its own. The agent keeps a fingerprint of each group on
// the server itself and says only which group changed in the last week, never a file's name or what is in it.
var watched = []struct {
	id    string
	globs []string
}{
	{"accounts", []string{"etc/passwd", "etc/group", "etc/shadow", "etc/gshadow"}},
	{"sudo", []string{"etc/sudoers", "etc/sudoers.d/*"}},
	{"ssh-keys", []string{"root/.ssh/authorized_keys", "root/.ssh/authorized_keys2", "home/*/.ssh/authorized_keys", "home/*/.ssh/authorized_keys2"}},
	{"ssh-config", []string{"etc/ssh/sshd_config", "etc/ssh/sshd_config.d/*"}},
	{"cron", []string{"etc/crontab", "etc/cron.d/*", "var/spool/cron/crontabs/*"}},
	{"services", []string{"etc/systemd/system/*.service", "etc/systemd/system/*.timer", "etc/rc.local"}},
}

const (
	changedFor = 7 * 24 * time.Hour
	fileMost   = 4 << 20
	filesState = "files.json"
)

type mark struct {
	Sum     string    `json:"sum"`
	Changed time.Time `json:"changed,omitempty"`
}

// fingerprint of one group, and whether any of it could be read. Files the agent may not read (its own user is not root) are
// left out the same way every time, so they never look changed; a group with nothing readable is not judged at all.
func fingerprint(root string, globs []string) (string, bool) {
	var parts []string
	for _, g := range globs {
		names, _ := filepath.Glob(under(root, g))
		for _, n := range names {
			st, err := os.Lstat(n)
			if err != nil {
				continue
			}
			rel, _ := filepath.Rel(root, n)
			switch {
			case st.Mode()&os.ModeSymlink != 0:
				if to, err := os.Readlink(n); err == nil {
					parts = append(parts, rel+" -> "+to)
				}
			case st.Mode().IsRegular():
				f, err := os.Open(n)
				if err != nil {
					continue
				}
				h := sha256.New()
				_, err = io.Copy(h, io.LimitReader(f, fileMost))
				f.Close()
				if err == nil {
					parts = append(parts, rel+" "+st.Mode().Perm().String()+" "+hex.EncodeToString(h.Sum(nil)))
				}
			}
		}
	}
	if len(parts) == 0 {
		return "", false
	}
	sort.Strings(parts)
	sum := sha256.Sum256([]byte(strings.Join(parts, "\n")))
	return hex.EncodeToString(sum[:]), true
}

// changes adds "changed-<group>" for each group that changed in the last week. The first look only takes note. Nothing is
// said without a folder to keep the notes in (StateDirectory in the service file).
func changes(l *looked, root, state string, now time.Time) {
	if state == "" {
		return
	}
	path := filepath.Join(state, filesState)
	marks := map[string]mark{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &marks)
	}
	for _, w := range watched {
		sum, ok := fingerprint(root, w.globs)
		if !ok {
			continue
		}
		was, seen := marks[w.id]
		if seen && was.Sum != sum {
			was.Changed = now
		}
		was.Sum = sum
		marks[w.id] = was
		l.add("changed-"+w.id, true, !was.Changed.IsZero() && now.Sub(was.Changed) < changedFor, 0)
	}
	// A library loaded into every program: almost never there, and a favourite of hidden programs
	if b, err := os.ReadFile(under(root, "etc/ld.so.preload")); err == nil || os.IsNotExist(err) {
		l.add("preload", true, len(strings.TrimSpace(string(b))) > 0, 0)
	}
	if b, err := json.Marshal(marks); err == nil {
		tmp := path + ".new"
		if os.WriteFile(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, path)
		}
	}
}
