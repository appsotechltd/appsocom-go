# guard-agent

Watches one Linux server for [Appsocom Guard](https://app.appsocomguard.com). The code is open so that you can read what runs on your server.

It **reads**: SSH sign-ins from the system journal, and the access logs you name (nginx, Apache, Caddy and Traefik's JSON log), with each answer's size. Once a day it looks at a few settings: password and root sign-in over SSH, databases and Docker open to every address, waiting security updates, a needed restart.

It **never** changes a setting, blocks anybody, opens a port or runs anything Guard sends. It doesn't run as root. A request in a log is cleaned before it leaves: an ordinary query stays behind, and tokens, passwords and email addresses are removed. Of the settings only short names leave, such as `ssh-root`.

## Install

```bash
go install github.com/appsotechltd/appsocom-go/guard/guard-agent@latest
sudo install -m 755 "$(go env GOPATH)/bin/guard-agent" /usr/local/bin/
sudo install -m 600 /dev/null /etc/guard-agent.env
sudoedit /etc/guard-agent.env        # GUARD_KEY=gk_…  and GUARD_LOGS=/var/log/nginx/access.log
sudo cp guard-agent.service /etc/systemd/system/
sudo systemctl enable --now guard-agent
```

| Setting | |
|---|---|
| `GUARD_KEY` | The project's key. Needed. |
| `GUARD_LOGS` | Access logs, with commas between. Leave out those of an app that already uses Guard's package, or each request counts twice. With the one-command install, `GUARD_LOGS=none` takes no access logs. |
| `GUARD_NAME` | What to call the server. Its host name if left out. |
| `GUARD_SSH`, `GUARD_CHECKS`, `GUARD_SWEEP` | `off` leaves that part out. |

Behind Cloudflare, your web server must write down the visitor's address (nginx: `real_ip_header CF-Connecting-IP`), or the log holds Cloudflare's and the agent leaves those lines out.

Remove it: `sudo systemctl disable --now guard-agent`, then delete the three files.

## Lynis (optional)

If the owner installs Lynis and runs it weekly (for example `sudo lynis audit system --cronjob` from cron), the agent reads the report Lynis
leaves in `/var/log/lynis-report.dat` (it must be readable by the agent's user, finished, and under 8 days old) and passes on only the
numbers of the tests that found something. It never runs Lynis and never sends Lynis's own words.

## Changed files

Once a day the agent takes a fingerprint (SHA-256) of the files an attacker changes to stay: accounts and groups, the sudo rules, SSH keys
and settings, timed jobs (cron) and the server's own services. It keeps only the fingerprints, in `/var/lib/appsocom-guard/files.json`
(`StateDirectory` in the service file), and tells Guard only which kind changed in the last week, never a file's name or what is in it. The
first look only takes note. Files its own user may not read (it is not root, so `/etc/shadow`, `/etc/sudoers` and most SSH keys) are left
out; a kind with nothing readable is not judged. It also says whether `/etc/ld.so.preload` has anything in it, which hidden programs use.

## Sweep logs

When an owner presses **Sweep logs** on an attack in Guard (or lets Guard ask by itself when its leak check can't clear a serious
attack), the agent searches the `GUARD_LOGS` files and their turned-over copies (`access.log.1`, `access.log.2.gz`, …) for lines that
look like that attack on the same paths. It only reads them, stops after two minutes or 1,000 lines, and sends back only those lines:
time, address, method, path (secrets hidden), status and size. It asks Guard once a minute; nothing is read until someone asks.
The agent sets its own limits whatever Guard asks for: only its own built-in attack signs, at most 5 paths a sweep (never `/` alone),
at most 5 sweeps a minute and 10 a day, and each sweep once.
