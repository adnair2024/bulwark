# bulwark

A read-only Linux hardening auditor with a terminal UI. It checks a host against common security controls inspired by the [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) (SSH, accounts, file permissions, firewall, exposed services, kernel parameters, patching, logging), scores the result, and shows a concrete fix for every finding.

Ships as a single static Go binary: copy it to any Linux box and run it. It never changes your system.

Supports Debian/Ubuntu, Arch, and Fedora/RHEL-family systems.

![bulwark demo](docs/demo.gif)

## Usage

```bash
go build -o bulwark .
sudo ./bulwark                  # interactive TUI (root gives full coverage)
./bulwark --plain               # static styled report, no TUI
./bulwark --json - | jq .score  # JSON to stdout
./bulwark --json results.json   # JSON to a file
./bulwark --markdown report.md  # write a Markdown report
./bulwark --fail-under 80       # exit 1 if score < 80 (cron/CI)
./bulwark --no-color            # disable color (NO_COLOR is also respected)
./bulwark diff old.json new.json  # what changed between two --json reports
```

The TUI falls back to the plain report automatically when stdout isn't a terminal, with `--plain`, or with `--json -`.

TUI keys: `↑/↓` or `j/k` move, `f` cycles filters (all, issues, fail, warn, pass), `m` exports a Markdown report to `bulwark-report.md`, `?` or `h` opens a help page (why to run with sudo, which checks this run had to skip, what each status means), `q` or `ctrl+c` quits.

Run with `sudo` for full coverage. Without root it still works, but checks that need privileged data (like `/etc/shadow` or firewall rules) are skipped or downgraded, and the report says so.

### Comparing two runs

Save a JSON report now and again later, then compare them:

```bash
sudo ./bulwark --json before.json
# ...change things, update packages, wait a week...
sudo ./bulwark --json after.json
./bulwark diff before.json after.json
```

`diff` prints the score change and lists the checks whose status changed, split into new problems, fixed or improved, and other changes (skipped checks, checks added or removed between versions). It exits 1 if anything got worse, so a cron job can alert on it, and 2 if a report can't be read. Flags go before the file names.

Release build:

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o bulwark .
```

## What it checks

| ID | Check | Severity |
|---|---|---|
| SSH-01 | Root login over SSH is disabled | high |
| SSH-02 | SSH password authentication is disabled | high |
| SSH-03 | SSH does not allow empty passwords | high |
| SSH-04 | SSH limits authentication attempts (MaxAuthTries ≤ 4) | low |
| SSH-05 | SSH X11 forwarding is disabled | low |
| SSH-06 | sshd_config is owned by root and not writable by others | medium |
| ACC-01 | Only root has UID 0 | high |
| ACC-02 | No accounts have an empty password | high |
| ACC-03 | Lists administrative (sudo/wheel) users for review | info |
| ACC-04 | Reports the password aging defaults in /etc/login.defs for review | info |
| ACC-05 | A password-quality module (pwquality, passwdqc or cracklib) is in the PAM password stack | low |
| FILE-01 | /etc/passwd is not writable by group/others | medium |
| FILE-02 | /etc/shadow is not readable by other users | high |
| FILE-03 | No world-writable files in /etc | medium |
| FILE-04 | /tmp has the sticky bit set | medium |
| FILE-05 | No SUID/SGID programs outside a list of ones distros ship on purpose | medium |
| FILE-06 | /tmp is its own filesystem, mounted with nodev, nosuid and noexec | low |
| FILE-07 | /dev/shm is mounted with nodev, nosuid and noexec | low |
| NET-01 | A host firewall is active (ufw, firewalld, nftables, or iptables) | high |
| NET-02 | No risky services (Telnet, FTP, SMB, Redis, databases…) exposed to the network | high |
| KRN-01 | ASLR is fully enabled | medium |
| KRN-02 | IP forwarding is disabled (warning only; needed on Docker/VM hosts) | low |
| KRN-03 | TCP SYN cookies are enabled | low |
| KRN-04 | ICMP redirects are not accepted | low |
| KRN-05 | ICMP redirects are not sent | low |
| KRN-06 | Kernel logs (dmesg) are restricted to root | low |
| KRN-07 | Kernel pointers are hidden | low |
| KRN-08 | Symlink and hardlink protections are enabled | medium |
| KRN-09 | Processes can't ptrace each other freely (Yama ptrace_scope ≥ 1) | low |
| KRN-10 | Unprivileged users can't load eBPF programs | low |
| UPD-01 | No pending package updates (security updates flagged on Debian/Ubuntu) | high |
| UPD-02 | Automatic security updates are enabled (Debian/Ubuntu) | medium |
| LOG-01 | System auditing (auditd) is running | low |
| LOG-02 | SSH brute-force protection (fail2ban, sshguard, or CrowdSec) is running | medium |

Check IDs are stable so reports can be compared over time.

## How scoring works

Each check has a severity weight: high = 3, medium = 2, low = 1. A pass earns the full weight, a warning earns half, and a failure earns nothing. Skipped and informational checks don't count. The score is the percentage of possible points earned (rounded half to even), graded A (90+), B (80+), C (70+), D (60+), else F.

## Design notes

- **Read-only by design.** bulwark only reads files and runs query commands (`ufw status`, `apt list --upgradable`, `systemctl is-active`, `sshd -T`). It never applies fixes; remediation steps are printed for a human to review. The only files it writes are reports you ask for.
- **Reads SSH config the way sshd does.** As root it uses `sshd -T` for the real effective configuration. Otherwise it parses `sshd_config` itself: first value wins, `Include` is expanded in place, parsing stops at the first `Match` block, and OpenSSH defaults fill unset options.
- **Finds exposed services without extra tools.** Listening sockets come straight from `/proc/net/tcp` and `/proc/net/tcp6`, separating services bound to all interfaces from those bound only to localhost.
- **Fails safely.** If a check panics, it's reported as skipped and the rest of the audit continues.
- **Testable.** All system access goes through one `System` type, so tests run every check against a fake filesystem and fake command output. They need no root and never touch the real system.

## Development

```bash
go test ./...                 # no root needed
go vet ./... && gofmt -l .    # must be clean
```

The audit engine lives in `internal/audit` and has no TUI dependency; the Bubble Tea front end is in `internal/tui`.

## Roadmap

- Compare two JSON reports to show what changed between runs

## Disclaimer

These checks cover common baseline controls and are not a complete CIS Benchmark assessment. Review each fix before applying it, especially SSH changes on a remote machine: make sure key-based login works first so you don't lock yourself out.

## License

MIT
