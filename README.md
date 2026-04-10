# cred_hunter.py

> **For authorised penetration testing and red team assessments only.**  
> Do not run against systems you do not have explicit written permission to test.

A Python 3 credential hunting script for Linux post-exploitation and local privilege escalation assessments. Searches the filesystem, running processes, environment variables, and local services for exposed credentials, private keys, and password hashes.

---

## Features

| Category | What it checks |
|---|---|
| **System files** | `/etc/shadow`, `/etc/passwd`, `/etc/fstab`, `/etc/mysql/`, `/etc/redis/`, etc. |
| **SSH keys** | All user `~/.ssh/` private keys (RSA, ECDSA, Ed25519) |
| **Shell history** | bash, zsh, fish, mysql, psql history for credential patterns |
| **Browser stores** | Firefox `logins.json`, Chrome/Chromium `Login Data` |
| **Cloud credentials** | `~/.aws/credentials`, `~/.config/gcloud/`, `~/.kube/config` |
| **Process memory** | `/proc/*/environ` — credentials leaked into running process environments |
| **Environment vars** | Current session env for password/key/token/secret variables |
| **Databases** | MySQL root no-password check, PostgreSQL peer auth, SQLite DB discovery |
| **Sudo rules** | `sudo -l` for `NOPASSWD` misconfigurations |
| **SUID/SGID** | World-executable binaries with elevated privileges |
| **Cron jobs** | Crontab files scanned for embedded credentials |
| **Network/VPN** | OpenVPN, WireGuard, NetworkManager config credential leakage |
| **Recursive scan** | Common app dirs (`/var/www`, `/opt`, `/srv`, etc.) for config/source files |

### Regex patterns detected

- Plaintext passwords and secrets (`password=`, `secret=`, etc.)
- API keys and auth tokens
- AWS Access Key IDs (`AKIA...`) and Secret Keys
- PEM/OpenSSH private key headers
- Database connection strings (JDBC, MySQL, PostgreSQL, MongoDB, Redis, AMQP)
- HTTP Basic Auth embedded in URLs
- Password hashes — MD5, SHA1, SHA256, NTLM, bcrypt (`$2a$`), SHA-512 (`$6$`)

---

## Requirements

- Python 3.6+
- No external dependencies (stdlib only)
- Root privileges recommended for full coverage (shadow, `/proc`, SUID enumeration)

---

## Usage

```bash
# Full run as root (recommended)
sudo python3 cred_hunter.py

# Fast mode — skips the recursive filesystem walk
sudo python3 cred_hunter.py --fast

# Output as Markdown report to file
sudo python3 cred_hunter.py --format markdown --output report.md

# Output as JSON (useful for parsing/piping into other tools)
sudo python3 cred_hunter.py --format json --output findings.json

# Disable colour output
sudo python3 cred_hunter.py --no-color
```

### Options

| Flag | Description |
|---|---|
| `--output FILE` / `-o` | Write results to a file |
| `--format FORMAT` / `-f` | Output format: `text` (default), `json`, `markdown` |
| `--fast` | Skip slow recursive directory search |
| `--no-color` | Disable ANSI colour output |

---

## Output

Findings are grouped by category and tagged with severity:

| Severity | Examples |
|---|---|
| 🔴 **Critical** | Shadow hashes, private keys, MySQL root no-password, NOPASSWD sudo |
| 🟡 **High** | Plaintext passwords, AWS keys, process environ leaks |
| 🔵 **Medium** | SUID binaries, SQLite databases, connection strings |

Text output is colour-coded in the terminal. JSON and Markdown outputs are suitable for inclusion in pentest reports.

---

## Example output (text mode)

```
╔══════════════════════════════════════════════╗
║           LINUX CREDENTIAL HUNTER           ║
║      For authorised pentest use only        ║
╚══════════════════════════════════════════════╝

  Started : 2026-04-10 09:15:33
  User    : root (uid=0)
  Host    : target-host

[*] Checking specific high-value files...
[*] Checking user home directories...
[*] Checking environment variables and /proc...
...

════════════════════════════════════════════════════════════
  RESULTS  —  47 findings across 9 categories
════════════════════════════════════════════════════════════

Shadow Hashes [CRITICAL]  (3 findings)
────────────────────────────────────────────────────────────
  [critical] /etc/shadow:2
             svcaccount:$6$rounds=656000$...

Private Key [CRITICAL]  (1 finding)
────────────────────────────────────────────────────────────
  [critical] /home/user/.ssh/id_rsa
             Private key present (3247 bytes)
...
```

---

## Notes

- Files larger than 5 MB are skipped during recursive search to avoid excessive memory use.
- A maximum of 50 findings are displayed per category in text mode; all findings are included in JSON/Markdown output.
- The script does not modify any files or make any network connections.

---

## Legal

This tool is intended for use by security professionals on systems they are **explicitly authorised** to test. Unauthorised use may violate the Computer Misuse Act 1990 (UK), the Computer Fraud and Abuse Act (US), and equivalent legislation in other jurisdictions.
