# Cred Hunter

> **For authorised penetration testing and red team assessments only.**  
> Do not run against systems you do not have explicit written permission to test.

A cross-platform credential hunting toolkit for post-exploitation and local privilege escalation assessments. Searches the filesystem, registry, running processes, environment variables, and local services for exposed credentials, private keys, and password hashes.

| Script | Platform | Language |
|---|---|---|
| `cred_hunter.py` | Linux | Python 3 |
| `cred_hunter.ps1` | Windows | PowerShell 5.1+ |

---

## Linux — `cred_hunter.py`

### What it checks

| Category | Detail |
|---|---|
| **System files** | `/etc/shadow`, `/etc/passwd`, `/etc/fstab`, `/etc/mysql/`, `/etc/redis/`, etc. |
| **SSH keys** | All user `~/.ssh/` private keys (RSA, ECDSA, Ed25519) |
| **Shell history** | bash, zsh, fish, mysql, psql history scanned for credential patterns |
| **Browser stores** | Firefox `logins.json`, Chrome/Chromium `Login Data` |
| **Cloud credentials** | `~/.aws/credentials`, `~/.config/gcloud/`, `~/.kube/config` |
| **Process memory** | `/proc/*/environ` — own processes always; all processes as root |
| **Environment vars** | Current session env for password/key/token/secret variables |
| **Databases** | MySQL root no-password, PostgreSQL peer auth, SQLite DB discovery |
| **Sudo rules** | `sudo -l` for `NOPASSWD` misconfigurations |
| **Cron jobs** | `/etc/cron*`, `/var/spool/cron/`, `crontab -l` scanned for credentials |
| **Network/VPN** | OpenVPN, WireGuard, NetworkManager config files |
| **Docker** | `~/.docker/config.json`, running container environments via `docker inspect` |
| **Git repos** | `.git/config` files scanned for embedded credentials |
| **Recursive scan** | `/var/www`, `/opt`, `/srv`, `/etc`, `/tmp`, `~` — config/source/log files |

### Regex patterns detected

- Plaintext passwords and secrets
- API keys and auth tokens
- AWS Access Key IDs (`AKIA...`) and Secret Keys
- PEM/OpenSSH private key headers
- Database connection strings (JDBC, MySQL, PostgreSQL, MongoDB, Redis, AMQP)
- HTTP Basic Auth embedded in URLs
- Password hashes — MD5, SHA1, SHA256, bcrypt (`$2a$`), SHA-512 (`$6$`)

### Requirements

- Python 3.6+
- No external dependencies (stdlib only)
- Root recommended for full coverage; gracefully degrades as a standard user

### Usage

```bash
# Full run as root
sudo python3 cred_hunter.py

# Standard user (own home/processes only)
python3 cred_hunter.py

# Fast mode — skip recursive filesystem walk
python3 cred_hunter.py --fast

# Markdown report to file
python3 cred_hunter.py --format markdown --output report.md

# JSON output
python3 cred_hunter.py --format json --output findings.json

# No colour (for piping / logging)
python3 cred_hunter.py --no-color
```

### Options

| Flag | Description |
|---|---|
| `--output FILE` / `-o` | Write results to a file |
| `--format FORMAT` / `-f` | Output format: `text` (default), `json`, `markdown` |
| `--fast` | Skip recursive directory search |
| `--no-color` | Disable ANSI colour output |

---

## Windows — `cred_hunter.ps1`

### What it checks

| Category | Detail |
|---|---|
| **Registry** | Winlogon autologon passwords, VNC stored passwords, SNMP community strings, PuTTY/WinSCP sessions |
| **Unattended install files** | `Unattend.xml`, `autounattend.xml`, `sysprep.inf` — password fields |
| **PowerShell history** | `ConsoleHost_history.txt` for all accessible user profiles |
| **Credential files** | AWS, Azure, GCloud, Kubernetes, SSH keys, `.git-credentials`, Docker, FileZilla, WinSCP, MobaXterm |
| **SAM/SYSTEM backups** | `C:\Windows\repair\` and `RegBack\` — accessible backup hive detection |
| **Credential Manager** | `cmdkey /list` output + DPAPI blob enumeration |
| **Environment variables** | All environment variables matching credential patterns |
| **IIS / web configs** | `web.config`, `appsettings.json`, `wp-config.php`, `.env`, `database.yml`, etc. |
| **Scheduled tasks** | Task command lines and XML files scanned for embedded passwords |
| **WiFi passwords** | All saved WLAN profiles extracted via `netsh wlan show profile key=clear` |
| **Browser stores** | Chrome, Edge, Brave, Firefox, Opera Login Data DBs flagged for extraction |
| **GPP cpassword** | MS14-025 — `cpassword` attributes in SYSVOL Group Policy Preferences |
| **Recursive scan** | User profile, AppData, Program Files, ProgramData, web roots, temp dirs |

### Regex patterns detected

- Plaintext passwords and secrets
- API keys and auth tokens
- AWS Access Key IDs and Secret Keys
- PEM/OpenSSH private key headers
- Database connection strings (JDBC, MSSQL, MySQL, MongoDB, Redis)
- HTTP Basic Auth embedded in URLs
- NTLM hash pairs
- MD5, SHA1, SHA256 hashes
- `net use` and `runas` commands with inline passwords

### Requirements

- PowerShell 5.1+
- No external modules required
- Administrator recommended for full coverage; gracefully degrades as a standard user

### Usage

```powershell
# Standard run
.\cred_hunter.ps1

# Fast mode — skip recursive scan
.\cred_hunter.ps1 -Fast

# JSON output for reporting
.\cred_hunter.ps1 -Format json -Output results.json

# CSV output
.\cred_hunter.ps1 -Format csv -Output results.csv

# No colour output
.\cred_hunter.ps1 -NoColor

# Bypass execution policy if needed
powershell -ExecutionPolicy Bypass -File .\cred_hunter.ps1
```

### Options

| Flag | Description |
|---|---|
| `-Output <file>` | Write results to a file |
| `-Format <format>` | Output format: `text` (default), `json`, `csv` |
| `-Fast` | Skip recursive filesystem search |
| `-NoColor` | Disable coloured output |

---

## Severity levels

| Severity | Examples |
|---|---|
| 🔴 **Critical** | Shadow hashes, private keys, SAM/SYSTEM backups, GPP cpassword, MySQL root no-password, NOPASSWD sudo, AWS keys |
| 🟡 **High** | Plaintext passwords, tokens, process environ leaks, WiFi passwords, DPAPI blobs, PS history |
| 🔵 **Medium** | SUID binaries, SQLite databases, connection strings, Credential Manager entries |

---

## Output formats

| Format | Use case |
|---|---|
| `text` | Interactive terminal use, colour-coded by severity |
| `json` | Parsing, SIEM ingestion, chaining with other tools |
| `markdown` / `csv` | Pentest report appendices, spreadsheet import |

Skipped paths (permission denied) are tracked and included in all output formats. The summary line always shows total findings, critical count, and skipped path count.

---

## Notes

- Files larger than 5 MB are skipped during recursive search.
- A maximum of 50 findings are displayed per category in text mode; all findings are included in JSON/CSV/Markdown output.
- Neither script modifies any files or makes network connections (except GPP check which reads SYSVOL).
- Both scripts are designed to fail gracefully on permission errors rather than crash.

---

## Legal

This tool is intended for use by security professionals on systems they are **explicitly authorised** to test. Unauthorised use may violate the Computer Misuse Act 1990 (UK), the Computer Fraud and Abuse Act (US), and equivalent legislation in other jurisdictions.
