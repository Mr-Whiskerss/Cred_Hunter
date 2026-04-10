#!/usr/bin/env python3
"""
cred_hunter.py - Linux Credential Hunter
For authorized penetration testing and red team assessments only.

Usage:
    sudo python3 cred_hunter.py [OPTIONS]

Options:
    --output FILE       Write results to file (default: stdout)
    --format FORMAT     Output format: text, json, markdown (default: text)
    --fast              Skip slow recursive searches
    --no-color          Disable coloured output
"""

import os
import re
import sys
import json
import stat
import pwd
import grp
import argparse
import subprocess
from pathlib import Path
from datetime import datetime
from collections import defaultdict

# ── Colour helpers ────────────────────────────────────────────────────────────
USE_COLOR = True

def c(text, code): return f"\033[{code}m{text}\033[0m" if USE_COLOR else text
RED    = lambda t: c(t, "91")
GREEN  = lambda t: c(t, "92")
YELLOW = lambda t: c(t, "93")
CYAN   = lambda t: c(t, "96")
BOLD   = lambda t: c(t, "1")
DIM    = lambda t: c(t, "2")

# ── Regex patterns ─────────────────────────────────────────────────────────────
PATTERNS = {
    "Generic Password":     re.compile(r'(?i)pass(?:word|wd|phrase)?\s*[=:]\s*["\']?([^\s"\']{4,})', re.I),
    "Generic Secret":       re.compile(r'(?i)secret\s*[=:]\s*["\']?([^\s"\']{4,})', re.I),
    "API Key":              re.compile(r'(?i)(?:api[_-]?key|apikey)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{16,})', re.I),
    "Token":                re.compile(r'(?i)(?:auth[_-]?token|bearer|access[_-]?token)\s*[=:]\s*["\']?([A-Za-z0-9_\-\.]{16,})', re.I),
    "AWS Access Key":       re.compile(r'(?i)(AKIA[0-9A-Z]{16})'),
    "AWS Secret Key":       re.compile(r'(?i)aws[_-]?secret[_-]?(?:access[_-]?)?key\s*[=:]\s*["\']?([A-Za-z0-9/+=]{40})', re.I),
    "Private Key Header":   re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----'),
    "Connection String":    re.compile(r'(?i)(?:jdbc|mysql|postgresql|mongodb|redis|amqp)://[^\s"\'<>]+', re.I),
    "Basic Auth URL":       re.compile(r'(?i)https?://[^:@\s]+:[^@\s]+@[^\s]+', re.I),
    "Email+Pass":           re.compile(r'(?i)[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[\s:,]+(?:pass(?:word)?|pwd)\s*[=:]\s*(\S+)', re.I),
    "Hash (MD5)":           re.compile(r'\b([a-fA-F0-9]{32})\b'),
    "Hash (SHA1)":          re.compile(r'\b([a-fA-F0-9]{40})\b'),
    "Hash (SHA256)":        re.compile(r'\b([a-fA-F0-9]{64})\b'),
    "Hash (NTLM/bcrypt)":   re.compile(r'(\$(?:1|2[abxy]|5|6)\$[^\s:]{20,})'),
}

# ── File targets ───────────────────────────────────────────────────────────────
SPECIFIC_FILES = [
    "/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow",
    "/etc/master.passwd",
    "/etc/pam.d/common-password",
    "/etc/fstab",
    "/root/.bash_history", "/root/.zsh_history", "/root/.sh_history",
    "/root/.mysql_history", "/root/.psql_history",
    "/root/.netrc",
    "/root/.ssh/id_rsa", "/root/.ssh/id_ecdsa", "/root/.ssh/id_ed25519",
    "/root/.ssh/authorized_keys", "/root/.ssh/known_hosts", "/root/.ssh/config",
    "/proc/1/environ",
    "/var/log/auth.log", "/var/log/secure",
    "/etc/mysql/my.cnf", "/etc/mysql/mysql.conf.d/mysqld.cnf",
    "/etc/postgresql/*/main/pg_hba.conf",
    "/var/lib/pgsql/data/pg_hba.conf",
    "/etc/redis/redis.conf",
    "/etc/mongod.conf",
    "/etc/apache2/htpasswd", "/etc/nginx/.htpasswd",
    "/usr/share/snmp/snmpd.conf", "/etc/snmp/snmpd.conf",
]

HOME_RELATIVE_FILES = [
    ".bash_history", ".zsh_history", ".sh_history", ".fish_history",
    ".mysql_history", ".psql_history", ".python_history",
    ".netrc", ".pgpass", ".my.cnf", ".git-credentials",
    ".aws/credentials", ".aws/config",
    ".config/gcloud/credentials.db", ".config/gcloud/application_default_credentials.json",
    ".kube/config",
    ".ssh/id_rsa", ".ssh/id_ecdsa", ".ssh/id_ed25519",
    ".ssh/config", ".ssh/authorized_keys",
    ".docker/config.json",
    ".npmrc", ".pypirc", ".config/pip/pip.conf",
    ".config/htop/htoprc",  # sometimes leaks env
    ".thunderbird/*/logins.json", ".mozilla/firefox/*/logins.json",
    ".config/chromium/*/Login Data", ".config/google-chrome/*/Login Data",
]

SEARCH_DIRS = [
    "/var/www", "/srv", "/opt", "/home", "/root",
    "/etc", "/tmp", "/var/backups",
    "/var/log",
]

SEARCH_EXTENSIONS = {
    ".conf", ".cfg", ".config", ".ini", ".env", ".envrc",
    ".yaml", ".yml", ".toml", ".json",
    ".xml", ".properties",
    ".php", ".py", ".rb", ".pl", ".sh", ".bash",
    ".js", ".ts", ".java", ".go", ".cs",
    ".txt", ".log", ".bak", ".old", ".orig", ".backup",
    ".sql", ".dump",
    ".key", ".pem", ".crt", ".p12", ".pfx",
}

SKIP_DIRS = {
    "/proc", "/sys", "/dev", "/run", "/snap",
    "/usr/lib", "/usr/share/doc", "/usr/share/man",
    "/lib", "/lib64", "/boot",
}

MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB

# ── Results store ──────────────────────────────────────────────────────────────
results = defaultdict(list)

def add_result(category, source, detail, severity="medium"):
    results[category].append({
        "source": source,
        "detail": detail,
        "severity": severity,
        "ts": datetime.now().isoformat(),
    })

# ── Helpers ────────────────────────────────────────────────────────────────────
def readable(path):
    try:
        return os.access(path, os.R_OK) and os.path.isfile(path)
    except Exception:
        return False

def read_file(path, max_bytes=MAX_FILE_SIZE):
    try:
        with open(path, "rb") as f:
            raw = f.read(max_bytes)
        # Try UTF-8, fall back to latin-1
        try:
            return raw.decode("utf-8", errors="ignore")
        except Exception:
            return raw.decode("latin-1", errors="ignore")
    except PermissionError:
        return None
    except Exception:
        return None

def file_world_readable(path):
    try:
        s = os.stat(path)
        return bool(s.st_mode & stat.S_IROTH)
    except Exception:
        return False

def run(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, stderr=subprocess.DEVNULL,
                                       timeout=10).decode(errors="ignore")
    except Exception:
        return ""

def banner():
    print(BOLD(CYAN("""
╔══════════════════════════════════════════════╗
║           LINUX CREDENTIAL HUNTER           ║
║      For authorised pentest use only        ║
╚══════════════════════════════════════════════╝
""")))
    print(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  User    : {pwd.getpwuid(os.getuid()).pw_name} (uid={os.getuid()})")
    print(f"  Host    : {run('hostname').strip()}\n")

# ── Check sections ─────────────────────────────────────────────────────────────

def check_specific_files():
    print(BOLD("[*] Checking specific high-value files..."))
    for path in SPECIFIC_FILES:
        # expand globs
        expanded = [str(p) for p in Path("/").glob(path.lstrip("/"))] if "*" in path else [path]
        for p in expanded:
            if not readable(p):
                continue
            content = read_file(p)
            if content is None:
                continue

            # Special handling for shadow
            if "shadow" in p:
                for line in content.splitlines():
                    parts = line.split(":")
                    if len(parts) >= 2 and parts[1] not in ("*", "!", "", "x"):
                        add_result("Shadow Hashes", p, f"{parts[0]}:{parts[1]}", "critical")
                continue

            # Special handling for history files
            if "history" in p:
                for line in content.splitlines():
                    if re.search(r'(?i)(pass|secret|key|token|pwd)', line):
                        add_result("Shell History (credentials)", p, line.strip(), "high")
                continue

            # Special handling for private keys
            if re.search(r'id_rsa|id_ecdsa|id_ed25519|\.pem|\.key', p):
                if "PRIVATE KEY" in content:
                    add_result("Private Key", p, f"Private key present ({os.path.getsize(p)} bytes)", "critical")
                continue

            # Scan for patterns
            scan_content_for_patterns(p, content)

def check_home_dirs():
    print(BOLD("[*] Checking user home directories..."))
    try:
        users = pwd.getpwall()
    except Exception:
        return
    for user in users:
        home = user.pw_dir
        if not os.path.isdir(home):
            continue
        for rel in HOME_RELATIVE_FILES:
            full = os.path.join(home, rel)
            # glob expansion
            if "*" in full:
                for p in Path("/").glob(full.lstrip("/")):
                    _check_home_file(str(p))
            else:
                _check_home_file(full)

def _check_home_file(path):
    if not readable(path):
        return
    content = read_file(path)
    if not content:
        return
    if "Private Key" in content or "PRIVATE KEY" in content:
        add_result("Private Key", path, "Private key material found", "critical")
    scan_content_for_patterns(path, content)

def check_env_and_proc():
    print(BOLD("[*] Checking environment variables and /proc..."))
    # Current process env
    for k, v in os.environ.items():
        if re.search(r'(?i)(pass|secret|key|token|api|pwd|auth)', k):
            add_result("Environment Variable", "os.environ", f"{k}={v}", "high")

    # /proc/*/environ for all accessible processes
    for pid_dir in Path("/proc").iterdir():
        if not pid_dir.name.isdigit():
            continue
        env_file = pid_dir / "environ"
        content = read_file(str(env_file))
        if not content:
            continue
        for entry in content.split("\x00"):
            if "=" not in entry:
                continue
            k, _, v = entry.partition("=")
            if re.search(r'(?i)(pass|secret|key|token|api|pwd|auth)', k) and v:
                add_result("Process Environ", str(env_file),
                           f"PID {pid_dir.name}: {k}={v}", "high")

def check_databases():
    print(BOLD("[*] Checking local database credentials..."))
    # MySQL root with no password
    out = run("mysql -u root --connect-timeout=3 -e 'SELECT user,host FROM mysql.user;' 2>&1")
    if "user" in out.lower() and "error" not in out.lower():
        add_result("MySQL", "mysql CLI", "root login with NO password succeeded", "critical")

    # PostgreSQL peer auth
    out = run("psql -U postgres -c '\\du' 2>&1")
    if "postgres" in out.lower() and "error" not in out.lower():
        add_result("PostgreSQL", "psql CLI", "postgres peer auth succeeded", "high")

    # Check for SQLite databases
    for search_dir in ["/var/www", "/opt", "/home", "/root", "/srv"]:
        if not os.path.isdir(search_dir):
            continue
        out = run(f"find {search_dir} -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null")
        for db in out.splitlines():
            db = db.strip()
            if db and readable(db):
                add_result("SQLite DB", db, f"SQLite database found ({os.path.getsize(db)} bytes)", "medium")

def check_world_readable_sensitive():
    print(BOLD("[*] Checking world-readable sensitive files..."))
    sensitive_names = [
        "/etc/shadow", "/etc/gshadow",
    ]
    for p in sensitive_names:
        if os.path.exists(p) and file_world_readable(p):
            add_result("Permissions", p, "World-readable sensitive file!", "critical")

def check_suid_sgid():
    print(BOLD("[*] Finding SUID/SGID binaries..."))
    out = run("find / -xdev -perm /4000 -o -perm /2000 2>/dev/null")
    for line in out.splitlines():
        line = line.strip()
        if line:
            add_result("SUID/SGID", line, "SUID or SGID binary", "medium")

def check_sudo():
    print(BOLD("[*] Checking sudo configuration..."))
    out = run("sudo -l 2>/dev/null")
    if out.strip():
        for line in out.splitlines():
            if re.search(r'(?i)(nopasswd|all)', line):
                add_result("Sudo", "sudo -l", line.strip(), "critical")

def check_cron():
    print(BOLD("[*] Checking cron jobs for credentials..."))
    cron_paths = [
        "/etc/crontab", "/etc/cron.d/", "/var/spool/cron/",
        "/var/spool/cron/crontabs/",
    ]
    for p in cron_paths:
        if os.path.isdir(p):
            for f in Path(p).iterdir():
                if readable(str(f)):
                    content = read_file(str(f))
                    if content:
                        scan_content_for_patterns(str(f), content)
        elif readable(p):
            content = read_file(p)
            if content:
                scan_content_for_patterns(p, content)

def check_network_configs():
    print(BOLD("[*] Checking network/VPN configs..."))
    net_paths = [
        "/etc/openvpn/", "/etc/wireguard/",
        "/etc/network/interfaces", "/etc/NetworkManager/",
    ]
    for p in net_paths:
        if os.path.isdir(p):
            for f in Path(p).rglob("*"):
                if f.is_file() and readable(str(f)):
                    content = read_file(str(f))
                    if content:
                        scan_content_for_patterns(str(f), content)
        elif readable(p):
            content = read_file(p)
            if content:
                scan_content_for_patterns(p, content)

def recursive_search(fast=False):
    print(BOLD("[*] Recursive file content search..."))
    visited = set()
    for base in SEARCH_DIRS:
        if not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base, followlinks=False):
            # Prune skip dirs
            dirs[:] = [d for d in dirs
                       if os.path.join(root, d) not in SKIP_DIRS
                       and not d.startswith(".")]
            for fname in files:
                fpath = os.path.join(root, fname)
                if fpath in visited:
                    continue
                visited.add(fpath)
                ext = Path(fname).suffix.lower()
                if ext not in SEARCH_EXTENSIONS and fname not in {
                    ".env", ".envrc", "Makefile", "Dockerfile",
                    "docker-compose.yml", "docker-compose.yaml",
                    "Vagrantfile", ".htpasswd",
                }:
                    continue
                if not readable(fpath):
                    continue
                try:
                    if os.path.getsize(fpath) > MAX_FILE_SIZE:
                        continue
                except Exception:
                    continue
                content = read_file(fpath)
                if content:
                    scan_content_for_patterns(fpath, content)

def scan_content_for_patterns(path, content):
    for pattern_name, pattern in PATTERNS.items():
        for match in pattern.finditer(content):
            lineno = content[:match.start()].count("\n") + 1
            snippet = match.group(0)[:120]
            sev = "critical" if "Private Key" in pattern_name or "Shadow" in pattern_name \
                else "high" if "AWS" in pattern_name or "Password" in pattern_name \
                else "medium"
            add_result(pattern_name, f"{path}:{lineno}", snippet, sev)

# ── Output ─────────────────────────────────────────────────────────────────────

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEV_COLOR = {
    "critical": RED,
    "high": YELLOW,
    "medium": CYAN,
    "low": DIM,
    "info": DIM,
}

def print_results():
    total = sum(len(v) for v in results.values())
    print(f"\n{BOLD('═' * 60)}")
    print(BOLD(f"  RESULTS  —  {total} findings across {len(results)} categories"))
    print(BOLD('═' * 60))
    for category in sorted(results, key=lambda c: min(SEV_ORDER.get(r["severity"], 9) for r in results[c])):
        items = results[category]
        worst = min(SEV_ORDER.get(r["severity"], 9) for r in items)
        worst_name = [k for k, v in SEV_ORDER.items() if v == worst][0]
        label = SEV_COLOR.get(worst_name, DIM)(f"[{worst_name.upper()}]")
        print(f"\n{BOLD(category)} {label}  ({len(items)} finding{'s' if len(items)>1 else ''})")
        print("─" * 60)
        for item in items[:50]:  # cap display at 50 per category
            sev_str = SEV_COLOR.get(item["severity"], DIM)(f"[{item['severity']}]")
            print(f"  {sev_str} {GREEN(item['source'])}")
            print(f"         {item['detail'][:120]}")
        if len(items) > 50:
            print(f"  ... and {len(items)-50} more")

def results_to_json():
    return json.dumps({
        "meta": {
            "tool": "cred_hunter.py",
            "timestamp": datetime.now().isoformat(),
            "user": pwd.getpwuid(os.getuid()).pw_name,
            "hostname": run("hostname").strip(),
        },
        "findings": results,
    }, indent=2, default=str)

def results_to_markdown():
    lines = [
        "# Credential Hunt Report",
        f"**Date:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**User:** {pwd.getpwuid(os.getuid()).pw_name}  ",
        f"**Host:** {run('hostname').strip()}  ",
        "",
    ]
    for category, items in results.items():
        lines.append(f"## {category}")
        lines.append(f"*{len(items)} finding(s)*\n")
        lines.append("| Severity | Source | Detail |")
        lines.append("|----------|--------|--------|")
        for item in items[:50]:
            lines.append(f"| {item['severity']} | `{item['source']}` | `{item['detail'][:80]}` |")
        lines.append("")
    return "\n".join(lines)

# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    global USE_COLOR

    parser = argparse.ArgumentParser(description="Linux Credential Hunter")
    parser.add_argument("--output", "-o", help="Output file path")
    parser.add_argument("--format", "-f", choices=["text", "json", "markdown"], default="text")
    parser.add_argument("--fast", action="store_true", help="Skip slow recursive search")
    parser.add_argument("--no-color", action="store_true", help="Disable colour output")
    args = parser.parse_args()

    if args.no_color or args.output:
        USE_COLOR = False

    banner()

    check_specific_files()
    check_home_dirs()
    check_env_and_proc()
    check_databases()
    check_world_readable_sensitive()
    check_suid_sgid()
    check_sudo()
    check_cron()
    check_network_configs()

    if not args.fast:
        recursive_search()
    else:
        print(YELLOW("[!] Skipping recursive search (--fast mode)"))

    if args.format == "json":
        output = results_to_json()
    elif args.format == "markdown":
        output = results_to_markdown()
    else:
        print_results()
        output = None

    if args.output:
        with open(args.output, "w") as f:
            if output:
                f.write(output)
            else:
                # Re-render as text to file (no colour)
                f.write(results_to_markdown())
        print(f"\n[+] Results written to {args.output}")
    elif output:
        print(output)

    total = sum(len(v) for v in results.values())
    crit  = sum(1 for items in results.values() for r in items if r["severity"] == "critical")
    print(f"\n[+] Done. {total} findings ({crit} critical)")

if __name__ == "__main__":
    main()
