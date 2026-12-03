"""Turn raw log lines into normalized events.

parse_program_message() handles messages whose program is known (journal,
syslog, syslog-format files). It returns None for messages that carry no
security meaning, so the journal collector can skip routine noise.
"""
import ipaddress
import re
import time
from datetime import datetime
from urllib.parse import unquote_plus

SSH_PROGRAMS = {"sshd", "sshd-session", "sshd-auth"}


def clean_ip(value):
    """Return a normalized IP string, or None if value is not an IP."""
    if not value:
        return None
    value = value.strip().strip("[]")
    if value.startswith("::ffff:") and "." in value:
        value = value[7:]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def _ev(category, action, outcome="info", severity="info", **kw):
    ev = {"category": category, "action": action, "outcome": outcome, "severity": severity}
    ev.update({k: v for k, v in kw.items() if v not in (None, "")})
    if "src_ip" in ev:
        ev["src_ip"] = clean_ip(ev["src_ip"])
        if not ev["src_ip"]:
            del ev["src_ip"]
    for k in ("src_port", "dst_port"):
        if k in ev:
            try:
                ev[k] = int(ev[k])
            except (TypeError, ValueError):
                del ev[k]
    return ev


# ---------- sshd ----------

_SSH = [
    (re.compile(r"Failed (?P<method>[\w/-]+) for (?:invalid user )?(?P<user>.*?) from (?P<ip>\S+) port (?P<port>\d+)"),
     lambda m: _ev("auth", "login", "failure", "low", user=m["user"], src_ip=m["ip"], src_port=m["port"], dst_port=22)),
    (re.compile(r"Invalid user (?P<user>.*?) from (?P<ip>\S+)(?: port (?P<port>\d+))?"),
     lambda m: _ev("auth", "invalid_user", "failure", "low", user=m["user"] or None, src_ip=m["ip"], src_port=m["port"], dst_port=22)),
    (re.compile(r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>.*?) from (?P<ip>\S+) port (?P<port>\d+)"),
     lambda m: _ev("auth", "max_attempts", "failure", "medium", user=m["user"], src_ip=m["ip"], src_port=m["port"], dst_port=22)),
    (re.compile(r"Accepted (?P<method>[\w/-]+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"),
     lambda m: _ev("auth", "login", "success", "info", user=m["user"], src_ip=m["ip"], src_port=m["port"], dst_port=22)),
    (re.compile(r"Did not receive identification string from (?P<ip>\S+)(?: port (?P<port>\d+))?"),
     lambda m: _ev("network", "probe", "info", "low", src_ip=m["ip"], src_port=m["port"], dst_port=22)),
    (re.compile(r"banner exchange: Connection from (?P<ip>\S+) port (?P<port>\d+): invalid format"),
     lambda m: _ev("network", "probe", "info", "low", src_ip=m["ip"], src_port=m["port"], dst_port=22)),
    (re.compile(r"(?:Connection (?:closed|reset)|Disconnected) by (?:authenticating|invalid) user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)"),
     lambda m: _ev("auth", "disconnect", "info", "info", user=m["user"], src_ip=m["ip"], src_port=m["port"], dst_port=22)),
]

# ---------- PAM / sudo / su / accounts ----------

_PAM_AUTH_FAIL = re.compile(r"pam_unix\((?P<svc>[\w.-]+):auth\): authentication failure;(?P<kv>.*)")
_PAM_SESSION = re.compile(r"pam_unix\((?P<svc>[\w.-]+):session\): session opened for user (?P<user>[^\s(]+)")
_SUDO_CMD = re.compile(r"^\s*(?P<user>\S+) : (?P<body>.*?COMMAND=(?P<cmd>.*))$")
_KV = re.compile(r"(\w+)=(\S*)")
_FAILED_SU = re.compile(r"FAILED SU \(to (?P<target>\S+)\) (?P<user>\S+)")

INTERACTIVE_SESSION_SERVICES = {"gdm-password", "login", "su", "su-l", "gdm-autologin", "cockpit"}

_ACCOUNT = [
    (re.compile(r"new user: name=(?P<user>[^,\s]+)"), "user_created"),
    (re.compile(r"new group: name=(?P<user>[^,\s]+)"), "group_created"),
    (re.compile(r"delete user '(?P<user>[^']+)'"), "user_deleted"),
    (re.compile(r"(?:add|added) '?(?P<user>[^'\s]+)'? to (?:shadow )?group '?(?P<group>[^'\s]+)'?"), "group_membership"),
    (re.compile(r"change user '(?P<user>[^']+)'"), "user_modified"),
    (re.compile(r"password changed for (?P<user>\S+)"), "password_changed"),
    (re.compile(r"delete group '(?P<user>[^']+)'"), "group_deleted"),
]

# ---------- kernel firewall log (firewalld LogDenied) ----------

_FW = re.compile(r"SRC=(?P<src>\S+) DST=(?P<dst>\S+).*?PROTO=(?P<proto>\w+)(?:.*?SPT=(?P<spt>\d+) DPT=(?P<dpt>\d+))?")


def _pam_kv(text):
    return {k: v for k, v in _KV.findall(text)}


def parse_program_message(program, message):
    """Return a partial event dict for a known program's message, or None."""
    if not message:
        return None
    prog = (program or "").rstrip("]").strip()
    msg = message.strip()

    if prog in SSH_PROGRAMS:
        if msg.startswith("pam_unix(sshd:auth)"):
            return None   # duplicate of the sshd "Failed password" line
        for rx, build in _SSH:
            m = rx.search(msg)
            if m:
                return build(m)
        return None

    m = _PAM_AUTH_FAIL.search(msg)
    if m:
        svc = m["svc"]
        if svc.startswith("sshd"):
            return None
        kv = _pam_kv(m["kv"])
        user = kv.get("user") or kv.get("ruser") or kv.get("logname")
        return _ev("auth", f"{svc}_auth", "failure", "low", user=user,
                   src_ip=kv.get("rhost"), message=f"{svc} authentication failure for {user or 'unknown user'}")

    m = _FAILED_SU.search(msg)
    if m:
        return None   # duplicate of pam_unix(su:auth) failure

    if prog == "sudo":
        if "NOT in sudoers" in msg or "user NOT authorized" in msg:
            user = msg.split(":", 1)[0].strip()
            return _ev("privilege", "sudo_denied", "failure", "high", user=user)
        if "incorrect password attempt" in msg or "a password is required" in msg:
            return None   # per-attempt PAM lines already counted
        m = _SUDO_CMD.search(msg)
        if m:
            target = _pam_kv(m["body"]).get("USER", "root")
            return _ev("privilege", "sudo", "success", "info", user=m["user"],
                       message=f"{m['user']} ran as {target}: {m['cmd']}")
        return None

    m = _PAM_SESSION.search(msg)
    if m:
        if m["svc"] in INTERACTIVE_SESSION_SERVICES:
            return _ev("auth", f"{m['svc']}_session", "success", "info", user=m["user"],
                       message=f"{m['svc']} session opened for {m['user']}")
        return None

    if prog in {"useradd", "userdel", "usermod", "groupadd", "groupdel", "gpasswd",
                "passwd", "chpasswd", "groupmod"}:
        for rx, action in _ACCOUNT:
            m = rx.search(msg)
            if m:
                ev = _ev("account", action, "success", "medium", user=m["user"])
                if action == "group_membership":
                    ev["message"] = f"{m['user']} added to group {m['group']}"
                    if m["group"] in ("wheel", "sudo", "root", "adm"):
                        ev["severity"] = "high"
                return ev
        return None

    if prog == "kernel" and "SRC=" in msg and "DST=" in msg:
        m = _FW.search(msg)
        if m:
            return _ev("network", "firewall_drop", "failure", "low", src_ip=m["src"],
                       src_port=m["spt"], dst_port=m["dpt"],
                       message=f"Firewall dropped {m['proto']} {m['src']} → {m['dst']}:{m['dpt'] or '-'}")
    return None


# ---------- syslog wire format ----------

_RFC5424 = re.compile(r"^<(?P<pri>\d{1,3})>1 (?P<ts>\S+) (?P<host>\S+) (?P<app>\S+) (?P<pid>\S+) (?P<msgid>\S+) (?P<sd>-|(?:\[.*?\])+) ?(?P<msg>.*)$", re.S)
_RFC3164 = re.compile(r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d) (?:(?P<host>[\w.\-:]+) )?(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$", re.S)
_TAG_ONLY = re.compile(r"^(?:<(?P<pri>\d{1,3})>)(?P<tag>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$", re.S)

PRI_SEVERITY = {0: "critical", 1: "critical", 2: "critical", 3: "high", 4: "medium"}


def parse_syslog_line(line, default_host=None):
    """Parse an RFC 3164 / RFC 5424 / plain syslog-file line."""
    line = line.rstrip("\r\n\x00")
    pri = host = program = None
    msg = line
    m = _RFC5424.match(line)
    if m:
        pri, host, program, msg = m["pri"], m["host"], m["app"], m["msg"]
    else:
        m = _RFC3164.match(line) or _TAG_ONLY.match(line)
        if m:
            pri = m["pri"]
            host = m.groupdict().get("host")
            program, msg = m["tag"], m["msg"]
    if msg.startswith("\ufeff"):
        msg = msg[1:]
    if host in (None, "-"):
        host = default_host
    if program == "-":
        program = None

    sev = "info"
    if pri is not None:
        sev = PRI_SEVERITY.get(int(pri) % 8, "info")

    ev = parse_program_message(program, msg)
    if ev is None:
        ev = _ev("log", "message", "info", sev)
    ev.setdefault("message", msg)
    ev["host"] = host
    ev["program"] = program
    ev["raw"] = line[:4000]
    return ev


# ---------- web access logs (combined / common) ----------

_WEB = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]*))?" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')

WEB_ATTACK_PATTERNS = [
    (re.compile(r"\.\./|%2e%2e(?:%2f|/)", re.I), "path traversal"),
    (re.compile(r"/etc/passwd|/proc/self/environ|win\.ini", re.I), "sensitive file access"),
    (re.compile(r"(?:union(?:\s|%20|\+)+select|'(?:\s|%20|\+)*or(?:\s|%20|\+)*'?1'?=|sleep\(\d|information_schema)", re.I), "SQL injection"),
    (re.compile(r"<script|%3cscript|javascript:|onerror=", re.I), "cross-site scripting"),
    (re.compile(r"/\.env\b|/\.git/|/wp-config\.php|/config\.php\.bak|/\.aws/", re.I), "secrets probing"),
    (re.compile(r"\$\{jndi:|%24%7bjndi", re.I), "Log4Shell"),
    (re.compile(r"/cgi-bin/.*(?:;|%3b)|/bin/(?:ba)?sh|cmd\.exe", re.I), "command injection"),
    (re.compile(r"/(?:wp-login\.php|xmlrpc\.php|phpmyadmin|boaform|HNAP1|actuator/env)", re.I), "scanner probe"),
]

UA_SCANNERS = re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|gobuster|dirbuster|wpscan|acunetix", re.I)


def parse_web_line(line):
    m = _WEB.match(line)
    if not m:
        return None
    status = int(m["status"])
    path, ua = m["path"], m["ua"] or ""
    ev = _ev("web", "request", "failure" if status >= 400 else "success",
             "low" if status >= 400 else "info",
             src_ip=m["ip"], user=None if m["user"] == "-" else m["user"],
             message=f'{m["method"]} {path} → {status}', raw=line[:4000])
    try:
        ev["ts"] = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z").timestamp()
    except ValueError:
        pass
    decoded = unquote_plus(unquote_plus(path))   # catch single- and double-encoded payloads
    for rx, label in WEB_ATTACK_PATTERNS:
        if rx.search(path) or rx.search(decoded):
            ev.update(action="exploit_pattern", severity="high",
                      message=f'{label}: {m["method"]} {path} → {status}')
            break
    else:
        if UA_SCANNERS.search(ua):
            ev.update(action="exploit_pattern", severity="medium",
                      message=f'scanner user-agent ({ua[:60]}): {m["method"]} {path} → {status}')
    return ev


def parse_file_line(line, fmt="auto", default_host=None):
    line = line.rstrip("\n")
    if not line.strip():
        return None
    if fmt in ("auto", "web"):
        ev = parse_web_line(line)
        if ev or fmt == "web":
            return ev or _ev("log", "message", "info", "info", message=line[:2000], raw=line[:4000])
    ev = parse_syslog_line(line, default_host=default_host)
    if fmt == "auto" and ev["category"] == "log" and not ev.get("program"):
        ev["message"] = line[:2000]
    # file timestamps for syslog lines lack a year; keep ingest time
    ev["ts"] = time.time()
    return ev
