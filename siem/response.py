"""Active response: block lists, firewalld enforcement, allowlist, expiry.

Enforcement modes
  app        Blocked IPs are refused by this app: console sign-in, decoy
             sensors and the syslog listener drop them. No root needed.
  firewalld  Additionally adds a runtime firewalld rich rule that rejects
             all traffic from the IP. Needs root (run the app with sudo).
             Runtime rules are re-applied when the app starts.
"""
import ipaddress
import logging
import os
import shutil
import subprocess
import threading
import time

from . import db

log = logging.getLogger("siem.response")

_blocked_cache = {"at": 0.0, "ips": frozenset()}


def is_blocked(ip):
    if not ip:
        return False
    now = time.time()
    if now - _blocked_cache["at"] > 2:
        rows = db.query("SELECT ip FROM blocks WHERE expires IS NULL OR expires > ?", (now,))
        _blocked_cache.update(at=now, ips=frozenset(r["ip"] for r in rows))
    return ip in _blocked_cache["ips"]


def _invalidate():
    _blocked_cache["at"] = 0.0


def allowlisted(ip, cfg=None):
    cfg = cfg or db.get_config()
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in cfg["response"].get("allowlist", []):
        try:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
        except ValueError:
            continue
    return False


def firewalld_status():
    """Describe whether firewalld enforcement can work right now."""
    if not shutil.which("firewall-cmd"):
        return {"available": False, "reason": "firewall-cmd is not installed."}
    if os.geteuid() != 0:
        return {"available": False,
                "reason": "The app is not running as root. Start it with sudo to let it change firewall rules."}
    try:
        r = subprocess.run(["firewall-cmd", "--state"], capture_output=True, text=True, timeout=10)
    except Exception as e:
        return {"available": False, "reason": f"firewall-cmd failed: {e}"}
    if r.returncode != 0:
        return {"available": False, "reason": (r.stdout + r.stderr).strip() or "firewalld is not running."}
    return {"available": True, "reason": "firewalld is running and the app has root privileges."}


def _rich_rule(ip):
    fam = "ipv6" if ipaddress.ip_address(ip).version == 6 else "ipv4"
    return f'rule family="{fam}" source address="{ip}" reject'


def _firewall(op, ip):
    st = firewalld_status()
    if not st["available"]:
        return False, st["reason"]
    try:
        r = subprocess.run(["firewall-cmd", f"--{op}-rich-rule={_rich_rule(ip)}"],
                           capture_output=True, text=True, timeout=15)
    except Exception as e:
        return False, str(e)
    out = (r.stdout + r.stderr).strip()
    if r.returncode == 0 or "ALREADY_ENABLED" in out or "NOT_ENABLED" in out:
        return True, None
    return False, out or f"firewall-cmd exited with {r.returncode}"


def block(ip, reason, actor="auto", alert_id=None, duration=None):
    """Block an IP. Returns (ok, message)."""
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except (ValueError, AttributeError):
        return False, "That is not a valid IP address."
    cfg = db.get_config()
    if allowlisted(ip, cfg):
        return False, f"{ip} is on the allowlist and can't be blocked."
    if duration is None:
        duration = cfg["response"].get("block_duration", 3600)
    now = time.time()
    expires = now + duration if duration else None

    method, enforced, error = "app", 1, None
    if cfg["response"].get("enforcement") == "firewalld":
        ok, err = _firewall("add", ip)
        method = "firewalld" if ok else "app"
        error = None if ok else f"firewalld rule not added: {err}"

    db.execute(
        "INSERT INTO blocks(ip, reason, alert_id, created, expires, created_by, enforced, method, error) "
        "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(ip) DO UPDATE SET reason=excluded.reason, "
        "alert_id=COALESCE(excluded.alert_id, alert_id), created=excluded.created, expires=excluded.expires, "
        "created_by=excluded.created_by, enforced=excluded.enforced, method=excluded.method, error=excluded.error",
        (ip, reason, alert_id, now, expires, actor, enforced, method, error))
    _invalidate()
    db.audit(actor, "block", ip, {"reason": reason, "method": method, "error": error, "duration": duration})
    return True, error or f"{ip} blocked ({'firewalld' if method == 'firewalld' else 'app-level'})."


def unblock(ip, actor="admin", reason="manual"):
    row = db.query_one("SELECT * FROM blocks WHERE ip=?", (ip,))
    if not row:
        return False, "Not blocked."
    if row["method"] == "firewalld":
        ok, err = _firewall("remove", ip)
        if not ok:
            log.warning("could not remove firewalld rule for %s: %s", ip, err)
    db.execute("DELETE FROM blocks WHERE ip=?", (ip,))
    _invalidate()
    db.audit(actor, "unblock", ip, {"reason": reason})
    return True, f"{ip} unblocked."


def auto_respond(alert_id):
    cfg = db.get_config()
    resp = cfg["response"]
    a = db.query_one("SELECT * FROM alerts WHERE id=?", (alert_id,))
    if not a or a["entity_type"] != "ip" or not resp.get("auto_block"):
        return
    if a["rule"] not in resp.get("auto_block_rules", []):
        return
    if allowlisted(a["entity"], cfg):
        db.execute("UPDATE alerts SET note=COALESCE(note || char(10), '') || ? WHERE id=?",
                   ("Auto-block skipped: source is on the allowlist.", alert_id))
        return
    block(a["entity"], a["title"], actor="auto", alert_id=alert_id)


def reapply_firewall_rules():
    cfg = db.get_config()
    if cfg["response"].get("enforcement") != "firewalld":
        return
    for b in db.query("SELECT ip FROM blocks WHERE expires IS NULL OR expires > ?", (time.time(),)):
        ok, err = _firewall("add", b["ip"])
        db.execute("UPDATE blocks SET method=?, error=? WHERE ip=?",
                   ("firewalld" if ok else "app", None if ok else f"firewalld rule not added: {err}", b["ip"]))


class Maintenance(threading.Thread):
    """Expires blocks and enforces retention."""

    def __init__(self):
        super().__init__(daemon=True, name="maintenance")
        self.stop_event = threading.Event()
        self.last_retention = 0.0

    def run(self):
        while not self.stop_event.is_set():
            try:
                now = time.time()
                for b in db.query("SELECT ip FROM blocks WHERE expires IS NOT NULL AND expires <= ?", (now,)):
                    unblock(b["ip"], actor="system", reason="expired")
                if now - self.last_retention > 3600:
                    days = db.get_config().get("retention_days", 30)
                    cutoff = now - days * 86400
                    with db.write_lock:
                        conn = db.connect()
                        conn.execute("DELETE FROM alert_events WHERE event_id IN (SELECT id FROM events WHERE ts < ?)", (cutoff,))
                        conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
                        conn.execute("DELETE FROM alerts WHERE status='resolved' AND last_seen < ?", (cutoff,))
                        conn.execute("DELETE FROM audit WHERE ts < ?", (now - 365 * 86400,))
                        conn.commit()
                    self.last_retention = now
            except Exception:
                log.exception("maintenance error")
            self.stop_event.wait(15)
