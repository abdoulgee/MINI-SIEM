"""Detection engine.

A worker reads newly stored events in id order and evaluates every rule
against each one. Threshold rules count matching events in the rule's
window, measured from the event's own timestamp, so journal backfill is
judged exactly like live traffic. While an alert for the same rule and
entity is still open and recent, new matching events are attached to it as
evidence instead of raising a duplicate.
"""
import json
import logging
import threading
import time

from . import db
from .parsers import SSH_PROGRAMS

log = logging.getLogger("siem.detection")

SEVERITIES = ("low", "medium", "high", "critical")

RULE_INFO = {
    "auth_bruteforce":      ("Authentication brute force", "Repeated failed logins (SSH or forwarded services) from one IP address."),
    "port_scan":            ("Port scan", "One IP touched several decoy ports, or was dropped by the firewall on several ports."),
    "decoy_probe":          ("Decoy port probed", "Any connection to a decoy sensor port. Nothing legitimate uses these ports."),
    "local_auth_failure":   ("Local authentication failures", "Repeated failed sudo, su, or desktop login attempts for one account."),
    "login_after_failures": ("Login after failed attempts", "A remote login succeeded from an IP that had just failed several times."),
    "privilege_denied":     ("Privilege escalation denied", "A user not allowed to use sudo tried to."),
    "account_change":       ("Account change", "A user or group was created, deleted, modified, or had its password changed."),
    "new_listener":         ("New exposed service", "A new TCP port started listening on a non-loopback address."),
    "web_scan":             ("Web scanning", "Many 4xx responses for one client IP in a short window."),
    "web_exploit":          ("Web attack pattern", "A request matched a known attack pattern (traversal, SQLi, XSS, secrets probing…)."),
    "console_bruteforce":   ("Console brute force", "Repeated failed sign-ins to this console from one IP address."),
}

_new_alert_listeners = []


def on_new_alert(fn):
    _new_alert_listeners.append(fn)
    return fn


# ---------- alert storage ----------

def _link(alert_id, event_ids):
    db.connect().executemany(
        "INSERT OR IGNORE INTO alert_events(alert_id, event_id) VALUES (?, ?)",
        [(alert_id, e) for e in event_ids])


def _merge_details(old_json, new):
    """Lists accumulate (ports, usernames seen over the alert's life); scalars take the latest value."""
    try:
        old = json.loads(old_json or "{}")
    except ValueError:
        old = {}
    out = dict(old)
    for k, v in new.items():
        if isinstance(v, list) and isinstance(old.get(k), list):
            merged = list(old[k])
            merged += [x for x in v if x not in merged]
            out[k] = sorted(merged) if all(isinstance(x, int) for x in merged) else merged[:20]
        else:
            out[k] = v
    return out


def upsert_alert(rule, entity, entity_type, title, ev, window, evidence, details=None):
    """Attach to an open recent alert, or create a new one. Returns (id, created)."""
    cfg = db.get_config()["rules"][rule]
    now = time.time()
    with db.write_lock:
        conn = db.connect()
        row = conn.execute(
            "SELECT id, last_seen, details FROM alerts WHERE rule=? AND entity IS ? AND status != 'resolved' "
            "AND last_seen >= ? ORDER BY id DESC LIMIT 1",
            (rule, entity, ev["ts"] - window)).fetchone()
        if row:
            _link(row["id"], [ev["id"]])
            n = conn.execute("SELECT COUNT(*) FROM alert_events WHERE alert_id=?", (row["id"],)).fetchone()[0]
            sets, args = ["last_seen=MAX(last_seen, ?)", "event_count=?", "updated=?"], [ev["ts"], n, now]
            if details:
                sets.append("details=?")
                args.append(json.dumps(_merge_details(row["details"], details)))
            conn.execute(f"UPDATE alerts SET {', '.join(sets)} WHERE id=?", (*args, row["id"]))
            conn.commit()
            return row["id"], False

        ids = [e["id"] for e in evidence] or [ev["id"]]
        first = min([e["ts"] for e in evidence] or [ev["ts"]])
        cur = conn.execute(
            "INSERT INTO alerts(rule, title, severity, entity, entity_type, first_seen, last_seen, "
            "event_count, status, details, created, updated) VALUES (?,?,?,?,?,?,?,?, 'open', ?, ?, ?)",
            (rule, title, cfg.get("severity", "medium"), entity, entity_type, first, ev["ts"],
             len(ids), json.dumps(details or {}), now, now))
        aid = cur.lastrowid
        _link(aid, ids)
        conn.commit()
    for fn in _new_alert_listeners:
        try:
            fn(aid)
        except Exception:
            log.exception("new-alert listener failed")
    return aid, True


def _window_events(where, args, ev, window, limit=500):
    return db.query(
        f"SELECT id, ts, user, dst_port FROM events WHERE {where} AND ts BETWEEN ? AND ? "
        f"ORDER BY ts DESC LIMIT {int(limit)}",
        (*args, ev["ts"] - window, ev["ts"]))


def _open_recent(rule, entity, ev, window):
    return db.scalar(
        "SELECT 1 FROM alerts WHERE rule=? AND entity IS ? AND status != 'resolved' AND last_seen >= ?",
        (rule, entity, ev["ts"] - window))


def _threshold(rule, entity, entity_type, where, args, ev, title, details_fn=None):
    cfg = db.get_config()["rules"][rule]
    if not cfg.get("enabled"):
        return
    window = cfg["window"]
    is_open = _open_recent(rule, entity, ev, window)
    evidence = _window_events(where, args, ev, window)
    if not is_open and len(evidence) < cfg["threshold"]:
        return
    details = details_fn(evidence) if details_fn else None
    upsert_alert(rule, entity, entity_type, title, ev, window, [] if is_open else evidence, details)


def _single(rule, entity, entity_type, ev, title, details=None):
    cfg = db.get_config()["rules"][rule]
    if cfg.get("enabled"):
        upsert_alert(rule, entity, entity_type, title, ev, cfg["window"], [ev], details)


def _users(evidence):
    seen = []
    for e in evidence:
        if e.get("user") and e["user"] not in seen:
            seen.append(e["user"])
    return seen[:8]


# ---------- rules ----------

def evaluate(ev):
    cat, act, out = ev["category"], ev.get("action"), ev.get("outcome")
    ip, user, src = ev.get("src_ip"), ev.get("user"), ev["source"]

    if cat == "auth" and out == "failure":
        if ip and src == "console":
            _threshold("console_bruteforce", ip, "ip",
                       "source='console' AND category='auth' AND outcome='failure' AND src_ip=?", (ip,), ev,
                       f"Console sign-in brute force from {ip}",
                       lambda e: {"users": _users(e)})
        elif ip:
            _threshold("auth_bruteforce", ip, "ip",
                       "source!='console' AND category='auth' AND outcome='failure' AND src_ip=?", (ip,), ev,
                       f"Authentication brute force from {ip}",
                       lambda e: {"users": _users(e)})
        else:
            _threshold("local_auth_failure", user or "unknown", "user",
                       "category='auth' AND outcome='failure' AND src_ip IS NULL AND user IS ?", (user,), ev,
                       f"Repeated authentication failures for {user or 'unknown user'}")

    if cat == "auth" and out == "success" and ip and act in ("login",):
        cfg = db.get_config()["rules"]["login_after_failures"]
        if cfg.get("enabled"):
            # correlate only failures against the same service: a console sign-in
            # must not be blamed on SSH failures that happen to share an address
            prog = (ev.get("program") or "")
            if prog in SSH_PROGRAMS:
                svc_sql = f"program IN ({','.join('?' * len(SSH_PROGRAMS))})"
                svc_args = tuple(sorted(SSH_PROGRAMS))
            else:
                svc_sql, svc_args = "program IS ?", (ev.get("program"),)
            fails = _window_events(
                f"category='auth' AND outcome='failure' AND src_ip=? AND source=? AND {svc_sql}",
                (ip, ev["source"], *svc_args), ev, cfg["window"])
            if len(fails) >= cfg["threshold"]:
                svc = "SSH" if prog in SSH_PROGRAMS else ("console" if ev["source"] == "console" else prog or ev["source"])
                upsert_alert("login_after_failures", ip, "ip",
                             f"{svc} login as {user} from {ip} after {len(fails)} failed attempts",
                             ev, cfg["window"], fails + [ev],
                             {"failures": len(fails), "user": user, "attempted_users": _users(fails)})

    if act in ("sensor_connection", "firewall_drop", "probe") and ip:
        cfg = db.get_config()["rules"]["port_scan"]
        if cfg.get("enabled"):
            window = cfg["window"]
            hits = _window_events(
                "src_ip=? AND action IN ('sensor_connection','firewall_drop','probe')", (ip,), ev, window)
            ports = sorted({h["dst_port"] for h in hits if h["dst_port"]})
            if _open_recent("port_scan", ip, ev, window):
                upsert_alert("port_scan", ip, "ip", "", ev, window, [], {"ports": ports})
            elif len(ports) >= cfg["threshold"]:
                upsert_alert("port_scan", ip, "ip", f"Port scan from {ip}", ev, window, hits, {"ports": ports})

    if act == "sensor_connection" and ip:
        _single("decoy_probe", ip, "ip", ev, f"Decoy port probed by {ip}",
                {"ports": [ev.get("dst_port")]})

    if act == "sudo_denied":
        _single("privilege_denied", user, "user", ev, f"{user} tried to use sudo without permission")

    if cat == "account":
        _single("account_change", user, "user", ev, f"Account change for {user}: {(act or 'modified').replace('_', ' ')}")

    if act == "new_listener":
        entity = f"tcp/{ev.get('dst_port')}"
        _single("new_listener", entity, "port", ev, f"New service listening on {entity}",
                {"message": ev.get("message")})

    if cat == "web" and out == "failure" and ip:
        _threshold("web_scan", ip, "ip", "category='web' AND outcome='failure' AND src_ip=?", (ip,), ev,
                   f"Web scanning from {ip}")

    if act == "exploit_pattern" and ip:
        _single("web_exploit", ip, "ip", ev, f"Web attack pattern from {ip}",
                {"requests": [ev.get("message")]})


# ---------- worker ----------

class DetectionWorker(threading.Thread):
    name = "detection"

    def __init__(self):
        super().__init__(daemon=True, name="detection")
        self.stop_event = threading.Event()
        self.processed = 0
        self.error = None

    def run(self):
        cursor = db.get_setting("detection_cursor", 0)
        while not self.stop_event.is_set():
            try:
                batch = db.query("SELECT * FROM events WHERE id > ? ORDER BY id LIMIT 500", (cursor,))
                for ev in batch:
                    try:
                        evaluate(ev)
                    except Exception as e:   # one bad event must not stall detection
                        log.exception("rule evaluation failed for event %s", ev["id"])
                        self.error = f"{type(e).__name__}: {e}"
                    cursor = ev["id"]
                    self.processed += 1
                if batch:
                    db.set_setting("detection_cursor", cursor)
                    continue
            except Exception as e:
                log.exception("detection loop error")
                self.error = f"{type(e).__name__}: {e}"
            self.stop_event.wait(1.0)
