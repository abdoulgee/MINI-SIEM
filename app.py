import csv
import io
import ipaddress
import json
import logging
import os
import secrets
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from functools import wraps

from flask import (Flask, Response, abort, jsonify, redirect, render_template, request,
                   session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from siem import db, demo, response
from siem.detection import RULE_INFO, SEVERITIES
from siem.parsers import clean_ip, parse_program_message
from siem.services import manager

logging.basicConfig(level=os.environ.get("SIEM_LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("siem.app")

db.init()
DEMO = os.environ.get("SIEM_DEMO") == "1"   # demo dataset: no collectors, nothing from this host
HOSTNAME = demo.HOST if DEMO else socket.gethostname()

app = Flask(__name__)
app.secret_key = db.get_setting("secret_key") or secrets.token_hex(32)
db.set_setting("secret_key", app.secret_key)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  MAX_CONTENT_LENGTH=2 * 1024 * 1024, PERMANENT_SESSION_LIFETIME=12 * 3600)

SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_rdns_pool = ThreadPoolExecutor(max_workers=4)


# ---------- bootstrap ----------

def ensure_admin():
    env_user, env_pw = os.environ.get("SIEM_USER"), os.environ.get("SIEM_PASSWORD")
    if not db.scalar("SELECT COUNT(*) FROM users"):
        db.execute("INSERT INTO users(username, password_hash, is_default) VALUES (?,?,?)",
                   (env_user or "admin", generate_password_hash(env_pw or "admin123"), 0 if env_pw else 1))
    elif env_pw:   # recovery: an explicit env password always wins
        user = env_user or db.scalar("SELECT username FROM users LIMIT 1")
        db.execute("INSERT INTO users(username, password_hash, is_default) VALUES (?,?,0) "
                   "ON CONFLICT(username) DO UPDATE SET password_hash=excluded.password_hash, is_default=0",
                   (user, generate_password_hash(env_pw)))
    if not db.get_setting("ingest_token"):
        db.set_setting("ingest_token", secrets.token_urlsafe(32))


ensure_admin()


# ---------- auth helpers ----------

def client_ip():
    return clean_ip(request.remote_addr) or request.remote_addr


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(24)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not session.get("user"):
            if request.path.startswith("/api/"):
                return jsonify(error="Your session has ended. Sign in again."), 401
            return redirect(url_for("login"))
        if request.method not in ("GET", "HEAD") and \
                not secrets.compare_digest(request.headers.get("X-CSRF-Token", ""), session.get("csrf", "")):
            return jsonify(error="Security token missing or expired. Reload the page."), 403
        return view(*a, **kw)
    return wrapped


def actor():
    return session.get("user", "admin")


def bad(msg, code=400):
    return jsonify(error=msg), code


def console_event(outcome, user, message, action="login"):
    db.insert_event({"source": "console", "program": "mini-siem", "category": "auth", "action": action,
                     "outcome": outcome, "severity": "low" if outcome == "failure" else "info",
                     "src_ip": client_ip(), "user": user[:64] if user else None, "message": message,
                     "host": HOSTNAME})


# ---------- pages ----------

@app.route("/login", methods=["GET", "POST"])
def login():
    error, status = None, 200
    ip = client_ip()
    if response.is_blocked(ip):
        if request.method == "POST":
            console_event("info", request.form.get("username"), f"Sign-in refused: {ip} is blocked", "blocked_attempt")
        return render_template("login.html", error="Sign-in from this address is blocked.", blocked=True), 403
    if request.method == "POST":
        if not secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
            error, status = "The form expired. Try again.", 400
        else:
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            row = db.query_one("SELECT * FROM users WHERE username=?", (username,))
            if row and check_password_hash(row["password_hash"], password):
                session.clear()
                session.permanent = True
                session["user"] = username
                csrf_token()
                console_event("success", username, f"Console sign-in for {username}")
                db.audit(username, "sign_in", ip)
                return redirect(url_for("index"))
            console_event("failure", username, f"Failed console sign-in for {username or '(blank)'}")
            error, status = "Those credentials didn't match. Check the username and password.", 401
    default = db.scalar("SELECT is_default FROM users LIMIT 1")
    return render_template("login.html", error=error, show_hint=bool(default), demo=DEMO,
                           demo_user=demo.DEMO_USER, demo_password=demo.DEMO_PASSWORD), status


@app.route("/logout", methods=["POST"])
def logout():
    if session.get("user") and secrets.compare_digest(request.form.get("csrf", ""), session.get("csrf", "")):
        db.audit(session["user"], "sign_out", client_ip())
        session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    return render_template("index.html", user=session["user"], demo=DEMO,
                           default_password=bool(db.scalar("SELECT is_default FROM users WHERE username=?",
                                                           (session["user"],))))


# ---------- overview ----------

RANGES = {"1h": (3600, 60), "24h": (86400, 1800), "7d": (7 * 86400, 4 * 3600)}


def threat_level(counts):
    if counts.get("critical"):
        return "critical"
    if counts.get("high"):
        return "high"
    if counts.get("medium"):
        return "elevated"
    if counts.get("low"):
        return "guarded"
    return "normal"


def open_alert_counts():
    rows = db.query("SELECT severity, COUNT(*) n FROM alerts WHERE status != 'resolved' GROUP BY severity")
    return {r["severity"]: r["n"] for r in rows}


@app.route("/api/overview")
@login_required
def api_overview():
    rng = request.args.get("range", "24h")
    span, bucket = RANGES.get(rng, RANGES["24h"])
    now = time.time()
    end = (int(now) // bucket + 1) * bucket
    start = end - span
    since = now - span

    rows = db.query(
        """SELECT CAST((ts - ?) / ? AS INTEGER) AS b,
                  SUM(category='network') AS network,
                  SUM(category='auth' AND outcome='failure') AS auth_fail,
                  SUM(category='auth' AND outcome='success') AS auth_ok,
                  SUM(NOT (category='network' OR (category='auth' AND outcome IN ('failure','success')))) AS other
           FROM events WHERE ts >= ? GROUP BY b""", (start, bucket, start))
    by_b = {r["b"]: r for r in rows}
    n = span // bucket
    timeline = [{"t": start + i * bucket,
                 "network": (by_b.get(i) or {}).get("network") or 0,
                 "auth_fail": (by_b.get(i) or {}).get("auth_fail") or 0,
                 "auth_ok": (by_b.get(i) or {}).get("auth_ok") or 0,
                 "other": (by_b.get(i) or {}).get("other") or 0} for i in range(n)]

    counts = open_alert_counts()
    statuses = manager.statuses()
    enabled = [s for s in statuses if s["state"] != "disabled"]
    healthy = [s for s in enabled if s["state"] == "running"]
    kpis = {
        "events": db.scalar("SELECT COUNT(*) FROM events WHERE ts >= ?", (since,)),
        "auth_failures": db.scalar("SELECT COUNT(*) FROM events WHERE ts >= ? AND category='auth' AND outcome='failure'", (since,)),
        "unique_ips": db.scalar("SELECT COUNT(DISTINCT src_ip) FROM events WHERE ts >= ? AND src_ip IS NOT NULL", (since,)),
        "open_alerts": sum(counts.values()),
        "alerts_in_range": db.scalar("SELECT COUNT(*) FROM alerts WHERE created >= ?", (since,)),
        "blocked": db.scalar("SELECT COUNT(*) FROM blocks WHERE expires IS NULL OR expires > ?", (now,)),
        "sources_ok": len(healthy), "sources_total": len(enabled),
    }
    top_ips = db.query(
        """SELECT e.src_ip AS ip, COUNT(*) AS events,
                  SUM(e.outcome='failure') AS failures, MAX(e.ts) AS last_seen,
                  (SELECT COUNT(*) FROM alerts a WHERE a.entity=e.src_ip AND a.status!='resolved') AS open_alerts,
                  EXISTS(SELECT 1 FROM blocks b WHERE b.ip=e.src_ip AND (b.expires IS NULL OR b.expires > ?)) AS blocked
           FROM events e WHERE e.ts >= ? AND e.src_ip IS NOT NULL
           GROUP BY e.src_ip ORDER BY events DESC LIMIT 8""", (now, since))
    top_ports = db.query(
        "SELECT dst_port AS port, COUNT(*) AS events, COUNT(DISTINCT src_ip) AS sources FROM events "
        "WHERE ts >= ? AND dst_port IS NOT NULL GROUP BY dst_port ORDER BY events DESC LIMIT 8", (since,))
    alerts = db.query(
        "SELECT * FROM alerts WHERE status != 'resolved' ORDER BY "
        "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, last_seen DESC LIMIT 8")
    return jsonify(range=rng, bucket=bucket, now=now, timeline=timeline, kpis=kpis,
                   threat=threat_level(counts), alert_counts=counts, top_ips=top_ips, top_ports=top_ports,
                   alerts=[_alert_out(a) for a in alerts], sources=statuses)


@app.route("/api/pulse")
@login_required
def api_pulse():
    counts = open_alert_counts()
    latest = db.query("SELECT id, title, severity, entity FROM alerts ORDER BY id DESC LIMIT 5")
    return jsonify(open_alerts=sum(counts.values()), alert_counts=counts, threat=threat_level(counts),
                   max_alert_id=latest[0]["id"] if latest else 0, latest_alerts=latest,
                   max_event_id=db.scalar("SELECT MAX(id) FROM events") or 0,
                   blocked=db.scalar("SELECT COUNT(*) FROM blocks WHERE expires IS NULL OR expires > ?", (time.time(),)),
                   sources_error=[s["label"] for s in manager.statuses() if s["state"] in ("error", "degraded")])


# ---------- alerts ----------

def _alert_out(a):
    a = dict(a)
    try:
        a["details"] = json.loads(a.get("details") or "{}")
    except ValueError:
        a["details"] = {}
    info = RULE_INFO.get(a["rule"], (a["rule"], ""))
    a["rule_name"], a["rule_description"] = info
    return a


@app.route("/api/alerts")
@login_required
def api_alerts():
    where, args = ["1=1"], []
    status = request.args.get("status", "active")
    if status == "active":
        where.append("status != 'resolved'")
    elif status in ("open", "acknowledged", "resolved"):
        where.append("status = ?")
        args.append(status)
    sev = request.args.get("severity")
    if sev in SEVERITIES:
        where.append("severity = ?")
        args.append(sev)
    rule = request.args.get("rule")
    if rule:
        where.append("rule = ?")
        args.append(rule)
    q = request.args.get("q", "").strip()
    if q:
        where.append("(title LIKE ? OR entity LIKE ? OR note LIKE ?)")
        args += [f"%{q}%"] * 3
    entity = request.args.get("entity")
    if entity:
        where.append("entity = ?")
        args.append(entity)
    limit = min(int(request.args.get("limit", 200)), 1000)
    rows = db.query(
        f"SELECT * FROM alerts WHERE {' AND '.join(where)} ORDER BY "
        "CASE status WHEN 'open' THEN 0 WHEN 'acknowledged' THEN 1 ELSE 2 END, "
        "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, "
        f"last_seen DESC LIMIT {limit}", args)
    totals = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) n FROM alerts GROUP BY status")}
    return jsonify(alerts=[_alert_out(a) for a in rows], totals=totals,
                   rules=[{"key": k, "name": v[0]} for k, v in RULE_INFO.items()])


@app.route("/api/alerts/<int:aid>")
@login_required
def api_alert(aid):
    a = db.query_one("SELECT * FROM alerts WHERE id=?", (aid,))
    if not a:
        abort(404)
    events = db.query("SELECT e.* FROM events e JOIN alert_events ae ON ae.event_id=e.id "
                      "WHERE ae.alert_id=? ORDER BY e.ts DESC LIMIT 200", (aid,))
    block = db.query_one("SELECT * FROM blocks WHERE ip=?", (a["entity"],)) if a["entity_type"] == "ip" else None
    return jsonify(alert=_alert_out(a), events=events, block=block,
                   allowlisted=a["entity_type"] == "ip" and response.allowlisted(a["entity"]))


def _set_status(ids, status, note=None):
    now = time.time()
    for aid in ids:
        if note is not None:
            db.execute("UPDATE alerts SET status=?, note=?, updated=? WHERE id=?", (status, note, now, aid))
        else:
            db.execute("UPDATE alerts SET status=?, updated=? WHERE id=?", (status, now, aid))
    db.audit(actor(), f"alert_{status}", ",".join(map(str, ids)))


@app.route("/api/alerts/<int:aid>", methods=["PATCH"])
@login_required
def api_alert_update(aid):
    a = db.query_one("SELECT * FROM alerts WHERE id=?", (aid,))
    if not a:
        abort(404)
    body = request.get_json(silent=True) or {}
    status = body.get("status", a["status"])
    if status not in ("open", "acknowledged", "resolved"):
        return bad("Unknown status.")
    note = body.get("note")
    if note is not None:
        note = str(note)[:4000]
        if note != (a["note"] or ""):
            db.audit(actor(), "alert_note", str(aid))
    _set_status([aid], status, note)
    return api_alert(aid)


@app.route("/api/alerts/bulk", methods=["POST"])
@login_required
def api_alerts_bulk():
    body = request.get_json(silent=True) or {}
    status = body.get("status")
    ids = [int(i) for i in body.get("ids", []) if str(i).isdigit()][:1000]
    if status not in ("open", "acknowledged", "resolved") or not ids:
        return bad("Choose alerts and a status.")
    _set_status(ids, status)
    return jsonify(ok=True, updated=len(ids))


# ---------- events ----------

def _event_filters():
    where, args = ["1=1"], []
    a = request.args
    for field in ("source", "category", "outcome", "severity", "src_ip", "user", "action"):
        v = a.get(field)
        if v:
            where.append(f"{field} = ?")
            args.append(v)
    if a.get("port", "").isdigit():
        where.append("dst_port = ?")
        args.append(int(a["port"]))
    q = a.get("q", "").strip()
    if q:
        where.append("(message LIKE ? OR src_ip LIKE ? OR user LIKE ? OR program LIKE ? OR host LIKE ?)")
        args += [f"%{q}%"] * 5
    rng = a.get("range")
    if rng in RANGES:
        where.append("ts >= ?")
        args.append(time.time() - RANGES[rng][0])
    if a.get("alert_id", "").isdigit():
        where.append("id IN (SELECT event_id FROM alert_events WHERE alert_id = ?)")
        args.append(int(a["alert_id"]))
    return where, args


@app.route("/api/events")
@login_required
def api_events():
    where, args = _event_filters()
    total = db.scalar(f"SELECT COUNT(*) FROM events WHERE {' AND '.join(where)}", args)
    before = request.args.get("before", "")
    if before.isdigit():
        where.append("id < ?")
        args.append(int(before))
    limit = min(int(request.args.get("limit", 100)), 500)
    rows = db.query(f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT {limit + 1}", args)
    facets = {
        "sources": [r["source"] for r in db.query("SELECT DISTINCT source FROM events ORDER BY source")],
        "categories": [r["category"] for r in db.query("SELECT DISTINCT category FROM events ORDER BY category")],
    }
    return jsonify(events=rows[:limit], has_more=len(rows) > limit, total=total, facets=facets)


@app.route("/api/events/export.csv")
@login_required
def api_events_csv():
    where, args = _event_filters()
    rows = db.query(f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY id DESC LIMIT 50000", args)
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["id", "time_utc", *db.EVENT_FIELDS[1:]]
    w.writerow(cols)
    for r in rows:
        w.writerow([r["id"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(r["ts"]))] +
                   [r[c] for c in db.EVENT_FIELDS[1:]])
    db.audit(actor(), "export_events", None, {"rows": len(rows)})
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f"attachment; filename=mini-siem-events-{int(time.time())}.csv"})


# ---------- IP investigation ----------

PRIVATE_NETS = [ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def ip_scope(ip):
    a = ipaddress.ip_address(ip)
    if a.is_loopback:
        return "loopback"
    if any(a in n for n in PRIVATE_NETS if n.version == a.version):
        return "private"
    if a.is_global:
        return "public"
    return "special"   # link-local, multicast, documentation/test ranges, reserved


@app.route("/api/ip/<ip>")
@login_required
def api_ip(ip):
    ip = clean_ip(ip)
    if not ip:
        return bad("Not a valid IP address.")
    stats = db.query_one(
        "SELECT COUNT(*) events, MIN(ts) first_seen, MAX(ts) last_seen, SUM(outcome='failure') failures, "
        "SUM(category='auth' AND outcome='success') logins FROM events WHERE src_ip=?", (ip,))
    by_cat = db.query("SELECT category, action, COUNT(*) n FROM events WHERE src_ip=? GROUP BY category, action "
                      "ORDER BY n DESC LIMIT 12", (ip,))
    users = db.query("SELECT user, COUNT(*) n, SUM(outcome='failure') failures FROM events WHERE src_ip=? "
                     "AND user IS NOT NULL GROUP BY user ORDER BY n DESC LIMIT 12", (ip,))
    ports = db.query("SELECT dst_port port, COUNT(*) n FROM events WHERE src_ip=? AND dst_port IS NOT NULL "
                     "GROUP BY dst_port ORDER BY n DESC LIMIT 12", (ip,))
    alerts = db.query("SELECT * FROM alerts WHERE entity=? ORDER BY last_seen DESC LIMIT 50", (ip,))
    events = db.query("SELECT * FROM events WHERE src_ip=? ORDER BY id DESC LIMIT 50", (ip,))
    block = db.query_one("SELECT * FROM blocks WHERE ip=?", (ip,))
    return jsonify(ip=ip, scope=ip_scope(ip), stats=stats, breakdown=by_cat, users=users, ports=ports,
                   alerts=[_alert_out(a) for a in alerts], events=events, block=block,
                   allowlisted=response.allowlisted(ip))


@app.route("/api/ip/<ip>/rdns")
@login_required
def api_rdns(ip):
    ip = clean_ip(ip)
    if not ip:
        return bad("Not a valid IP address.")
    fut = _rdns_pool.submit(socket.gethostbyaddr, ip)
    try:
        name = fut.result(timeout=4)[0]
    except FutureTimeout:
        return jsonify(ip=ip, hostname=None, error="Lookup timed out.")
    except (socket.herror, socket.gaierror, OSError):
        return jsonify(ip=ip, hostname=None, error="No reverse DNS record.")
    return jsonify(ip=ip, hostname=name)


# ---------- blocks ----------

@app.route("/api/blocks")
@login_required
def api_blocks():
    now = time.time()
    rows = db.query("SELECT b.*, (SELECT COUNT(*) FROM events e WHERE e.src_ip=b.ip AND e.ts >= b.created) "
                    "AS events_since FROM blocks b WHERE expires IS NULL OR expires > ? ORDER BY created DESC", (now,))
    cfg = db.get_config()["response"]
    return jsonify(blocks=rows, allowlist=cfg.get("allowlist", []), enforcement=cfg.get("enforcement"),
                   firewalld=response.firewalld_status(), now=now)


@app.route("/api/blocks", methods=["POST"])
@login_required
def api_block():
    body = request.get_json(silent=True) or {}
    try:
        duration = int(body.get("duration", 0))
    except (TypeError, ValueError):
        return bad("Duration must be a number of seconds.")
    if duration < 0:
        return bad("Duration can't be negative.")
    ok, msg = response.block(str(body.get("ip", "")), (body.get("reason") or "Manual block")[:200],
                             actor=actor(), alert_id=body.get("alert_id"), duration=duration)
    return (jsonify(ok=True, message=msg) if ok else bad(msg))


@app.route("/api/blocks/<path:ip>", methods=["DELETE"])
@login_required
def api_unblock(ip):
    ok, msg = response.unblock(ip, actor=actor())
    return jsonify(ok=True, message=msg) if ok else bad(msg, 404)


# ---------- network ----------

@app.route("/api/network")
@login_required
def api_network():
    nm = manager.collectors.get("netmon")
    if DEMO:
        raw = demo.network_snapshot()
    else:
        raw = nm.snapshot() if nm else {"listeners": [], "connections": [], "updated": None}
    snap = {"listeners": [dict(l) for l in raw["listeners"]],
            "connections": [dict(c) for c in raw["connections"]], "updated": raw["updated"]}
    sensors = manager.collectors.get("sensors")
    if DEMO:
        sensors_status = next(s for s in demo.statuses() if s["key"] == "sensors")
        netmon_status = next(s for s in demo.statuses() if s["key"] == "netmon")
    else:
        sensors_status = sensors.status() if sensors else None
        netmon_status = nm.status() if nm else None
    decoys = set((sensors_status or {}).get("ports", []))
    own = os.getpid()
    for l in snap["listeners"]:
        l["role"] = ("decoy" if l["pid"] == own and l["local_port"] in decoys else
                     "mini-siem" if l["pid"] == own else None)
    snap["listeners"].sort(key=lambda l: ({"all": 0, "interface": 1, "loopback": 2}[l["exposure"]],
                                          l["proto"], l["local_port"]))
    snap["connections"].sort(key=lambda c: (c["state"] != "ESTABLISHED", c["remote_ip"]))
    blocked = {b["ip"] for b in db.query("SELECT ip FROM blocks")}
    for c in snap["connections"]:
        c["blocked"] = c["remote_ip"] in blocked
    return jsonify(**snap, netmon=netmon_status, sensors=sensors_status, firewalld=response.firewalld_status())


# ---------- sources ----------

def lan_ip():
    if DEMO:
        return demo.LAN_IP
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))   # no packet is sent; picks the outbound interface
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


@app.route("/api/sources")
@login_required
def api_sources():
    cfg = db.get_config()["sources"]
    return jsonify(sources=manager.statuses(), config=cfg, lan_ip=lan_ip(), hostname=HOSTNAME,
                   ingest_token=db.get_setting("ingest_token"), ingest_url=request.host_url.rstrip("/") + "/api/ingest")


@app.route("/api/sources/<key>/restart", methods=["POST"])
@login_required
def api_source_restart(key):
    if DEMO:
        return jsonify(next((s for s in manager.statuses() if s["key"] == key), {}))
    if key not in manager.collectors:
        abort(404)
    db.audit(actor(), "restart_source", key)
    return jsonify(manager.restart(key))


@app.route("/api/ingest/token", methods=["POST"])
@login_required
def api_rotate_token():
    tok = secrets.token_urlsafe(32)
    db.set_setting("ingest_token", tok)
    db.audit(actor(), "rotate_ingest_token")
    return jsonify(ingest_token=tok)


@app.route("/api/ingest", methods=["POST"])
def api_ingest():
    if not db.get_config()["sources"].get("ingest", {}).get("enabled", True):
        return bad("The ingest API is disabled.", 403)
    tok = request.headers.get("Authorization", "").removeprefix("Bearer ").strip() or \
        request.headers.get("X-SIEM-Token", "")
    if not tok or not secrets.compare_digest(tok, db.get_setting("ingest_token") or ""):
        manager.ingest.last_error = f"Rejected request with a bad token from {client_ip()}"
        return bad("Invalid or missing ingest token.", 401)

    items = []
    if request.is_json:
        body = request.get_json(silent=True)
        items = body if isinstance(body, list) else [body] if isinstance(body, dict) else []
    else:
        from siem.parsers import parse_syslog_line
        for line in request.get_data(as_text=True).splitlines():
            if line.strip():
                items.append(parse_syslog_line(line, default_host=client_ip()) | {"_parsed": True})
    if not items:
        return bad("Send a JSON object, a JSON array, or text lines.")
    if len(items) > 1000:
        return bad("At most 1000 events per request.")

    ids, errors = [], []
    for i, it in enumerate(items):
        if not isinstance(it, dict) or not str(it.get("message", "")).strip():
            errors.append(f"item {i}: 'message' is required")
            continue
        if it.pop("_parsed", False):
            ev = it
        else:
            parsed = parse_program_message(it.get("program"), str(it["message"]))
            ev = parsed or {"category": str(it.get("category") or "log")[:32],
                            "action": str(it.get("action") or "message")[:64],
                            "outcome": it.get("outcome") if it.get("outcome") in ("success", "failure", "info") else "info",
                            "severity": it.get("severity") if it.get("severity") in ("info", *SEVERITIES) else "info"}
            ev.setdefault("message", str(it["message"])[:4000])
            for f in ("host", "program", "user"):
                if it.get(f) and not ev.get(f):
                    ev[f] = str(it[f])[:128]
            if it.get("src_ip") and not ev.get("src_ip"):
                ev["src_ip"] = clean_ip(str(it["src_ip"]))
            for f in ("dst_port", "src_port"):
                if str(it.get(f, "")).isdigit() and not ev.get(f):
                    ev[f] = int(it[f])
            try:
                ts = float(it.get("ts")) if it.get("ts") is not None else None
            except (TypeError, ValueError):
                ts = None
            if ts and abs(ts - time.time()) < 365 * 86400:
                ev["ts"] = ts
        ev["source"] = "ingest"
        ev.setdefault("host", client_ip())
        ev.setdefault("raw", json.dumps(it)[:4000] if not isinstance(it.get("raw"), str) else it["raw"])
        ids.append(db.insert_event(ev))
    manager.ingest.events += len(ids)
    manager.ingest.last_event = time.time()
    manager.ingest.last_error = None if not errors else "; ".join(errors[:3])
    return jsonify(accepted=len(ids), ids=ids, errors=errors), (200 if ids else 400)


# ---------- settings ----------

def _validate_config(new):
    cfg = db.get_config()
    errs = []

    rules = new.get("rules", {})
    for key, r in rules.items():
        if key not in cfg["rules"]:
            continue
        cur = cfg["rules"][key]
        cur["enabled"] = bool(r.get("enabled", cur["enabled"]))
        if "threshold" in cur and "threshold" in r:
            try:
                t = int(r["threshold"])
                assert 1 <= t <= 10000
                cur["threshold"] = t
            except (ValueError, TypeError, AssertionError):
                errs.append(f"{RULE_INFO[key][0]}: threshold must be 1–10000.")
        if "window" in r:
            try:
                w = int(r["window"])
                assert 10 <= w <= 7 * 86400
                cur["window"] = w
            except (ValueError, TypeError, AssertionError):
                errs.append(f"{RULE_INFO[key][0]}: window must be between 10 seconds and 7 days.")
        if r.get("severity") in SEVERITIES:
            cur["severity"] = r["severity"]

    resp = new.get("response")
    if resp:
        cr = cfg["response"]
        cr["auto_block"] = bool(resp.get("auto_block", cr["auto_block"]))
        if "auto_block_rules" in resp:
            cr["auto_block_rules"] = [k for k in resp["auto_block_rules"] if k in RULE_INFO]
        if resp.get("enforcement") in ("app", "firewalld"):
            cr["enforcement"] = resp["enforcement"]
        if "block_duration" in resp:
            try:
                d = int(resp["block_duration"])
                assert d >= 0
                cr["block_duration"] = d
            except (ValueError, TypeError, AssertionError):
                errs.append("Block duration must be 0 (until unblocked) or more seconds.")
        if "allowlist" in resp:
            nets = []
            for item in resp["allowlist"]:
                item = str(item).strip()
                if not item:
                    continue
                try:
                    nets.append(str(ipaddress.ip_network(item, strict=False)))
                except ValueError:
                    errs.append(f"Allowlist entry '{item}' is not an IP address or CIDR range.")
            cr["allowlist"] = nets

    src = new.get("sources")
    changed = set()
    if src:
        cs = cfg["sources"]
        for key in ("journal", "syslog", "sensors", "netmon", "ingest"):
            if key in src and "enabled" in src[key]:
                if bool(src[key]["enabled"]) != cs[key]["enabled"]:
                    changed.add(key)
                cs[key]["enabled"] = bool(src[key]["enabled"])
        if "syslog" in src:
            for f in ("host", "port"):
                if f in src["syslog"] and src["syslog"][f] != cs["syslog"][f]:
                    changed.add("syslog")
            try:
                p = int(src["syslog"].get("port", cs["syslog"]["port"]))
                assert 1 <= p <= 65535
                cs["syslog"]["port"] = p
            except (ValueError, TypeError, AssertionError):
                errs.append("Syslog port must be 1–65535.")
            host = str(src["syslog"].get("host", cs["syslog"]["host"])).strip()
            try:
                ipaddress.ip_address(host)
                cs["syslog"]["host"] = host
            except ValueError:
                errs.append("Syslog listen address must be an IP address such as 0.0.0.0.")
        if "sensors" in src and "ports" in src["sensors"]:
            try:
                ports = sorted({int(p) for p in src["sensors"]["ports"]})
                assert all(1 <= p <= 65535 for p in ports)
                if ports != cs["sensors"]["ports"]:
                    changed.add("sensors")
                cs["sensors"]["ports"] = ports
            except (ValueError, TypeError, AssertionError):
                errs.append("Decoy ports must be numbers between 1 and 65535.")
        if "netmon" in src and "interval" in src["netmon"]:
            try:
                iv = int(src["netmon"]["interval"])
                assert 3 <= iv <= 3600
                if iv != cs["netmon"]["interval"]:
                    changed.add("netmon")
                cs["netmon"]["interval"] = iv
            except (ValueError, TypeError, AssertionError):
                errs.append("Socket scan interval must be 3–3600 seconds.")
        if "files" in src:
            files = []
            for f in src["files"]:
                path = str(f.get("path", "")).strip()
                fmt = f.get("format", "auto")
                if not path:
                    continue
                if not os.path.isabs(path):
                    errs.append(f"'{path}' must be an absolute path.")
                    continue
                if fmt not in ("auto", "web", "syslog"):
                    fmt = "auto"
                files.append({"path": path, "format": fmt})
            if files != cs["files"]:
                changed.add("files")
            cs["files"] = files

    if "retention_days" in new:
        try:
            d = int(new["retention_days"])
            assert 1 <= d <= 3650
            cfg["retention_days"] = d
        except (ValueError, TypeError, AssertionError):
            errs.append("Retention must be 1–3650 days.")
    return cfg, errs, changed


@app.route("/api/settings")
@login_required
def api_settings():
    return jsonify(config=db.get_config(),
                   rules=[{"key": k, "name": v[0], "description": v[1]} for k, v in RULE_INFO.items()],
                   firewalld=response.firewalld_status(), is_root=os.geteuid() == 0, user=actor())


@app.route("/api/settings", methods=["PUT"])
@login_required
def api_settings_save():
    body = request.get_json(silent=True) or {}
    cfg, errs, changed = _validate_config(body)
    if errs:
        return jsonify(error=" ".join(errs), errors=errs), 400
    db.save_config(cfg)
    db.audit(actor(), "update_settings", ",".join(sorted(body.keys())))
    for key in changed:
        if key in manager.collectors:
            manager.restart(key)
    if body.get("response", {}).get("enforcement") == "firewalld":
        response.reapply_firewall_rules()
    return jsonify(ok=True, config=db.get_config(), restarted=sorted(k for k in changed if k in manager.collectors))


@app.route("/api/account/password", methods=["POST"])
@login_required
def api_password():
    body = request.get_json(silent=True) or {}
    row = db.query_one("SELECT * FROM users WHERE username=?", (actor(),))
    if not row or not check_password_hash(row["password_hash"], body.get("current", "")):
        return bad("Current password is incorrect.")
    new = body.get("new", "")
    if len(new) < 10:
        return bad("Use at least 10 characters for the new password.")
    db.execute("UPDATE users SET password_hash=?, is_default=0 WHERE username=?",
               (generate_password_hash(new), actor()))
    db.audit(actor(), "change_password")
    return jsonify(ok=True)


@app.route("/api/audit")
@login_required
def api_audit():
    return jsonify(entries=db.query("SELECT * FROM audit ORDER BY id DESC LIMIT 300"))


@app.errorhandler(404)
def not_found(e):
    if request.path.startswith("/api/"):
        return bad("Not found.", 404)
    return redirect(url_for("index"))


if DEMO:
    manager.statuses = demo.statuses
    log.warning("DEMO MODE: showing the demo dataset in %s; no live collectors are running.", db.DB_PATH)
else:
    manager.start()

if __name__ == "__main__":
    host = os.environ.get("SIEM_HOST", "127.0.0.1")
    port = int(os.environ.get("SIEM_PORT", "5000"))
    log.info("mini-siem console on http://%s:%s", host, port)
    app.run(host=host, port=port, threaded=True, debug=False, use_reloader=False)
