"""SQLite storage, settings and audit log.

One connection per thread, WAL mode, and a single process-wide write lock so
collectors, the detection engine and web requests can write concurrently.
"""
import copy
import json
import os
import sqlite3
import threading
import time

DB_PATH = os.environ.get("SIEM_DB", os.path.join("database", "mini_siem.db"))

_local = threading.local()
write_lock = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts        REAL NOT NULL,
    source    TEXT NOT NULL,          -- journal | syslog | sensor | netmon | file | ingest | console
    host      TEXT,
    program   TEXT,
    category  TEXT NOT NULL,          -- auth | network | account | privilege | web | system | log
    action    TEXT,
    outcome   TEXT,                   -- success | failure | info
    severity  TEXT NOT NULL DEFAULT 'info',
    src_ip    TEXT,
    src_port  INTEGER,
    dst_port  INTEGER,
    user      TEXT,
    message   TEXT,
    raw       TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip_ts    ON events(src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_cat_ts   ON events(category, ts);
CREATE INDEX IF NOT EXISTS idx_events_user_ts  ON events(user, ts);

CREATE TABLE IF NOT EXISTS alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    rule         TEXT NOT NULL,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    entity       TEXT,
    entity_type  TEXT,                -- ip | user | port
    first_seen   REAL NOT NULL,
    last_seen    REAL NOT NULL,
    event_count  INTEGER NOT NULL DEFAULT 0,
    status       TEXT NOT NULL DEFAULT 'open',   -- open | acknowledged | resolved
    details      TEXT,
    note         TEXT,
    created      REAL NOT NULL,
    updated      REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_alerts_rule_entity ON alerts(rule, entity, status);
CREATE INDEX IF NOT EXISTS idx_alerts_status      ON alerts(status, last_seen);

CREATE TABLE IF NOT EXISTS alert_events (
    alert_id  INTEGER NOT NULL,
    event_id  INTEGER NOT NULL,
    PRIMARY KEY (alert_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_alert_events_event ON alert_events(event_id);

CREATE TABLE IF NOT EXISTS blocks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ip          TEXT NOT NULL UNIQUE,
    reason      TEXT,
    alert_id    INTEGER,
    created     REAL NOT NULL,
    expires     REAL,
    created_by  TEXT,
    enforced    INTEGER NOT NULL DEFAULT 0,
    method      TEXT,
    error       TEXT
);

CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    username       TEXT PRIMARY KEY,
    password_hash  TEXT NOT NULL,
    is_default     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      REAL NOT NULL,
    actor   TEXT,
    action  TEXT NOT NULL,
    target  TEXT,
    detail  TEXT
);
"""

DEFAULT_CONFIG = {
    "sources": {
        "journal": {"enabled": True, "backfill_hours": 24},
        "syslog": {"enabled": True, "host": "0.0.0.0", "port": 5514},
        "sensors": {"enabled": True, "host": "0.0.0.0",
                    "ports": [2121, 2222, 2323, 5901, 8081, 9201]},
        "netmon": {"enabled": True, "interval": 10},
        "files": [],          # [{"path": "/var/log/nginx/access.log", "format": "auto"}]
        "ingest": {"enabled": True},
    },
    "rules": {
        "auth_bruteforce":      {"enabled": True, "threshold": 5,  "window": 300, "severity": "high"},
        "port_scan":            {"enabled": True, "threshold": 3,  "window": 120, "severity": "high"},
        "decoy_probe":          {"enabled": True, "window": 3600, "severity": "low"},
        "local_auth_failure":   {"enabled": True, "threshold": 3,  "window": 300, "severity": "medium"},
        "login_after_failures": {"enabled": True, "threshold": 3,  "window": 900, "severity": "critical"},
        "privilege_denied":     {"enabled": True, "window": 600,  "severity": "high"},
        "account_change":       {"enabled": True, "window": 600,  "severity": "medium"},
        "new_listener":         {"enabled": True, "window": 3600, "severity": "medium"},
        "web_scan":             {"enabled": True, "threshold": 20, "window": 120, "severity": "medium"},
        "web_exploit":          {"enabled": True, "window": 600,  "severity": "high"},
        "console_bruteforce":   {"enabled": True, "threshold": 5,  "window": 300, "severity": "high"},
    },
    "response": {
        "auto_block": True,
        "auto_block_rules": ["auth_bruteforce", "port_scan", "web_exploit", "console_bruteforce"],
        "enforcement": "app",     # app | firewalld
        "block_duration": 3600,   # seconds; 0 = until unblocked
        "allowlist": ["127.0.0.0/8", "::1/128"],
    },
    "retention_days": 30,
}


def connect():
    conn = getattr(_local, "conn", None)
    if conn is None:
        d = os.path.dirname(DB_PATH)
        if d:
            os.makedirs(d, exist_ok=True)
        conn = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=10000")
        _local.conn = conn
    return conn


def init():
    with write_lock:
        conn = connect()
        conn.executescript(SCHEMA)
        conn.commit()


def query(sql, args=()):
    return [dict(r) for r in connect().execute(sql, args).fetchall()]


def query_one(sql, args=()):
    r = connect().execute(sql, args).fetchone()
    return dict(r) if r else None


def scalar(sql, args=()):
    r = connect().execute(sql, args).fetchone()
    return r[0] if r else None


def execute(sql, args=()):
    with write_lock:
        conn = connect()
        cur = conn.execute(sql, args)
        conn.commit()
        return cur


# ---------- events ----------

EVENT_FIELDS = ("ts", "source", "host", "program", "category", "action", "outcome",
                "severity", "src_ip", "src_port", "dst_port", "user", "message", "raw")


def insert_event(ev):
    ev = dict(ev)
    ev.setdefault("ts", time.time())
    ev.setdefault("severity", "info")
    ev.setdefault("outcome", "info")
    vals = [ev.get(f) for f in EVENT_FIELDS]
    with write_lock:
        conn = connect()
        cur = conn.execute(
            f"INSERT INTO events ({','.join(EVENT_FIELDS)}) VALUES ({','.join('?' * len(EVENT_FIELDS))})",
            vals)
        conn.commit()
        return cur.lastrowid


# ---------- settings ----------

def _merge(base, over):
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


def get_setting(key, default=None):
    r = query_one("SELECT value FROM settings WHERE key=?", (key,))
    return json.loads(r["value"]) if r else default


def set_setting(key, value):
    execute("INSERT INTO settings(key, value) VALUES(?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value)))


_config_cache = {"v": None}


def get_config():
    if _config_cache["v"] is None:
        _config_cache["v"] = _merge(DEFAULT_CONFIG, get_setting("config", {}))
    return copy.deepcopy(_config_cache["v"])


def save_config(cfg):
    set_setting("config", cfg)
    _config_cache["v"] = _merge(DEFAULT_CONFIG, cfg)


# ---------- audit ----------

def audit(actor, action, target=None, detail=None):
    execute("INSERT INTO audit(ts, actor, action, target, detail) VALUES (?,?,?,?,?)",
            (time.time(), actor, action, target,
             json.dumps(detail) if isinstance(detail, (dict, list)) else detail))
