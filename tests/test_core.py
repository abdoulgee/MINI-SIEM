"""Unit tests for parsers, detection rules and response.

Run with:  python -m unittest discover -s tests -v
Uses a throwaway database; never touches database/mini_siem.db.
"""
import json
import os
import sys
import tempfile
import time
import unittest

_tmp = tempfile.mkdtemp()
os.environ["SIEM_DB"] = os.path.join(_tmp, "test.db")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from siem import db, detection, response  # noqa: E402
from siem.parsers import (parse_file_line, parse_program_message, parse_syslog_line,  # noqa: E402
                          parse_web_line)


class ParserTests(unittest.TestCase):
    def test_sshd_failed_password(self):
        ev = parse_program_message("sshd-session", "Failed password for invalid user oracle from 203.0.113.9 port 50122 ssh2")
        self.assertEqual((ev["category"], ev["outcome"], ev["user"], ev["src_ip"], ev["src_port"]),
                         ("auth", "failure", "oracle", "203.0.113.9", 50122))

    def test_sshd_accepted(self):
        ev = parse_program_message("sshd", "Accepted publickey for abdul from 192.168.1.4 port 41000 ssh2: ED25519 SHA256:x")
        self.assertEqual((ev["outcome"], ev["user"], ev["src_ip"]), ("success", "abdul", "192.168.1.4"))

    def test_sshd_invalid_user_and_ipv6(self):
        ev = parse_program_message("sshd", "Invalid user admin from 2001:db8::5 port 3333")
        self.assertEqual((ev["action"], ev["src_ip"]), ("invalid_user", "2001:db8::5"))

    def test_sshd_pam_duplicate_ignored(self):
        self.assertIsNone(parse_program_message(
            "sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=1.2.3.4"))

    def test_gdm_failure_real_format(self):
        ev = parse_program_message("gdm-password]", "pam_unix(gdm-password:auth): authentication failure; "
                                   "logname=abdulgee uid=0 euid=0 tty=/dev/tty1 ruser= rhost=  user=abdulgee")
        self.assertEqual((ev["category"], ev["outcome"], ev["user"]), ("auth", "failure", "abdulgee"))
        self.assertNotIn("src_ip", ev)

    def test_sudo_command_and_failure(self):
        ev = parse_program_message("sudo", "abdulgee : TTY=pts/0 ; PWD=/home/abdulgee ; USER=root ; COMMAND=/usr/sbin/dnf install mediainfo")
        self.assertEqual((ev["category"], ev["action"], ev["user"]), ("privilege", "sudo", "abdulgee"))
        self.assertIn("dnf install mediainfo", ev["message"])
        ev = parse_program_message("sudo", "pam_unix(sudo:auth): authentication failure; logname=abdulgee uid=1000 "
                                   "euid=0 tty=/dev/pts/0 ruser=abdulgee rhost=  user=abdulgee")
        self.assertEqual((ev["outcome"], ev["user"]), ("failure", "abdulgee"))
        self.assertIsNone(parse_program_message("sudo", "abdulgee : a password is required ; PWD=/x ; USER=root ; COMMAND=/usr/sbin/true"))

    def test_sudo_denied(self):
        ev = parse_program_message("sudo", "bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/sh")
        self.assertEqual((ev["action"], ev["user"], ev["severity"]), ("sudo_denied", "bob", "high"))

    def test_account_changes(self):
        ev = parse_program_message("useradd", "new user: name=eve, UID=1001, GID=1001, home=/home/eve, shell=/bin/bash, from=/dev/pts/0")
        self.assertEqual((ev["category"], ev["action"], ev["user"]), ("account", "user_created", "eve"))
        ev = parse_program_message("usermod", "add 'eve' to group 'wheel'")
        self.assertEqual((ev["action"], ev["severity"]), ("group_membership", "high"))

    def test_noise_ignored(self):
        self.assertIsNone(parse_program_message("sudo", "pam_unix(sudo:session): session opened for user root(uid=0) by abdulgee(uid=1000)"))
        self.assertIsNone(parse_program_message("kernel", "usb 1-1: new high-speed USB device"))

    def test_firewall_log(self):
        ev = parse_program_message("kernel", "filter_IN_FedoraWorkstation_REJECT: IN=wlp3s0 OUT= MAC=aa SRC=198.51.100.3 "
                                   "DST=192.168.1.5 LEN=60 TOS=0x00 PROTO=TCP SPT=40000 DPT=23 WINDOW=1024 SYN")
        self.assertEqual((ev["action"], ev["src_ip"], ev["dst_port"]), ("firewall_drop", "198.51.100.3", 23))

    def test_syslog_rfc3164_and_5424(self):
        ev = parse_syslog_line("<38>Dec  3 01:02:03 router sshd[77]: Failed password for root from 198.51.100.7 port 5555 ssh2")
        self.assertEqual((ev["host"], ev["program"], ev["src_ip"], ev["outcome"]), ("router", "sshd", "198.51.100.7", "failure"))
        ev = parse_syslog_line("<164>1 2026-12-03T01:02:03Z nas app 12 ID47 - Disk 2 SMART warning")
        self.assertEqual((ev["host"], ev["program"], ev["category"], ev["severity"]), ("nas", "app", "log", "medium"))
        ev = parse_syslog_line("<13>myprog: hello", default_host="10.0.0.9")
        self.assertEqual((ev["host"], ev["program"], ev["message"]), ("10.0.0.9", "myprog", "hello"))

    def test_web_lines(self):
        line = '198.51.100.20 - - [03/Dec/2026:01:00:00 +0000] "GET /../../etc/passwd HTTP/1.1" 404 12 "-" "curl/8"'
        ev = parse_web_line(line)
        self.assertEqual((ev["action"], ev["severity"], ev["outcome"]), ("exploit_pattern", "high", "failure"))
        ev = parse_file_line('10.0.0.2 - - [03/Dec/2026:01:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "Mozilla"')
        self.assertEqual((ev["category"], ev["action"], ev["outcome"]), ("web", "request", "success"))
        ev = parse_web_line('10.0.0.4 - - [03/Dec/2026:01:00:00 +0000] "GET /?id=1%27%20OR%20%271%27=%271 HTTP/1.1" 200 1 "-" "Mozilla"')
        self.assertIn("SQL injection", ev["message"])
        ev = parse_web_line('10.0.0.3 - - [03/Dec/2026:01:00:00 +0000] "GET /index HTTP/1.1" 200 1 "-" "sqlmap/1.7"')
        self.assertEqual(ev["action"], "exploit_pattern")


def _ev(**kw):
    base = {"source": "journal", "ts": time.time(), "severity": "low", "outcome": "info"}
    base.update(kw)
    eid = db.insert_event(base)
    ev = db.query_one("SELECT * FROM events WHERE id=?", (eid,))
    detection.evaluate(ev)
    return ev


class DetectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        db.init()

    def setUp(self):
        with db.write_lock:
            c = db.connect()
            for t in ("events", "alerts", "alert_events", "blocks", "settings"):
                c.execute(f"DELETE FROM {t}")
            c.commit()
        db._config_cache["v"] = None
        response._invalidate()
        detection._new_alert_listeners.clear()
        detection.on_new_alert(response.auto_respond)

    def alerts(self, rule=None):
        if rule:
            return db.query("SELECT * FROM alerts WHERE rule=?", (rule,))
        return db.query("SELECT * FROM alerts")

    def test_bruteforce_threshold_dedup_and_autoblock(self):
        for i in range(4):
            _ev(category="auth", action="login", outcome="failure", src_ip="203.0.113.5", user=f"u{i}", src_port=1000 + i)
        self.assertEqual(self.alerts("auth_bruteforce"), [])
        _ev(category="auth", action="login", outcome="failure", src_ip="203.0.113.5", user="root")
        a = self.alerts("auth_bruteforce")
        self.assertEqual(len(a), 1)
        self.assertEqual(a[0]["event_count"], 5)
        for _ in range(3):
            _ev(category="auth", action="login", outcome="failure", src_ip="203.0.113.5", user="root")
        a = self.alerts("auth_bruteforce")
        self.assertEqual(len(a), 1, "further failures must attach to the open alert")
        self.assertEqual(a[0]["event_count"], 8)
        self.assertTrue(response.is_blocked("203.0.113.5"))

    def test_allowlisted_source_alerts_but_is_not_blocked(self):
        for _ in range(5):
            _ev(category="auth", action="invalid_user", outcome="failure", src_ip="127.0.0.1", user="x")
        a = self.alerts("auth_bruteforce")
        self.assertEqual(len(a), 1)
        self.assertFalse(response.is_blocked("127.0.0.1"))
        self.assertIn("allowlist", a[0]["note"])

    def test_resolved_alert_gets_new_alert(self):
        for _ in range(5):
            _ev(category="auth", action="login", outcome="failure", src_ip="203.0.113.6")
        db.execute("UPDATE alerts SET status='resolved'")
        for _ in range(5):
            _ev(category="auth", action="login", outcome="failure", src_ip="203.0.113.6")
        self.assertEqual(len(self.alerts("auth_bruteforce")), 2)

    def test_old_events_outside_window_dont_count(self):
        old = time.time() - 3600
        for i in range(4):
            _ev(category="auth", action="login", outcome="failure", src_ip="203.0.113.7", ts=old + i)
        _ev(category="auth", action="login", outcome="failure", src_ip="203.0.113.7")
        self.assertEqual(self.alerts("auth_bruteforce"), [])

    def test_port_scan_distinct_ports(self):
        for port in (2222, 2222, 2323):
            _ev(category="network", action="sensor_connection", src_ip="198.51.100.9", dst_port=port)
        self.assertEqual(self.alerts("port_scan"), [])
        _ev(category="network", action="sensor_connection", src_ip="198.51.100.9", dst_port=5901)
        a = self.alerts("port_scan")
        self.assertEqual(len(a), 1)
        self.assertIn("5901", a[0]["details"])
        self.assertEqual(len(self.alerts("decoy_probe")), 1)

    def test_details_accumulate_while_alert_open(self):
        for port in (2222, 2323):
            _ev(category="network", action="sensor_connection", src_ip="198.51.100.70", dst_port=port)
        a = self.alerts("decoy_probe")
        self.assertEqual(len(a), 1)
        self.assertEqual(json.loads(a[0]["details"])["ports"], [2222, 2323])
        for u in ("root", "oracle"):
            for _ in range(3):
                _ev(category="auth", action="login", outcome="failure", src_ip="198.51.100.71", user=u)
        a = self.alerts("auth_bruteforce")[0]
        self.assertEqual(a["event_count"], 6)
        self.assertEqual(json.loads(a["details"])["users"], ["oracle", "root"])

    def test_login_after_failures(self):
        for _ in range(3):
            _ev(category="auth", action="login", outcome="failure", src_ip="198.51.100.30", user="root")
        _ev(category="auth", action="login", outcome="success", src_ip="198.51.100.30", user="admin")
        a = self.alerts("login_after_failures")
        self.assertEqual(len(a), 1)
        self.assertEqual(a[0]["severity"], "critical")

    def test_login_after_failures_is_per_service(self):
        for _ in range(4):
            _ev(category="auth", action="invalid_user", outcome="failure", src_ip="198.51.100.31",
                program="sshd-session", user="x")
        _ev(source="console", program="mini-siem", category="auth", action="login", outcome="success",
            src_ip="198.51.100.31", user="admin")
        self.assertEqual(self.alerts("login_after_failures"), [], "console login must not match SSH failures")
        _ev(category="auth", action="login", outcome="success", src_ip="198.51.100.31", program="sshd", user="deploy")
        a = self.alerts("login_after_failures")
        self.assertEqual(len(a), 1, "sshd and sshd-session are the same service")
        self.assertIn("SSH login as deploy", a[0]["title"])

    def test_local_failures_keyed_by_user(self):
        for _ in range(3):
            _ev(category="auth", action="sudo_auth", outcome="failure", user="alice")
        _ev(category="auth", action="sudo_auth", outcome="failure", user="bob")
        a = self.alerts("local_auth_failure")
        self.assertEqual([x["entity"] for x in a], ["alice"])

    def test_console_rule_is_separate(self):
        for _ in range(5):
            _ev(source="console", category="auth", action="login", outcome="failure", src_ip="198.51.100.40")
        self.assertEqual(len(self.alerts("console_bruteforce")), 1)
        self.assertEqual(self.alerts("auth_bruteforce"), [])

    def test_disabled_rule(self):
        cfg = db.get_config()
        cfg["rules"]["decoy_probe"]["enabled"] = False
        db.save_config(cfg)
        _ev(category="network", action="sensor_connection", src_ip="198.51.100.50", dst_port=2222)
        self.assertEqual(self.alerts("decoy_probe"), [])

    def test_manual_block_validation(self):
        ok, msg = response.block("not-an-ip", "x", actor="t")
        self.assertFalse(ok)
        ok, msg = response.block("127.0.0.5", "x", actor="t")
        self.assertFalse(ok)
        ok, msg = response.block("198.51.100.60", "x", actor="t", duration=0)
        self.assertTrue(ok)
        self.assertTrue(response.is_blocked("198.51.100.60"))
        ok, _ = response.unblock("198.51.100.60", actor="t")
        self.assertTrue(ok)
        self.assertFalse(response.is_blocked("198.51.100.60"))


if __name__ == "__main__":
    unittest.main()
