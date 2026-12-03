"""Follows the systemd journal for security-relevant programs."""
import json
import shutil
import subprocess
import time

from .. import db
from ..parsers import parse_program_message
from .base import Collector

IDENTIFIERS = [
    "sshd", "sshd-session", "sshd-auth", "sudo", "su", "login", "gdm-password]", "gdm-password",
    "gdm-autologin]", "polkit-agent-helper-1", "unix_chkpwd", "useradd", "userdel", "usermod",
    "groupadd", "groupdel", "groupmod", "gpasswd", "passwd", "chpasswd", "kernel", "cockpit-session",
]


def _can_read_system_journal():
    import grp
    import os
    if os.geteuid() == 0:
        return True
    names = set()
    for gid in os.getgroups():
        try:
            names.add(grp.getgrgid(gid).gr_name)
        except KeyError:
            pass
    return bool(names & {"wheel", "adm", "systemd-journal"})


def _text(v):
    if isinstance(v, list):          # journald encodes non-UTF-8 as a byte array
        return bytes(x & 0xFF for x in v).decode("utf-8", "replace")
    return v or ""


class JournalCollector(Collector):
    key = "journal"
    label = "System journal"

    def __init__(self):
        super().__init__()
        self.proc = None
        self.read = 0

    def run(self):
        if not shutil.which("journalctl"):
            self.fail("journalctl not found: this source needs systemd.")
            self.stop_event.wait(3600)
            return
        cfg = db.get_config()["sources"]["journal"]
        cursor = db.get_setting("journal_cursor")
        cmd = ["journalctl", "--follow", "--output=json", "--no-pager", "--quiet"]
        if cursor:
            cmd.append(f"--after-cursor={cursor}")
        else:
            cmd.append(f"--since=-{int(cfg.get('backfill_hours', 24))}h")
        for ident in IDENTIFIERS:
            cmd.append(f"SYSLOG_IDENTIFIER={ident}")

        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                     text=True, bufsize=1)
        detail = "Following security-relevant programs" + (
            " (resumed)" if cursor else f" (backfilled last {cfg.get('backfill_hours', 24)} h)")
        if not _can_read_system_journal():
            detail += (". Warning: this user can only read its own journal. Add it to the 'wheel', "
                       "'adm' or 'systemd-journal' group to see system logins and sudo")
        self.running(detail)
        last_save, last_cursor = time.time(), None
        for line in self.proc.stdout:
            if self.stop_event.is_set():
                break
            try:
                j = json.loads(line)
            except ValueError:
                continue
            self.read += 1
            last_cursor = j.get("__CURSOR") or last_cursor
            ev = parse_program_message(_text(j.get("SYSLOG_IDENTIFIER")), _text(j.get("MESSAGE")))
            if ev:
                ev.setdefault("message", _text(j.get("MESSAGE")))
                ev["host"] = _text(j.get("_HOSTNAME"))
                ev["program"] = _text(j.get("SYSLOG_IDENTIFIER")).rstrip("]")
                ev["raw"] = _text(j.get("MESSAGE"))[:4000]
                try:
                    ev["ts"] = int(j["__REALTIME_TIMESTAMP"]) / 1e6
                except (KeyError, ValueError):
                    ev["ts"] = time.time()
                self.emit(ev)
            if last_cursor and time.time() - last_save > 3:
                db.set_setting("journal_cursor", last_cursor)
                last_save = time.time()
        if last_cursor:
            db.set_setting("journal_cursor", last_cursor)
        if not self.stop_event.is_set():
            err = (self.proc.stderr.read() or "").strip()
            code = self.proc.wait()
            self.fail(err or f"journalctl exited with code {code}")

    def cleanup(self):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()

    def status(self):
        s = super().status()
        s["detail"] = f"{self.detail}. {self.read:,} journal entries read." if self.detail else s["detail"]
        return s
