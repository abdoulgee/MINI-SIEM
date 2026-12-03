"""Decoy TCP sensors.

Listens on ports no real service uses. Every connection is recorded with the
first bytes the client sent (scanners and bots usually send a probe or
login attempt), then closed. Several decoy ports touched by one IP is a
port scan; any touch at all is worth a look.
"""
import selectors
import socket
import threading
from concurrent.futures import ThreadPoolExecutor

from .. import db, response
from ..parsers import clean_ip
from .base import Collector

SERVICE_HINT = {2222: "SSH-alt", 2323: "Telnet-alt", 3390: "RDP-alt", 5901: "VNC", 8081: "HTTP-alt",
                9201: "Elasticsearch-alt", 2121: "FTP-alt", 6380: "Redis-alt", 3307: "MySQL-alt"}


def _printable(data):
    return "".join(ch if 32 <= ord(ch) < 127 else "." for ch in data.decode("latin-1"))


class SensorCollector(Collector):
    key = "sensors"
    label = "Decoy sensors"

    def __init__(self):
        super().__init__()
        self.socks = {}
        self.failed = {}
        self.pool = ThreadPoolExecutor(max_workers=16, thread_name_prefix="sensor")
        self.hits = {}

    def run(self):
        cfg = db.get_config()["sources"]["sensors"]
        host = cfg.get("host", "0.0.0.0")
        self.socks, self.failed = {}, {}
        for port in cfg.get("ports", []):
            try:
                s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind((host, int(port)))
                s.listen(32)
                s.setblocking(False)
                self.socks[int(port)] = s
            except OSError as e:
                self.failed[int(port)] = e.strerror or str(e)
        if not self.socks:
            self.fail("No decoy port could be opened: " +
                      ", ".join(f"{p} ({e})" for p, e in self.failed.items()) if self.failed else "No ports configured.")
            self.stop_event.wait(30)
            return
        detail = f"Listening on {host} ports {', '.join(map(str, sorted(self.socks)))}"
        if self.failed:
            detail += ". Could not open " + ", ".join(f"{p} ({e})" for p, e in self.failed.items())
        self.running(detail)

        sel = selectors.DefaultSelector()
        for port, s in self.socks.items():
            sel.register(s, selectors.EVENT_READ, port)
        try:
            while not self.stop_event.is_set():
                for key, _ in sel.select(timeout=1.0):
                    try:
                        conn, addr = key.fileobj.accept()
                    except (BlockingIOError, OSError):
                        continue
                    self.pool.submit(self._handle, conn, addr, key.data)
        finally:
            sel.close()
            for s in self.socks.values():
                s.close()
            self.socks = {}

    def _handle(self, conn, addr, port):
        ip = clean_ip(addr[0])
        blocked = response.is_blocked(ip)
        data = b""
        if not blocked:
            conn.settimeout(3)
            try:
                data = conn.recv(512)
            except OSError:
                pass
        try:
            conn.close()
        except OSError:
            pass
        payload = _printable(data)[:200] if data else ""
        svc = SERVICE_HINT.get(port, "")
        msg = f"Connection to decoy port {port}{f' ({svc})' if svc else ''} from {ip}"
        msg += " — refused, source is blocked" if blocked else (f" — sent: {payload!r}" if payload else " — sent nothing")
        self.hits[ip] = self.hits.get(ip, 0) + 1
        self.emit({
            "category": "network", "action": "sensor_connection", "outcome": "failure" if blocked else "info",
            "severity": "low", "src_ip": ip, "src_port": addr[1], "dst_port": port,
            "message": msg, "raw": data.hex()[:1024] if data else None,
        })

    def cleanup(self):
        for s in list(self.socks.values()):
            try:
                s.close()
            except OSError:
                pass

    def status(self):
        s = super().status()
        s["ports"] = sorted(self.socks)
        s["failed_ports"] = self.failed
        return s
