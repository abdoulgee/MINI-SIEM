"""Syslog receiver (UDP and TCP) for logs forwarded from other devices."""
import selectors
import socket
import threading

from .. import db
from ..parsers import clean_ip, parse_syslog_line
from .base import Collector

MAX_TCP_CLIENTS = 64


def _bind(kind, host, port):
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, kind)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind((host, port))
    return s


class SyslogCollector(Collector):
    key = "syslog"
    label = "Syslog receiver"

    def __init__(self):
        super().__init__()
        self.socks = []
        self.senders = {}

    def run(self):
        cfg = db.get_config()["sources"]["syslog"]
        host, port = cfg.get("host", "0.0.0.0"), int(cfg.get("port", 5514))
        try:
            udp = _bind(socket.SOCK_DGRAM, host, port)
            tcp = _bind(socket.SOCK_STREAM, host, port)
            tcp.listen(16)
        except OSError as e:
            self.fail(f"Could not listen on {host}:{port}: {e.strerror or e}")
            self.stop_event.wait(30)
            return
        self.socks = [udp, tcp]
        self.listen_addr = f"{host}:{port}"
        self.running(f"Listening on UDP and TCP {host}:{port}")
        sel = selectors.DefaultSelector()
        sel.register(udp, selectors.EVENT_READ, "udp")
        sel.register(tcp, selectors.EVENT_READ, "tcp")
        try:
            while not self.stop_event.is_set():
                for key, _ in sel.select(timeout=1.0):
                    if key.data == "udp":
                        data, addr = udp.recvfrom(65535)
                        self._handle(data.decode("utf-8", "replace"), addr[0])
                    else:
                        conn, addr = tcp.accept()
                        if threading.active_count() > 200:
                            conn.close()
                            continue
                        threading.Thread(target=self._tcp_client, args=(conn, addr[0]), daemon=True).start()
        finally:
            sel.close()
            for s in self.socks:
                s.close()
            self.socks = []

    def _tcp_client(self, conn, peer):
        conn.settimeout(300)
        buf = b""
        try:
            while not self.stop_event.is_set():
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
                while buf:
                    # RFC 6587 octet counting ("123 <34>...") or newline framing
                    head = buf.split(b" ", 1)[0]
                    if head.isdigit() and len(buf) > len(head) + 1 and buf[len(head) + 1:len(head) + 2] == b"<":
                        n = int(head)
                        start = len(head) + 1
                        if len(buf) < start + n:
                            break
                        frame, buf = buf[start:start + n], buf[start + n:]
                    elif b"\n" in buf:
                        frame, buf = buf.split(b"\n", 1)
                    else:
                        if len(buf) > 65536:
                            frame, buf = buf, b""
                        else:
                            break
                    if frame.strip():
                        self._handle(frame.decode("utf-8", "replace"), peer)
        except OSError:
            pass
        finally:
            conn.close()

    def _handle(self, text, peer):
        peer = clean_ip(peer) or peer
        for line in text.splitlines() or [text]:
            if not line.strip():
                continue
            ev = parse_syslog_line(line, default_host=peer)
            ev["host"] = ev.get("host") or peer
            self.emit(ev)
        self.senders[peer] = self.senders.get(peer, 0) + 1

    def cleanup(self):
        for s in self.socks:
            try:
                s.close()
            except OSError:
                pass

    def status(self):
        s = super().status()
        s["senders"] = [{"ip": k, "messages": v} for k, v in
                        sorted(self.senders.items(), key=lambda kv: -kv[1])[:20]]
        return s
