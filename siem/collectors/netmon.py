"""Watches the host's sockets via /proc/net.

Keeps a live snapshot of listening ports and connections for the Network
page, and emits an event whenever a new TCP listener appears on a
non-loopback address (a new service exposed to the network).
"""
import os
import socket
import struct
import time

from .. import db
from .base import Collector

TCP_STATES = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
              "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN",
              "0B": "CLOSING"}


def _addr(hexaddr, v6):
    ip_hex, port_hex = hexaddr.split(":")
    port = int(port_hex, 16)
    raw = bytes.fromhex(ip_hex)
    if v6:
        raw = b"".join(struct.pack("<I", struct.unpack(">I", raw[i:i + 4])[0]) for i in range(0, 16, 4))
        ip = socket.inet_ntop(socket.AF_INET6, raw)
        if ip.startswith("::ffff:") and "." in ip:
            ip = ip[7:]
    else:
        ip = socket.inet_ntop(socket.AF_INET, raw[::-1])
    return ip, port


def _inode_map():
    """inode -> (pid, process name), for processes this user may inspect."""
    out = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        name = None
        for fd in fds:
            try:
                link = os.readlink(f"/proc/{pid}/fd/{fd}")
            except OSError:
                continue
            if link.startswith("socket:["):
                if name is None:
                    try:
                        with open(f"/proc/{pid}/comm") as f:
                            name = f.read().strip()
                    except OSError:
                        name = "?"
                out[link[8:-1]] = (int(pid), name)
    return out


def read_sockets():
    inodes = _inode_map()
    listeners, conns = [], []
    for proto, v6 in (("tcp", False), ("tcp6", True), ("udp", False), ("udp6", True)):
        try:
            with open(f"/proc/net/{proto}") as f:
                lines = f.readlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            lip, lport = _addr(parts[1], v6)
            rip, rport = _addr(parts[2], v6)
            st, inode = parts[3], parts[9]
            pid, pname = inodes.get(inode, (None, None))
            base = {"proto": proto.rstrip("6"), "ipv6": v6, "local_ip": lip, "local_port": lport,
                    "pid": pid, "process": pname}
            if proto.startswith("tcp"):
                if st == "0A":
                    listeners.append(base)
                elif st in ("01", "03", "08"):
                    conns.append({**base, "remote_ip": rip, "remote_port": rport, "state": TCP_STATES[st]})
            elif rport == 0 and st == "07":
                listeners.append(base)
    return listeners, conns


def is_loopback(ip):
    return ip.startswith("127.") or ip == "::1"


def exposure(ip):
    if ip in ("0.0.0.0", "::"):
        return "all"
    return "loopback" if is_loopback(ip) else "interface"


class NetmonCollector(Collector):
    key = "netmon"
    label = "Socket monitor"

    def __init__(self):
        super().__init__()
        self.listeners, self.connections, self.updated = [], [], None

    def run(self):
        interval = max(3, int(db.get_config()["sources"]["netmon"].get("interval", 10)))
        saved = db.get_setting("netmon_known")
        known = set(saved or [])
        first_run = saved is None      # first ever scan only records a baseline
        own = os.getpid()
        self.running(f"Scanning /proc/net every {interval} s")
        while not self.stop_event.is_set():
            listeners, conns = read_sockets()
            for l in listeners:
                l["exposure"] = exposure(l["local_ip"])
            self.listeners, self.connections, self.updated = listeners, conns, time.time()

            current = set()
            for l in listeners:
                if l["proto"] != "tcp" or l["exposure"] == "loopback":
                    continue
                key = f"tcp/{l['local_port']}"
                current.add(key)
                if key in known or first_run or l["pid"] == own:
                    continue
                proc = f"{l['process']} (pid {l['pid']})" if l["pid"] else "a process owned by another user"
                self.emit({
                    "category": "network", "action": "new_listener", "outcome": "info", "severity": "medium",
                    "dst_port": l["local_port"],
                    "message": f"New TCP listener on {l['local_ip']}:{l['local_port']} by {proc}",
                })
            if first_run or current - known:
                known |= current
                db.set_setting("netmon_known", sorted(known))
            first_run = False
            self.stop_event.wait(interval)

    def snapshot(self):
        return {"listeners": self.listeners, "connections": self.connections, "updated": self.updated}
