"""Tails log files (web access logs, syslog-format files), surviving rotation."""
import os

from .. import db
from ..parsers import parse_file_line
from .base import Collector


class FileTailCollector(Collector):
    key = "files"
    label = "Log files"

    def __init__(self):
        super().__init__()
        self.files = {}   # path -> status dict

    def run(self):
        specs = db.get_config()["sources"].get("files", [])
        if not specs:
            self.running("No files configured")
            self.stop_event.wait(3600)
            return
        offsets = db.get_setting("file_offsets") or {}
        handles = {}
        self.files = {s["path"]: {"path": s["path"], "format": s.get("format", "auto"),
                                  "state": "pending", "error": None, "lines": 0} for s in specs}
        self.running(f"Tailing {len(specs)} file(s)")
        dirty = 0
        while not self.stop_event.is_set():
            for spec in specs:
                path, fmt = spec["path"], spec.get("format", "auto")
                st = self.files[path]
                try:
                    stat = os.stat(path)
                except OSError as e:
                    st.update(state="error", error=e.strerror)
                    handles.pop(path, None)
                    continue
                h = handles.get(path)
                if h and (h["ino"] != stat.st_ino or stat.st_size < h["f"].tell()):
                    h["f"].close()                 # rotated or truncated: start the new file from the top
                    h = None
                    offsets[path] = {"ino": stat.st_ino, "pos": 0}
                if not h:
                    try:
                        f = open(path, "rb")
                    except OSError as e:
                        st.update(state="error", error=e.strerror)
                        continue
                    saved = offsets.get(path)
                    if saved and saved.get("ino") == stat.st_ino and saved.get("pos", 0) <= stat.st_size:
                        f.seek(saved["pos"])
                    else:
                        f.seek(0, os.SEEK_END)     # first time: only new lines
                    h = handles[path] = {"f": f, "ino": stat.st_ino, "partial": b""}
                    st.update(state="running", error=None)
                while True:
                    chunk = h["f"].readline()
                    if not chunk:
                        break
                    if not chunk.endswith(b"\n"):
                        h["partial"] += chunk
                        break
                    line, h["partial"] = h["partial"] + chunk, b""
                    ev = parse_file_line(line.decode("utf-8", "replace"), fmt)
                    if ev:
                        ev["program"] = ev.get("program") or os.path.basename(path)
                        self.emit(ev)
                        st["lines"] += 1
                        dirty += 1
                offsets[path] = {"ino": h["ino"], "pos": h["f"].tell() - len(h["partial"])}
            if dirty:
                db.set_setting("file_offsets", offsets)
                dirty = 0
            self.stop_event.wait(1.0)
        for h in handles.values():
            h["f"].close()

    def status(self):
        s = super().status()
        s["files"] = list(self.files.values())
        bad = [f for f in self.files.values() if f["state"] == "error"]
        if bad and self.state == "running":
            s["state"] = "degraded"
            s["error"] = "; ".join(f"{f['path']}: {f['error']}" for f in bad)
        return s
