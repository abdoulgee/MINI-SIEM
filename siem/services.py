"""Starts, stops and reports on every background component."""
import threading
import time

from . import db, detection, response
from .collectors.filetail import FileTailCollector
from .collectors.journal import JournalCollector
from .collectors.netmon import NetmonCollector
from .collectors.sensors import SensorCollector
from .collectors.syslog import SyslogCollector

COLLECTOR_CLASSES = {
    "journal": JournalCollector,
    "syslog": SyslogCollector,
    "sensors": SensorCollector,
    "netmon": NetmonCollector,
    "files": FileTailCollector,
}


class IngestStats:
    key, label = "ingest", "HTTP ingest API"

    def __init__(self):
        self.events, self.last_event, self.last_error = 0, None, None

    def status(self, enabled):
        return {"key": self.key, "label": self.label, "state": "running" if enabled else "disabled",
                "detail": "Accepting events on POST /api/ingest" if enabled else "Disabled in settings",
                "error": self.last_error, "events": self.events, "last_event": self.last_event}


class Manager:
    def __init__(self):
        self.collectors = {}
        self.detector = None
        self.maintenance = None
        self.ingest = IngestStats()
        self.lock = threading.Lock()
        self.started = False

    def start(self):
        with self.lock:
            if self.started:
                return
            self.started = True
        detection.on_new_alert(response.auto_respond)
        response.reapply_firewall_rules()
        self.detector = detection.DetectionWorker()
        self.detector.start()
        self.maintenance = response.Maintenance()
        self.maintenance.start()
        cfg = db.get_config()["sources"]
        for key, cls in COLLECTOR_CLASSES.items():
            c = cls()
            self.collectors[key] = c
            if key == "files" or cfg.get(key, {}).get("enabled", True):
                c.start()
            else:
                c.state = "disabled"

    def restart(self, key):
        old = self.collectors.get(key)
        if old:
            old.stop()
        c = COLLECTOR_CLASSES[key]()
        if key != "files":
            c.events = old.events if old else 0
        self.collectors[key] = c
        enabled = key == "files" or db.get_config()["sources"].get(key, {}).get("enabled", True)
        if enabled:
            c.start()
            time.sleep(0.3)
        else:
            c.state = "disabled"
        return c.status()

    def statuses(self):
        cfg = db.get_config()["sources"]
        out = [c.status() for c in self.collectors.values()]
        out.append(self.ingest.status(cfg.get("ingest", {}).get("enabled", True)))
        d = self.detector
        out.append({"key": "detection", "label": "Detection engine",
                    "state": "running" if d and d.is_alive() else "error",
                    "detail": f"{d.processed:,} events evaluated" if d else "",
                    "error": d.error if d else "not started", "events": None, "last_event": None})
        return out


manager = Manager()
