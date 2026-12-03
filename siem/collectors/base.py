import logging
import threading
import time

from .. import db


class Collector:
    """A data source running in its own thread, with status for the UI."""

    key = "base"
    label = "Collector"

    def __init__(self):
        self.state = "stopped"        # stopped | starting | running | error | disabled
        self.detail = ""
        self.error = None
        self.events = 0
        self.last_event = None
        self.started = None
        self.stop_event = threading.Event()
        self.threads = []
        self.log = logging.getLogger(f"siem.{self.key}")

    # subclasses implement run(); it should return when stop_event is set
    def run(self):
        raise NotImplementedError

    def start(self):
        self.stop_event.clear()
        self.state, self.error, self.started = "starting", None, time.time()
        t = threading.Thread(target=self._guard, daemon=True, name=self.key)
        self.threads = [t]
        t.start()

    def _guard(self):
        backoff = 2
        while not self.stop_event.is_set():
            try:
                self.run()
                if self.stop_event.is_set():
                    break
            except Exception as e:
                self.log.exception("%s crashed", self.key)
                self.fail(f"{type(e).__name__}: {e}")
            self.stop_event.wait(backoff)
            backoff = min(backoff * 2, 60)
        if self.state != "disabled":
            self.state = "stopped"

    def stop(self):
        self.stop_event.set()
        self.cleanup()
        for t in self.threads:
            t.join(timeout=3)

    def cleanup(self):
        pass

    def running(self, detail=""):
        self.state, self.detail, self.error = "running", detail, None

    def fail(self, error):
        self.state, self.error = "error", error

    def emit(self, ev):
        ev.setdefault("source", self.key)
        now = time.time()
        ev.setdefault("ts", now)
        if ev["ts"] > now + 120:      # sender clock skew or a bad timezone: never store the future
            ev["ts"] = now
        eid = db.insert_event(ev)
        self.events += 1
        self.last_event = ev["ts"]
        return eid

    def status(self):
        return {
            "key": self.key, "label": self.label, "state": self.state, "detail": self.detail,
            "error": self.error, "events": self.events, "last_event": self.last_event,
            "started": self.started,
        }
