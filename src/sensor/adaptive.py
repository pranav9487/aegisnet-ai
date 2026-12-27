"""Observation-only robust baselines for completed one-second lab traffic windows."""
import json
import logging
import os
import tempfile
import threading
import time
from collections import deque
from pathlib import Path
from statistics import median
from typing import TypedDict

WARMUP = 20
HISTORY = 120
DISPLAY = 60
_LOG_DIR = Path(__file__).resolve().parents[2] / "logs"
SNAPSHOT = Path(os.environ.get("AEGIS_EVENTS_FILE", _LOG_DIR / "aegis_events.jsonl")).with_name("adaptive_rates.json")
logger = logging.getLogger(__name__)


class Rate(TypedDict):
    count: int
    samples: int
    median: float | None
    limit: float | None


class Window(TypedDict):
    udp: Rate
    mac: Rate


class Baseline:
    """Upper-tail detector using the median and scaled median absolute deviation (MAD)."""

    def __init__(self, fixed: int) -> None:
        self.fixed = fixed
        self.history: deque[int] = deque(maxlen=HISTORY)

    def observe(self, count: int) -> Rate:
        if type(count) is not int or count < 0:
            raise ValueError("Expected a nonnegative traffic count")
        samples = len(self.history)
        center = limit = None
        if samples >= WARMUP:
            center = median(self.history)
            mad = median(abs(value - center) for value in self.history)
            # A small absolute margin prevents tiny changes on quiet links triggering a flag.
            limit = round(center + max(3, 3 * 1.4826 * mad), 2)
        if count <= self.fixed and (limit is None or count <= limit):
            self.history.append(count)
        return Rate(count=count, samples=samples, median=center, limit=limit)


class AdaptiveMonitor:
    """Collect counts under a short lock. Score and publish outside the capture thread."""

    def __init__(self, udp_limit: int, mac_limit: int, path: Path = SNAPSHOT) -> None:
        self.path = path
        self.udp = Baseline(udp_limit)
        self.mac = Baseline(mac_limit)
        self.windows: deque[Window] = deque(maxlen=DISPLAY)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._publish, daemon=True, name="adaptive-rates")
        self._buckets: dict[int, tuple[int, set[str]]] = {}
        self._next = 0
        self._start = 0.0

    def start(self) -> None:
        self._start = time.monotonic()
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread.is_alive():
            self._thread.join(timeout=2)

    def record(self, mac: str | None, heartbeat: bool) -> None:
        with self._lock:
            index = int(time.monotonic() - self._start)
            count, addresses = self._buckets.get(index, (0, set()))
            if mac:
                addresses.add(mac.lower())
            self._buckets[index] = (count + int(heartbeat), addresses)

    def complete(self) -> None:
        """Publish only closed buckets and never synthesize long periods after a stalled timer."""
        with self._lock:
            now = time.monotonic() - self._start
            end = int(now)
            if end <= self._next:
                return
            if end - self._next > 5:
                self._buckets = {k: v for k, v in self._buckets.items() if k >= end}
                self._next = end
                self.udp.history.clear()
                self.mac.history.clear()
                self.windows.clear()
                return
            closed = [self._buckets.pop(i, (0, set())) for i in range(self._next, end)]
            self._next = end

        ended_at = time.time() - (now - end)
        for count, addresses in closed:
            self.windows.append(Window(udp=self.udp.observe(count), mac=self.mac.observe(len(addresses))))
        snapshot = {"version": 1, "ended_at": ended_at, "windows": list(self.windows)}
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=self.path.parent, mode="w", delete=False) as stream:
            temporary = Path(stream.name)
            try:
                json.dump(snapshot, stream, separators=(",", ":"))
                stream.flush()
                # The WSL dashboard reads the count-only snapshot produced by the Docker sensor.
                os.fchmod(stream.fileno(), 0o644)
                temporary.replace(self.path)
            finally:
                temporary.unlink(missing_ok=True)

    def _publish(self) -> None:
        while not self._stop.wait(max(0.01, self._start + self._next + 1 - time.monotonic())):
            try:
                self.complete()
            except OSError as exc:
                logger.warning("Could not publish adaptive snapshot: %s", exc)
