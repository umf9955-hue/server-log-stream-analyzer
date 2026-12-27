"""
storage.py - what is kept and what is discarded (requirement I).

Retention policy (design decision, justified in the report)
-----------------------------------------------------------
KEEP in ``processed_logs.csv``
    * every FLAGGED event that survived shedding (failed login, attack signature, HTTP error,
      slow response)           -> evidence for investigators
    * routine events that are in the Bernoulli sample (default 5 %)
                               -> an unbiased picture of normal traffic
DISCARD
    * all other routine events (they are summarised by the exact counters in analytics.py)
    * events shed under load   (counted per priority, never stored)
BOUND the disk use: the CSV rotates after ``max_csv_rows`` rows and only ONE archive file is
kept, so the platform never stores events "indefinitely".

``alerts.json`` holds the newest ``max_alerts`` security alerts (written atomically).
"""
from __future__ import annotations

import csv
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

PROJECT_ROOT = Path(__file__).resolve().parent.parent

CSV_COLUMNS = ["event_id", "timestamp", "ip", "method", "endpoint", "status", "response_time_ms",
               "user_agent", "username", "category", "priority", "tags", "sampled", "repairs"]


@dataclass
class StorageConfig:
    enabled: bool = True
    data_dir: str = str(PROJECT_ROOT / "data")
    csv_name: str = "processed_logs.csv"
    alerts_name: str = "alerts.json"
    summary_name: str = "run_summary.json"
    max_csv_rows: int = 20_000
    max_alerts: int = 1_000
    flush_interval_s: float = 1.0


class CsvLogStore:
    def __init__(self, config: StorageConfig) -> None:
        self.config = config
        self.dir = Path(config.data_dir)
        self.path = self.dir / config.csv_name
        self.archive_path = self.path.with_suffix(".prev.csv")
        self._buffer: List[List[Any]] = []
        self._last_flush = time.monotonic()
        self.rows_in_file = 0
        self.rotations = 0
        self.stored_flagged = 0
        self.stored_sampled = 0
        self.discarded_routine = 0
        if config.enabled:
            self.dir.mkdir(parents=True, exist_ok=True)
            self._start_new_file()

    def _start_new_file(self) -> None:
        with open(self.path, "w", newline="", encoding="utf-8") as fh:
            csv.writer(fh).writerow(CSV_COLUMNS)
        self.rows_in_file = 0

    def offer(self, e: Dict[str, Any]) -> bool:
        """Apply the retention policy to one retained event. Returns True if it will be written."""
        if not self.config.enabled:
            return False
        if e["flagged"]:
            self.stored_flagged += 1
        elif e["sampled"]:
            self.stored_sampled += 1
        else:
            self.discarded_routine += 1
            return False
        self._buffer.append([
            e["event_id"], e["timestamp"], e["ip"], e["method"], e["endpoint"], e["status"],
            "" if e["response_time_ms"] is None else e["response_time_ms"], e["user_agent"],
            e["username"] or "", e["category"], e["priority"], "|".join(e["tags"]), int(e["sampled"]),
            "|".join(e["repairs"]),
        ])
        return True

    def flush(self, force: bool = False) -> None:
        if not self.config.enabled or not self._buffer:
            return
        if not force and time.monotonic() - self._last_flush < self.config.flush_interval_s:
            return
        rows, self._buffer = self._buffer, []
        self._last_flush = time.monotonic()
        try:
            with open(self.path, "a", newline="", encoding="utf-8") as fh:
                csv.writer(fh).writerows(rows)
            self.rows_in_file += len(rows)
            if self.rows_in_file >= self.config.max_csv_rows:
                os.replace(self.path, self.archive_path)      # keep one archive, drop the older one
                self.rotations += 1
                self._start_new_file()
        except OSError:
            self._buffer = rows + self._buffer                 # e.g. file open in Excel: retry next time
            self._buffer = self._buffer[-5000:]

    def stats(self) -> Dict[str, Any]:
        return {
            "enabled": self.config.enabled, "path": str(self.path),
            "rows_in_file": self.rows_in_file, "rotations": self.rotations,
            "stored_flagged": self.stored_flagged, "stored_sampled": self.stored_sampled,
            "discarded_routine": self.discarded_routine, "pending": len(self._buffer),
            "max_rows": self.config.max_csv_rows,
        }


class AlertStore:
    def __init__(self, config: StorageConfig) -> None:
        self.config = config
        self.path = Path(config.data_dir) / config.alerts_name
        self._alerts: List[Dict[str, Any]] = []
        self._dirty = False
        self._last_write = 0.0
        self.written = 0
        if config.enabled:
            Path(config.data_dir).mkdir(parents=True, exist_ok=True)
            self._write()            # start with an empty, valid JSON file

    def add(self, alert: Dict[str, Any]) -> None:
        if not self.config.enabled:
            return
        self._alerts.append(alert)
        del self._alerts[: -self.config.max_alerts]
        self._dirty = True
        self.written += 1

    def flush(self, force: bool = False) -> None:
        if not self._dirty or not self.config.enabled:
            return
        if force or time.monotonic() - self._last_write >= 0.5:
            self._write()

    def _write(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self._alerts, fh, indent=2, default=str)
            os.replace(tmp, self.path)                         # atomic: readers never see half a file
            self._dirty = False
            self._last_write = time.monotonic()
        except OSError:
            pass                                               # retried on the next flush

    def stats(self) -> Dict[str, Any]:
        return {"path": str(self.path), "alerts_in_file": len(self._alerts), "alerts_written": self.written}


class Storage:
    """Facade used by the engine."""

    def __init__(self, config: StorageConfig | None = None) -> None:
        self.config = config or StorageConfig()
        self.logs = CsvLogStore(self.config)
        self.alerts = AlertStore(self.config)

    def flush(self, force: bool = False) -> None:
        self.logs.flush(force)
        self.alerts.flush(force)

    def write_summary(self, summary: Dict[str, Any]) -> None:
        if not self.config.enabled:
            return
        path = Path(self.config.data_dir) / self.config.summary_name
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2, default=str)

    def stats(self) -> Dict[str, Any]:
        return {"logs": self.logs.stats(), "alerts": self.alerts.stats()}
