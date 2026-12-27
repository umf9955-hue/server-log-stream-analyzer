"""
engine.py - wires the whole pipeline together. It knows nothing about Streamlit.

    StreamGenerator --> IngestionBuffer --> [ ETL -> Sampling -> Explicit filter
                         (producer thread)    -> exact counters -> Load shedding
                                              -> detailed analytics -> Storage ] --> Alerts
                                              (processor thread, micro-batches)

The dashboard (or main.py) only calls ``start() / stop() / snapshot()`` and a few control methods.

Threads
-------
* ``log-generator``  produces batches and calls ``IngestionBuffer.put_batch``
* ``log-processor``  takes micro-batches from the buffer and runs the stages above
All shared state is touched under ``self._lock`` (an RLock). ``snapshot()`` therefore returns a
consistent picture; it waits at most for the batch currently being processed (a few milliseconds).

Latency definitions (reported on the dashboard)
-----------------------------------------------
end-to-end latency  = time from "event entered the ingestion queue" to "its micro-batch finished
                      all stages" (queueing delay + processing delay)
throughput          = events leaving the processor per second
capacity            = events processed / time the processor was actually busy (the maximum rate
                      this pipeline could sustain on this machine)
"""
from __future__ import annotations

import threading
import time
from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Deque, Dict, List, Optional, Tuple

import numpy as np

from .alerts import AlertConfig, AlertManager
from .analytics import AnalyticsConfig, StreamAnalytics
from .etl import ETLConfig, ETLProcessor
from .evaluation import evaluate_detection
from .filtering import (LEVEL_NAMES, PRIORITY_NAMES, ExplicitFilter, FilterConfig, LoadMonitor, LoadShedder,
                        SheddingConfig)
from .generator import SCENARIO_KINDS, GeneratorConfig, LogGenerator, StreamGenerator
from .ingestion import IngestionBuffer, IngestionConfig
from .sampling import SamplingConfig, SamplingStage
from .storage import Storage, StorageConfig

STAGES = ("etl", "sampling", "filtering", "analytics", "storage")


@dataclass
class EngineConfig:
    generator: GeneratorConfig = field(default_factory=GeneratorConfig)
    ingestion: IngestionConfig = field(default_factory=IngestionConfig)
    etl: ETLConfig = field(default_factory=ETLConfig)
    sampling: SamplingConfig = field(default_factory=SamplingConfig)
    filtering: FilterConfig = field(default_factory=FilterConfig)
    shedding: SheddingConfig = field(default_factory=SheddingConfig)
    analytics: AnalyticsConfig = field(default_factory=AnalyticsConfig)
    alerts: AlertConfig = field(default_factory=AlertConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    batch_max: int = 500
    batch_wait_s: float = 0.1
    simulated_detail_cost_us: float = 0.0   # emulates a slow downstream (e.g. a database write) per retained event
    live_log_size: int = 200


class PipelineEngine:
    def __init__(self, config: Optional[EngineConfig] = None) -> None:
        self.config = config or EngineConfig()
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._run_seconds = 0.0
        self._run_started: Optional[float] = None
        self._build()

    # ------------------------------------------------------------------ #
    # construction / lifecycle
    # ------------------------------------------------------------------ #
    def _build(self) -> None:
        c = self.config
        self.generator = LogGenerator(c.generator)
        self.buffer = IngestionBuffer(c.ingestion)
        self.etl = ETLProcessor(c.etl)
        self.sampling = SamplingStage(c.sampling)
        self.explicit = ExplicitFilter(c.filtering)
        self.monitor = LoadMonitor(c.shedding)
        self.shedder = LoadShedder(c.shedding)
        self.analytics = StreamAnalytics(c.analytics)
        self.alert_mgr = AlertManager(c.alerts)
        self.storage = Storage(c.storage)
        self.stream = StreamGenerator(self.generator, self._on_generated)

        self._live: Deque[Dict[str, Any]] = deque(maxlen=c.live_log_size)
        self._lat: Deque[float] = deque(maxlen=20_000)
        self._lat_max = 0.0
        self._batch_ms: Deque[float] = deque(maxlen=500)
        self._batch_sizes: Deque[int] = deque(maxlen=500)
        self._tp: Deque[Tuple[float, int]] = deque()
        self._stage_ns = dict.fromkeys(STAGES, 0)
        self._busy_s = 0.0
        self._events_in = 0            # items pulled from the buffer (valid or not)
        self._batches = 0
        self._errors = 0
        self._history: Deque[Dict[str, Any]] = deque(maxlen=600)
        self._peak_tp = 0.0
        self._last_accepted = 0
        self._last_hist = time.monotonic()
        self._truth_seen: Counter = Counter()
        self._truth_kept: Counter = Counter()

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop.clear()
        self._run_started = time.monotonic()
        self._thread = threading.Thread(target=self._run, name="log-processor", daemon=True)
        self._thread.start()
        self.stream.start()

    def stop(self, drain_timeout_s: float = 2.0) -> None:
        if not self.is_running:
            return
        self.stream.stop()
        deadline = time.monotonic() + drain_timeout_s
        while self.buffer.depth and time.monotonic() < deadline:
            time.sleep(0.02)
        self._stop.set()
        if self._thread is not None:
            self._thread.join(2.0)
        with self._lock:
            if self._run_started is not None:
                self._run_seconds += time.monotonic() - self._run_started
                self._run_started = None
            self.storage.flush(force=True)
            self.storage.write_summary(self._summary_for_disk())

    def reset(self) -> None:
        """Stop and rebuild every component (counters, windows, files). Control settings are kept."""
        self.stop()
        with self._lock:
            self._run_seconds = 0.0
            self._build()

    def run_for(self, seconds: float) -> None:
        self.start()
        time.sleep(seconds)
        self.stop()

    # ------------------------------------------------------------------ #
    # controls (safe to call while running)
    # ------------------------------------------------------------------ #
    def set_rate(self, events_per_second: float) -> None:
        self.generator.set_rate(events_per_second)

    def set_anomalies_per_minute(self, value: float) -> None:
        if value < 0:
            raise ValueError("anomalies_per_minute must be >= 0")
        self.config.generator.anomalies_per_minute = float(value)

    def set_dirty_ratio(self, value: float) -> None:
        if not 0.0 <= value <= 1.0:
            raise ValueError("dirty ratio must be between 0 and 1")
        self.config.generator.dirty_record_ratio = float(value)

    def set_processing_cost(self, microseconds: float) -> None:
        self.config.simulated_detail_cost_us = max(0.0, float(microseconds))

    def set_shedding(self, enabled: bool) -> None:
        self.config.shedding.enabled = bool(enabled)

    def inject(self, kind: str, **kwargs) -> Dict[str, Any]:
        if kind not in SCENARIO_KINDS:
            raise ValueError(f"unknown scenario {kind!r}")
        return self.generator.start_scenario(kind, **kwargs).to_dict()

    # ------------------------------------------------------------------ #
    # producer callback and processor loop
    # ------------------------------------------------------------------ #
    def _on_generated(self, batch: List[Dict[str, Any]]) -> None:
        self.buffer.put_batch(batch)

    def _run(self) -> None:
        while not self._stop.is_set():
            fill = self.buffer.fill_ratio
            items = self.buffer.get_batch(self.config.batch_max, self.config.batch_wait_s)
            if items:
                self._process_batch(items, fill)
            else:
                with self._lock:
                    self.monitor.update(self.buffer.fill_ratio, 0.0, time.time())   # lets the level recover when idle
            if time.monotonic() - self._last_hist >= 1.0:
                self._housekeeping()

    def process_events(self, raw_events: List[Dict[str, Any]], fill_ratio: float = 0.0,
                       now_wall: Optional[float] = None) -> None:
        """Synchronous entry point (tests, benchmarks): run raw events through every stage, no threads."""
        n = self.config.batch_max
        for i in range(0, len(raw_events), n):
            chunk = raw_events[i:i + n]
            arrival = time.perf_counter()
            self._process_batch([(arrival, e) for e in chunk], fill_ratio, now_wall)

    def _process_batch(self, items: List[Tuple[float, Any]], fill_ratio: float, now_wall: Optional[float] = None) -> None:
        cfg = self.config
        with self._lock:
            t0 = time.perf_counter()
            now_wall = time.time() if now_wall is None else now_wall
            level = self.monitor.update(fill_ratio, (t0 - items[0][0]) * 1000.0, now_wall)
            cost_s = cfg.simulated_detail_cost_us / 1e6
            ns = time.perf_counter_ns
            etl, sampling, explicit = self.etl, self.sampling, self.explicit
            analytics, shedder, storage, live = self.analytics, self.shedder, self.storage.logs, self._live
            truth_seen, truth_kept = self._truth_seen, self._truth_kept
            t_etl = t_smp = t_flt = t_ana = t_sto = 0

            for _, raw in items:
                try:
                    a = ns()
                    e = etl.process(raw, now_wall)
                    b = ns()
                    t_etl += b - a
                    if e is None:
                        continue
                    sampling.process(e)
                    c = ns()
                    t_smp += c - b
                    explicit.apply(e)
                    d = ns()
                    t_flt += d - c
                    analytics.record_light(e)                  # exact counters: every valid event
                    truth_seen[e["_truth"]] += 1
                    if not shedder.decide(e, level):           # implicit filtering / load shedding
                        t_ana += ns() - d
                        continue
                    truth_kept[e["_truth"]] += 1
                    analytics.record_detail(e)                 # heavier per-IP evidence: retained events only
                    if cost_s:
                        end = time.perf_counter() + cost_s     # simulated slow downstream work
                        while time.perf_counter() < end:
                            pass
                    f = ns()
                    t_ana += f - d
                    storage.offer(e)
                    live.append(e)
                    t_sto += ns() - f
                except Exception:                              # one bad event must never stop the stream
                    self._errors += 1

            analytics.refresh()
            system = {"load_level": int(level), "load_score": round(self.monitor.score, 3),
                      "overflow_total": self.buffer.overflow}
            for alert in self.alert_mgr.evaluate(analytics, system):
                self.storage.alerts.add(alert)
            self.storage.flush()

            t1 = time.perf_counter()
            self._lat.extend((t1 - arrival) * 1000.0 for arrival, _ in items)
            self._lat_max = max(self._lat_max, (t1 - items[0][0]) * 1000.0)
            elapsed = t1 - t0
            self._busy_s += elapsed
            self._batch_ms.append(elapsed * 1000.0)
            self._batch_sizes.append(len(items))
            self._events_in += len(items)
            self._batches += 1
            self._tp.append((t1, len(items)))
            while self._tp and self._tp[0][0] < t1 - 30.0:
                self._tp.popleft()
            for name, value in zip(STAGES, (t_etl, t_smp, t_flt, t_ana, t_sto)):
                self._stage_ns[name] += value

    def _throughput(self, window_s: float) -> float:
        now = time.perf_counter()
        total = sum(n for t, n in self._tp if t >= now - window_s)
        return total / window_s

    def _housekeeping(self) -> None:
        with self._lock:
            now_m = time.monotonic()
            dt = max(now_m - self._last_hist, 1e-6)
            self._last_hist = now_m
            accepted = self.buffer.accepted
            arrival_rate = (accepted - self._last_accepted) / dt
            self._last_accepted = accepted
            tp = self._throughput(2.0)
            self._peak_tp = max(self._peak_tp, tp)
            recent_lat = list(self._lat)[-200:]
            self._history.append({
                "t": time.time(), "arrival_eps": arrival_rate, "throughput_eps": tp,
                "queue_depth": self.buffer.depth, "fill_ratio": self.buffer.fill_ratio,
                "load_level": int(self.monitor.level), "load_score": self.monitor.score,
                "latency_ms": float(np.mean(recent_lat)) if recent_lat else 0.0,
            })
            self.storage.flush()

    # ------------------------------------------------------------------ #
    # read side (dashboard / main.py)
    # ------------------------------------------------------------------ #
    def controls(self) -> Dict[str, Any]:
        """Current values of the adjustable settings (used to initialise the dashboard sliders)."""
        return {
            "events_per_second": self.config.generator.events_per_second,
            "anomalies_per_minute": self.config.generator.anomalies_per_minute,
            "dirty_record_ratio": self.config.generator.dirty_record_ratio,
            "simulated_cost_us": self.config.simulated_detail_cost_us,
            "shedding_enabled": self.config.shedding.enabled,
        }

    def uptime_s(self) -> float:
        extra = (time.monotonic() - self._run_started) if self._run_started is not None else 0.0
        return self._run_seconds + extra

    def snapshot(self, live_rows: int = 40) -> Dict[str, Any]:
        with self._lock:
            a = self.analytics
            a.refresh()
            w10, w60 = a.window_totals(10), a.window_totals(60)
            suspicious = a.suspicious_ips()
            lat = np.fromiter(self._lat, dtype=float) if self._lat else None
            events = max(self._events_in, 1)
            level = self.monitor.level
            shed = self.shedder.stats()
            etl_stats = self.etl.stats()
            ingestion = self.buffer.stats()
            detection = evaluate_detection(self.generator.scenario_log(), list(self.alert_mgr.recent), a.now)

            live = [{
                "time": time.strftime("%H:%M:%S", time.localtime(e["ts"])) + f".{int(e['ts'] % 1 * 1000):03d}",
                "ip": e["ip"], "method": e["method"], "endpoint": e["endpoint"], "status": e["status"],
                "response_ms": e["response_time_ms"], "category": e["category"],
                "priority": PRIORITY_NAMES[e["priority"]], "tags": ", ".join(e["tags"]),
            } for e in list(self._live)[-live_rows:]][::-1]

            return {
                "status": {
                    "running": self.is_running, "uptime_s": self.uptime_s(),
                    "load_level": LEVEL_NAMES[level], "load_level_int": int(level),
                    "load_score": self.monitor.score, "stream_clock": a.now,
                    "active_scenarios": self.generator.active_scenarios(),
                    "processing_errors": self._errors,
                },
                "kpis": {
                    "total_requests": a.total_requests, "rps_5s": a.rps(5), "rps_60s": a.rps(60),
                    "peak_rps": a.peak_rps(), "total_errors": a.total_errors,
                    "error_rate": (a.total_errors / a.total_requests) if a.total_requests else 0.0,
                    "server_errors": a.total_server_errors, "failed_logins": a.total_failed_logins,
                    "suspicious_ips": len(suspicious), "alerts_total": self.alert_mgr.total,
                    "avg_rt_10s": w10["avg_rt_ms"], "avg_rt_all": a.avg_response_ms(),
                    "p95_rt": a.p95_response_ms(),
                },
                "series": a.series(150),
                "trend": a.traffic_trend(30),
                "baseline": a.traffic_baseline(),
                "status_distribution": a.status_distribution(),
                "class_distribution_60s": a.class_distribution(60),
                "window_60s": w60,
                "failed_by_ip": a.failed_logins_by_ip(10),
                "suspicious": suspicious,
                "top_ips": a.top_ips(10),
                "error_routes": a.error_routes(),
                "alerts": list(self.alert_mgr.recent)[-100:][::-1],
                "alert_stats": self.alert_mgr.stats(),
                "live_logs": live,
                "reservoir_preview": [
                    {"ip": e["ip"], "method": e["method"], "endpoint": e["endpoint"], "status": e["status"],
                     "category": e["category"]} for e in self.sampling.reservoir.sample()[:15]],
                "pipeline": {
                    "generated": self.generator.total_generated,
                    "ingestion": ingestion,
                    "etl": etl_stats,
                    "quarantine": list(self.etl.quarantine)[-15:][::-1],
                    "sampling": self.sampling.stats(a.total_requests, a.total_errors),
                    "filtering": self.explicit.stats(),
                    "shedding": shed,
                    "load_transitions": list(self.monitor.transitions)[-10:][::-1],
                    "max_load_level": LEVEL_NAMES[self.monitor.max_level_seen],
                    "storage": self.storage.stats(),
                    "truth_retention": {k: {"seen": self._truth_seen[k], "retained": self._truth_kept[k]}
                                        for k in sorted(self._truth_seen)},
                },
                "performance": {
                    "throughput_eps_5s": self._throughput(5.0), "peak_throughput_eps": self._peak_tp,
                    "capacity_eps": (self._events_in / self._busy_s) if self._busy_s else 0.0,
                    "latency_ms": {
                        "mean": float(lat.mean()) if lat is not None else 0.0,
                        "p50": float(np.percentile(lat, 50)) if lat is not None else 0.0,
                        "p95": float(np.percentile(lat, 95)) if lat is not None else 0.0,
                        "p99": float(np.percentile(lat, 99)) if lat is not None else 0.0,
                        "max": self._lat_max,
                    },
                    "batch_avg_size": float(np.mean(self._batch_sizes)) if self._batch_sizes else 0.0,
                    "batch_avg_ms": float(np.mean(self._batch_ms)) if self._batch_ms else 0.0,
                    "batches": self._batches,
                    "us_per_event": self._busy_s / events * 1e6,
                    "stage_us_per_event": {k: v / events / 1000.0 for k, v in self._stage_ns.items()},
                    "history": list(self._history)[-300:],
                },
                "detection": detection,
                "controls": self.controls(),
            }

    def _summary_for_disk(self) -> Dict[str, Any]:
        snap = self.snapshot(live_rows=0)
        for key in ("series", "live_logs", "reservoir_preview", "alerts"):
            snap.pop(key, None)
        snap["performance"].pop("history", None)
        snap["written_at"] = datetime.now().isoformat(timespec="seconds")
        return snap
