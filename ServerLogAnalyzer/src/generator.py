"""
generator.py - continuous server-log generator (the *producer* of the pipeline).

Big Data concepts demonstrated here
-----------------------------------
* VELOCITY  - events are produced continuously at a configurable rate.
* VARIETY   - timestamps come in three different formats (ISO, epoch, Apache).
* VERACITY  - a configurable share of records is deliberately corrupted, so the
              ETL stage has real dirty data to deal with.

Two classes
-----------
``LogGenerator``    Pure logic. ``generate_tick(dt)`` returns the events that
                    happened during the last ``dt`` seconds. It never sleeps, so
                    tests can simulate minutes of traffic in milliseconds.
``StreamGenerator`` Thin wrapper that runs a ``LogGenerator`` in a background
                    thread and hands every batch to a callback (later: the
                    ingestion queue).

Ground truth
------------
Every event carries ``_truth`` (which scenario created it) and ``_corrupted``
(which corruption was injected, if any). The detection code must never read
these fields; they exist so tests can measure detection quality honestly.

Run a demo from the project root::

    python -m src.generator --eps 20 --seconds 5 --trigger brute_force
"""
from __future__ import annotations

import argparse
import json
import logging
import math
import random
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import accumulate
from typing import Callable, Deque, Dict, List, NamedTuple, Optional, Sequence

import numpy as np
from faker import Faker

logger = logging.getLogger(__name__)

LogEvent = Dict[str, object]

SCENARIO_KINDS = ("brute_force", "ddos", "scanner", "error_storm")

CORRUPTION_KINDS = (
    "missing_ip",
    "invalid_ip",
    "missing_status",
    "invalid_status",
    "missing_response_time",
    "negative_response_time",
    "bad_response_time_type",
    "invalid_method",
    "missing_endpoint",
    "bad_timestamp",
    "messy_format",
)


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
@dataclass
class GeneratorConfig:
    """All tunable generator parameters in one place."""

    events_per_second: float = 50.0          # baseline *normal* traffic rate
    anomalies_per_minute: float = 2.0        # how often attack scenarios start by themselves
    max_concurrent_scenarios: int = 2
    dirty_record_ratio: float = 0.02         # share of records that get corrupted
    mixed_timestamp_ratio: float = 0.10      # share of records with non-ISO timestamps
    traffic_wave_amplitude: float = 0.15     # +-15 % slow "daily" wave on the baseline rate
    traffic_wave_period_s: float = 120.0
    normal_ip_pool_size: int = 400
    username_pool_size: int = 150
    user_agent_pool_size: int = 25
    seed: Optional[int] = None               # fixed seed => reproducible stream

    def validate(self) -> None:
        if self.events_per_second < 0:
            raise ValueError("events_per_second must be >= 0")
        if self.anomalies_per_minute < 0:
            raise ValueError("anomalies_per_minute must be >= 0")
        if self.max_concurrent_scenarios < 0:
            raise ValueError("max_concurrent_scenarios must be >= 0")
        for name in ("dirty_record_ratio", "mixed_timestamp_ratio"):
            if not 0.0 <= getattr(self, name) <= 1.0:
                raise ValueError(f"{name} must be between 0 and 1")
        if not 0.0 <= self.traffic_wave_amplitude < 1.0:
            raise ValueError("traffic_wave_amplitude must be in [0, 1)")
        for name in ("normal_ip_pool_size", "username_pool_size", "user_agent_pool_size"):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1")


# --------------------------------------------------------------------------- #
# Static data describing "what a web shop looks like"
# --------------------------------------------------------------------------- #
class Endpoint(NamedTuple):
    method: str
    path: str          # "{id}" is replaced by a random number
    weight: int        # relative popularity
    base_ms: float     # typical (median) response time


_NORMAL_ENDPOINTS: Sequence[Endpoint] = (
    Endpoint("GET", "/", 18, 40),
    Endpoint("GET", "/home", 12, 55),
    Endpoint("GET", "/products", 14, 90),
    Endpoint("GET", "/products/{id}", 16, 110),
    Endpoint("GET", "/search", 8, 160),
    Endpoint("GET", "/api/users", 5, 80),
    Endpoint("PUT", "/api/users/{id}", 1, 140),
    Endpoint("GET", "/api/orders", 3, 120),
    Endpoint("POST", "/api/orders", 3, 220),
    Endpoint("GET", "/cart", 6, 70),
    Endpoint("DELETE", "/api/cart/{id}", 1, 90),
    Endpoint("POST", "/checkout", 3, 300),
    Endpoint("POST", "/login", 4, 130),
    Endpoint("GET", "/static/app.js", 5, 15),
    Endpoint("GET", "/static/style.css", 3, 12),
    Endpoint("HEAD", "/health", 1, 5),
)
_ENDPOINT_CUM = list(accumulate(e.weight for e in _NORMAL_ENDPOINTS))

# (status codes, weights) for ordinary traffic; ~92 % success, ~3 % client errors, ~0.8 % server errors
_GENERIC_STATUS = ([200, 304, 301, 404, 403, 400, 500, 503], list(accumulate([920, 30, 10, 25, 3, 4, 5, 3])))
_STATIC_STATUS = ([200, 304], list(accumulate([85, 15])))
_LOGIN_STATUS = ([200, 401], list(accumulate([88, 12])))  # real users do mistype passwords

# Mild skew: some visitors are busier than others, but none looks like an attacker.
_IP_ZIPF_EXPONENT = 0.3

SENSITIVE_PATHS = (
    "/admin", "/admin/login", "/administrator", "/wp-login.php", "/wp-admin", "/phpmyadmin",
    "/.env", "/.git/config", "/config.php", "/backup.zip", "/db.sql", "/server-status",
    "/etc/passwd", "/../../etc/passwd", "/cgi-bin/test.cgi", "/api/v1/debug", "/console",
    "/login.php?id=1' OR '1'='1", "/search?q=<script>alert(1)</script>", "/shell.php",
)
_SCANNER_AGENTS = ("sqlmap/1.7.2", "Nikto/2.5.0", "Nmap Scripting Engine", "masscan/1.3", "zgrab/0.x")
_BRUTE_AGENTS = ("python-requests/2.31.0", "curl/8.4.0", "Hydra v9.5", "Go-http-client/1.1")
_BOTNET_AGENTS = ("python-requests/2.31.0", "Mozilla/5.0 (compatible; Bot/1.0)", "curl/7.88.1", "Go-http-client/2.0")
_COMMON_ATTACK_USERNAMES = ("admin", "root", "administrator", "test", "user", "guest", "oracle", "postgres")
_ERROR_STORM_TARGETS = ("/api/orders", "/checkout", "/search", "/products")

_SCENARIO_WEIGHTS = {"brute_force": 0.30, "ddos": 0.20, "scanner": 0.25, "error_storm": 0.25}


# --------------------------------------------------------------------------- #
# Attack scenario bookkeeping
# --------------------------------------------------------------------------- #
@dataclass
class Scenario:
    """One running attack/incident. Produces *extra* events on top of normal traffic."""

    kind: str
    start_ts: float
    duration: float
    rate: float                # extra events per second while active
    ips: List[str]
    target: str
    user_agent: str
    remaining: float = 0.0
    emitted: int = 0
    end_ts: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "start_ts": self.start_ts,
            "end_ts": self.end_ts,
            "duration": round(self.duration, 2),
            "rate": round(self.rate, 2),
            "ips": list(self.ips),
            "target": self.target,
            "emitted": self.emitted,
            "active": self.end_ts is None,
        }


# --------------------------------------------------------------------------- #
# Core generator (no threads, no sleeping)
# --------------------------------------------------------------------------- #
class LogGenerator:
    """Creates simulated server logs. Thread-safe for ``start_scenario`` / ``set_rate``."""

    def __init__(self, config: Optional[GeneratorConfig] = None) -> None:
        self.config = config or GeneratorConfig()
        self.config.validate()

        seed = self.config.seed
        self._py = random.Random(seed)                 # cheap scalar choices
        self._np = np.random.default_rng(seed)         # Poisson arrival counts
        self._fake = Faker()
        if seed is not None:
            self._fake.seed_instance(seed)

        self._lock = threading.RLock()
        self._elapsed = 0.0          # simulated seconds, drives the traffic wave
        self._counter = 0            # total events generated (also used for event_id)
        self._active: List[Scenario] = []
        self._finished: Deque[Scenario] = deque(maxlen=200)
        self._build_pools()

    # ----- public API ----------------------------------------------------- #
    @property
    def total_generated(self) -> int:
        return self._counter

    def set_rate(self, events_per_second: float) -> None:
        """Change the baseline traffic rate while the generator is running."""
        if events_per_second < 0:
            raise ValueError("events_per_second must be >= 0")
        self.config.events_per_second = float(events_per_second)

    def current_rate(self) -> float:
        """Baseline rate including the slow sinusoidal wave (the 'traffic trend')."""
        cfg = self.config
        if cfg.traffic_wave_amplitude == 0 or cfg.traffic_wave_period_s <= 0:
            return cfg.events_per_second
        phase = 2 * math.pi * self._elapsed / cfg.traffic_wave_period_s
        return cfg.events_per_second * (1 + cfg.traffic_wave_amplitude * math.sin(phase))

    def generate_tick(self, dt: float, now: Optional[float] = None) -> List[LogEvent]:
        """Return all events that occurred in the last ``dt`` seconds (time-ordered).

        ``now`` is the epoch time at the *end* of the tick; defaults to the wall clock.
        The number of arrivals is Poisson-distributed, which is the standard model for
        independent requests and gives the realistic jitter seen on a real traffic chart.
        """
        if dt <= 0:
            return []
        now = time.time() if now is None else now
        with self._lock:
            self._elapsed += dt
            self._maybe_start_random_scenario(dt, now)

            raw: List[LogEvent] = []
            for _ in range(self._poisson(self.current_rate() * dt)):
                raw.append(self._normal_event(now - dt * self._py.random()))
            for scenario in self._active:
                n = self._poisson(scenario.rate * dt)
                for _ in range(n):
                    raw.append(self._scenario_event(scenario, now - dt * self._py.random()))
                scenario.emitted += n
                scenario.remaining -= dt
            self._retire_finished(now)

            raw.sort(key=lambda e: e["timestamp"])  # numeric timestamps at this point
            return [self._finalize(e) for e in raw]

    def start_scenario(
        self,
        kind: str,
        duration: Optional[float] = None,
        rate: Optional[float] = None,
        now: Optional[float] = None,
    ) -> Scenario:
        """Start an attack immediately (used by tests and the dashboard's demo buttons)."""
        if kind not in SCENARIO_KINDS:
            raise ValueError(f"unknown scenario '{kind}'; choose from {SCENARIO_KINDS}")
        now = time.time() if now is None else now
        with self._lock:
            return self._start_scenario_locked(kind, now, duration, rate)

    def active_scenarios(self) -> List[dict]:
        with self._lock:
            return [s.to_dict() for s in self._active]

    def scenario_log(self) -> List[dict]:
        """Ground truth: every scenario (finished and running) with its attacker IPs."""
        with self._lock:
            return [s.to_dict() for s in list(self._finished) + self._active]

    # ----- setup ---------------------------------------------------------- #
    def _build_pools(self) -> None:
        cfg = self.config
        self._normal_ips = self._unique_ips(cfg.normal_ip_pool_size)
        self._normal_ip_set = set(self._normal_ips)
        self._ip_cum = list(accumulate(1.0 / (rank + 1) ** _IP_ZIPF_EXPONENT for rank in range(len(self._normal_ips))))
        self._usernames = [self._fake.user_name() for _ in range(cfg.username_pool_size)]
        self._user_agents = [self._fake.user_agent() for _ in range(cfg.user_agent_pool_size)]

    def _unique_ips(self, n: int, exclude: Sequence[str] = ()) -> List[str]:
        taken = set(exclude)
        ips: List[str] = []
        while len(ips) < n:
            ip = self._fake.ipv4_public()
            if ip not in taken:
                taken.add(ip)
                ips.append(ip)
        return ips

    def _attacker_ips(self, n: int) -> List[str]:
        busy = set(self._normal_ip_set)
        for s in self._active:
            busy.update(s.ips)
        return self._unique_ips(n, exclude=busy)

    # ----- scenario management ------------------------------------------- #
    def _maybe_start_random_scenario(self, dt: float, now: float) -> None:
        cfg = self.config
        if cfg.anomalies_per_minute <= 0 or len(self._active) >= cfg.max_concurrent_scenarios:
            return
        p_start = 1 - math.exp(-cfg.anomalies_per_minute / 60.0 * dt)
        if self._py.random() < p_start:
            kinds = list(_SCENARIO_WEIGHTS)
            kind = self._py.choices(kinds, weights=[_SCENARIO_WEIGHTS[k] for k in kinds])[0]
            self._start_scenario_locked(kind, now, None, None)

    def _start_scenario_locked(
        self, kind: str, now: float, duration: Optional[float], rate: Optional[float]
    ) -> Scenario:
        py = self._py
        base = max(self.config.events_per_second, 10.0)
        if kind == "brute_force":
            ips = self._attacker_ips(1 if py.random() < 0.7 else py.randint(2, 3))
            d, r = py.uniform(5, 10), py.uniform(8, 20)
            target, agent = "/login", py.choice(_BRUTE_AGENTS)
        elif kind == "ddos":
            ips = self._attacker_ips(py.randint(30, 60))      # a botnet: many sources
            d, r = py.uniform(6, 12), base * py.uniform(4, 8)  # a multiple of normal traffic
            target, agent = py.choice(("/", "/search", "/products")), ""
        elif kind == "scanner":
            ips = self._attacker_ips(1)
            d, r = py.uniform(5, 10), py.uniform(6, 15)
            target, agent = "", py.choice(_SCANNER_AGENTS)
        else:  # error_storm: a backend dependency breaks, real users start getting 5xx
            ips = []
            d = py.uniform(6, 12)
            r = max(py.uniform(8, 20), base * py.uniform(0.05, 0.15))   # a failing backend hits a *share* of traffic
            target, agent = py.choice(_ERROR_STORM_TARGETS), ""

        d = d if duration is None else float(duration)
        r = r if rate is None else float(rate)
        scenario = Scenario(kind=kind, start_ts=now, duration=d, rate=r, ips=ips,
                            target=target, user_agent=agent, remaining=d)
        self._active.append(scenario)
        logger.info("scenario started: %s (%.1fs, %.1f ev/s)", kind, d, r)
        return scenario

    def _retire_finished(self, now: float) -> None:
        still_running: List[Scenario] = []
        for s in self._active:
            if s.remaining <= 0:
                s.end_ts = now
                self._finished.append(s)
            else:
                still_running.append(s)
        self._active = still_running

    # ----- event construction -------------------------------------------- #
    def _poisson(self, lam: float) -> int:
        return int(self._np.poisson(lam)) if lam > 0 else 0

    def _make_event(self, ts: float, ip: str, method: str, endpoint: str, status: int,
                    response_ms: float, user_agent: str, username: Optional[str], truth: str) -> LogEvent:
        return {
            "event_id": None,            # assigned in _finalize, after time-sorting
            "timestamp": ts,             # numeric for now; formatted in _finalize
            "ip": ip,
            "method": method,
            "endpoint": endpoint,
            "status": status,
            "response_time_ms": max(1.0, round(response_ms, 1)),
            "user_agent": user_agent,
            "username": username,
            "_truth": truth,
            "_corrupted": None,
        }

    def _normal_event(self, ts: float) -> LogEvent:
        py = self._py
        ep = py.choices(_NORMAL_ENDPOINTS, cum_weights=_ENDPOINT_CUM)[0]
        ip = py.choices(self._normal_ips, cum_weights=self._ip_cum)[0]
        path = ep.path.format(id=py.randint(1, 500)) if "{id}" in ep.path else ep.path

        if ep.path == "/login":
            codes, cum = _LOGIN_STATUS
        elif ep.path.startswith("/static/"):
            codes, cum = _STATIC_STATUS
        else:
            codes, cum = _GENERIC_STATUS
        status = py.choices(codes, cum_weights=cum)[0]
        if ep.method == "POST" and status == 200 and path.startswith("/api"):
            status = 201

        response_ms = ep.base_ms * py.lognormvariate(0, 0.45)
        if status >= 500:
            response_ms *= 3
        elif status >= 400:
            response_ms *= 0.6

        username = py.choice(self._usernames) if ep.path == "/login" else None
        return self._make_event(ts, ip, ep.method, path, status, response_ms,
                                py.choice(self._user_agents), username, "normal")

    def _scenario_event(self, sc: Scenario, ts: float) -> LogEvent:
        py = self._py
        if sc.kind == "brute_force":
            status = 401 if py.random() < 0.95 else 429
            username = py.choice(_COMMON_ATTACK_USERNAMES) if py.random() < 0.6 else py.choice(self._usernames)
            return self._make_event(ts, py.choice(sc.ips), "POST", "/login", status,
                                    130 * py.lognormvariate(0, 0.3), sc.user_agent, username, "brute_force")

        if sc.kind == "ddos":
            roll = py.random()
            status = 200 if roll < 0.65 else (503 if roll < 0.90 else 429)
            endpoint = sc.target if py.random() < 0.8 else py.choice(_NORMAL_ENDPOINTS).path.format(id=1)
            return self._make_event(ts, py.choice(sc.ips), "GET", endpoint, status,
                                    90 * py.uniform(3, 12),   # a flooded server answers slowly
                                    py.choice(_BOTNET_AGENTS), None, "ddos")

        if sc.kind == "scanner":
            roll = py.random()
            status = 404 if roll < 0.72 else (403 if roll < 0.94 else (401 if roll < 0.97 else 200))
            method = "GET" if py.random() < 0.9 else py.choice(("POST", "HEAD"))
            return self._make_event(ts, sc.ips[0], method, py.choice(SENSITIVE_PATHS), status,
                                    py.uniform(5, 40), sc.user_agent, None, "scanner")

        # error_storm
        roll = py.random()
        status = 500 if roll < 0.55 else (503 if roll < 0.75 else (502 if roll < 0.90 else 200))
        method = "POST" if sc.target in ("/checkout", "/api/orders") else "GET"
        return self._make_event(ts, py.choices(self._normal_ips, cum_weights=self._ip_cum)[0], method,
                                sc.target, status, py.uniform(1500, 6000),
                                py.choice(self._user_agents), None, "error_storm")

    # ----- finishing touches: ids, timestamp formats, corruption ---------- #
    def _finalize(self, event: LogEvent) -> LogEvent:
        self._counter += 1
        event["event_id"] = f"evt-{self._counter:09d}"
        event["timestamp"] = self._format_timestamp(float(event["timestamp"]))
        if self._py.random() < self.config.dirty_record_ratio:
            self._corrupt(event)
        return event

    def _format_timestamp(self, epoch: float) -> object:
        """Heterogeneous sources: most logs use ISO-8601, some epoch seconds or Apache style."""
        if self._py.random() >= self.config.mixed_timestamp_ratio:
            fmt = "iso"
        else:
            fmt = self._py.choice(("epoch", "apache"))
        if fmt == "epoch":
            return round(epoch, 3)
        moment = datetime.fromtimestamp(epoch, tz=timezone.utc)
        if fmt == "apache":
            return moment.strftime("%d/%b/%Y:%H:%M:%S +0000")
        return moment.isoformat(timespec="milliseconds")

    def _corrupt(self, event: LogEvent) -> None:
        """Damage one record in a randomly chosen, realistic way (simulates faulty log shippers)."""
        py = self._py
        kind = py.choice(CORRUPTION_KINDS)
        if kind == "missing_ip":
            if py.random() < 0.5:
                del event["ip"]
            else:
                event["ip"] = None
        elif kind == "invalid_ip":
            event["ip"] = py.choice(("999.300.1.1", "not-an-ip", "10.0.0", "", "256.1.1.1"))
        elif kind == "missing_status":
            event["status"] = None
        elif kind == "invalid_status":
            event["status"] = py.choice(("OK", "99", "700", "-1", "20O", 42))
        elif kind == "missing_response_time":
            event["response_time_ms"] = None
        elif kind == "negative_response_time":
            event["response_time_ms"] = -abs(float(event["response_time_ms"]))
        elif kind == "bad_response_time_type":
            event["response_time_ms"] = "fast"
        elif kind == "invalid_method":
            event["method"] = "FETCH"
        elif kind == "missing_endpoint":
            event["endpoint"] = py.choice(("", None))
        elif kind == "bad_timestamp":
            event["timestamp"] = py.choice(("not-a-date", "yesterday", "", None))
        else:  # messy_format: valid information, sloppy formatting (repairable)
            event["method"] = str(event["method"]).lower()
            event["status"] = str(event["status"])
            event["ip"] = f"  {event['ip']} "
            event["response_time_ms"] = str(event["response_time_ms"])
        event["_corrupted"] = kind


# --------------------------------------------------------------------------- #
# Background-thread wrapper
# --------------------------------------------------------------------------- #
class StreamGenerator:
    """Runs a ``LogGenerator`` continuously and delivers each batch to ``on_batch``."""

    def __init__(
        self,
        generator: LogGenerator,
        on_batch: Callable[[List[LogEvent]], None],
        tick_seconds: float = 0.05,
        max_dt: float = 1.0,
    ) -> None:
        self.generator = generator
        self.on_batch = on_batch
        self.tick_seconds = tick_seconds
        self.max_dt = max_dt          # if the sink stalls, do not "catch up" with a huge burst
        self.delivered = 0
        self.errors = 0
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.is_running:
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name="log-generator", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout)

    def _run(self) -> None:
        last = time.perf_counter()
        while not self._stop_event.wait(self.tick_seconds):
            now = time.perf_counter()
            dt = min(now - last, self.max_dt)
            last = now
            try:
                batch = self.generator.generate_tick(dt)
                if batch:
                    self.on_batch(batch)
                    self.delivered += len(batch)
            except Exception:  # keep the stream alive no matter what the sink does
                self.errors += 1
                logger.exception("generator tick failed")


# --------------------------------------------------------------------------- #
# Command-line demo:  python -m src.generator --eps 20 --seconds 5
# --------------------------------------------------------------------------- #
def _demo(argv: Optional[Sequence[str]] = None) -> None:
    parser = argparse.ArgumentParser(description="Print a live stream of simulated server logs (JSON lines).")
    parser.add_argument("--eps", type=float, default=20.0, help="normal events per second")
    parser.add_argument("--seconds", type=float, default=5.0, help="how long to run")
    parser.add_argument("--anomalies-per-minute", type=float, default=0.0)
    parser.add_argument("--dirty", type=float, default=0.05, help="share of corrupted records")
    parser.add_argument("--trigger", choices=SCENARIO_KINDS, help="start this attack right away")
    parser.add_argument("--seed", type=int, default=None)
    args = parser.parse_args(argv)

    gen = LogGenerator(GeneratorConfig(events_per_second=args.eps,
                                       anomalies_per_minute=args.anomalies_per_minute,
                                       dirty_record_ratio=args.dirty, seed=args.seed))
    seen: Counter = Counter()

    def print_batch(batch: List[LogEvent]) -> None:
        for event in batch:
            seen[str(event["_truth"])] += 1
            print(json.dumps(event))

    stream = StreamGenerator(gen, print_batch)
    if args.trigger:
        gen.start_scenario(args.trigger)
    stream.start()
    time.sleep(args.seconds)
    stream.stop()
    print(f"\n--- {sum(seen.values())} events in {args.seconds:.0f}s | by ground truth: {dict(seen)}")


if __name__ == "__main__":
    _demo()
