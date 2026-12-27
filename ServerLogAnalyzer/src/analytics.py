"""
analytics.py - real-time analytics over sliding time windows (the RTAP core).

Big Data concepts demonstrated here
-----------------------------------
* WINDOWED PROCESSING - statistics describe only the *recent* past (10 s / 60 s windows),
                        so memory stays bounded however long the stream runs.
* EVENT TIME          - windows are driven by the events' own timestamps. The stream clock
                        is the newest timestamp seen (design decision D8), which makes the
                        module deterministic and testable without ``sleep``.
* TWO-TIER STATE      - ``record_light`` updates exact O(1) counters for EVERY valid event
                        (total, per-second buckets, status codes, per-IP request counts).
                        ``record_detail`` keeps heavier per-IP evidence, but only for events
                        that survived load shedding. Everything a detector depends on is
                        HIGH/CRITICAL priority and is therefore never shed.

Analytics produced (requirements G.1 - G.6)
-------------------------------------------
1. Requests per second              rps(), series()
2. Failed login attempts per IP     failed_logins_by_ip()
3. HTTP error distribution          status_distribution(), class_distribution()
4. Suspicious IP detection          suspicious_ips()   (additive scoring, see _score_ip)
5. Average response time            avg_response_ms(), p95_response_ms()
6. Traffic trends                   traffic_trend(), traffic_baseline()
"""
from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from typing import Any, Deque, Dict, List, Optional, Tuple

import numpy as np


@dataclass
class AnalyticsConfig:
    retention_seconds: int = 900         # per-second history kept (15 minutes)
    ip_window_s: int = 10                # window for per-IP request rates
    login_window_s: int = 60             # window for per-IP evidence (failed logins, probes ...)
    refresh_interval_s: float = 1.0      # derived results are recomputed once per stream second
    rt_samples: int = 5000               # recent response times kept for percentiles

    # --- suspicious-IP scoring: an IP is suspicious when its score reaches ``score_threshold`` ---
    score_threshold: int = 4
    failed_login_threshold: int = 8      # failed logins within login_window_s ...
    pts_failed_logins: int = 4
    suspicious_path_hits: int = 3        # distinct attack-signature requests within login_window_s ...
    pts_suspicious_paths: int = 4
    pts_attack_tool: int = 5             # a known attack-tool user agent is a strong indicator by itself
    probe_threshold: int = 10            # 403/404 responses within login_window_s ...
    pts_probing: int = 3
    rate_outlier_min_count: int = 20     # an IP is a rate outlier if its requests in ip_window_s are
    rate_outlier_factor: float = 15.0    # >= max(min_count, factor x median over active IPs)
    pts_rate_outlier: int = 4

    # --- traffic baseline (used by the spike detector) ---
    recent_window_s: int = 3
    baseline_window_s: int = 54
    min_baseline_seconds: int = 15


class _Bucket:
    """Counters for one stream second."""
    __slots__ = ("sec", "n", "c2", "c3", "c4", "c5", "rt_sum", "rt_n", "failed", "flagged", "ip_counts")

    def __init__(self, sec: int, track_ips: bool) -> None:
        self.sec = sec
        self.n = self.c2 = self.c3 = self.c4 = self.c5 = 0
        self.rt_sum = 0.0
        self.rt_n = 0
        self.failed = 0
        self.flagged = 0
        self.ip_counts: Optional[Counter] = Counter() if track_ips else None


class _IpState:
    """Evidence kept for an IP that did something noteworthy (detail tier)."""
    __slots__ = ("failed", "susp", "probe", "tool_ts", "last_ts")

    def __init__(self) -> None:
        self.failed: Deque[float] = deque()
        self.susp: Deque[Tuple[float, str]] = deque()
        self.probe: Deque[float] = deque()
        self.tool_ts = 0.0
        self.last_ts = 0.0


class StreamAnalytics:
    def __init__(self, config: AnalyticsConfig | None = None) -> None:
        self.cfg = config or AnalyticsConfig()
        self.now = 0.0                                  # stream clock = newest event timestamp
        self._first_sec: Optional[int] = None
        self._latest_sec: Optional[int] = None
        self._oldest_sec: Optional[int] = None
        self._buckets: Dict[int, _Bucket] = {}
        self._ip_win: Counter = Counter()               # requests per IP in the last ip_window_s seconds

        # exact lifetime counters (light tier)
        self.total_requests = 0
        self.total_errors = 0
        self.total_server_errors = 0
        self.total_failed_logins = 0
        self.late_events = 0
        self.status_counts: Counter = Counter()
        self._rt_sum = 0.0
        self._rt_n = 0
        self._rt_recent: Deque[float] = deque(maxlen=self.cfg.rt_samples)

        # detail tier
        self._ip_state: Dict[str, _IpState] = {}
        self._server_errors: Deque[Tuple[float, str]] = deque()
        self._last_refresh = float("-inf")
        self._suspicious: List[Dict[str, Any]] = []
        self._failed_by_ip: List[Dict[str, Any]] = []
        self._error_routes: List[Dict[str, Any]] = []

    # ================================================================== #
    # ingestion of events
    # ================================================================== #
    def record_light(self, e: Dict[str, Any]) -> None:
        """Exact counters. Called for EVERY valid event, before load shedding."""
        ts = e["ts"]
        sec = int(ts)
        if self._latest_sec is None:
            self._first_sec = self._latest_sec = self._oldest_sec = sec
        elif sec > self._latest_sec:
            self._advance(sec)
        if ts > self.now:
            self.now = ts

        bucket = self._buckets.get(sec)
        if bucket is None:
            if sec < self._latest_sec - self.cfg.retention_seconds:
                self.late_events += 1                   # too old for a bucket; lifetime counters still count it
            else:
                bucket = self._buckets[sec] = _Bucket(sec, track_ips=sec > self._latest_sec - self.cfg.ip_window_s)
                if sec < self._oldest_sec:
                    self._oldest_sec = sec

        status = e["status"]
        self.total_requests += 1
        self.status_counts[status] += 1
        if status >= 400:
            self.total_errors += 1
            if status >= 500:
                self.total_server_errors += 1
        rt = e["response_time_ms"]
        if rt is not None:
            self._rt_sum += rt
            self._rt_n += 1
            self._rt_recent.append(rt)
        tags = e["tags"]
        failed = "failed_login" in tags
        if failed:
            self.total_failed_logins += 1

        if bucket is not None:
            bucket.n += 1
            sc = status // 100
            if sc == 2:
                bucket.c2 += 1
            elif sc == 3:
                bucket.c3 += 1
            elif sc == 4:
                bucket.c4 += 1
            elif sc == 5:
                bucket.c5 += 1
            if rt is not None:
                bucket.rt_sum += rt
                bucket.rt_n += 1
            if failed:
                bucket.failed += 1
            if tags:
                bucket.flagged += 1
            if bucket.ip_counts is not None:
                bucket.ip_counts[e["ip"]] += 1
                self._ip_win[e["ip"]] += 1

    def record_detail(self, e: Dict[str, Any]) -> None:
        """Per-IP evidence. Called only for events that survived load shedding."""
        tags = e["tags"]
        if not tags:
            return
        ts, ip = e["ts"], e["ip"]
        state = self._ip_state.get(ip)
        if state is None:
            state = self._ip_state[ip] = _IpState()
        if ts > state.last_ts:
            state.last_ts = ts
        if "failed_login" in tags:
            state.failed.append(ts)
        if "suspicious_path" in tags:
            state.susp.append((ts, e["endpoint"]))
        if "attack_tool" in tags:
            state.tool_ts = max(state.tool_ts, ts)
        if e["status"] in (403, 404):
            state.probe.append(ts)
        if "server_error" in tags:
            self._server_errors.append((ts, e["route"]))

    def _advance(self, new_sec: int) -> None:
        """Move the stream clock forward: expire per-IP counts that left the window, drop old buckets."""
        old, w = self._latest_sec, self.cfg.ip_window_s
        for s in range(old - w + 1, min(new_sec - w, old) + 1):
            b = self._buckets.get(s)
            if b is not None and b.ip_counts is not None:
                for ip, c in b.ip_counts.items():
                    left = self._ip_win[ip] - c
                    if left > 0:
                        self._ip_win[ip] = left
                    else:
                        self._ip_win.pop(ip, None)
                b.ip_counts = None
        self._latest_sec = new_sec
        threshold = new_sec - self.cfg.retention_seconds
        if threshold - self._oldest_sec > self.cfg.retention_seconds:
            self._buckets.clear()
            self._oldest_sec = threshold
        while self._oldest_sec < threshold:
            self._buckets.pop(self._oldest_sec, None)
            self._oldest_sec += 1

    # ================================================================== #
    # derived results
    # ================================================================== #
    def refresh(self, force: bool = False) -> None:
        """Recompute the per-IP results (at most once per stream second unless forced)."""
        if not force and self.now - self._last_refresh < self.cfg.refresh_interval_s:
            return
        self._last_refresh = self.now
        cfg, now = self.cfg, self.now
        cutoff = now - cfg.login_window_s

        counts = list(self._ip_win.values())
        median = float(np.median(counts)) if counts else 0.0
        rate_threshold = max(cfg.rate_outlier_min_count, cfg.rate_outlier_factor * median)

        stale = []
        for ip, st in self._ip_state.items():
            while st.failed and st.failed[0] < cutoff:
                st.failed.popleft()
            while st.susp and st.susp[0][0] < cutoff:
                st.susp.popleft()
            while st.probe and st.probe[0] < cutoff:
                st.probe.popleft()
            if not (st.failed or st.susp or st.probe) and st.tool_ts < cutoff and st.last_ts < cutoff:
                stale.append(ip)
        for ip in stale:
            del self._ip_state[ip]
        while self._server_errors and self._server_errors[0][0] < cutoff:
            self._server_errors.popleft()

        candidates = set(self._ip_state) | {ip for ip, c in self._ip_win.items() if c >= rate_threshold}
        suspicious, failed_by_ip = [], []
        for ip in candidates:
            st = self._ip_state.get(ip)
            rate = self._ip_win.get(ip, 0)
            score, reasons = self._score_ip(st, rate, rate_threshold, now)
            if st is not None and st.failed:
                failed_by_ip.append({"ip": ip, "failed_logins": len(st.failed),
                                     "last_seen": max(st.failed)})
            if score >= cfg.score_threshold:
                suspicious.append({
                    "ip": ip, "score": score, "reasons": reasons,
                    "failed_logins": len(st.failed) if st else 0,
                    "suspicious_hits": len(st.susp) if st else 0,
                    "distinct_paths": len({p for _, p in st.susp}) if st else 0,
                    "probes_403_404": len(st.probe) if st else 0,
                    "requests_10s": rate,
                    "last_seen": st.last_ts if st else now,
                })
        suspicious.sort(key=lambda d: (-d["score"], -d["failed_logins"], d["ip"]))
        failed_by_ip.sort(key=lambda d: (-d["failed_logins"], d["ip"]))
        self._suspicious, self._failed_by_ip = suspicious, failed_by_ip

        routes = Counter(r for _, r in self._server_errors)
        self._error_routes = [{"route": r, "server_errors": n} for r, n in routes.most_common(5)]

    def _score_ip(self, st: Optional[_IpState], rate: int, rate_threshold: float, now: float) -> Tuple[int, List[str]]:
        """Additive score: each independent indicator adds points; >= score_threshold means suspicious."""
        cfg = self.cfg
        score, reasons = 0, []
        if st is not None:
            if len(st.failed) >= cfg.failed_login_threshold:
                score += cfg.pts_failed_logins
                reasons.append("failed_logins")
            if len(st.susp) >= cfg.suspicious_path_hits:
                score += cfg.pts_suspicious_paths
                reasons.append("suspicious_paths")
            if st.tool_ts and now - st.tool_ts <= cfg.login_window_s:
                score += cfg.pts_attack_tool
                reasons.append("attack_tool_user_agent")
            if len(st.probe) >= cfg.probe_threshold:
                score += cfg.pts_probing
                reasons.append("probing_403_404")
        if rate >= rate_threshold:
            score += cfg.pts_rate_outlier
            reasons.append("request_rate_outlier")
        return score, reasons

    # ----- accessors (all return copies / plain data) --------------------- #
    def suspicious_ips(self) -> List[Dict[str, Any]]:
        return [dict(d) for d in self._suspicious]

    def failed_logins_by_ip(self, top: int = 10) -> List[Dict[str, Any]]:
        return [dict(d) for d in self._failed_by_ip[:top]]

    def top_ips(self, top: int = 10) -> List[Dict[str, Any]]:
        """Busiest IPs over the last ip_window_s seconds."""
        suspicious = {d["ip"] for d in self._suspicious}
        total = sum(self._ip_win.values()) or 1
        return [{"ip": ip, "requests_10s": n, "share": round(n / total, 4), "suspicious": ip in suspicious}
                for ip, n in self._ip_win.most_common(top)]

    def error_routes(self, window_s: Optional[float] = None) -> List[Dict[str, Any]]:
        """Routes with the most server errors: over the evidence window (60 s) or a shorter ``window_s``.

        Each row has ``share``: that route's fraction of ALL server errors in the window.
        """
        cutoff = self.now - (window_s if window_s is not None else self.cfg.login_window_s)
        routes = Counter(r for ts, r in self._server_errors if ts >= cutoff)
        total = sum(routes.values()) or 1
        return [{"route": r, "server_errors": n, "share": round(n / total, 3)} for r, n in routes.most_common(5)]

    def status_distribution(self) -> Dict[int, int]:
        return dict(sorted(self.status_counts.items()))

    def _complete_seconds(self, seconds: int, offset: int = 0) -> List[_Bucket]:
        """Buckets for the ``seconds`` complete stream-seconds before the current (partial) one."""
        if self._latest_sec is None:
            return []
        hi = self._latest_sec - 1 - offset
        lo = max(hi - seconds + 1, self._first_sec)
        return [b for s in range(lo, hi + 1) if (b := self._buckets.get(s)) is not None]

    def _span(self, seconds: int, offset: int = 0) -> int:
        """Number of complete seconds actually covered (a stream younger than the window is shorter)."""
        if self._latest_sec is None:
            return 0
        hi = self._latest_sec - 1 - offset
        lo = max(hi - seconds + 1, self._first_sec)
        return max(0, hi - lo + 1)

    def rps(self, seconds: int = 5) -> float:
        span = self._span(seconds)
        return sum(b.n for b in self._complete_seconds(seconds)) / span if span else 0.0

    def peak_rps(self) -> float:
        if self._latest_sec is None:
            return 0.0
        return float(max((b.n for s, b in self._buckets.items() if s < self._latest_sec), default=0))

    def window_totals(self, seconds: int) -> Dict[str, Any]:
        bs = self._complete_seconds(seconds)
        n = sum(b.n for b in bs)
        rt_n = sum(b.rt_n for b in bs)
        return {
            "seconds": self._span(seconds), "requests": n,
            "c2": sum(b.c2 for b in bs), "c3": sum(b.c3 for b in bs),
            "c4": sum(b.c4 for b in bs), "c5": sum(b.c5 for b in bs),
            "failed_logins": sum(b.failed for b in bs),
            "avg_rt_ms": (sum(b.rt_sum for b in bs) / rt_n) if rt_n else None,
            "error_ratio": ((sum(b.c4 + b.c5 for b in bs)) / n) if n else 0.0,
            "server_error_ratio": (sum(b.c5 for b in bs) / n) if n else 0.0,
        }

    def class_distribution(self, seconds: int = 60) -> Dict[str, int]:
        w = self.window_totals(seconds)
        return {"2xx": w["c2"], "3xx": w["c3"], "4xx": w["c4"], "5xx": w["c5"]}

    def avg_response_ms(self, seconds: Optional[int] = None) -> Optional[float]:
        if seconds is None:
            return self._rt_sum / self._rt_n if self._rt_n else None
        return self.window_totals(seconds)["avg_rt_ms"]

    def p95_response_ms(self) -> Optional[float]:
        return float(np.percentile(np.fromiter(self._rt_recent, dtype=float), 95)) if self._rt_recent else None

    def series(self, seconds: int = 120) -> List[Dict[str, Any]]:
        """Per-second history for charts (complete seconds only; empty seconds appear as zero)."""
        if self._latest_sec is None:
            return []
        hi = self._latest_sec - 1
        lo = max(hi - seconds + 1, self._first_sec)
        out = []
        for s in range(lo, hi + 1):
            b = self._buckets.get(s)
            out.append({
                "t": s, "requests": b.n if b else 0,
                "errors_4xx": b.c4 if b else 0, "errors_5xx": b.c5 if b else 0,
                "failed_logins": b.failed if b else 0, "flagged": b.flagged if b else 0,
                "avg_rt_ms": (b.rt_sum / b.rt_n) if b and b.rt_n else None,
            })
        return out

    def rate_baseline(self, field: str = "n") -> Optional[Dict[str, float]]:
        """Recent per-second rate of ``field`` versus the preceding baseline window.

        field "n" = all requests, "c5" = server errors. The baseline uses the MEDIAN and the MAD
        (median absolute deviation, scaled by 1.4826 to match a standard deviation): a few attack seconds
        inside the baseline window cannot drag a median upwards the way they drag a mean, so one attack
        does not hide the next. The spread never falls below the Poisson value sqrt(median).
        """
        cfg = self.cfg
        if self._latest_sec is None:
            return None
        recent_span = self._span(cfg.recent_window_s)
        base_span = self._span(cfg.baseline_window_s, offset=cfg.recent_window_s)
        if recent_span < cfg.recent_window_s or base_span < cfg.min_baseline_seconds:
            return None
        recent_buckets = self._complete_seconds(cfg.recent_window_s)
        base_buckets = self._complete_seconds(cfg.baseline_window_s, offset=cfg.recent_window_s)
        recent = np.array([getattr(b, field) for b in recent_buckets] + [0] * (recent_span - len(recent_buckets)), dtype=float)
        base = np.array([getattr(b, field) for b in base_buckets] + [0] * (base_span - len(base_buckets)), dtype=float)
        center = float(np.median(base))
        spread = max(1.4826 * float(np.median(np.abs(base - center))), center ** 0.5, 1.0)
        recent_rate = float(recent.mean())
        return {"recent_rps": recent_rate, "baseline": center, "spread": spread, "baseline_seconds": base_span,
                "ratio": recent_rate / center if center > 0 else 0.0, "z": (recent_rate - center) / spread,
                "recent_seconds": recent_span}

    def traffic_baseline(self) -> Optional[Dict[str, float]]:
        return self.rate_baseline("n")

    def error_baseline(self) -> Optional[Dict[str, float]]:
        return self.rate_baseline("c5")

    def traffic_trend(self, seconds: int = 30) -> Dict[str, Any]:
        """Direction of the request rate: least-squares slope plus last-10 s vs. preceding-20 s change."""
        series = [p["requests"] for p in self.series(seconds)]
        if len(series) < 15:
            return {"direction": "warming up", "slope_per_s": 0.0, "change_pct": 0.0}
        x = np.arange(len(series), dtype=float)
        slope = float(np.polyfit(x, np.asarray(series, dtype=float), 1)[0])
        recent, earlier = np.mean(series[-10:]), np.mean(series[:-10])
        change = float((recent - earlier) / earlier * 100) if earlier > 0 else 0.0
        direction = "rising" if change > 15 else ("falling" if change < -15 else "stable")
        return {"direction": direction, "slope_per_s": round(slope, 3), "change_pct": round(change, 1)}

    def summary(self) -> Dict[str, Any]:
        return {
            "total_requests": self.total_requests, "total_errors": self.total_errors,
            "total_server_errors": self.total_server_errors, "total_failed_logins": self.total_failed_logins,
            "late_events": self.late_events, "stream_clock": self.now,
            "tracked_ips": len(self._ip_state), "buckets": len(self._buckets),
        }
