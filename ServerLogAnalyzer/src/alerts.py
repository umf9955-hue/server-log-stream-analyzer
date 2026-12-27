"""
alerts.py - turns analytics results into security alerts (requirement H).

Alert types
-----------
failed_logins   one IP made >= ``failed_login_threshold`` failed logins in 60 s (brute force)
http_errors     server-error (5xx) share of the last 5 s is abnormally high
traffic_spike   request rate of the last 3 s is far above the recent baseline (DoS-like burst)
suspicious_ip   an IP's suspicion score crossed the threshold (scanner, attack tool, rate outlier)
load_shedding   (system) the pipeline entered a high-load state and started dropping low-value events
data_loss       (system) events were lost because the ingestion queue overflowed

Noise control
-------------
* COOLDOWN    - the same (type, key) cannot alert again for ``cooldown_s`` stream seconds
                (the key is the IP for IP alerts and the failing route for ``http_errors``, so a
                *different* incident is never hidden by an earlier one).
* RE-ARM      - the cooldown only applies while the condition keeps holding. If it has been
                absent for ``rearm_s`` seconds, the next occurrence is a NEW incident and alerts at once.
* FRESHNESS   - IP alerts need evidence from the last ``active_window_s`` seconds. The 60 s
                evidence window would otherwise re-alert about an attack that already ended.
* AGGREGATION - if many IPs become suspicious at once (a botnet) one cluster alert is raised
                instead of one alert per IP.
* NO DUPLICATES - an IP that was just reported by ``failed_logins`` (and shows nothing else
                  except a high request rate, which a brute-forcer naturally has) does not get
                  a second ``suspicious_ip`` alert.
"""
from __future__ import annotations

import math
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from .analytics import StreamAnalytics
from .filtering import LEVEL_NAMES, LoadLevel

SEVERITY_ORDER = {"info": 0, "warning": 1, "high": 2, "critical": 3}


@dataclass
class AlertConfig:
    cooldown_s: float = 30.0                 # repeats of an ONGOING incident are suppressed this long ...
    rearm_s: float = 10.0                    # ... unless the condition cleared for this long (then it is a new incident)
    active_window_s: float = 10.0            # only IPs seen misbehaving this recently can raise an alert
    failed_login_threshold: int = 8          # per IP within 60 s
    failed_login_critical: int = 30
    error_window_s: int = 5
    error_ratio_threshold: float = 0.05      # 5xx share of all requests in the window ...
    error_min_count: int = 15                # ... and at least this many 5xx
    error_route_min_share: float = 0.25      # a route gets its own alert only if it holds this share of all 5xx
    error_ratio_high: float = 0.20
    error_surge_z: float = 4.0               # or: recent 5xx rate above baseline + z * spread / sqrt(recent seconds) ...
    error_surge_factor: float = 2.0          # ... and at least this multiple of the baseline 5xx rate
    error_surge_min_count: int = 25          # ... and this many 5xx in the recent window (the surge rule exists for busy
                                             # traffic where the ratio rule is blind; a bigger minimum keeps it
                                             # from firing on Poisson noise when error counts are small)
    spike_z: float = 4.0                     # recent rate must exceed mean + z * std ...
    spike_factor: float = 2.0                # ... and also factor x mean ...
    spike_min_rps: float = 20.0              # ... and an absolute floor
    spike_ratio_high: float = 4.0
    cluster_after: int = 4                   # >= this many new suspicious IPs at once -> one cluster alert
    max_recent: int = 500


class AlertManager:
    def __init__(self, config: AlertConfig | None = None) -> None:
        self.config = config or AlertConfig()
        self.recent: Deque[Dict[str, Any]] = deque(maxlen=self.config.max_recent)
        self.counts_by_type: Counter = Counter()
        self.counts_by_severity: Counter = Counter()
        self.total = 0
        self._last: Dict[tuple, float] = {}     # when each (type, key) last alerted
        self._seen: Dict[tuple, float] = {}     # when each (type, key) condition was last true
        self._seq = 0
        self._last_overflow = 0
        self._cluster_until = float("-inf")     # stream time until which a botnet cluster alert is "open"

    # ------------------------------------------------------------------ #
    def evaluate(self, analytics: StreamAnalytics, system: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Check every rule against the current analytics state. Returns the NEW alerts."""
        now = analytics.now
        new: List[Dict[str, Any]] = []
        new += self._failed_logins(analytics, now)
        new += self._http_errors(analytics, now)
        new += self._traffic_spike(analytics, now)
        new += self._suspicious_ips(analytics, now)
        if system:
            new += self._system(system, now)
        return new

    # ----- rules ---------------------------------------------------------- #
    def _failed_logins(self, a: StreamAnalytics, now: float) -> List[Dict[str, Any]]:
        cfg, out = self.config, []
        for row in a.failed_logins_by_ip(top=20):
            n = row["failed_logins"]
            if n < cfg.failed_login_threshold:
                break
            if now - row["last_seen"] > cfg.active_window_s:
                continue                                   # old evidence of an attack that already stopped
            alert = self._raise(
                now, "failed_logins", row["ip"], "critical" if n >= cfg.failed_login_critical else "high",
                f"{n} failed logins from {row['ip']} in the last 60 s (threshold {cfg.failed_login_threshold})",
                {"failed_logins": n, "threshold": cfg.failed_login_threshold}, ips=[row["ip"]])
            if alert:
                out.append(alert)
        return out

    def _http_errors(self, a: StreamAnalytics, now: float) -> List[Dict[str, Any]]:
        """Two ways to be 'excessive': a high share of server errors, or a surge against the usual 5xx rate."""
        cfg = self.config
        w = a.window_totals(cfg.error_window_s)
        if w["requests"] == 0:
            return []
        ratio = w["server_error_ratio"]
        ratio_hit = w["c5"] >= cfg.error_min_count and ratio >= cfg.error_ratio_threshold

        base, surge_hit = a.error_baseline(), False
        if base is not None:
            se = base["spread"] / math.sqrt(base["recent_seconds"])
            surge_hit = (base["recent_rps"] * base["recent_seconds"] >= cfg.error_surge_min_count
                         and base["recent_rps"] >= max(base["baseline"] + cfg.error_surge_z * se,
                                                       cfg.error_surge_factor * base["baseline"]))
        if not (ratio_hit or surge_hit):
            return []

        routes = a.error_routes(cfg.error_window_s + 1)      # which routes are failing *now*
        failing = [r for r in routes if r["server_errors"] >= cfg.error_min_count
                   and r["share"] >= cfg.error_route_min_share] or routes[:1]
        why = (f"{ratio:.0%} of requests" if ratio_hit else
               f"{base['recent_rps']:.0f}/s versus a usual {base['baseline']:.0f}/s")
        out = []
        # One alert per failing route (max 3), each with its own cooldown: a new incident on a different route is
        # never hidden by an earlier incident whose errors are still inside the window.
        for r in failing[:3]:
            alert = self._raise(
                now, "http_errors", r["route"], "high" if ratio >= cfg.error_ratio_high else "warning",
                f"Server errors surging ({why}); {r['server_errors']} on route {r['route']}",
                {"server_errors": w["c5"], "server_error_ratio": round(ratio, 4), "top_route": r["route"],
                 "route_errors": r["server_errors"], "routes": routes, "rule": "ratio" if ratio_hit else "surge",
                 "baseline_5xx_per_s": None if base is None else round(base["baseline"], 2)})
            if alert:
                out.append(alert)
        return out

    def _traffic_spike(self, a: StreamAnalytics, now: float) -> List[Dict[str, Any]]:
        cfg = self.config
        base = a.traffic_baseline()
        if base is None:
            return []
        recent, mean, std = base["recent_rps"], base["baseline"], base["spread"]
        if recent < max(mean + cfg.spike_z * std, cfg.spike_factor * mean, cfg.spike_min_rps):
            return []
        top = a.top_ips(3)
        alert = self._raise(
            now, "traffic_spike", "global", "high" if base["ratio"] >= cfg.spike_ratio_high else "warning",
            f"Traffic spike: {recent:.0f} req/s versus a baseline of {mean:.0f} ± {std:.0f} req/s ({base['ratio']:.1f}x)",
            {"recent_rps": round(recent, 1), "baseline": round(mean, 1), "spread": round(std, 1),
             "ratio": round(base["ratio"], 2), "top_sources": top})
        return [alert] if alert else []

    def _suspicious_ips(self, a: StreamAnalytics, now: float) -> List[Dict[str, Any]]:
        cfg = self.config
        fresh = []
        for row in a.suspicious_ips():
            if now - row["last_seen"] > cfg.active_window_s:
                continue                                   # still listed on the dashboard, but no new alert
            repeat = self._suppressed("suspicious_ip", row["ip"], now)
            if set(row["reasons"]) <= {"failed_logins", "request_rate_outlier"} and \
                    self._cooling("failed_logins", row["ip"], now):
                continue                                   # already reported by the failed_logins alert
            if repeat:
                continue
            if row["reasons"] == ["request_rate_outlier"] and now < self._cluster_until:
                self._last[("suspicious_ip", row["ip"])] = now     # late member of the open cluster
                continue
            fresh.append(row)
        if not fresh:
            return []
        if len(fresh) >= cfg.cluster_after:
            ips = [r["ip"] for r in fresh]
            for ip in ips:
                self._last[("suspicious_ip", ip)] = now
            self._cluster_until = now + cfg.cooldown_s
            reasons = Counter(x for r in fresh for x in r["reasons"])
            alert = self._raise(
                now, "suspicious_ip", f"cluster-{self._seq + 1}", "high",
                f"{len(ips)} suspicious IPs acting together ({', '.join(f'{k}: {v}' for k, v in reasons.most_common(2))})",
                {"ip_count": len(ips), "reasons": dict(reasons), "sample": fresh[:5]}, ips=ips, check=False)
            return [alert] if alert else []
        out = []
        for row in fresh:
            sev = "critical" if "attack_tool_user_agent" in row["reasons"] else "high"
            self._last[("suspicious_ip", row["ip"])] = now
            alert = self._raise(
                now, "suspicious_ip", row["ip"], sev,
                f"Suspicious IP {row['ip']} (score {row['score']}: {', '.join(row['reasons'])})",
                {k: row[k] for k in ("score", "reasons", "failed_logins", "suspicious_hits", "distinct_paths",
                                     "probes_403_404", "requests_10s")}, ips=[row["ip"]], check=False)
            if alert:
                out.append(alert)
        return out

    def _system(self, system: Dict[str, Any], now: float) -> List[Dict[str, Any]]:
        out = []
        level = int(system.get("load_level", 0))
        if level >= LoadLevel.HIGH:
            alert = self._raise(
                now, "load_shedding", "pipeline", "warning" if level == LoadLevel.HIGH else "high",
                f"Pipeline load is {LEVEL_NAMES[LoadLevel(level)]}: low-priority events are being shed "
                f"(critical and high-priority events are protected)",
                {"load_level": LEVEL_NAMES[LoadLevel(level)], "load_score": system.get("load_score")})
            if alert:
                out.append(alert)
        overflow = int(system.get("overflow_total", 0))
        if overflow > self._last_overflow:
            lost = overflow - self._last_overflow
            self._last_overflow = overflow
            alert = self._raise(now, "data_loss", "ingestion", "critical",
                                f"Ingestion queue overflow: {lost} events lost (total {overflow})",
                                {"lost": lost, "total_lost": overflow})
            if alert:
                out.append(alert)
        return out

    # ----- helpers -------------------------------------------------------- #
    def _cooling(self, kind: str, key: str, now: float) -> bool:
        """Read-only: would an alert for (kind, key) be a repeat of an ONGOING incident?"""
        last = self._last.get((kind, key))
        if last is None or now - last >= self.config.cooldown_s:
            return False
        return now - self._seen.get((kind, key), last) < self.config.rearm_s     # condition cleared long enough -> re-armed

    def _suppressed(self, kind: str, key: str, now: float) -> bool:
        """Check first, THEN record that the condition holds right now (order matters)."""
        cooling = self._cooling(kind, key, now)
        self._seen[(kind, key)] = now
        return cooling

    def _raise(self, now: float, kind: str, key: str, severity: str, message: str,
               details: Dict[str, Any], ips: Optional[List[str]] = None, check: bool = True) -> Optional[Dict[str, Any]]:
        """Create the alert unless it is a repeat. ``check=False`` when the caller already called ``_suppressed``."""
        if check and self._suppressed(kind, key, now):
            return None
        self._last[(kind, key)] = now
        self._seq += 1
        alert = {
            "alert_id": f"alr-{self._seq:05d}",
            "ts": now,
            "time": datetime.fromtimestamp(now, tz=timezone.utc).isoformat(timespec="seconds"),
            "type": kind,
            "severity": severity,
            "key": key,
            "ips": ips or [],
            "message": message,
            "details": details,
        }
        self.recent.append(alert)
        self.total += 1
        self.counts_by_type[kind] += 1
        self.counts_by_severity[severity] += 1
        return alert

    def stats(self) -> Dict[str, Any]:
        return {"total": self.total, "by_type": dict(self.counts_by_type), "by_severity": dict(self.counts_by_severity)}
