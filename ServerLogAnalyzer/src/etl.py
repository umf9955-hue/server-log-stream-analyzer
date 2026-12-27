"""
etl.py - Extract / Transform / Load stage: turns messy raw records into one clean schema.

Big Data concepts demonstrated here
-----------------------------------
* VERACITY  - real log streams contain broken records. Each record is either
              REPAIRED (when the information is still trustworthy), or REJECTED
              (when it is not). Nothing invalid is passed on.
* VARIETY   - timestamps arrive as ISO-8601, epoch seconds/milliseconds or
              Apache format; all become one float ``ts`` (UTC epoch seconds).

Decision table
--------------
Field              Problem                              Action
-----------------  -----------------------------------  ------------------------------
ip                 missing / not a valid IPv4-IPv6      REJECT  (cannot attribute the event)
ip                 whitespace                           repair  (strip + normalise)
method             missing / unknown verb               REJECT
method             lower case / whitespace              repair  (upper-case)
endpoint           missing / empty                      REJECT
endpoint           no leading '/'                       repair
status             missing / not 100-599                REJECT  (central to every metric)
status             "404" as text                        repair  (cast to int)
timestamp          missing / unparsable / absurd        repair  (use arrival time, flagged)
response_time_ms   missing / negative / not a number    repair  (set to None = "unknown")
                                                        None is excluded from averages,
                                                        it is never replaced by a fake 0.

Clean schema (output)
---------------------
event_id, ts (float, UTC epoch), timestamp (ISO-8601 UTC), ip, method, endpoint,
route (endpoint with query/ids collapsed), status, status_class, response_time_ms
(float or None), user_agent, username, repairs (list of applied fixes),
plus the pass-through evaluation fields ``_truth`` and ``_corrupted``.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Deque, Dict, Optional, Tuple

ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH"})
_ID_SEGMENT = re.compile(r"/\d+(?=/|$)")


@dataclass
class ETLConfig:
    max_clock_skew_s: float = 86_400.0   # timestamps further than this from "now" are not trusted
    max_endpoint_length: int = 300
    max_text_length: int = 200
    quarantine_size: int = 100           # how many rejected records are kept for inspection


@lru_cache(maxsize=8192)
def _normalize_ip(raw: str) -> Optional[str]:
    """Validate with the standard library; cached because a few IPs repeat constantly."""
    try:
        return str(ipaddress.ip_address(raw.strip()))
    except ValueError:
        return None


def parse_timestamp(value: Any) -> Tuple[Optional[float], str]:
    """Return ``(epoch_seconds_utc or None, detected_format)``."""
    if value is None or isinstance(value, bool):
        return None, "missing"
    if isinstance(value, (int, float)):
        return _epoch(float(value)), "epoch"
    if not isinstance(value, str):
        return None, "invalid"
    text = value.strip()
    if not text:
        return None, "missing"
    try:
        return _epoch(float(text)), "epoch"
    except ValueError:
        pass
    iso = text[:-1] + "+00:00" if text[-1] in "Zz" else text
    try:
        moment = datetime.fromisoformat(iso)
        fmt = "iso"
    except ValueError:
        try:
            moment = datetime.strptime(text, "%d/%b/%Y:%H:%M:%S %z")
            fmt = "apache"
        except ValueError:
            return None, "invalid"
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.timestamp(), fmt


def _epoch(x: float) -> Optional[float]:
    if not math.isfinite(x) or x <= 0:
        return None
    if x > 1e11:          # milliseconds since epoch
        x /= 1000.0
    return x if x < 4_102_444_800 else None  # before year 2100


def _to_status(value: Any) -> Optional[int]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        status = value
    elif isinstance(value, float):
        if not value.is_integer():
            return None
        status = int(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            return None
        status = int(text)
    else:
        return None
    return status if 100 <= status <= 599 else None


class ETLProcessor:
    """Validates and standardises one record at a time and keeps data-quality statistics."""

    def __init__(self, config: ETLConfig | None = None) -> None:
        self.config = config or ETLConfig()
        self.received = 0
        self.valid = 0
        self.repaired = 0
        self.rejected = 0
        self.reject_reasons: Counter = Counter()
        self.repair_counts: Counter = Counter()
        self.timestamp_formats: Counter = Counter()
        self.quarantine: Deque[Dict[str, Any]] = deque(maxlen=self.config.quarantine_size)

    # ------------------------------------------------------------------ #
    def process(self, raw: Any, now: float) -> Optional[Dict[str, Any]]:
        """Return the clean record, or ``None`` if it had to be rejected.

        ``now`` is the arrival time (epoch seconds); it is used only to repair bad timestamps.
        """
        self.received += 1
        if not isinstance(raw, dict):
            return self._reject(raw, "not_a_record")
        cfg = self.config
        repairs: list = []

        # --- ip ---------------------------------------------------------- #
        ip_raw = raw.get("ip")
        if ip_raw is None or (isinstance(ip_raw, str) and not ip_raw.strip()):
            return self._reject(raw, "missing_ip")
        ip = _normalize_ip(ip_raw) if isinstance(ip_raw, str) else None
        if ip is None:
            return self._reject(raw, "invalid_ip")
        if ip != ip_raw:
            repairs.append("ip_normalized")

        # --- method ------------------------------------------------------ #
        method_raw = raw.get("method")
        if method_raw is None or (isinstance(method_raw, str) and not method_raw.strip()):
            return self._reject(raw, "missing_method")
        method = method_raw.strip().upper() if isinstance(method_raw, str) else None
        if method not in ALLOWED_METHODS:
            return self._reject(raw, "invalid_method")
        if method != method_raw:
            repairs.append("method_normalized")

        # --- endpoint ---------------------------------------------------- #
        endpoint_raw = raw.get("endpoint")
        if endpoint_raw is None or (isinstance(endpoint_raw, str) and not endpoint_raw.strip()):
            return self._reject(raw, "missing_endpoint")
        if not isinstance(endpoint_raw, str):
            return self._reject(raw, "invalid_endpoint")
        endpoint = endpoint_raw.strip()[: cfg.max_endpoint_length]
        if not endpoint.startswith("/"):
            endpoint = "/" + endpoint
            repairs.append("endpoint_slash_added")

        # --- status ------------------------------------------------------ #
        status_raw = raw.get("status")
        if status_raw is None or (isinstance(status_raw, str) and not status_raw.strip()):
            return self._reject(raw, "missing_status")
        status = _to_status(status_raw)
        if status is None:
            return self._reject(raw, "invalid_status")
        if not isinstance(status_raw, int):
            repairs.append("status_cast")

        # --- timestamp --------------------------------------------------- #
        ts, fmt = parse_timestamp(raw.get("timestamp"))
        self.timestamp_formats[fmt] += 1
        if ts is not None and abs(ts - now) > cfg.max_clock_skew_s:
            ts, fmt = None, "out_of_range"
        if ts is None:
            ts = now
            repairs.append("timestamp_imputed")

        # --- response time (a measurement: unknown is better than invented) #
        rt_raw = raw.get("response_time_ms")
        rt: Optional[float] = None
        if rt_raw is None or (isinstance(rt_raw, str) and not rt_raw.strip()):
            repairs.append("response_time_missing")
        else:
            try:
                rt = float(rt_raw) if not isinstance(rt_raw, bool) else math.nan
            except (TypeError, ValueError):
                rt = math.nan
            if not math.isfinite(rt):
                rt = None
                repairs.append("response_time_invalid")
            elif rt < 0:
                rt = None
                repairs.append("response_time_negative")
            elif isinstance(rt_raw, str):
                repairs.append("response_time_cast")

        # --- optional text fields ---------------------------------------- #
        ua = raw.get("user_agent")
        user_agent = ua.strip()[: cfg.max_text_length] if isinstance(ua, str) else ""
        un = raw.get("username")
        username = un.strip()[: cfg.max_text_length] if isinstance(un, str) and un.strip() else None

        clean = {
            "event_id": raw.get("event_id"),
            "ts": ts,
            "timestamp": datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds"),
            "ip": ip,
            "method": method,
            "endpoint": endpoint,
            "route": _ID_SEGMENT.sub("/{id}", endpoint.split("?", 1)[0]),
            "status": status,
            "status_class": status // 100,
            "response_time_ms": rt,
            "user_agent": user_agent,
            "username": username,
            "repairs": repairs,
            "_truth": raw.get("_truth"),
            "_corrupted": raw.get("_corrupted"),
        }
        self.valid += 1
        if repairs:
            self.repaired += 1
            self.repair_counts.update(repairs)
        return clean

    # ------------------------------------------------------------------ #
    def _reject(self, raw: Any, reason: str) -> None:
        self.rejected += 1
        self.reject_reasons[reason] += 1
        text = repr(raw)
        self.quarantine.append({"reason": reason, "record": text[:240]})
        return None

    def stats(self) -> Dict[str, Any]:
        return {
            "received": self.received,
            "valid": self.valid,
            "repaired": self.repaired,
            "rejected": self.rejected,
            "reject_reasons": dict(self.reject_reasons),
            "repair_counts": dict(self.repair_counts),
            "timestamp_formats": dict(self.timestamp_formats),
            "valid_ratio": round(self.valid / self.received, 4) if self.received else 1.0,
        }
