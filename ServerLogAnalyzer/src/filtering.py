"""
filtering.py - explicit filtering (predefined rules) and implicit filtering (load shedding).

Big Data concepts demonstrated here
-----------------------------------
EXPLICIT FILTERING  A fixed rule says what an event IS. Every event is tested against
                    the rules; matching events get tags, a category and a PRIORITY.
                    (failed login, HTTP error, attack signature, slow response ...)

IMPLICIT FILTERING  The system decides what to DROP, based on how overloaded it is,
 / LOAD SHEDDING    not on what the event says. When the queue fills up or events wait
                    too long, low-value events are discarded probabilistically.

                    Safety guarantees (all tested):
                      * HIGH and CRITICAL events are NEVER shed, at any load level.
                      * Every decision is counted per priority and per load level, so
                        the dashboard shows exactly what was kept and what was dropped.
                      * Exact volume counters (total requests, requests/s, status codes,
                        per-IP request counts) are updated BEFORE shedding, so shedding
                        never distorts the headline numbers; only per-event detail work
                        (deep per-IP analysis, live table, storage) is skipped.

Priorities
----------
CRITICAL (3)  failed login, attack signature in the URL, attack-tool user agent
HIGH     (2)  HTTP 5xx, very slow response
NORMAL   (1)  other HTTP 4xx
LOW      (0)  routine successful traffic (2xx / 3xx)
"""
from __future__ import annotations

import random
import re
from collections import Counter, deque
from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any, Deque, Dict, List, Optional, Tuple

LOW, NORMAL, HIGH, CRITICAL = 0, 1, 2, 3
PRIORITY_NAMES = {LOW: "low", NORMAL: "normal", HIGH: "high", CRITICAL: "critical"}
PROTECTED_FROM = HIGH   # priorities >= this are never shed


# =========================================================================== #
# Explicit filtering
# =========================================================================== #
@dataclass
class FilterConfig:
    login_paths: Tuple[str, ...] = ("/login", "/admin/login", "/wp-login.php")
    failed_login_statuses: Tuple[int, ...] = (401, 403, 429)
    slow_response_ms: float = 2000.0
    attack_tool_signatures: Tuple[str, ...] = (
        "sqlmap", "nikto", "nmap", "masscan", "zgrab", "hydra", "dirbuster", "gobuster", "wpscan",
    )
    suspicious_path_regex: str = (
        r"(/admin|/wp-|/phpmyadmin|\.env\b|\.git|etc/passwd|\.\./|<script|union\s+select|"
        r"or\s+'1'\s*=\s*'1|cmd\.exe|/shell|config\.php|backup|\.sql\b|server-status|/console|"
        r"/debug|/cgi-bin)"
    )


class ExplicitFilter:
    """Applies the predefined rules and stamps ``tags``, ``priority``, ``category``, ``flagged``."""

    def __init__(self, config: FilterConfig | None = None) -> None:
        self.config = config or FilterConfig()
        self._suspicious = re.compile(self.config.suspicious_path_regex, re.IGNORECASE)
        self._tools = tuple(s.lower() for s in self.config.attack_tool_signatures)
        self._login_paths = frozenset(self.config.login_paths)
        self._failed_statuses = frozenset(self.config.failed_login_statuses)
        self.evaluated = 0
        self.tag_counts: Counter = Counter()
        self.priority_counts: Counter = Counter()
        self.category_counts: Counter = Counter()

    def apply(self, e: Dict[str, Any]) -> Dict[str, Any]:
        cfg = self.config
        status = e["status"]
        tags: List[str] = []
        priority, category = LOW, "routine"

        # Rule 1 - failed login: POST to a login endpoint answered with 401/403/429
        if (e["method"] == "POST" and e["endpoint"].split("?", 1)[0] in self._login_paths
                and status in self._failed_statuses):
            tags.append("failed_login")
            priority, category = CRITICAL, "auth_failure"

        # Rule 2 - suspicious activity: attack signature in the URL, or a known attack tool
        if self._suspicious.search(e["endpoint"]):
            tags.append("suspicious_path")
            if priority < CRITICAL:
                priority, category = CRITICAL, "attack_signature"
        ua = e["user_agent"].lower()
        if ua and any(sig in ua for sig in self._tools):
            tags.append("attack_tool")
            if priority < CRITICAL:
                priority, category = CRITICAL, "attack_signature"

        # Rule 3 - HTTP errors
        if status >= 500:
            tags.append("server_error")
            if priority < HIGH:
                priority, category = HIGH, "server_error"
        elif status >= 400:
            tags.append("client_error")
            if priority < NORMAL:
                priority, category = NORMAL, "client_error"

        # Rule 4 - slow response
        rt = e["response_time_ms"]
        if rt is not None and rt > cfg.slow_response_ms:
            tags.append("slow_response")
            if priority < HIGH:
                priority, category = HIGH, "slow_response"

        e["tags"] = tags
        e["priority"] = priority
        e["category"] = category
        e["flagged"] = bool(tags)

        self.evaluated += 1
        self.priority_counts[priority] += 1
        self.category_counts[category] += 1
        for t in tags:
            self.tag_counts[t] += 1
        return e

    def stats(self) -> Dict[str, Any]:
        return {
            "evaluated": self.evaluated,
            "by_tag": dict(self.tag_counts),
            "by_category": dict(self.category_counts),
            "by_priority": {PRIORITY_NAMES[p]: self.priority_counts.get(p, 0) for p in (CRITICAL, HIGH, NORMAL, LOW)},
        }


# =========================================================================== #
# Implicit filtering / load shedding
# =========================================================================== #
class LoadLevel(IntEnum):
    NORMAL = 0
    ELEVATED = 1
    HIGH = 2
    OVERLOAD = 3


LEVEL_NAMES = {LoadLevel.NORMAL: "normal", LoadLevel.ELEVATED: "elevated",
               LoadLevel.HIGH: "high", LoadLevel.OVERLOAD: "overload"}


def _default_keep() -> Dict[int, Dict[int, float]]:
    # probability of KEEPING an event, by load level and priority (HIGH/CRITICAL are always kept)
    return {
        LoadLevel.NORMAL:   {LOW: 1.0, NORMAL: 1.0},
        LoadLevel.ELEVATED: {LOW: 0.5, NORMAL: 1.0},
        LoadLevel.HIGH:     {LOW: 0.1, NORMAL: 0.5},
        LoadLevel.OVERLOAD: {LOW: 0.0, NORMAL: 0.1},
    }


@dataclass
class SheddingConfig:
    enabled: bool = True
    elevated_at: float = 0.30           # load score thresholds
    high_at: float = 0.60
    overload_at: float = 0.85
    hysteresis: float = 0.10            # to leave a level the score must fall this far below its threshold
    max_queue_delay_ms: float = 500.0   # a queueing delay of this size counts as a load score of 1.0
    keep_probability: Dict[int, Dict[int, float]] = field(default_factory=_default_keep)
    seed: Optional[int] = None


class LoadMonitor:
    """Turns two measurements into a load level.

    load score = max(queue fill ratio, oldest-event queueing delay / max_queue_delay)

    * queue size   -> "how much work is waiting"
    * queue delay  -> "how late are we"  (processing load)
    The level rises immediately but falls only one step at a time and only when the score has
    dropped by ``hysteresis`` below the threshold; this prevents flapping at the boundary.
    """

    def __init__(self, config: SheddingConfig) -> None:
        self.config = config
        self.level = LoadLevel.NORMAL
        self.score = 0.0
        self.max_level_seen = LoadLevel.NORMAL
        self.transitions: Deque[Dict[str, Any]] = deque(maxlen=50)
        self._thresholds = [0.0, config.elevated_at, config.high_at, config.overload_at]

    def level_for(self, score: float) -> LoadLevel:
        level = LoadLevel.NORMAL
        for i, threshold in enumerate(self._thresholds):
            if score >= threshold:
                level = LoadLevel(i)
        return level

    def update(self, fill_ratio: float, queue_delay_ms: float, now: float = 0.0) -> LoadLevel:
        cfg = self.config
        self.score = max(fill_ratio, min(1.0, queue_delay_ms / cfg.max_queue_delay_ms))
        target = self.level_for(self.score)
        previous = self.level
        if target > self.level:
            self.level = target
        elif target < self.level and self.score < self._thresholds[self.level] - cfg.hysteresis:
            self.level = LoadLevel(self.level - 1)
        if self.level != previous:
            self.transitions.append({"time": now, "from": LEVEL_NAMES[previous],
                                     "to": LEVEL_NAMES[self.level], "score": round(self.score, 3)})
            self.max_level_seen = max(self.max_level_seen, self.level)
        return self.level


class LoadShedder:
    """Decides, per event, whether it continues down the pipeline. Counts every decision."""

    def __init__(self, config: SheddingConfig | None = None) -> None:
        self.config = config or SheddingConfig()
        self._rng = random.Random(self.config.seed)
        self.offered: Counter = Counter()   # by priority
        self.kept: Counter = Counter()
        self.shed: Counter = Counter()
        self.shed_by_level: Counter = Counter()

    def decide(self, event: Dict[str, Any], level: int) -> bool:
        """Return True if the event is retained."""
        priority = event["priority"]
        self.offered[priority] += 1
        keep = True
        if self.config.enabled and priority < PROTECTED_FROM:
            p = self.config.keep_probability.get(level, {}).get(priority, 1.0)
            keep = p >= 1.0 or (p > 0.0 and self._rng.random() < p)
        if keep:
            self.kept[priority] += 1
        else:
            self.shed[priority] += 1
            self.shed_by_level[int(level)] += 1
        return keep

    @property
    def protected_events_shed(self) -> int:
        """Must always be 0. Shown on the dashboard as proof that critical events are never dropped."""
        return sum(n for p, n in self.shed.items() if p >= PROTECTED_FROM)

    def stats(self) -> Dict[str, Any]:
        order = (CRITICAL, HIGH, NORMAL, LOW)
        return {
            "enabled": self.config.enabled,
            "offered": sum(self.offered.values()),
            "kept": sum(self.kept.values()),
            "shed": sum(self.shed.values()),
            "kept_by_priority": {PRIORITY_NAMES[p]: self.kept.get(p, 0) for p in order},
            "shed_by_priority": {PRIORITY_NAMES[p]: self.shed.get(p, 0) for p in order},
            "shed_by_level": {LEVEL_NAMES[LoadLevel(l)]: n for l, n in sorted(self.shed_by_level.items())},
            "protected_events_shed": self.protected_events_shed,
        }
