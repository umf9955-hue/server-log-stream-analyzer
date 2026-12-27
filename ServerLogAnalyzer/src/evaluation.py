"""
evaluation.py - measures detection quality against the generator's ground truth.

The generator knows exactly which attacks it injected (``scenario_log()``). The detectors never
see that information. This module compares the two:

* RECALL          share of injected attacks that raised at least one matching alert
* DETECTION DELAY seconds between the start of an attack and its first matching alert
* PRECISION       share of attack alerts that belong to a real injected attack
* FALSE POSITIVES alerts (and IPs) that do not match any injected attack

An attack counts as detected when an alert of an *expected type* appears between its start and
``grace_s`` seconds after its end (and, for IP-based attacks, mentions one of the attacker IPs).
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List

EXPECTED_ALERTS = {
    "brute_force": ("failed_logins", "suspicious_ip"),
    "scanner": ("suspicious_ip",),
    "ddos": ("traffic_spike",),
    "error_storm": ("http_errors",),
}
IP_BASED = {"brute_force", "scanner"}
ATTACK_ALERT_TYPES = ("failed_logins", "suspicious_ip", "traffic_spike", "http_errors")


def evaluate_detection(scenarios: Iterable[Dict[str, Any]], alerts: Iterable[Dict[str, Any]],
                       now: float, grace_s: float = 10.0) -> Dict[str, Any]:
    scenarios, alerts = list(scenarios), list(alerts)
    rows: List[Dict[str, Any]] = []
    for sc in scenarios:
        end = sc["end_ts"]
        window_end = (end if end is not None else now) + grace_s
        finished = end is not None and window_end <= now
        matching = [
            a for a in alerts
            if a["type"] in EXPECTED_ALERTS[sc["kind"]]
            and sc["start_ts"] - 1.0 <= a["ts"] <= window_end
            and (sc["kind"] not in IP_BASED or set(a["ips"]) & set(sc["ips"]))
        ]
        first = min((a["ts"] for a in matching), default=None)
        rows.append({
            "kind": sc["kind"], "start_ts": sc["start_ts"], "end_ts": end, "events": sc["emitted"],
            "ips": sc["ips"][:3], "state": "evaluated" if finished else "in progress",
            "detected": bool(matching),
            "delay_s": round(first - sc["start_ts"], 2) if first is not None else None,
            "alert_types": sorted({a["type"] for a in matching}),
        })

    evaluated = [r for r in rows if r["state"] == "evaluated"]
    detected = [r for r in evaluated if r["detected"]]
    delays = [r["delay_s"] for r in detected if r["delay_s"] is not None]

    def explains(alert: Dict[str, Any]) -> bool:
        for sc in scenarios:
            end = sc["end_ts"] if sc["end_ts"] is not None else now
            if not (sc["start_ts"] - 1.0 <= alert["ts"] <= end + grace_s):
                continue
            if alert["ips"] and not set(alert["ips"]) & set(sc["ips"]):
                continue
            return True
        return False

    relevant = [a for a in alerts if a["type"] in ATTACK_ALERT_TYPES]
    true_pos = [a for a in relevant if explains(a)]
    attacker_ips = {ip for sc in scenarios for ip in sc["ips"]}
    false_ips = sorted({ip for a in relevant if a not in true_pos for ip in a["ips"]} - attacker_ips)
    return {
        "scenarios": rows,
        "attacks_evaluated": len(evaluated),
        "attacks_detected": len(detected),
        "recall": (len(detected) / len(evaluated)) if evaluated else None,
        "mean_delay_s": (sum(delays) / len(delays)) if delays else None,
        "max_delay_s": max(delays) if delays else None,
        "attack_alerts": len(relevant),
        "true_positive_alerts": len(true_pos),
        "false_positive_alerts": len(relevant) - len(true_pos),
        "precision": (len(true_pos) / len(relevant)) if relevant else None,
        "false_positive_ips": false_ips,
    }
