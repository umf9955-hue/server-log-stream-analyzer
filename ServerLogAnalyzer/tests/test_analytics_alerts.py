"""Tests for src/analytics.py, src/alerts.py and src/evaluation.py (Stages 7-8)."""
import numpy as np
import pytest

from src.alerts import AlertConfig, AlertManager
from src.analytics import AnalyticsConfig, StreamAnalytics
from src.etl import ETLProcessor
from src.evaluation import evaluate_detection
from src.filtering import ExplicitFilter
from src.generator import GeneratorConfig, LogGenerator

T0 = 1_797_000_000.0
FILTER = ExplicitFilter()


def mk(ts, ip="10.0.0.1", status=200, method="GET", endpoint="/home", rt=50.0, ua="Mozilla/5.0"):
    e = {"ts": ts, "ip": ip, "method": method, "endpoint": endpoint, "route": endpoint, "status": status,
         "response_time_ms": rt, "user_agent": ua, "username": None}
    return FILTER.apply(e)


def feed(a, events, detail=True):
    for e in events:
        a.record_light(e)
        if detail:
            a.record_detail(e)
    a.refresh(force=True)


# ======================== analytics: exact numbers ========================= #
def test_requests_per_second_is_exact():
    a = StreamAnalytics()
    feed(a, [mk(T0 + s + i / 10) for s in range(20) for i in range(10)])   # exactly 10 events in every second
    assert a.total_requests == 200
    assert a.rps(5) == 10.0 and a.rps(10) == 10.0
    assert [p["requests"] for p in a.series(10)] == [10] * 10
    assert a.peak_rps() == 10.0


def test_current_partial_second_is_not_counted_in_rates():
    a = StreamAnalytics()
    feed(a, [mk(T0 + s + 0.5) for s in range(5)] + [mk(T0 + 5.1)] * 50)       # 50 events in the still-open second
    assert a.rps(3) == 1.0


def test_rps_of_a_young_stream_uses_the_real_elapsed_time():
    a = StreamAnalytics()
    feed(a, [mk(T0 + s + 0.5) for s in range(3)] * 1 + [mk(T0 + 3.5)])
    assert a.rps(60) == 1.0              # 3 complete seconds, 3 events - not 3/60


def test_failed_logins_per_ip_are_counted_and_ranked():
    a = StreamAnalytics()
    events = [mk(T0 + i * 0.1, ip="6.6.6.6", method="POST", endpoint="/login", status=401) for i in range(7)]
    events += [mk(T0 + 1 + i * 0.1, ip="7.7.7.7", method="POST", endpoint="/login", status=401) for i in range(3)]
    events += [mk(T0 + 2, ip="8.8.8.8", method="POST", endpoint="/login", status=200)]     # success is not a failure
    feed(a, events)
    rows = a.failed_logins_by_ip()
    assert [(r["ip"], r["failed_logins"]) for r in rows] == [("6.6.6.6", 7), ("7.7.7.7", 3)]
    assert a.total_failed_logins == 10


def test_old_failed_logins_leave_the_window():
    a = StreamAnalytics()
    feed(a, [mk(T0 + i, ip="6.6.6.6", method="POST", endpoint="/login", status=401) for i in range(5)])
    assert a.failed_logins_by_ip()[0]["failed_logins"] == 5
    feed(a, [mk(T0 + 200)])                                         # 200 s later nothing is left
    assert a.failed_logins_by_ip() == []
    assert a.total_failed_logins == 5                              # lifetime counter is unaffected


def test_http_error_distribution_is_exact():
    a = StreamAnalytics()
    statuses = [200] * 70 + [304] * 5 + [404] * 12 + [403] * 3 + [500] * 6 + [503] * 4
    feed(a, [mk(T0 + i * 0.1, status=s) for i, s in enumerate(statuses)] + [mk(T0 + 30)])
    dist = a.status_distribution()
    assert dist[200] == 71 and dist[404] == 12 and dist[500] == 6 and dist[503] == 4
    assert a.total_errors == 25 and a.total_server_errors == 10
    cls = a.class_distribution(60)
    assert (cls["2xx"], cls["3xx"], cls["4xx"], cls["5xx"]) == (70, 5, 15, 10)
    w = a.window_totals(60)
    assert w["server_error_ratio"] == pytest.approx(10 / 100)


def test_average_and_percentile_response_times_ignore_unknown_values():
    a = StreamAnalytics()
    rts = [10.0, 20.0, 30.0, None, 40.0, None, 100.0]
    feed(a, [mk(T0 + i * 0.5, rt=r) for i, r in enumerate(rts)])
    assert a.avg_response_ms() == pytest.approx(40.0)            # (10+20+30+40+100)/5, None excluded
    known = [r for r in rts if r is not None]
    assert a.p95_response_ms() == pytest.approx(float(np.percentile(known, 95)))
    assert StreamAnalytics().avg_response_ms() is None


def test_traffic_trend_detects_rising_falling_and_stable():
    def trend_for(rates):
        a = StreamAnalytics()
        feed(a, [mk(T0 + s + i / (r + 1)) for s, r in enumerate(rates) for i in range(r)] + [mk(T0 + len(rates) + 0.5)])
        return a.traffic_trend(30)

    assert trend_for([10] * 40)["direction"] == "stable"
    up = trend_for([10] * 20 + [30] * 20)
    assert up["direction"] == "rising" and up["change_pct"] == pytest.approx(50.0) and up["slope_per_s"] > 0
    assert trend_for([40] * 20 + [10] * 20)["direction"] == "falling"
    assert trend_for([5] * 4)["direction"] == "warming up"


def test_traffic_baseline_needs_enough_history_then_reports_mean_and_ratio():
    a = StreamAnalytics()
    feed(a, [mk(T0 + s + 0.5) for s in range(10)])
    assert a.traffic_baseline() is None
    a = StreamAnalytics()
    rates = [20] * 41 + [100] * 3        # seconds 0-40 = baseline, seconds 41-43 = the last 3 complete seconds
    feed(a, [mk(T0 + s + i / (r + 1)) for s, r in enumerate(rates) for i in range(r)] + [mk(T0 + 44.5)])
    b = a.traffic_baseline()
    assert b["baseline"] == pytest.approx(20.0) and b["spread"] == pytest.approx(20 ** 0.5)   # Poisson floor
    assert b["recent_rps"] == pytest.approx(100.0) and b["ratio"] == pytest.approx(5.0)


# ======================== suspicious IP detection ========================== #
def test_scanner_is_flagged_as_suspicious_but_an_ordinary_404_is_not():
    a = StreamAnalytics()
    paths = ["/admin", "/.env", "/wp-login.php", "/phpmyadmin", "/etc/passwd", "/backup.zip"]
    events = [mk(T0 + i * 0.2, ip="9.9.9.9", endpoint=p, status=404) for i, p in enumerate(paths)]
    events += [mk(T0 + 3, ip="1.1.1.1", endpoint="/old-page", status=404)]
    events += [mk(T0 + 3.1, ip="2.2.2.2", endpoint="/admin", status=404)]            # one curious visitor
    feed(a, events)
    sus = {r["ip"]: r for r in a.suspicious_ips()}
    assert set(sus) == {"9.9.9.9"} and "suspicious_paths" in sus["9.9.9.9"]["reasons"]
    assert sus["9.9.9.9"]["distinct_paths"] == 6


def test_attack_tool_user_agent_alone_is_enough():
    a = StreamAnalytics()
    feed(a, [mk(T0, ip="5.5.5.5", ua="sqlmap/1.7.2")])
    assert [r["ip"] for r in a.suspicious_ips()] == ["5.5.5.5"]
    assert a.suspicious_ips()[0]["reasons"] == ["attack_tool_user_agent"]


def test_brute_forcer_is_flagged_only_after_enough_failures():
    a = StreamAnalytics()
    failures = lambda n: [mk(T0 + i * 0.1, ip="6.6.6.6", method="POST", endpoint="/login", status=401) for i in range(n)]
    feed(a, failures(7))
    assert a.suspicious_ips() == []
    a = StreamAnalytics()
    feed(a, failures(8))
    assert a.suspicious_ips()[0]["reasons"] == ["failed_logins"]


def test_request_rate_outlier_is_flagged_relative_to_other_ips():
    a = StreamAnalytics()
    normal = [mk(T0 + s + i * 0.01, ip=f"10.0.{i}.{j}") for s in range(10) for i in range(20) for j in range(1)]
    flood = [mk(T0 + 5 + i * 0.01, ip="4.4.4.4") for i in range(120)]
    feed(a, normal + flood + [mk(T0 + 11)])
    assert [r["ip"] for r in a.suspicious_ips()] == ["4.4.4.4"]
    assert a.suspicious_ips()[0]["reasons"] == ["request_rate_outlier"]
    assert a.top_ips(1)[0]["ip"] == "4.4.4.4"


# ======================== robustness / bounded memory ====================== #
def test_state_stays_bounded_on_a_long_stream():
    a = StreamAnalytics(AnalyticsConfig(retention_seconds=100))
    for s in range(3000):
        batch = [mk(T0 + s + i / 20, ip=f"10.{s % 200}.{i}.1", status=404 if i % 7 == 0 else 200) for i in range(20)]
        for e in batch:
            a.record_light(e)
            a.record_detail(e)
        a.refresh()
    assert a.total_requests == 60_000
    assert len(a._buckets) <= 101
    assert len(a._ip_win) < 400                                   # only the last 10 s of IPs
    assert len(a._ip_state) < 800                                 # expired evidence is purged
    assert all(b.ip_counts is None for s, b in a._buckets.items() if s <= a._latest_sec - 10)


def test_late_events_do_not_crash_and_old_ones_are_only_counted_in_totals():
    a = StreamAnalytics(AnalyticsConfig(retention_seconds=50))
    feed(a, [mk(T0 + s + 0.5) for s in range(100)])
    a.record_light(mk(T0 + 95))                                   # a little late, inside retention
    a.record_light(mk(T0 + 2))                                    # far too old for a bucket
    assert a.total_requests == 102 and a.late_events == 1


def test_exact_counters_do_not_depend_on_the_detail_tier():
    full, light = StreamAnalytics(), StreamAnalytics()
    events = [mk(T0 + i * 0.05, status=[200, 404, 500][i % 3]) for i in range(300)]
    feed(full, events, detail=True)
    feed(light, events, detail=False)                             # as if every event had been shed
    assert light.total_requests == full.total_requests == 300
    assert light.status_distribution() == full.status_distribution()
    assert light.rps(5) == full.rps(5)


# ============================ alert system ================================= #
class Rig:
    """ETL -> explicit filter -> analytics -> alerts, driven by the generator without sleeping."""

    def __init__(self, seed=1, eps=50, alert_cfg=None, **gen_over):
        cfg = dict(events_per_second=eps, anomalies_per_minute=0, dirty_record_ratio=0.0,
                   mixed_timestamp_ratio=0.0, traffic_wave_amplitude=0.0, seed=seed)
        cfg.update(gen_over)
        self.gen = LogGenerator(GeneratorConfig(**cfg))
        self.etl, self.filter = ETLProcessor(), ExplicitFilter()
        self.analytics, self.alerts_mgr = StreamAnalytics(), AlertManager(alert_cfg)
        self.alerts, self.t = [], T0

    def run(self, seconds, dt=0.1):
        for _ in range(round(seconds / dt)):
            self.t += dt
            for raw in self.gen.generate_tick(dt, now=self.t):
                e = self.etl.process(raw, self.t)
                if e is None:
                    continue
                self.filter.apply(e)
                self.analytics.record_light(e)
                self.analytics.record_detail(e)
            self.analytics.refresh()
            self.alerts += self.alerts_mgr.evaluate(self.analytics)
        return self

    def of_type(self, kind):
        return [a for a in self.alerts if a["type"] == kind]


def test_repeated_failed_logins_raise_one_alert_with_cooldown():
    rig = Rig()
    rig.run(20)
    rig.gen.start_scenario("brute_force", duration=8, rate=15, now=rig.t)
    rig.run(10)
    fl = rig.of_type("failed_logins")
    attacker_ips = set(rig.gen.scenario_log()[0]["ips"])
    assert 1 <= len(fl) <= len(attacker_ips)                      # one alert per attacking IP (cooldown 30 s)
    assert all(set(a["ips"]) <= attacker_ips for a in fl) and fl[0]["severity"] in ("high", "critical")
    assert fl[0]["details"]["failed_logins"] >= 8
    assert not rig.of_type("suspicious_ip")                       # no duplicate alert for the same behaviour


def test_few_failed_logins_do_not_alert():
    rig = Rig()
    rig.run(10)
    rig.gen.start_scenario("brute_force", duration=1, rate=4, now=rig.t)     # ~4 attempts only
    rig.run(5)
    assert rig.of_type("failed_logins") == []


def test_server_error_burst_raises_http_errors_alert_naming_the_route():
    rig = Rig()
    rig.run(20)
    rig.gen.start_scenario("error_storm", duration=8, rate=20, now=rig.t)
    rig.run(10)
    alerts = rig.of_type("http_errors")
    assert alerts, "error storm must be detected"
    assert alerts[0]["details"]["top_route"] == rig.gen.scenario_log()[0]["target"]
    assert alerts[0]["details"]["server_error_ratio"] >= 0.05


def test_error_alerts_are_keyed_by_route_and_rearm_when_an_incident_has_cleared():
    a, mgr, alerts = StreamAnalytics(), AlertManager(), []

    def second(t, burst_route=None):
        events = [mk(T0 + t + i / 60, endpoint="/home") for i in range(60)]
        if burst_route:
            events += [mk(T0 + t + 0.5 + i / 40, status=503, endpoint=burst_route, method="GET") for i in range(20)]
        for e in events:
            a.record_light(e)
            a.record_detail(e)
        a.refresh(force=True)
        alerts.extend(mgr.evaluate(a))

    for t in range(10):
        second(t)
    for t in range(10, 13):
        second(t, "/checkout")                      # incident 1
    for t in range(13, 20):
        second(t)
    for t in range(20, 23):
        second(t, "/search")                        # incident 2, different route, 10 s after incident 1
    for t in range(23, 30):
        second(t)
    for t in range(30, 33):
        second(t, "/checkout")                      # /checkout failed again after being quiet for 17 s: a NEW incident
    for t in range(33, 45):
        second(t, "/checkout")                      # ... which keeps going: repeats are suppressed (30 s cooldown)
    errors = [x for x in alerts if x["type"] == "http_errors"]
    assert [x["key"] for x in errors] == ["/checkout", "/search", "/checkout"]
    assert [x["details"]["top_route"] for x in errors] == ["/checkout", "/search", "/checkout"]


def test_sudden_traffic_spike_raises_alert_within_a_few_seconds():
    rig = Rig()
    rig.run(40)
    assert rig.of_type("traffic_spike") == []
    start = rig.t
    rig.gen.start_scenario("ddos", duration=8, rate=400, now=rig.t)
    rig.run(10)
    spikes = rig.of_type("traffic_spike")
    assert spikes and spikes[0]["ts"] - start <= 4.0
    assert spikes[0]["details"]["ratio"] >= 3


def test_error_surge_is_detected_even_when_it_is_a_small_share_of_busy_traffic():
    """15 errors/s hidden in 500 req/s is only ~3 % of traffic: the ratio rule cannot see it, the surge rule can."""
    rig = Rig(eps=500)
    rig.run(30)
    rig.gen.start_scenario("error_storm", duration=6, rate=15, now=rig.t)
    rig.run(10)
    alerts = rig.of_type("http_errors")
    assert alerts and alerts[0]["details"]["rule"] == "surge"
    assert alerts[0]["details"]["top_route"] == rig.gen.scenario_log()[0]["target"]


def test_a_second_attack_soon_after_the_first_is_not_hidden_by_a_contaminated_baseline():
    """Median/MAD baselines are not dragged up by the first attack the way a mean would be."""
    rig = Rig()
    rig.run(40)
    rig.gen.start_scenario("ddos", duration=5, rate=400, now=rig.t)
    rig.run(35)                                                     # attack 1 is still inside the 54 s baseline window
    first = len(rig.of_type("traffic_spike"))
    rig.gen.start_scenario("ddos", duration=5, rate=400, now=rig.t)
    rig.run(8)
    assert first >= 1 and len(rig.of_type("traffic_spike")) == first + 1


def test_no_false_alarms_at_high_traffic_either():
    rig = Rig(seed=7, eps=500, traffic_wave_amplitude=0.15, dirty_record_ratio=0.02, mixed_timestamp_ratio=0.1)
    rig.run(90)
    assert [a for a in rig.alerts if a["type"] in ("failed_logins", "suspicious_ip", "traffic_spike", "http_errors")] == []


def test_scanner_raises_suspicious_ip_alert_quickly():
    rig = Rig()
    rig.run(10)
    start = rig.t
    rig.gen.start_scenario("scanner", duration=8, rate=10, now=rig.t)
    rig.run(10)
    sus = rig.of_type("suspicious_ip")
    assert sus and sus[0]["ts"] - start <= 3.0
    assert sus[0]["ips"] == rig.gen.scenario_log()[0]["ips"]


def test_botnet_produces_one_cluster_alert_not_one_per_ip():
    rig = Rig()
    rig.run(40)
    rig.gen.start_scenario("ddos", duration=8, rate=400, now=rig.t)
    rig.run(10)
    ip_alerts = rig.of_type("suspicious_ip")
    assert len(ip_alerts) <= 3
    assert any(a["key"].startswith("cluster") and a["details"]["ip_count"] >= 4 for a in ip_alerts)


def test_cooldown_prevents_alert_storms_but_allows_a_later_repeat():
    rig = Rig(alert_cfg=AlertConfig(cooldown_s=5.0))
    rig.run(20)
    rig.gen.start_scenario("brute_force", duration=20, rate=15, now=rig.t)
    rig.run(22)
    fl = rig.of_type("failed_logins")
    assert 2 <= len(fl) <= 6
    times = [a["ts"] for a in fl if a["ips"] == fl[0]["ips"]]
    assert all(b - a >= 5.0 for a, b in zip(times, times[1:]))


def test_system_alerts_for_load_shedding_and_data_loss():
    m, a = AlertManager(), StreamAnalytics()
    a.now = T0
    assert m.evaluate(a, {"load_level": 1, "overflow_total": 0}) == []
    got = m.evaluate(a, {"load_level": 2, "load_score": 0.7, "overflow_total": 25})
    assert {x["type"] for x in got} == {"load_shedding", "data_loss"}
    assert [x for x in got if x["type"] == "data_loss"][0]["severity"] == "critical"
    assert m.evaluate(a, {"load_level": 2, "overflow_total": 25}) == []     # cooldown + no new loss


@pytest.mark.parametrize("eps", [30, 50, 100, 200])
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_no_false_alarms_on_three_minutes_of_normal_traffic(eps, seed):
    rig = Rig(seed=seed, eps=eps, traffic_wave_amplitude=0.15, dirty_record_ratio=0.02, mixed_timestamp_ratio=0.1)
    rig.run(180)
    attack_alerts = [a for a in rig.alerts if a["type"] in ("failed_logins", "suspicious_ip", "traffic_spike", "http_errors")]
    assert attack_alerts == [], attack_alerts[:2]


# ============================ detection evaluation ========================= #
def sc(kind, start, end, ips=(), emitted=100):
    return {"kind": kind, "start_ts": start, "end_ts": end, "ips": list(ips), "emitted": emitted}


def al(kind, ts, ips=()):
    return {"type": kind, "ts": ts, "ips": list(ips)}


def test_evaluation_counts_detections_delays_and_false_positives():
    scenarios = [sc("brute_force", 100, 110, ["6.6.6.6"]), sc("ddos", 200, 210), sc("scanner", 300, 310, ["9.9.9.9"]),
                 sc("error_storm", 400, 410)]
    alerts = [al("failed_logins", 101.5, ["6.6.6.6"]), al("traffic_spike", 203.0),
              al("suspicious_ip", 301.0, ["1.2.3.4"]),                   # wrong IP -> does not detect the scanner
              al("suspicious_ip", 500.0, ["1.2.3.4"])]                  # nothing happening -> false positive
    r = evaluate_detection(scenarios, alerts, now=600)
    by_kind = {x["kind"]: x for x in r["scenarios"]}
    assert by_kind["brute_force"]["detected"] and by_kind["brute_force"]["delay_s"] == 1.5
    assert by_kind["ddos"]["detected"] and by_kind["ddos"]["delay_s"] == 3.0
    assert not by_kind["scanner"]["detected"] and not by_kind["error_storm"]["detected"]
    assert r["attacks_evaluated"] == 4 and r["attacks_detected"] == 2 and r["recall"] == 0.5
    assert r["mean_delay_s"] == pytest.approx(2.25)
    assert r["attack_alerts"] == 4 and r["true_positive_alerts"] == 2 and r["false_positive_alerts"] == 2
    assert r["precision"] == 0.5 and r["false_positive_ips"] == ["1.2.3.4"]


def test_evaluation_marks_recent_attacks_as_in_progress_instead_of_missed():
    r = evaluate_detection([sc("ddos", 100, 108)], [], now=112)
    assert r["scenarios"][0]["state"] == "in progress" and r["attacks_evaluated"] == 0 and r["recall"] is None
