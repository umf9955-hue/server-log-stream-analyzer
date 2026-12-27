"""Tests for src/sampling.py and src/filtering.py (Stage 6)."""
import math
import random
from collections import Counter

import pytest

from src.etl import ETLProcessor
from src.filtering import (CRITICAL, HIGH, LOW, NORMAL, ExplicitFilter, LoadLevel, LoadMonitor,
                           LoadShedder, SheddingConfig)
from src.generator import _NORMAL_ENDPOINTS, GeneratorConfig, LogGenerator
from src.sampling import BernoulliSampler, ReservoirSampler, SamplingConfig, SamplingStage

T0 = 1_797_000_000.0


def ev(**over):
    base = {"ts": T0, "ip": "1.2.3.4", "method": "GET", "endpoint": "/home", "route": "/home",
            "status": 200, "response_time_ms": 50.0, "user_agent": "Mozilla/5.0", "username": None}
    base.update(over)
    return base


# ============================== sampling =================================== #
def test_bernoulli_keeps_about_p_and_estimates_the_total():
    s = BernoulliSampler(0.05, seed=1)
    for _ in range(200_000):
        s.offer()
    assert s.seen == 200_000
    assert abs(s.sampled - 10_000) < 3 * math.sqrt(200_000 * 0.05 * 0.95)      # within 3 sigma
    assert abs(s.estimate_total() - 200_000) / 200_000 < 0.04


def test_bernoulli_validates_p():
    for bad in (0, -0.1, 1.5):
        with pytest.raises(ValueError):
            BernoulliSampler(bad)
    assert all(BernoulliSampler(1.0).offer() for _ in range(10))


def test_reservoir_has_fixed_size_and_keeps_everything_until_full():
    r = ReservoirSampler(10, seed=1)
    for i in range(7):
        r.offer(i)
    assert len(r) == 7 and sorted(r.sample()) == list(range(7))
    for i in range(7, 10_000):
        r.offer(i)
    assert len(r) == 10 and r.seen == 10_000 and len(set(r.sample())) == 10
    with pytest.raises(ValueError):
        ReservoirSampler(0)


def test_reservoir_gives_every_item_the_same_chance_k_over_n():
    """Core correctness property of Algorithm R, checked empirically over many runs."""
    n_items, k, trials = 50, 10, 4000
    hits = Counter()
    for trial in range(trials):
        r = ReservoirSampler(k, seed=trial)
        for i in range(n_items):
            r.offer(i)
        hits.update(r.sample())
    expected = trials * k / n_items                      # 800
    sigma = math.sqrt(trials * (k / n_items) * (1 - k / n_items))
    assert all(abs(hits[i] - expected) < 4.5 * sigma for i in range(n_items))
    # early and late items must be equally likely (a naive "keep the first k" would fail this)
    early = sum(hits[i] for i in range(10)) / 10
    late = sum(hits[i] for i in range(40, 50)) / 10
    assert abs(early - late) < 4 * sigma


def test_sampling_accuracy_sample_estimates_match_the_true_error_rate():
    rng = random.Random(5)
    true_rate, n = 0.07, 100_000
    stream = [{"status": 500 if rng.random() < true_rate else 200} for _ in range(n)]
    exact = sum(e["status"] >= 400 for e in stream) / n
    stage = SamplingStage(SamplingConfig(bernoulli_p=0.05, reservoir_size=2000, seed=9))
    for e in stream:
        stage.process(e)
    p_hat, margin = stage.reservoir.estimate_proportion(lambda e: e["status"] >= 400)
    assert abs(p_hat - exact) <= max(margin, 0.01) * 1.2          # inside its own 95 % interval
    bern = [e for e in stream if e["sampled"]]
    bern_rate = sum(e["status"] >= 400 for e in bern) / len(bern)
    assert abs(bern_rate - exact) < 0.02
    est_errors = stage.bernoulli.estimate_count(sum(e["status"] >= 400 for e in bern))
    assert abs(est_errors - exact * n) / (exact * n) < 0.12
    s = stage.stats(exact_total=n, exact_errors=int(exact * n))
    assert s["reservoir_size"] == 2000 and s["reservoir_seen"] == n and s["bernoulli_seen"] == n


def test_confidence_interval_coverage_is_close_to_95_percent():
    covered, trials, true_rate = 0, 400, 0.10
    for t in range(trials):
        rng = random.Random(t)
        r = ReservoirSampler(300, seed=t)
        for _ in range(5000):
            r.offer(1 if rng.random() < true_rate else 0)
        p, m = r.estimate_proportion(lambda x: x == 1)
        covered += abs(p - true_rate) <= m
    assert 0.90 <= covered / trials <= 0.99


def test_sampling_stage_never_removes_events():
    stage = SamplingStage(SamplingConfig(bernoulli_p=0.1, reservoir_size=5, seed=1))
    events = [ev(status=200 + i % 2) for i in range(1000)]
    for e in events:
        stage.process(e)
    assert all("sampled" in e for e in events) and len(events) == 1000
    assert 50 < sum(e["sampled"] for e in events) < 160


# ========================== explicit filtering ============================= #
def tag(**over):
    return ExplicitFilter().apply(ev(**over))


def test_failed_login_rule():
    e = tag(method="POST", endpoint="/login", status=401)
    assert "failed_login" in e["tags"] and e["priority"] == CRITICAL and e["category"] == "auth_failure"
    assert tag(method="POST", endpoint="/login", status=429)["priority"] == CRITICAL
    assert tag(method="POST", endpoint="/login", status=200)["tags"] == []
    assert "failed_login" not in tag(method="GET", endpoint="/login", status=401)["tags"]   # not a login attempt
    assert "failed_login" not in tag(method="POST", endpoint="/checkout", status=401)["tags"]


def test_http_error_rules_and_priorities():
    assert tag(status=500)["priority"] == HIGH and "server_error" in tag(status=503)["tags"]
    e = tag(status=404)
    assert e["priority"] == NORMAL and e["tags"] == ["client_error"] and e["category"] == "client_error"
    for ok in (200, 201, 301, 304):
        e = tag(status=ok)
        assert e["priority"] == LOW and e["tags"] == [] and e["flagged"] is False and e["category"] == "routine"


@pytest.mark.parametrize("path", ["/admin", "/wp-login.php", "/.env", "/.git/config", "/../../etc/passwd",
                                  "/login.php?id=1' OR '1'='1", "/search?q=<script>alert(1)</script>",
                                  "/phpmyadmin", "/backup.zip", "/db.sql", "/server-status", "/shell.php"])
def test_suspicious_path_rule(path):
    e = tag(endpoint=path, status=404)
    assert "suspicious_path" in e["tags"] and e["priority"] == CRITICAL and e["category"] == "attack_signature"


@pytest.mark.parametrize("ua", ["sqlmap/1.7.2", "Nikto/2.5.0", "Mozilla/5.0 (compatible; Nmap Scripting Engine)", "masscan/1.3"])
def test_attack_tool_rule(ua):
    e = tag(user_agent=ua)
    assert "attack_tool" in e["tags"] and e["priority"] == CRITICAL


def test_slow_response_rule_and_unknown_response_time():
    assert tag(response_time_ms=2500.0)["priority"] == HIGH
    assert "slow_response" not in tag(response_time_ms=None)["tags"]


def test_normal_site_endpoints_never_look_suspicious():
    f = ExplicitFilter()
    for ep in _NORMAL_ENDPOINTS:
        path = ep.path.format(id=12)
        e = f.apply(ev(endpoint=path, method=ep.method))
        assert "suspicious_path" not in e["tags"], path


def test_rules_on_a_realistic_stream_flag_the_right_events():
    gen = LogGenerator(GeneratorConfig(events_per_second=100, anomalies_per_minute=0, dirty_record_ratio=0,
                                       mixed_timestamp_ratio=0, traffic_wave_amplitude=0, seed=2))
    for kind in ("brute_force", "scanner"):
        gen.start_scenario(kind, duration=5, rate=15, now=T0)
    etl, f, out = ETLProcessor(), ExplicitFilter(), []
    t = T0
    for _ in range(80):
        t += 0.1
        for raw in gen.generate_tick(0.1, now=t):
            out.append(f.apply(etl.process(raw, t)))
    by_truth = {k: [e for e in out if e["_truth"] == k] for k in ("normal", "brute_force", "scanner")}
    assert all("failed_login" in e["tags"] for e in by_truth["brute_force"] if e["status"] in (401, 429))
    assert all(e["priority"] == CRITICAL for e in by_truth["scanner"])
    normal_critical = [e for e in by_truth["normal"] if e["priority"] == CRITICAL]
    # the only way ordinary users reach CRITICAL is a mistyped password (a 401 is also a client error)
    assert all("failed_login" in e["tags"] and "suspicious_path" not in e["tags"]
               and "attack_tool" not in e["tags"] for e in normal_critical)


# ============================ load monitor ================================= #
def test_load_monitor_levels_follow_queue_fill():
    m = LoadMonitor(SheddingConfig())
    assert m.update(0.05, 0) == LoadLevel.NORMAL
    assert m.update(0.35, 0) == LoadLevel.ELEVATED
    assert m.update(0.70, 0) == LoadLevel.HIGH
    assert m.update(0.95, 0) == LoadLevel.OVERLOAD


def test_load_monitor_uses_queueing_delay_as_second_signal():
    m = LoadMonitor(SheddingConfig(max_queue_delay_ms=500))
    assert m.update(0.01, 450) == LoadLevel.OVERLOAD        # queue nearly empty, but events are very late
    assert m.score == pytest.approx(0.9)


def test_load_monitor_has_hysteresis_and_steps_down_gradually():
    m = LoadMonitor(SheddingConfig())
    m.update(0.95, 0)
    assert m.update(0.80, 0) == LoadLevel.OVERLOAD          # 0.80 > 0.85-0.10 -> stay
    assert m.update(0.70, 0) == LoadLevel.HIGH              # one step down only
    assert m.update(0.0, 0) == LoadLevel.ELEVATED
    assert m.update(0.0, 0) == LoadLevel.NORMAL
    assert m.max_level_seen == LoadLevel.OVERLOAD and len(m.transitions) == 4


# ============================ load shedder ================================= #
def events_of(priority, n):
    return [ev(priority=priority) for _ in range(n)]


def test_high_and_critical_events_are_never_shed_at_any_level():
    s = LoadShedder(SheddingConfig(seed=1))
    for level in LoadLevel:
        for p in (HIGH, CRITICAL):
            assert all(s.decide(e, level) for e in events_of(p, 2000))
    assert s.protected_events_shed == 0


def test_shedding_ratios_follow_the_policy():
    cfg = SheddingConfig(seed=7)
    for level in LoadLevel:
        s = LoadShedder(cfg)
        n = 20_000
        kept_low = sum(s.decide(e, level) for e in events_of(LOW, n)) / n
        kept_norm = sum(s.decide(e, level) for e in events_of(NORMAL, n)) / n
        assert kept_low == pytest.approx(cfg.keep_probability[level][LOW], abs=0.02)
        assert kept_norm == pytest.approx(cfg.keep_probability[level][NORMAL], abs=0.02)


def test_every_decision_is_tracked_kept_plus_shed_equals_offered():
    s = LoadShedder(SheddingConfig(seed=3))
    random.seed(1)
    for _ in range(10_000):
        s.decide(ev(priority=random.choice((LOW, NORMAL, HIGH, CRITICAL))), random.choice(list(LoadLevel)))
    st = s.stats()
    assert st["offered"] == 10_000 == st["kept"] + st["shed"]
    for name in ("low", "normal", "high", "critical"):
        assert st["kept_by_priority"][name] + st["shed_by_priority"][name] == s.offered[
            {"low": LOW, "normal": NORMAL, "high": HIGH, "critical": CRITICAL}[name]]
    assert sum(st["shed_by_level"].values()) == st["shed"]
    assert st["protected_events_shed"] == 0


def test_shedding_can_be_switched_off():
    s = LoadShedder(SheddingConfig(enabled=False))
    assert all(s.decide(e, LoadLevel.OVERLOAD) for e in events_of(LOW, 500))
    assert s.stats()["shed"] == 0
