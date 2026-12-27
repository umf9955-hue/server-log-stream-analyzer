"""Tests for src/generator.py (Stage 3).

The generator has no sleeping logic in ``generate_tick``, so these tests simulate
minutes of traffic in milliseconds and are fully deterministic (fixed seed).
"""
import ipaddress
import queue
import time
from collections import Counter
from datetime import datetime

import pytest

from src.generator import (
    CORRUPTION_KINDS,
    GeneratorConfig,
    LogGenerator,
    StreamGenerator,
)

T0 = 1_797_000_000.0  # a fixed "start of the stream" (Dec 2026)
VALID_METHODS = {"GET", "POST", "PUT", "DELETE", "HEAD"}


# ----------------------------- helpers ------------------------------------ #
def make_gen(**overrides) -> LogGenerator:
    """A quiet generator: no random attacks, no dirty data, no wave - unless a test asks for it."""
    cfg = dict(events_per_second=100, anomalies_per_minute=0, dirty_record_ratio=0.0,
               mixed_timestamp_ratio=0.0, traffic_wave_amplitude=0.0, seed=42)
    cfg.update(overrides)
    return LogGenerator(GeneratorConfig(**cfg))


def run(gen: LogGenerator, seconds: float, dt: float = 0.1, start: float = T0):
    """Simulate ``seconds`` of stream time without sleeping."""
    events, t = [], start
    for _ in range(round(seconds / dt)):
        t += dt
        events += gen.generate_tick(dt, now=t)
    return events


def is_strictly_clean(e: dict) -> bool:
    """Independent check used to verify that the generator's corruption labels tell the truth."""
    try:
        ipaddress.ip_address(e["ip"])
        if e["method"] not in VALID_METHODS:
            return False
        if not (isinstance(e["status"], int) and 100 <= e["status"] <= 599):
            return False
        if not (isinstance(e["response_time_ms"], (int, float)) and e["response_time_ms"] > 0):
            return False
        if not (isinstance(e["endpoint"], str) and e["endpoint"].startswith("/")):
            return False
        datetime.fromisoformat(e["timestamp"])
    except (KeyError, ValueError, TypeError):
        return False
    return True


# ----------------------------- normal traffic ----------------------------- #
def test_normal_traffic_has_valid_schema_and_values():
    events = run(make_gen(), seconds=20)
    assert len(events) > 1500
    required = {"event_id", "timestamp", "ip", "method", "endpoint", "status",
                "response_time_ms", "user_agent", "username", "_truth", "_corrupted"}
    for e in events:
        assert required <= set(e)
        assert is_strictly_clean(e), e
        assert e["_truth"] == "normal" and e["_corrupted"] is None
    assert len({e["event_id"] for e in events}) == len(events)  # unique ids


def test_normal_traffic_looks_like_a_healthy_server():
    events = run(make_gen(), seconds=60)
    statuses = Counter(e["status"] for e in events)
    total = len(events)
    ok = sum(c for s, c in statuses.items() if s < 400)
    server_errors = sum(c for s, c in statuses.items() if s >= 500)
    assert ok / total > 0.90
    assert server_errors / total < 0.03
    assert len({e["method"] for e in events}) >= 4
    assert len({e["ip"] for e in events}) > 100          # many distinct visitors
    timestamps = [datetime.fromisoformat(e["timestamp"]) for e in events]
    assert timestamps == sorted(timestamps)              # delivered in time order


def test_normal_failed_logins_are_rare_and_spread_out():
    """Ordinary users mistype passwords, but no single IP should look like a brute-forcer."""
    events = run(make_gen(events_per_second=100), seconds=60)
    failed = Counter(e["ip"] for e in events if e["endpoint"] == "/login" and e["status"] == 401)
    assert failed, "some normal failed logins are expected"
    assert max(failed.values()) <= 4


@pytest.mark.parametrize("eps,seconds", [(20, 60), (200, 30), (1000, 20)])
def test_event_rate_matches_configuration(eps, seconds):
    events = run(make_gen(events_per_second=eps), seconds=seconds)
    expected = eps * seconds
    assert abs(len(events) - expected) / expected < 0.10


def test_rate_can_be_changed_while_running():
    gen = make_gen(events_per_second=50)
    slow = len(run(gen, seconds=20))
    gen.set_rate(500)
    fast = len(run(gen, seconds=20, start=T0 + 100))
    assert fast > 6 * slow
    with pytest.raises(ValueError):
        gen.set_rate(-1)


def test_traffic_wave_modulates_the_rate():
    gen = make_gen(events_per_second=100, traffic_wave_amplitude=0.5, traffic_wave_period_s=40)
    per_second = [len(run(gen, seconds=1, start=T0 + i)) for i in range(40)]
    assert max(per_second) > 1.3 * min(per_second)


# ----------------------------- attack scenarios --------------------------- #
def test_brute_force_scenario_creates_repeated_failed_logins_from_few_ips():
    gen = make_gen()
    gen.start_scenario("brute_force", duration=5, rate=15, now=T0)
    events = run(gen, seconds=6)
    attack = [e for e in events if e["_truth"] == "brute_force"]
    assert len(attack) > 40
    assert all(e["method"] == "POST" and e["endpoint"] == "/login" for e in attack)
    assert all(e["status"] in (401, 429) for e in attack)
    per_ip = Counter(e["ip"] for e in attack)
    assert len(per_ip) <= 3
    assert max(per_ip.values()) >= 20                    # clearly above the normal maximum of ~4
    assert gen.active_scenarios() == []                  # it ended by itself


def test_ddos_scenario_is_a_sudden_traffic_spike_from_many_ips():
    gen = make_gen(events_per_second=50)
    baseline = run(gen, seconds=5)
    gen.start_scenario("ddos", duration=5, rate=400, now=T0 + 5)
    spike = run(gen, seconds=5, start=T0 + 5)
    assert len(spike) / 5 > 3 * (len(baseline) / 5)
    attack = [e for e in spike if e["_truth"] == "ddos"]
    assert len({e["ip"] for e in attack}) >= 30          # botnet, not a single source
    assert any(e["status"] == 503 for e in attack)       # the server starts failing


def test_scanner_scenario_probes_many_sensitive_paths_from_one_ip():
    gen = make_gen()
    gen.start_scenario("scanner", duration=5, rate=12, now=T0)
    attack = [e for e in run(gen, seconds=6) if e["_truth"] == "scanner"]
    assert len({e["ip"] for e in attack}) == 1
    assert len({e["endpoint"] for e in attack}) >= 8
    assert sum(e["status"] in (403, 404) for e in attack) / len(attack) > 0.85
    assert any(tool in attack[0]["user_agent"] for tool in ("sqlmap", "Nikto", "Nmap", "masscan", "zgrab"))


def test_error_storm_scenario_produces_slow_server_errors_on_one_endpoint():
    gen = make_gen()
    gen.start_scenario("error_storm", duration=5, rate=20, now=T0)
    storm = [e for e in run(gen, seconds=6) if e["_truth"] == "error_storm"]
    assert len(storm) > 50
    assert len({e["endpoint"] for e in storm}) == 1
    assert sum(e["status"] >= 500 for e in storm) / len(storm) > 0.7
    assert sum(e["response_time_ms"] for e in storm) / len(storm) > 1000


def test_attacker_ips_never_overlap_with_normal_visitors():
    gen = make_gen()
    sc = gen.start_scenario("ddos", duration=1, rate=10, now=T0)
    assert not set(sc.ips) & gen._normal_ip_set


def test_unknown_scenario_is_rejected():
    with pytest.raises(ValueError):
        make_gen().start_scenario("meteor_strike")


def test_scenario_log_records_ground_truth_for_evaluation():
    gen = make_gen()
    gen.start_scenario("brute_force", duration=2, rate=10, now=T0)
    run(gen, seconds=3)
    log = gen.scenario_log()
    assert len(log) == 1
    entry = log[0]
    assert entry["kind"] == "brute_force" and entry["active"] is False
    assert entry["ips"] and entry["emitted"] > 0 and entry["end_ts"] >= entry["start_ts"]


def test_random_scenarios_start_automatically():
    gen = make_gen(anomalies_per_minute=30)
    run(gen, seconds=120)
    kinds = {s["kind"] for s in gen.scenario_log()}
    assert len(gen.scenario_log()) >= 10
    assert len(kinds) >= 3


# ----------------------------- dirty / mixed data ------------------------- #
def test_dirty_records_match_configured_ratio_and_are_really_invalid():
    gen = make_gen(events_per_second=200, dirty_record_ratio=0.30)
    events = run(gen, seconds=50)
    corrupted = [e for e in events if e["_corrupted"]]
    assert 0.27 < len(corrupted) / len(events) < 0.33
    # the labels must tell the truth: corrupted <=> fails the strict check
    assert all(not is_strictly_clean(e) for e in corrupted)
    assert all(is_strictly_clean(e) for e in events if not e["_corrupted"])
    assert {e["_corrupted"] for e in corrupted} == set(CORRUPTION_KINDS)  # every kind appears


def test_timestamps_come_in_three_formats_when_mixing_is_enabled():
    events = run(make_gen(mixed_timestamp_ratio=0.6), seconds=10)

    def kind(ts):
        if isinstance(ts, float):
            return "epoch"
        try:
            datetime.fromisoformat(ts)
            return "iso"
        except ValueError:
            datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
            return "apache"

    assert {kind(e["timestamp"]) for e in events} == {"iso", "epoch", "apache"}


# ----------------------------- reproducibility / config ------------------- #
def test_same_seed_gives_identical_stream_and_different_seed_does_not():
    kw = dict(anomalies_per_minute=20, dirty_record_ratio=0.1, mixed_timestamp_ratio=0.2)
    a = run(make_gen(seed=7, **kw), seconds=30)
    b = run(make_gen(seed=7, **kw), seconds=30)
    c = run(make_gen(seed=8, **kw), seconds=30)
    assert a == b
    assert a != c


@pytest.mark.parametrize("bad", [
    dict(events_per_second=-1), dict(dirty_record_ratio=1.5), dict(mixed_timestamp_ratio=-0.1),
    dict(traffic_wave_amplitude=1.0), dict(normal_ip_pool_size=0), dict(anomalies_per_minute=-1),
])
def test_invalid_configuration_is_rejected(bad):
    with pytest.raises(ValueError):
        LogGenerator(GeneratorConfig(**bad))


def test_zero_rate_produces_no_normal_events():
    assert run(make_gen(events_per_second=0), seconds=5) == []


# ----------------------------- threaded wrapper --------------------------- #
def test_stream_generator_delivers_events_in_real_time_and_stops_cleanly():
    gen = make_gen(events_per_second=200, seed=1)
    out: "queue.Queue[list]" = queue.Queue()
    stream = StreamGenerator(gen, out.put)
    stream.start()
    assert stream.is_running
    time.sleep(1.0)
    stream.stop()
    assert not stream.is_running
    delivered = sum(len(batch) for batch in list(out.queue))
    assert 120 <= delivered <= 320                      # ~200 expected, Poisson + scheduler jitter
    assert stream.delivered == delivered
    assert stream.errors == 0


def test_stream_generator_survives_a_failing_consumer():
    gen = make_gen(events_per_second=200)
    calls = {"n": 0}

    def flaky_sink(batch):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("consumer crashed")

    stream = StreamGenerator(gen, flaky_sink)
    stream.start()
    time.sleep(0.6)
    stream.stop()
    assert stream.errors >= 1
    assert calls["n"] > 1                               # kept producing after the failure
    assert stream.delivered > 0


# ----------------------------- measurement -------------------------------- #
def test_generation_throughput_is_far_above_what_the_demo_needs(capsys):
    gen = make_gen(events_per_second=5000, dirty_record_ratio=0.02, mixed_timestamp_ratio=0.1)
    start = time.perf_counter()
    events = run(gen, seconds=10)
    elapsed = time.perf_counter() - start
    rate = len(events) / elapsed
    with capsys.disabled():
        print(f"\n[measurement] generator throughput: {rate:,.0f} events/s "
              f"({len(events):,} events in {elapsed:.2f}s)")
    assert rate > 5_000
