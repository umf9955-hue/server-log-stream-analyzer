"""Tests for src/ingestion.py (Stage 4) and src/etl.py (Stage 5)."""
import ipaddress
import threading
import time
from datetime import datetime

import pytest

from src.etl import ETLConfig, ETLProcessor, parse_timestamp
from src.generator import CORRUPTION_KINDS, GeneratorConfig, LogGenerator
from src.ingestion import IngestionBuffer, IngestionConfig

T0 = 1_797_000_000.0


def stream(seed=1, seconds=40, **cfg):
    base = dict(events_per_second=150, anomalies_per_minute=0, dirty_record_ratio=0.0,
                mixed_timestamp_ratio=0.0, traffic_wave_amplitude=0.0, seed=seed)
    base.update(cfg)
    gen = LogGenerator(GeneratorConfig(**base))
    out, t = [], T0
    for _ in range(int(seconds * 10)):
        t += 0.1
        out += gen.generate_tick(0.1, now=t)
    return out


def good(**over):
    rec = {"event_id": "e1", "timestamp": "2026-12-19T10:00:00.000+00:00", "ip": "8.8.8.8",
           "method": "GET", "endpoint": "/products/42?x=1", "status": 200, "response_time_ms": 12.5,
           "user_agent": "UA", "username": None, "_truth": "normal", "_corrupted": None}
    rec.update(over)
    return rec


NOW = datetime.fromisoformat("2026-12-19T10:00:05+00:00").timestamp()


# =========================== ingestion ===================================== #
def test_buffer_is_fifo_and_batches():
    buf = IngestionBuffer(IngestionConfig(max_queue_size=100))
    buf.put_batch(list(range(10)))
    items = buf.get_batch(max_items=4, timeout=0.01)
    assert [e for _, e in items] == [0, 1, 2, 3]
    assert [e for _, e in buf.get_batch(max_items=100, timeout=0.01)] == [4, 5, 6, 7, 8, 9]
    assert buf.get_batch(timeout=0.01) == []


def test_overflow_is_counted_never_silent():
    buf = IngestionBuffer(IngestionConfig(max_queue_size=50))
    accepted = buf.put_batch(list(range(80)))
    s = buf.stats()
    assert accepted == 50 and s["accepted"] == 50 and s["overflow"] == 30
    assert s["received"] == 80 == s["accepted"] + s["overflow"]
    assert s["fill_ratio"] == 1.0 and s["peak_depth"] == 50


def test_blocking_mode_applies_back_pressure_instead_of_dropping():
    buf = IngestionBuffer(IngestionConfig(max_queue_size=5, put_timeout_s=2.0))
    drained = []

    def consumer():
        time.sleep(0.2)
        while len(drained) < 20:
            drained.extend(e for _, e in buf.get_batch(10, timeout=0.5))

    t = threading.Thread(target=consumer)
    t.start()
    started = time.perf_counter()
    buf.put_batch(list(range(20)))           # must wait for the consumer
    waited = time.perf_counter() - started
    t.join(5)
    assert waited >= 0.15
    assert buf.stats()["overflow"] == 0 and sorted(drained) == list(range(20))


def test_concurrent_producers_and_consumer_lose_nothing():
    buf = IngestionBuffer(IngestionConfig(max_queue_size=100_000))
    total_per_producer, producers = 5_000, 4

    def produce(pid):
        for i in range(0, total_per_producer, 100):
            buf.put_batch([(pid, j) for j in range(i, i + 100)])

    threads = [threading.Thread(target=produce, args=(p,)) for p in range(producers)]
    got = []
    stop = threading.Event()

    def consume():
        while not stop.is_set() or buf.depth:
            got.extend(e for _, e in buf.get_batch(500, timeout=0.05))

    c = threading.Thread(target=consume)
    c.start()
    [t.start() for t in threads]
    [t.join() for t in threads]
    stop.set()
    c.join(10)
    assert len(got) == total_per_producer * producers and len(set(got)) == len(got)
    per_producer = {p: [j for pid, j in got if pid == p] for p in range(producers)}
    assert all(v == sorted(v) for v in per_producer.values())   # order kept per producer


def test_invalid_queue_size_rejected():
    with pytest.raises(ValueError):
        IngestionBuffer(IngestionConfig(max_queue_size=0))


# =========================== ETL: valid records ============================ #
def test_valid_record_is_standardised_into_the_clean_schema():
    clean = ETLProcessor().process(good(), NOW)
    assert clean["ts"] == pytest.approx(datetime.fromisoformat("2026-12-19T10:00:00+00:00").timestamp())
    assert clean["timestamp"].endswith("+00:00") and clean["ip"] == "8.8.8.8"
    assert clean["route"] == "/products/{id}" and clean["endpoint"] == "/products/42?x=1"
    assert clean["status"] == 200 and clean["status_class"] == 2
    assert clean["repairs"] == [] and clean["response_time_ms"] == 12.5


@pytest.mark.parametrize("value,fmt", [
    ("2026-12-19T10:00:00.000+00:00", "iso"), ("2026-12-19T10:00:00Z", "iso"),
    ("2026-12-19T15:00:00+05:00", "iso"), ("2026-12-19T10:00:00", "iso"),
    (1797674400.0, "epoch"), ("1797674400", "epoch"), (1797674400000, "epoch"),
    ("19/Dec/2026:10:00:00 +0000", "apache"),
])
def test_all_timestamp_formats_standardise_to_the_same_instant(value, fmt):
    ts, detected = parse_timestamp(value)
    assert detected == fmt
    assert ts == pytest.approx(datetime.fromisoformat("2026-12-19T10:00:00+00:00").timestamp())


@pytest.mark.parametrize("value", [None, "", "not-a-date", "yesterday", True, float("nan"), -5, {}, "99/99/9999"])
def test_unparsable_timestamps_return_none(value):
    assert parse_timestamp(value)[0] is None


# =========================== ETL: repairs ================================== #
def test_messy_formatting_is_repaired_not_rejected():
    etl = ETLProcessor()
    clean = etl.process(good(method=" get ", ip="  8.8.8.8 ", status="404", response_time_ms="55.5",
                             endpoint="products"), NOW)
    assert clean["method"] == "GET" and clean["ip"] == "8.8.8.8"
    assert clean["status"] == 404 and clean["response_time_ms"] == 55.5 and clean["endpoint"] == "/products"
    assert {"method_normalized", "ip_normalized", "status_cast", "response_time_cast",
            "endpoint_slash_added"} <= set(clean["repairs"])
    assert etl.repaired == 1 and etl.rejected == 0


@pytest.mark.parametrize("bad", [None, "", "fast", -5.0, float("nan"), float("inf"), True])
def test_bad_response_time_becomes_unknown_never_a_fake_number(bad):
    clean = ETLProcessor().process(good(response_time_ms=bad), NOW)
    assert clean is not None and clean["response_time_ms"] is None
    assert any(r.startswith("response_time") for r in clean["repairs"])


def test_missing_response_time_key_is_handled():
    rec = good()
    del rec["response_time_ms"]
    assert ETLProcessor().process(rec, NOW)["response_time_ms"] is None


@pytest.mark.parametrize("bad_ts", [None, "", "not-a-date", "yesterday"])
def test_bad_timestamp_falls_back_to_arrival_time_and_is_flagged(bad_ts):
    clean = ETLProcessor().process(good(timestamp=bad_ts), NOW)
    assert clean["ts"] == NOW and "timestamp_imputed" in clean["repairs"]


def test_absurd_timestamp_is_not_trusted():
    etl = ETLProcessor(ETLConfig(max_clock_skew_s=3600))
    clean = etl.process(good(timestamp="2001-01-01T00:00:00Z"), NOW)
    assert clean["ts"] == NOW and "timestamp_imputed" in clean["repairs"]


# =========================== ETL: rejections =============================== #
@pytest.mark.parametrize("field,value,reason", [
    ("ip", None, "missing_ip"), ("ip", "", "missing_ip"), ("ip", "999.300.1.1", "invalid_ip"),
    ("ip", "not-an-ip", "invalid_ip"), ("ip", "10.0.0", "invalid_ip"), ("ip", 12345, "invalid_ip"),
    ("status", None, "missing_status"), ("status", "OK", "invalid_status"), ("status", 99, "invalid_status"),
    ("status", 700, "invalid_status"), ("status", "-1", "invalid_status"), ("status", 200.5, "invalid_status"),
    ("method", "FETCH", "invalid_method"), ("method", None, "missing_method"), ("method", 5, "invalid_method"),
    ("endpoint", "", "missing_endpoint"), ("endpoint", None, "missing_endpoint"), ("endpoint", 7, "invalid_endpoint"),
])
def test_unrecoverable_records_are_rejected_with_a_reason(field, value, reason):
    etl = ETLProcessor()
    assert etl.process(good(**{field: value}), NOW) is None
    assert etl.reject_reasons == {reason: 1}
    assert etl.quarantine[-1]["reason"] == reason


def test_missing_keys_and_non_dict_records_are_rejected():
    etl = ETLProcessor()
    rec = good()
    del rec["ip"]
    assert etl.process(rec, NOW) is None
    assert etl.process("garbage line", NOW) is None
    assert etl.process(None, NOW) is None
    assert etl.process({}, NOW) is None
    assert etl.rejected == 4 and etl.valid == 0 and etl.received == 4


def test_ipv6_is_accepted():
    assert ETLProcessor().process(good(ip="2001:db8::1"), NOW)["ip"] == "2001:db8::1"


# =========================== ETL on the generator's dirty stream =========== #
def test_every_corrupted_record_is_repaired_or_rejected_and_clean_ones_pass_untouched():
    events = stream(seed=3, seconds=60, dirty_record_ratio=0.25, mixed_timestamp_ratio=0.2)
    etl = ETLProcessor()
    outcome = {k: {"ok": 0, "rejected": 0} for k in CORRUPTION_KINDS}
    for e in events:
        clean = etl.process(e, e_time(e))
        kind = e["_corrupted"]
        if kind is None:
            assert clean is not None and clean["repairs"] == [], e
            continue
        outcome[kind]["ok" if clean is not None else "rejected"] += 1
        if clean is not None:
            ipaddress.ip_address(clean["ip"])
            assert clean["method"].isupper() and isinstance(clean["status"], int)
            assert clean["response_time_ms"] is None or clean["response_time_ms"] > 0
            assert clean["repairs"], "a corrupted record that passed must have been repaired"

    rejected_kinds = {"missing_ip", "invalid_ip", "missing_status", "invalid_status",
                      "invalid_method", "missing_endpoint"}
    repaired_kinds = set(CORRUPTION_KINDS) - rejected_kinds
    for kind in rejected_kinds:
        assert outcome[kind]["ok"] == 0 and outcome[kind]["rejected"] > 0, kind
    for kind in repaired_kinds:
        assert outcome[kind]["rejected"] == 0 and outcome[kind]["ok"] > 0, kind
    assert etl.received == len(events) == etl.valid + etl.rejected
    assert set(etl.timestamp_formats) >= {"iso", "epoch", "apache"}


def e_time(event):
    """Arrival time used in the tests: a moment after the stream ended (stream starts at T0)."""
    return T0 + 100.0


def test_etl_keeps_evaluation_labels_but_never_uses_them():
    clean = ETLProcessor().process(good(_truth="brute_force", _corrupted=None), NOW)
    assert clean["_truth"] == "brute_force"


def test_etl_throughput_is_reported(capsys):
    events = stream(seed=4, seconds=60, dirty_record_ratio=0.05, mixed_timestamp_ratio=0.1)
    etl = ETLProcessor()
    start = time.perf_counter()
    for e in events:
        etl.process(e, T0 + 100)
    elapsed = time.perf_counter() - start
    with capsys.disabled():
        print(f"\n[measurement] ETL throughput: {len(events) / elapsed:,.0f} events/s "
              f"({elapsed / len(events) * 1e6:.1f} us/event, {etl.rejected} rejected, {etl.repaired} repaired)")
    assert len(events) / elapsed > 10_000
