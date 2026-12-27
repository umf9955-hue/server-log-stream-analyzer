"""Tests for src/storage.py and src/engine.py: storage rules, the full pipeline, load shedding under overload."""
import json
import time

import pandas as pd
import pytest

from src.engine import EngineConfig, PipelineEngine
from src.filtering import ExplicitFilter
from src.generator import GeneratorConfig
from src.ingestion import IngestionConfig
from src.storage import CSV_COLUMNS, Storage, StorageConfig

T0 = 1_797_000_000.0


# ============================== storage ==================================== #
def ev(ts=T0, status=200, sampled=False, **over):
    e = {"event_id": "evt-1", "ts": ts, "timestamp": "2026-12-19T10:00:00.000+00:00", "ip": "1.2.3.4",
         "method": "GET", "endpoint": "/home", "route": "/home", "status": status, "response_time_ms": 12.0,
         "user_agent": "UA", "username": None, "repairs": [], "sampled": sampled}
    e.update(over)
    return ExplicitFilter().apply(e)


def test_retention_policy_keeps_flagged_and_sampled_and_discards_other_routine(tmp_path):
    st = Storage(StorageConfig(data_dir=str(tmp_path), flush_interval_s=0))
    assert st.logs.offer(ev(status=500)) and st.logs.offer(ev(status=404))             # flagged -> stored
    assert st.logs.offer(ev(status=200, sampled=True))                                  # routine but sampled -> stored
    assert not st.logs.offer(ev(status=200))                                            # routine, unsampled -> discarded
    assert not st.logs.offer(ev(status=304))
    st.flush(force=True)
    df = pd.read_csv(tmp_path / "processed_logs.csv")
    assert list(df.columns) == CSV_COLUMNS and len(df) == 3
    s = st.logs.stats()
    assert (s["stored_flagged"], s["stored_sampled"], s["discarded_routine"]) == (2, 1, 2)


def test_csv_is_bounded_by_rotation(tmp_path):
    st = Storage(StorageConfig(data_dir=str(tmp_path), max_csv_rows=100, flush_interval_s=0))
    for i in range(1050):
        st.logs.offer(ev(status=500))
        if i % 25 == 0:
            st.flush(force=True)
    st.flush(force=True)
    live = pd.read_csv(tmp_path / "processed_logs.csv")
    archive = pd.read_csv(tmp_path / "processed_logs.prev.csv")
    assert len(live) < 125 and len(archive) <= 125                 # never grows without limit
    assert st.logs.rotations >= 8
    assert sorted(p.name for p in tmp_path.iterdir()) == ["alerts.json", "processed_logs.csv", "processed_logs.prev.csv"]


def test_alerts_are_saved_as_valid_json_and_capped(tmp_path):
    st = Storage(StorageConfig(data_dir=str(tmp_path), max_alerts=50))
    for i in range(120):
        st.alerts.add({"alert_id": f"a{i}", "type": "failed_logins", "ts": T0 + i, "ips": ["6.6.6.6"], "details": {}})
    st.flush(force=True)
    data = json.loads((tmp_path / "alerts.json").read_text())
    assert len(data) == 50 and data[-1]["alert_id"] == "a119" and data[0]["alert_id"] == "a70"
    assert not list(tmp_path.glob("*.tmp"))


def test_disabled_storage_touches_no_files(tmp_path):
    st = Storage(StorageConfig(enabled=False, data_dir=str(tmp_path / "nope")))
    assert not st.logs.offer(ev(status=500))
    st.alerts.add({"x": 1})
    st.flush(force=True)
    assert not (tmp_path / "nope").exists()


# ============================== engine helpers ============================= #
def make_engine(tmp_path, eps=60, seed=1, **over):
    gen = GeneratorConfig(events_per_second=eps, anomalies_per_minute=0, dirty_record_ratio=0.03,
                          mixed_timestamp_ratio=0.1, traffic_wave_amplitude=0.0, seed=seed)
    cfg = EngineConfig(generator=gen, storage=StorageConfig(data_dir=str(tmp_path), flush_interval_s=0.2))
    cfg.sampling.seed = seed
    cfg.shedding.seed = seed
    for k, v in over.items():
        setattr(cfg, k, v)
    return PipelineEngine(cfg)


def drive_sync(engine, seconds, plan=(), dt=0.1, fill=0.0, start=T0):
    """Run the whole pipeline synchronously. ``plan`` = [(second, scenario_kind), ...]."""
    t, pending = start, sorted(plan)
    for _ in range(round(seconds / dt)):
        t += dt
        while pending and pending[0][0] <= t - start:
            engine.generator.start_scenario(pending.pop(0)[1], now=t)
        engine.process_events(engine.generator.generate_tick(dt, now=t), fill_ratio=fill, now_wall=t)
    return t


# ============================== full pipeline (deterministic) ============== #
@pytest.mark.parametrize("seed", [1, 2, 3])
def test_every_attack_type_is_detected_end_to_end_with_no_false_alarms(tmp_path, seed):
    e = make_engine(tmp_path / f"s{seed}", seed=seed)
    plan = [(30, "brute_force"), (50, "scanner"), (70, "ddos"), (95, "error_storm")]
    drive_sync(e, 125, plan)
    snap = e.snapshot()
    det = snap["detection"]
    assert det["attacks_evaluated"] == 4, det["scenarios"]
    assert det["attacks_detected"] == 4 and det["recall"] == 1.0, det["scenarios"]
    assert det["false_positive_alerts"] == 0 and det["false_positive_ips"] == []
    assert det["max_delay_s"] <= 8.0
    delays = {r["kind"]: r["delay_s"] for r in det["scenarios"]}
    assert delays["brute_force"] <= 3 and delays["scanner"] <= 3 and delays["ddos"] <= 4
    e.stop()


def test_record_accounting_is_consistent_through_every_stage(tmp_path):
    e = make_engine(tmp_path)
    drive_sync(e, 60, [(20, "brute_force"), (35, "ddos")])
    s = e.snapshot()
    etl, shed, p = s["pipeline"]["etl"], s["pipeline"]["shedding"], s["pipeline"]
    fed = e.generator.total_generated
    assert etl["received"] == fed == etl["valid"] + etl["rejected"]
    assert s["kpis"]["total_requests"] == etl["valid"]                      # exact counters see every valid event
    assert p["sampling"]["bernoulli_seen"] == p["sampling"]["reservoir_seen"] == etl["valid"]
    assert p["filtering"]["evaluated"] == etl["valid"]
    assert shed["offered"] == etl["valid"] == shed["kept"] + shed["shed"]
    st = p["storage"]["logs"]
    assert st["stored_flagged"] + st["stored_sampled"] + st["discarded_routine"] == shed["kept"]
    assert etl["rejected"] > 0 and etl["repaired"] > 0                      # dirty records really were handled


def test_normal_load_sheds_nothing_and_loses_no_attack_events(tmp_path):
    e = make_engine(tmp_path)
    drive_sync(e, 40, [(10, "brute_force"), (20, "scanner")])
    s = e.snapshot()["pipeline"]
    assert s["shedding"]["shed"] == 0
    for kind in ("brute_force", "scanner"):
        r = s["truth_retention"][kind]
        assert r["retained"] == r["seen"] > 0


def test_overload_sheds_only_low_value_events_and_never_critical_ones(tmp_path):
    e = make_engine(tmp_path, eps=200)
    drive_sync(e, 45, [(10, "brute_force"), (15, "scanner"), (20, "error_storm")], fill=0.95)   # forced OVERLOAD
    s = e.snapshot()
    shed = s["pipeline"]["shedding"]
    assert s["status"]["load_level"] == "overload"
    assert shed["protected_events_shed"] == 0
    assert shed["shed_by_priority"]["critical"] == 0 and shed["shed_by_priority"]["high"] == 0
    assert shed["shed_by_priority"]["low"] == shed["kept_by_priority"]["low"] + shed["shed_by_priority"]["low"]  # all low shed
    assert shed["kept_by_priority"]["low"] == 0
    assert shed["shed_by_priority"]["normal"] > 5 * shed["kept_by_priority"]["normal"]
    tr = s["pipeline"]["truth_retention"]
    assert tr["brute_force"]["retained"] == tr["brute_force"]["seen"]
    assert tr["scanner"]["retained"] == tr["scanner"]["seen"]
    assert tr["normal"]["retained"] < 0.15 * tr["normal"]["seen"]               # routine traffic is what gets dropped
    # the headline numbers stay exact even while shedding
    assert s["kpis"]["total_requests"] == s["pipeline"]["etl"]["valid"]
    # and detection still works with most routine events gone
    assert s["detection"]["attacks_detected"] >= 2
    assert any(a["type"] == "load_shedding" for a in s["alerts"])


def test_snapshot_is_complete_and_json_serialisable(tmp_path):
    e = make_engine(tmp_path)
    drive_sync(e, 30, [(5, "brute_force")])
    snap = e.snapshot()
    for key in ("status", "kpis", "series", "trend", "status_distribution", "failed_by_ip", "suspicious", "top_ips",
                "alerts", "live_logs", "pipeline", "performance", "detection", "controls"):
        assert key in snap
    json.dumps(snap, default=str)
    assert snap["live_logs"] and set(snap["live_logs"][0]) >= {"time", "ip", "method", "endpoint", "status", "category"}
    assert snap["performance"]["us_per_event"] > 0 and set(snap["performance"]["stage_us_per_event"]) == {
        "etl", "sampling", "filtering", "analytics", "storage"}


def test_reset_clears_state_but_keeps_control_settings(tmp_path):
    e = make_engine(tmp_path)
    drive_sync(e, 20)
    e.set_rate(123)
    e.reset()
    s = e.snapshot()
    assert s["kpis"]["total_requests"] == 0 and s["pipeline"]["etl"]["received"] == 0
    assert s["controls"]["events_per_second"] == 123


def test_controls_validate_their_input(tmp_path):
    e = make_engine(tmp_path)
    for call, bad in ((e.set_rate, -1), (e.set_dirty_ratio, 2), (e.set_anomalies_per_minute, -3), (e.inject, "meteor")):
        with pytest.raises(ValueError):
            call(bad)


# ============================== full pipeline (real threads) =============== #
def test_live_run_with_real_threads_detects_an_injected_attack_and_writes_files(tmp_path):
    e = make_engine(tmp_path, eps=100)
    e.start()
    assert e.is_running
    time.sleep(1.5)
    e.inject("brute_force", duration=4, rate=20)
    time.sleep(5.5)
    snap_running = e.snapshot()
    e.stop()
    assert not e.is_running and not e.stream.is_running

    snap = e.snapshot()
    assert snap["kpis"]["total_requests"] > 400
    assert snap["pipeline"]["ingestion"]["overflow"] == 0
    assert snap_running["status"]["running"] is True
    types = {a["type"] for a in snap["alerts"]}
    assert "failed_logins" in types
    assert snap["detection"]["attacks_detected"] >= 1 or snap["detection"]["scenarios"][0]["detected"]
    assert snap["performance"]["throughput_eps_5s"] >= 0 and snap["performance"]["latency_ms"]["p95"] < 500

    df = pd.read_csv(tmp_path / "processed_logs.csv")
    assert len(df) > 20 and (df["tags"].fillna("").str.contains("failed_login")).any()
    alerts = json.loads((tmp_path / "alerts.json").read_text())
    assert any(a["type"] == "failed_logins" for a in alerts)
    summary = json.loads((tmp_path / "run_summary.json").read_text())
    assert summary["kpis"]["total_requests"] == snap["kpis"]["total_requests"]


def run_overload(tmp_path, shedding, seconds=7.0):
    gen = GeneratorConfig(events_per_second=1500, anomalies_per_minute=0, dirty_record_ratio=0.0,
                          mixed_timestamp_ratio=0.0, traffic_wave_amplitude=0.0, seed=5)
    cfg = EngineConfig(generator=gen, ingestion=IngestionConfig(max_queue_size=3000),
                       storage=StorageConfig(data_dir=str(tmp_path)), simulated_detail_cost_us=2000)
    cfg.shedding.enabled = shedding
    cfg.shedding.seed = 5
    e = PipelineEngine(cfg)
    e.start()
    time.sleep(1.0)
    e.inject("brute_force", duration=3, rate=20)
    time.sleep(seconds - 1.0)
    e.stop(drain_timeout_s=0.2)
    return e.snapshot()


def test_load_shedding_keeps_the_pipeline_healthy_when_the_processor_is_slower_than_the_input(tmp_path):
    """1500 events/s arrive but the (simulated) downstream handles only ~450/s. Compare shedding on vs off."""
    on = run_overload(tmp_path / "on", shedding=True)
    off = run_overload(tmp_path / "off", shedding=False)

    # without shedding the queue overflows: events are lost indiscriminately (and the loss is reported)
    assert off["pipeline"]["ingestion"]["overflow"] > 0
    assert off["performance"]["latency_ms"]["p95"] > 1000

    # with shedding: nothing is lost at the door, latency stays bounded, important events survive
    assert on["pipeline"]["ingestion"]["overflow"] == 0
    assert on["performance"]["latency_ms"]["p95"] < 0.6 * off["performance"]["latency_ms"]["p95"]
    assert on["pipeline"]["shedding"]["shed"] > 0 and on["pipeline"]["max_load_level"] != "normal"
    assert on["pipeline"]["shedding"]["protected_events_shed"] == 0
    bf = on["pipeline"]["truth_retention"]["brute_force"]
    assert bf["seen"] > 0 and bf["retained"] == bf["seen"]
    assert any(a["type"] == "load_shedding" for a in on["alerts"])
    assert any(a["type"] == "data_loss" for a in off["alerts"])
