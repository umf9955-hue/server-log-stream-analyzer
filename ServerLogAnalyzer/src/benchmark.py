"""
benchmark.py - measures throughput, latency and detection quality (CCP "Testing and Evaluation").

Four experiments
----------------
1. capacity   Feed a pre-generated stream through the pipeline as fast as possible (no threads, no
              pacing). Reports the maximum sustainable events/second and the cost of each stage.
2. detection  Deterministic simulation over many random seeds: recall, detection delay, false alarms
              (plus attack-free control runs).
3. realtime   Run the real threaded pipeline at several event rates while four different attacks
              are injected one after another. Reports throughput, end-to-end latency, queue use
              and detection results (recall, delay, false positives).
4. overload   The downstream is made slower than the input on purpose (simulated 2 ms per event).
              Compares load shedding ON versus OFF.

Run:  python main.py benchmark            (about 3 minutes)
      python main.py benchmark --quick    (about 1 minute)
Results are printed and saved to data/benchmark_results.json.
"""
from __future__ import annotations

import json
import platform
import sys
import tempfile
import time
from datetime import datetime
from typing import Any, Dict, List

from .engine import EngineConfig, PipelineEngine
from .evaluation import evaluate_detection
from .generator import GeneratorConfig
from .ingestion import IngestionConfig
from .storage import PROJECT_ROOT, StorageConfig

T0 = 1_797_000_000.0


def _engine(eps: float, seed: int, tmp: str, **over) -> PipelineEngine:
    gen = GeneratorConfig(events_per_second=eps, anomalies_per_minute=0, dirty_record_ratio=0.02,
                          mixed_timestamp_ratio=0.1, traffic_wave_amplitude=0.1, seed=seed)
    cfg = EngineConfig(generator=gen, storage=StorageConfig(data_dir=tmp))
    cfg.sampling.seed = seed
    cfg.shedding.seed = seed
    for key, value in over.items():
        setattr(cfg, key, value)
    return PipelineEngine(cfg)


def _final_detection(engine: PipelineEngine) -> Dict[str, Any]:
    """Evaluate every injected attack (pretend enough time has passed for the grace period to end)."""
    return evaluate_detection(engine.generator.scenario_log(), list(engine.alert_mgr.recent),
                              now=engine.analytics.now + 60.0)


# --------------------------------------------------------------------------- #
def bench_capacity(n_events: int = 60_000, seed: int = 11) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        engine = _engine(2000, seed, tmp)
        gen = engine.generator
        plan = {5: "brute_force", 12: "scanner", 20: "ddos", 28: "error_storm"}
        events: List[Dict[str, Any]] = []
        t = T0
        while len(events) < n_events:
            t += 0.1
            for at in [a for a in plan if T0 + a <= t]:
                gen.start_scenario(plan.pop(at), duration=5, now=t)
            events.extend(gen.generate_tick(0.1, now=t))
        events = events[:n_events]

        started = time.perf_counter()
        engine.process_events(events, now_wall=t)
        elapsed = time.perf_counter() - started
        snap = engine.snapshot(live_rows=0)
        engine.storage.flush(force=True)
        return {
            "events": len(events), "seconds": round(elapsed, 3),
            "events_per_second": round(len(events) / elapsed),
            "us_per_event": round(elapsed / len(events) * 1e6, 1),
            "stage_us_per_event": {k: round(v, 2) for k, v in snap["performance"]["stage_us_per_event"].items()},
            "etl_rejected": snap["pipeline"]["etl"]["rejected"], "etl_repaired": snap["pipeline"]["etl"]["repaired"],
            "retained": snap["pipeline"]["shedding"]["kept"], "shed": snap["pipeline"]["shedding"]["shed"],
        }


def bench_detection(seeds=range(1, 11), eps_levels=(50, 200)) -> Dict[str, Any]:
    """Deterministic detection quality: many seeds, four attacks per run, plus attack-free control runs.

    Runs synchronously (no threads, simulated time), so the numbers are reproducible.
    """
    kinds = ("brute_force", "scanner", "ddos", "error_storm")
    plan = [(30, "brute_force"), (50, "scanner"), (70, "ddos"), (95, "error_storm")]
    per_kind = {k: {"injected": 0, "detected": 0, "delays": []} for k in kinds}
    attack_alerts = false_alerts = runs = 0
    control_alerts = control_seconds = 0
    for eps in eps_levels:
        for seed in seeds:
            with tempfile.TemporaryDirectory() as tmp:
                engine = _engine(eps, seed, tmp)
                engine.config.generator.traffic_wave_amplitude = 0.15
                t, pending = T0, list(plan)
                for _ in range(1250):                                  # 125 s of stream time
                    t += 0.1
                    while pending and pending[0][0] <= t - T0:
                        engine.generator.start_scenario(pending.pop(0)[1], now=t)
                    engine.process_events(engine.generator.generate_tick(0.1, now=t), now_wall=t)
                det = evaluate_detection(engine.generator.scenario_log(), list(engine.alert_mgr.recent), now=t + 60)
                runs += 1
                attack_alerts += det["attack_alerts"]
                false_alerts += det["false_positive_alerts"]
                for r in det["scenarios"]:
                    pk = per_kind[r["kind"]]
                    pk["injected"] += 1
                    pk["detected"] += bool(r["detected"])
                    if r["delay_s"] is not None:
                        pk["delays"].append(r["delay_s"])
            with tempfile.TemporaryDirectory() as tmp:                 # control: three minutes with NO attacks
                engine = _engine(eps, 1000 + seed, tmp)
                engine.config.generator.traffic_wave_amplitude = 0.15
                t = T0
                for _ in range(1800):
                    t += 0.1
                    engine.process_events(engine.generator.generate_tick(0.1, now=t), now_wall=t)
                control_seconds += 180
                control_alerts += sum(1 for a in engine.alert_mgr.recent
                                      if a["type"] in ("failed_logins", "suspicious_ip", "traffic_spike", "http_errors"))
    table = {}
    for k, v in per_kind.items():
        d = v["delays"]
        table[k] = {"injected": v["injected"], "detected": v["detected"], "recall": v["detected"] / v["injected"],
                    "mean_delay_s": round(sum(d) / len(d), 2) if d else None, "max_delay_s": round(max(d), 2) if d else None}
    total_i = sum(v["injected"] for v in per_kind.values())
    total_d = sum(v["detected"] for v in per_kind.values())
    return {
        "runs": runs, "eps_levels": list(eps_levels), "attacks_injected": total_i, "attacks_detected": total_d,
        "recall": total_d / total_i, "per_attack_type": table, "attack_alerts": attack_alerts,
        "false_positive_alerts": false_alerts, "precision": (attack_alerts - false_alerts) / attack_alerts if attack_alerts else None,
        "control_minutes": control_seconds / 60, "control_false_alarms": control_alerts,
    }


def bench_realtime(eps: float, seconds: float = 38.0, seed: int = 21) -> Dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        engine = _engine(eps, seed, tmp)
        # attacks are spaced >= 7 s apart so that each detection delay is measured on its own
        schedule = [(3.0, "brute_force", {"duration": 5, "rate": 15}),
                    (10.0, "scanner", {"duration": 5, "rate": 10}),
                    (17.0, "ddos", {"duration": 5, "rate": eps * 5}),
                    (30.0, "error_storm", {"duration": 5, "rate": max(15, eps * 0.1)})]   # ~10 % of traffic fails
        engine.start()
        t0 = time.monotonic()
        for at, kind, kwargs in schedule:
            time.sleep(max(0.0, at - (time.monotonic() - t0)))
            engine.inject(kind, **kwargs)
        time.sleep(max(0.0, seconds - (time.monotonic() - t0)))
        engine.stop()
        snap = engine.snapshot(live_rows=0)
        det = _final_detection(engine)
        perf, ing = snap["performance"], snap["pipeline"]["ingestion"]
        return {
            "eps": eps, "seconds": seconds,
            "events_processed": snap["kpis"]["total_requests"],
            "mean_throughput_eps": round(snap["kpis"]["total_requests"] / seconds),
            "capacity_eps": round(perf["capacity_eps"]),
            "latency_ms": {k: round(v, 1) for k, v in perf["latency_ms"].items()},
            "queue_peak": ing["peak_depth"], "queue_overflow": ing["overflow"],
            "max_load_level": snap["pipeline"]["max_load_level"],
            "shed": snap["pipeline"]["shedding"]["shed"],
            "attacks_injected": len(det["scenarios"]), "attacks_detected": det["attacks_detected"],
            "recall": det["recall"], "mean_delay_s": det["mean_delay_s"], "max_delay_s": det["max_delay_s"],
            "alerts_total": snap["alert_stats"]["total"], "false_positive_alerts": det["false_positive_alerts"],
            "precision": det["precision"],
            "per_attack": [{"kind": r["kind"], "detected": r["detected"], "delay_s": r["delay_s"]} for r in det["scenarios"]],
        }


def bench_overload(seconds: float = 10.0, eps: float = 1500, cost_us: float = 2000, seed: int = 5) -> Dict[str, Any]:
    out = {}
    for label, shedding in (("shedding_on", True), ("shedding_off", False)):
        with tempfile.TemporaryDirectory() as tmp:
            engine = _engine(eps, seed, tmp, ingestion=IngestionConfig(max_queue_size=3000),
                             simulated_detail_cost_us=cost_us)
            engine.config.generator.dirty_record_ratio = 0.0
            engine.set_shedding(shedding)
            engine.start()
            time.sleep(1.0)
            engine.inject("brute_force", duration=4, rate=20)
            time.sleep(seconds - 1.0)
            engine.stop(drain_timeout_s=0.2)
            snap = engine.snapshot(live_rows=0)
            perf, ing, shed = snap["performance"], snap["pipeline"]["ingestion"], snap["pipeline"]["shedding"]
            bf = snap["pipeline"]["truth_retention"].get("brute_force", {"seen": 0, "retained": 0})
            out[label] = {
                "arrival_eps": eps, "processor_capacity_eps_without_shedding": round(1e6 / cost_us),
                "events_received": ing["received"], "events_lost_at_queue": ing["overflow"],
                "events_shed": shed["shed"], "events_processed_fully": shed["kept"],
                "throughput_eps": round(perf["throughput_eps_5s"]),
                "latency_ms": {k: round(v) for k, v in perf["latency_ms"].items()},
                "max_load_level": snap["pipeline"]["max_load_level"],
                "protected_events_shed": shed["protected_events_shed"],
                "brute_force_events_seen": bf["seen"], "brute_force_events_retained": bf["retained"],
                "total_requests_counted": snap["kpis"]["total_requests"],
            }
    return out


# --------------------------------------------------------------------------- #
def run_all(quick: bool = False) -> Dict[str, Any]:
    results: Dict[str, Any] = {
        "environment": {"python": sys.version.split()[0], "platform": platform.platform(),
                        "processor": platform.processor() or platform.machine(),
                        "run_at": datetime.now().isoformat(timespec="seconds")},
    }
    print("1/4 capacity: pushing a pre-generated stream through the pipeline as fast as possible ...")
    results["capacity"] = bench_capacity(20_000 if quick else 60_000)
    c = results["capacity"]
    print(f"    {c['events']:,} events in {c['seconds']}s -> {c['events_per_second']:,} events/s ({c['us_per_event']} us/event)")
    print(f"    cost per event by stage (us): {c['stage_us_per_event']}")

    print("2/4 detection quality: deterministic simulation, many seeds, four attack types ...")
    results["detection"] = bench_detection(range(1, 4) if quick else range(1, 11))
    d = results["detection"]
    print(f"    {d['attacks_detected']}/{d['attacks_injected']} attacks detected (recall {d['recall']:.0%}) | alert precision "
          f"{d['precision']:.0%} | false-positive alerts {d['false_positive_alerts']} | control: {d['control_false_alarms']} false alarms "
          f"in {d['control_minutes']:.0f} min of attack-free traffic")
    for kind, row in d["per_attack_type"].items():
        print(f"      {kind:<12} {row['detected']}/{row['injected']} detected, delay mean {row['mean_delay_s']} s, max {row['max_delay_s']} s")

    rates = (100, 1000) if quick else (100, 500, 2000)
    results["realtime"] = []
    print("3/4 realtime: threaded pipeline with 4 injected attacks per run ...")
    for eps in rates:
        r = bench_realtime(eps, seconds=38.0)
        results["realtime"].append(r)
        lat = r["latency_ms"]
        print(f"    {eps:>5} ev/s | throughput {r['mean_throughput_eps']:>5}/s | latency p50 {lat['p50']} p95 {lat['p95']} "
              f"p99 {lat['p99']} ms | overflow {r['queue_overflow']} | detected {r['attacks_detected']}/{r['attacks_injected']} "
              f"| delay mean {None if r['mean_delay_s'] is None else round(r['mean_delay_s'], 1)} s | false alerts {r['false_positive_alerts']}")

    print("4/4 overload: input 1500 ev/s, simulated slow downstream (2 ms per event), shedding on vs off ...")
    results["overload"] = bench_overload(seconds=8.0 if quick else 10.0)
    for label, r in results["overload"].items():
        print(f"    {label:<13}| lost at queue {r['events_lost_at_queue']:>5} | shed {r['events_shed']:>5} | "
              f"throughput {r['throughput_eps']}/s | latency p95 {r['latency_ms']['p95']} ms | "
              f"brute-force events retained {r['brute_force_events_retained']}/{r['brute_force_events_seen']}")

    path = PROJECT_ROOT / "data" / "benchmark_results.json"
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(results, indent=2, default=str), encoding="utf-8")
    print(f"\nSaved to {path}")
    return results
