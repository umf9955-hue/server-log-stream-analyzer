"""
main.py - command-line entry point.

    python main.py dashboard                       open the Streamlit dashboard
    python main.py run --seconds 30 --eps 200      headless run with a live console view
    python main.py benchmark [--quick]             throughput / latency / detection measurements
"""
from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def cmd_dashboard(args: argparse.Namespace) -> int:
    app = ROOT / "dashboard" / "app.py"
    command = [sys.executable, "-m", "streamlit", "run", str(app), "--server.port", str(args.port)]
    print("Starting dashboard:", " ".join(command))
    try:
        return subprocess.call(command, cwd=str(ROOT))
    except KeyboardInterrupt:
        return 0


def cmd_run(args: argparse.Namespace) -> int:
    from src.engine import EngineConfig, PipelineEngine
    from src.generator import GeneratorConfig, SCENARIO_KINDS
    from src.storage import StorageConfig

    plan = []
    for item in filter(None, (args.inject or "").split(",")):
        kind, _, at = item.partition("@")
        if kind not in SCENARIO_KINDS:
            print(f"unknown scenario '{kind}'. Choose from: {', '.join(SCENARIO_KINDS)}")
            return 2
        plan.append((float(at or 5), kind))
    plan.sort()

    cfg = EngineConfig(
        generator=GeneratorConfig(events_per_second=args.eps, anomalies_per_minute=args.anomalies_per_minute,
                                  dirty_record_ratio=args.dirty, seed=args.seed),
        storage=StorageConfig(data_dir=args.data_dir) if args.data_dir else StorageConfig(),
        simulated_detail_cost_us=args.cost_us,
    )
    cfg.shedding.enabled = not args.no_shedding
    engine = PipelineEngine(cfg)
    print(f"Running {args.seconds:.0f}s at {args.eps:g} events/s "
          f"(shedding {'off' if args.no_shedding else 'on'}, simulated cost {args.cost_us:g} us/event)\n")
    engine.start()
    started = time.monotonic()
    try:
        while (elapsed := time.monotonic() - started) < args.seconds:
            while plan and plan[0][0] <= elapsed:
                _, kind = plan.pop(0)
                engine.inject(kind)
                print(f"  >>> injected attack: {kind}")
            time.sleep(min(2.0, max(0.1, args.seconds - elapsed)))
            s = engine.snapshot(live_rows=0)
            k, ing = s["kpis"], s["pipeline"]["ingestion"]
            print(f"[{elapsed:5.1f}s] requests {k['total_requests']:>8,} | {k['rps_5s']:7.1f} req/s | errors {k['total_errors']:>6,} "
                  f"| failed logins {k['failed_logins']:>4} | suspicious IPs {k['suspicious_ips']:>3} | alerts {k['alerts_total']:>3} "
                  f"| queue {ing['depth']:>5} | load {s['status']['load_level']}")
    except KeyboardInterrupt:
        print("\nInterrupted.")
    engine.stop()
    s = engine.snapshot(live_rows=0)
    _print_report(s, engine)
    return 0


def _print_report(s: dict, engine) -> None:
    from src.benchmark import _final_detection

    p, perf = s["pipeline"], s["performance"]
    det = _final_detection(engine)
    print("\n================ FINAL REPORT ================")
    print(f"requests processed : {s['kpis']['total_requests']:,}  (errors {s['kpis']['total_errors']:,}, failed logins {s['kpis']['failed_logins']:,})")
    e = p["etl"]
    print(f"ETL                : {e['valid']:,} valid ({e['repaired']:,} repaired), {e['rejected']:,} rejected  {e['reject_reasons']}")
    sh = p["shedding"]
    print(f"load shedding      : kept {sh['kept']:,}, shed {sh['shed']:,}, critical/high shed = {sh['protected_events_shed']}, max level {p['max_load_level']}")
    st = p["storage"]["logs"]
    print(f"storage            : {st['stored_flagged']:,} flagged + {st['stored_sampled']:,} sampled rows kept, {st['discarded_routine']:,} routine discarded")
    print(f"throughput         : {perf['throughput_eps_5s']:.0f} ev/s now, capacity {perf['capacity_eps']:,.0f} ev/s, latency p50/p95 {perf['latency_ms']['p50']:.1f}/{perf['latency_ms']['p95']:.1f} ms")
    print(f"alerts             : {s['alert_stats']['total']}  {s['alert_stats']['by_type']}")
    if det["scenarios"]:
        found = sum(1 for r in det["scenarios"] if r["detected"])
        print(f"detection          : {found}/{len(det['scenarios'])} injected attacks detected, "
              f"false-positive alerts {det['false_positive_alerts']}")
        for r in det["scenarios"]:
            print(f"    {r['kind']:<12} detected={r['detected']!s:<5} delay={r['delay_s']}s alerts={r['alert_types']}")
    print(f"files              : {engine.config.storage.data_dir}")


def cmd_benchmark(args: argparse.Namespace) -> int:
    from src.benchmark import run_all
    run_all(quick=args.quick)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Real-Time Server Log Stream Mining and Security Analytics Platform")
    sub = parser.add_subparsers(dest="command", required=True)

    d = sub.add_parser("dashboard", help="open the Streamlit dashboard")
    d.add_argument("--port", type=int, default=8501)
    d.set_defaults(func=cmd_dashboard)

    r = sub.add_parser("run", help="headless live run with console output")
    r.add_argument("--seconds", type=float, default=30)
    r.add_argument("--eps", type=float, default=100, help="normal events per second")
    r.add_argument("--inject", default="", help="e.g. brute_force@5,ddos@15  (scenario@second)")
    r.add_argument("--anomalies-per-minute", type=float, default=0.0)
    r.add_argument("--dirty", type=float, default=0.02)
    r.add_argument("--cost-us", type=float, default=0.0, help="simulate a slow downstream: extra microseconds per retained event")
    r.add_argument("--no-shedding", action="store_true")
    r.add_argument("--seed", type=int, default=None)
    r.add_argument("--data-dir", default=None)
    r.set_defaults(func=cmd_run)

    b = sub.add_parser("benchmark", help="measure throughput, latency and detection results")
    b.add_argument("--quick", action="store_true")
    b.set_defaults(func=cmd_benchmark)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
