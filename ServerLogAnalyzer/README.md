# Real-Time Server Log Stream Mining and Intelligent Security Analytics Platform

A lightweight Big Data **stream-processing** project (BAI / COMP-431 CCP). A simulator produces server logs
continuously; the platform ingests them through a bounded queue, cleans, samples and filters them, sheds low-value
events under load, computes live analytics, raises security alerts and shows everything on a Streamlit dashboard.

No Kafka, no Spark, no database server: Python, Pandas, NumPy, Plotly, Faker and Streamlit only.

## 1. Requirements

* Python **3.10 or newer** (developed on 3.12). Check with `python --version`.
* Windows 10/11, macOS or Linux. VS Code is recommended.
* An internet connection is only needed for `pip install` (and for the dashboard's web font, which falls back to the
  system font offline).

## 2. Install (Windows, VS Code terminal / PowerShell)

```powershell
cd ServerLogAnalyzer
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell blocks the activation script, run once: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
In VS Code: `Ctrl+Shift+P` -> **Python: Select Interpreter** -> `.venv`.

## 3. Run

| Command | What it does |
|---------|--------------|
| `python main.py dashboard` | Opens the dashboard at http://localhost:8501 (press **Start** in the sidebar) |
| `python main.py run --seconds 30 --eps 100 --inject brute_force@5,scanner@12` | Headless run with a live console view and a final report |
| `python main.py benchmark` | Throughput, latency, detection and overload measurements (about 3 minutes); `--quick` for 1 minute |
| `python -m pytest` | The 182 tests (about 45 seconds) |
| `python -m src.generator --eps 20 --seconds 5 --trigger brute_force` | Watch raw generated events |

Headless options: `--eps` (normal events/s), `--inject scenario@second` (`brute_force`, `ddos`, `scanner`, `error_storm`),
`--cost-us 2000` (simulate a slow downstream), `--no-shedding`, `--dirty 0.1` (share of corrupted records), `--seed`.

If port 8501 is busy: `python main.py dashboard --port 8600`.

## 4. Using the dashboard

1. **Start** the pipeline. The *Live traffic* page fills within seconds.
2. Use **Inject an attack now**. Wait about 20 s after Start before injecting a traffic flood: the spike detector needs
   history to know what "normal" is.
3. Pages: *Live traffic*, *Security* (failed logins per IP, suspicious IPs, alerts), *Pipeline* (ETL quality, sampling
   accuracy, filtering, load shedding, storage), *Performance* (throughput, latency, queue), *Detection results*
   (injected attacks vs. alerts), *How it works*.
4. **Stress test**: raise *Events per second* to about 1,500, set *Slow downstream* to 2,000 us. Watch the load level rise
   and routine events being shed while attack events are kept. Switch **Load shedding** off to see lost events and
   latency grow.

Output files are written to `data/`: `processed_logs.csv` (selected events), `alerts.json`, `run_summary.json`.
Close them in Excel before restarting a run (Windows locks open files; the platform retries instead of crashing).

## 5. Project layout

```
ServerLogAnalyzer/
  main.py              CLI: dashboard | run | benchmark
  dashboard/app.py     Streamlit front end
  src/
    generator.py       continuous source: normal traffic, 4 attacks, corrupted records
    ingestion.py       bounded producer-consumer queue
    etl.py             validate / repair / reject / standardise
    sampling.py        Bernoulli + reservoir sampling
    filtering.py       explicit rules + load shedding
    analytics.py       sliding-window analytics, suspicious-IP scoring
    alerts.py          alert rules, cooldown, re-arm
    storage.py         selective CSV, JSON alerts
    engine.py          the pipeline (independent of Streamlit)
    evaluation.py      detection quality vs. ground truth
    benchmark.py       measurements
  tests/               182 pytest tests
  docs/                ARCHITECTURE.md, PROJECT_REPORT.md, VIVA_QA.md, DEMO_SCRIPT.md, evidence/
  data/                runtime output
```

## 6. Before you submit (checklist)

- [ ] `python -m pytest` passes on **your** machine.
- [ ] `python main.py benchmark` run on **your** machine; replace the numbers in `docs/PROJECT_REPORT.md` section 8.3
      (the ones in the repository were measured on a Linux machine and will differ on your laptop).
- [ ] Open the dashboard in a browser and look at every page. The dashboard was tested automatically with Streamlit's
      headless test runner, but its visual layout has not been reviewed by a person.
- [ ] Rehearse `docs/DEMO_SCRIPT.md` once, including the stress test.
- [ ] Fill in names, IDs and contributions in `docs/PROJECT_REPORT.md` (section 12).
- [ ] Read `docs/VIVA_QA.md` and make sure every member can explain the data flow without notes.

## 7. Honest scope

Simulated data; a single Python process; absolute thresholds; see `docs/PROJECT_REPORT.md` section 10 for the full list.
