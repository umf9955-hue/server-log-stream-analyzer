# Demo Script (about 7 minutes) and Slide Outline

Practise this once on the machine you will present on. The CCP rubric rewards a **confident end-to-end demonstration,
including burst and edge cases**, and explaining *why* each result looks the way it does.

## Preparation (before the audience arrives)

```powershell
cd ServerLogAnalyzer
.venv\Scripts\Activate.ps1
python -m pytest -q                 # optional: shows 182 passed
python main.py dashboard            # opens http://localhost:8501
```

In the sidebar set **Random attacks per minute = 0** (so only the attacks you inject appear) and leave **Events per
second = 50**. Do not press Start yet. Keep a second terminal ready with
`python main.py run --seconds 40 --eps 100 --inject brute_force@5,scanner@12,ddos@25` as a **fallback** if the browser fails.

## The demo

| Time | Do | Say |
|------|----|-----|
| 0:00 | Slide: architecture diagram | "A server produces logs without end. We process them as they flow: ingest, clean, sample, filter, shed, analyse, alert, store, show." |
| 0:30 | Press **Start**. Show *Live traffic*: KPIs rising, chart, latest-requests table | "Events are generated continuously, about 50 per second. Every number here comes from processed events, nothing is precomputed." |
| 1:00 | While the 20 s warm-up runs, point at *Pipeline* page: valid / repaired / rejected | "2 % of records are corrupted on purpose. ETL repairs what it can and rejects what it cannot; rejected ones are counted by reason." |
| 1:30 | **Inject: Brute-force login**; open *Security* | "An attacker is guessing passwords. Within about a second: failed logins per IP, a suspicious-IP row with reasons, alerts, and a marker on the chart." |
| 2:15 | **Inject: Vulnerability scan** | "A scanner probing `/.env`, `/admin`... flagged by URL patterns and the attack-tool user agent." |
| 2:45 | **Inject: Traffic flood (DDoS)**; back to *Live traffic* | "Requests per second jump several times above the robust baseline. One alert for the spike and one *cluster* alert for the botnet, not 40 separate alerts." |
| 3:30 | **Inject: Server error storm** | "A backend failure: the error distribution shows 5xx and the alert names the failing route." |
| 4:00 | *Pipeline* page: sampling accuracy, priorities, storage. Open `data/alerts.json` and `data/processed_logs.csv` | "Sampling estimates match the exact numbers. We store flagged events and a 5 % sample, not everything; the CSV is bounded." |
| 4:45 | **Stress test**: Events per second 1500, Slow downstream 2000 us. Watch *Performance* | "The processor can fully handle only about 500 events/s now. The queue fills; the load level climbs." |
| 5:15 | *Pipeline*: kept vs. shed. Inject a brute force now. *Detection results*: share kept | "Routine traffic is shed. Attack traffic is kept at 100 %, and the brute force is still detected. Critical/high events shed: 0." |
| 5:45 | Turn **Load shedding** off for 10 s | "Without shedding the queue overflows, events are lost, latency grows to seconds, and a data-loss alert fires." Turn it back on; set slider to 0, rate to 50. |
| 6:15 | *Detection results* page | "The generator knows what it injected; the detectors do not. Recall, delay, precision and false alarms are measured against that ground truth." |
| 6:45 | Slide: results and limitations | "80 of 80 attacks detected, no false alarms in 240 minutes of attack-free traffic. Limits: simulated data, one process, absolute thresholds." |

## If something goes wrong

* **Browser/Streamlit fails:** run the fallback `python main.py run ...` in the terminal; it prints a live view and a final
  report with detection results.
* **A spike is not detected right after Start:** the spike detector needs 15-20 s of history; say so (it is a documented
  design property) and inject again.
* **An attack seems missed:** open *Detection results* and explain the alert de-duplication rule (a repeat on the same route
  within a few seconds of clearing is treated as one incident).
* **Port busy:** `python main.py dashboard --port 8600`.
* **CSV locked:** close it in Excel.

## Slide outline (10 slides)

1. **Title and problem** - why logs must be processed while they flow; operational questions.
2. **Domain, stakeholders, objectives** - SOC analyst, administrator, owner; measurable success criteria.
3. **Architecture diagram** - producer, queue, ETL, sampling, filtering, shedding, analytics, alerts, storage, dashboard.
4. **Stream concepts and where they live** - velocity/variety/veracity, back-pressure, windows (table from `ARCHITECTURE.md`).
5. **ETL, sampling, filtering** - repair-or-reject table; Bernoulli vs. reservoir; explicit rules and priorities.
6. **Load shedding** - load score, levels, keep probabilities, "critical never shed", exact counters before shedding.
7. **Analytics and alerts** - the six analytics; suspicious-IP score; noise control (freshness, cooldown, re-arm, cluster).
8. **Demo** (live) - see the table above.
9. **Results** - capacity, latency, detection table, overload comparison (section 8.3 of the report), problems found by testing.
10. **Limitations and future work** - honest list; Kafka, adaptive thresholds, distributed brute force, learned detector.

## Answers every member should be able to give without notes

1. Follow one event from generator to dashboard (`ARCHITECTURE.md` section 4).
2. Bernoulli vs. reservoir sampling, and why sampling here never drops events.
3. Explicit vs. implicit filtering; what is exact and what is skipped under load.
4. Why a bounded queue; what happens on overflow.
5. How a brute force and a DDoS are detected and why there are not 40 alerts.
6. One thing the testing found that you fixed.
7. Your own component and its tests.
