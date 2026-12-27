# Project Report

**Design and Development of a Real-Time Big Data Stream Mining and Intelligent Analytics Platform**
Application domain: **Server and Security Log Stream Analyzer**

Course: Big Data Management and Processing (COMP-431) - Complex Computing Problem
Pak-Austria Fachhochschule: Institute of Applied Sciences and Technology

| Member | Student ID | Contribution (see section 12) |
|--------|------------|-------------------------------|
| _name_ | _id_ | _fill in_ |
| _name_ | _id_ | _fill in_ |
| _name_ | _id_ | _fill in_ |

> **Before submitting:** replace the placeholders above and re-run `python main.py benchmark` on your own computer to
> replace the numbers in section 8.3. The numbers in this repository were measured on a Linux machine (Python 3.12.3).

---

## 1. Introduction and problem statement

Web servers produce a continuous, high-volume stream of log events. Attacks such as password guessing, vulnerability
scanning, traffic floods and cascading backend failures appear in these logs as patterns over time. Reading the logs
afterwards (batch analysis) finds the attack when the damage is done. This project builds a platform that converts the
stream into **timely, actionable information while the events are still arriving**.

The operational questions the platform answers:

* Is someone trying to guess passwords? (repeated failed logins per IP)
* Is a source scanning for vulnerable URLs or using an attack tool?
* Is traffic suddenly far above normal?
* Is the server starting to fail (a surge of HTTP 5xx errors), and on which route?
* Is the platform itself coping (queue, latency, load shedding), and is any important event being lost?

The system is a **working stream pipeline**, not a static CSV analysis: events enter continuously, pass through ingestion,
ETL, sampling, explicit and implicit filtering, analytics, alerting and storage, and the dashboard updates as they are
processed. Every figure on the dashboard is computed from processed events.

## 2. Domain, stakeholders, assumptions, objectives

**Stakeholders**

| Stakeholder | Needs | Served by |
|-------------|-------|-----------|
| Security analyst / SOC operator | Fast, trustworthy alerts; which IP; evidence | Security page, `alerts.json`, flagged events in CSV |
| System administrator / DevOps | Error surges by route, latency, platform health | Live traffic, Performance, load-shedding status |
| Service owner / manager | Overall traffic and error trend, incidents | KPI row, traffic trend, Detection results |
| Auditor | A durable record of what was alerted and what was dropped | `alerts.json`, shed/discard counters |

**Assumptions**

1. The data is simulated (permitted by the CCP); real logs would be plugged in at the ingestion boundary.
2. One web service produces one log stream; timestamps are roughly ordered; the clock is UTC-based.
3. Event-rate assumption: 50 events/s default (4.3 million per day) up to 2,000 events/s (173 million per day). At an
   assumed 250 bytes per log line that is about 1 GB/day rising to about 43 GB/day, which is why the platform keeps only
   *selected* events.
4. A normal user occasionally mistypes a password (modelled: 12 % of logins fail), so one failed login must not alert.

**Objectives and success criteria (all measured, section 8)**

| Objective | Success criterion | Result |
|-----------|-------------------|--------|
| Detect injected attacks | recall >= 95 %, detection delay <= 10 s | 80/80, max delay 6.0 s |
| Do not raise false alarms | 0 alerts in attack-free traffic | 0 in 60 min (and 0 in 180 min on unseen seeds) |
| Never drop important events | critical/high events shed = 0 at every load level | 0 in all tests and runs |
| Keep latency low | 95th percentile below 100 ms at 2,000 events/s | 8.1 ms |
| Survive overload | no loss and bounded latency when input exceeds capacity | 0 lost, p95 730 ms (vs 7,561 lost, 7,001 ms without shedding) |
| Handle dirty data | no invalid record reaches analytics | every corrupted record repaired or rejected (tested) |

## 3. How the CCP's conflicting requirements are balanced (WP1)

| Conflict | Decision |
|----------|----------|
| Speed vs. accuracy | Exact O(1) counters for every valid event; expensive per-IP evidence only for retained events |
| Data volume vs. retaining important events | Priority-aware shedding: LOW/NORMAL can go, HIGH/CRITICAL never |
| Storage limits vs. evidence | Store flagged events + a 5 % sample; routine events summarised by counters; CSV rotates |
| Latency vs. completeness | Micro-batches of at most 500 events or 100 ms; queue-delay budget of 500 ms drives shedding |
| Sampling vs. security | Sampling is a non-destructive tap, so it can never remove an attack event |
| Sensitivity vs. false alarms | Robust baselines, minimum counts, fresh-evidence rule, cooldown with re-arm |

## 4. Data source and event format

`src/generator.py` emits timestamped events continuously at a configurable rate (10-3,000 events/s). Arrivals are Poisson
distributed with a slow +/-15 % traffic wave. Normal traffic has realistic endpoints, methods, status codes (about 92 %
success), log-normal response times and a mildly skewed set of 400 visitor IPs. Four attack scenarios add traffic:

| Scenario | Behaviour |
|----------|-----------|
| `brute_force` | 1-3 IPs, 8-20 failed `POST /login` per second for 5-10 s |
| `ddos` | 30-60 botnet IPs, 4-8x the baseline rate, slow responses and 503s |
| `scanner` | 1 IP probing about 20 sensitive paths (`/.env`, `/admin`, `../etc/passwd` ...), attack-tool user agent |
| `error_storm` | a backend failure: one route returns 5xx with 1.5-6 s response times, at 8-20 events/s or 5-15 % of baseline traffic, whichever is larger |

For data quality, 2 % of records are corrupted in 11 ways (missing/invalid IP, status, method, endpoint, timestamp,
response time, sloppy formatting) and 10 % use epoch or Apache timestamps. Every event carries evaluation-only labels
(`_truth`, `_corrupted`) that no detector reads. The schema is in `docs/ARCHITECTURE.md` section 5; the CCP fields map as
event ID = `event_id`, timestamp = `ts`, source = `ip`, category = `category`, measured value = `response_time_ms`.

## 5. Architecture

See the diagram and module map in `docs/ARCHITECTURE.md`.

```
Generator -> Ingestion (bounded queue) -> ETL -> Sampling -> Explicit filtering -> Exact counters
          -> Implicit filtering (load shedding) -> Detailed analytics -> Alerts -> Storage -> Dashboard
```

Two threads (producer, processor) share a bounded `queue.Queue`; the processor works on micro-batches; the dashboard reads
a consistent `snapshot()`. The engine does not import Streamlit.

## 6. Implementation

### 6.1 Ingestion (`src/ingestion.py`)
Producer-consumer over a bounded queue (20,000 events). Each event is stamped with its arrival time (used for latency and
for the load monitor). A full queue never blocks the source: the event is **counted as overflow**, reported on the
dashboard and raises a critical `data_loss` alert.

### 6.2 ETL (`src/etl.py`)
Each record is **repaired** if its information is still trustworthy and **rejected** otherwise.

| Problem | Action |
|---------|--------|
| missing / invalid IP, missing or invalid status, unknown method, missing endpoint | reject (with reason, kept in a quarantine list) |
| whitespace, lower-case method, status as text, missing `/` | repair |
| missing / unparsable / absurd timestamp | repair: use arrival time, flagged `timestamp_imputed` |
| missing / negative / non-numeric response time | repair: set to *unknown* (excluded from averages, never replaced by a fake 0) |
| ISO, epoch seconds/milliseconds, Apache timestamps | standardised to UTC epoch |

### 6.3 Sampling (`src/sampling.py`)
*Bernoulli (random) sampling* keeps each event with probability p = 5 % (no memory, sample grows with the stream).
*Reservoir sampling (Algorithm R)* keeps exactly k = 500 events, each stream item ending in the sample with probability
k/N (fixed memory, unknown stream length). The dashboard compares sample-based estimates (total count, error rate with a
95 % margin) with the exact values. Both samplers are non-destructive taps (design decision D4).

### 6.4 Explicit filtering (`src/filtering.py`)
Predefined rules tag every event and assign a priority: failed login (POST to a login path answered 401/403/429);
attack-signature URL (`/.env`, `../`, `<script`, SQL-injection patterns, `/phpmyadmin` ...); attack-tool user agent
(sqlmap, nikto, nmap, hydra ...); server error (5xx); client error (4xx); slow response (> 2 s). Priorities:
CRITICAL 3, HIGH 2, NORMAL 1, LOW 0.

### 6.5 Implicit filtering / load shedding (`src/filtering.py`)
A `LoadMonitor` computes a load score = max(queue fill ratio, waiting time of the oldest event / 500 ms) and maps it to
four levels (normal, elevated, high, overload) with hysteresis. A `LoadShedder` keeps events with a probability that
depends on level and priority (LOW: 1 / 0.5 / 0.1 / 0; NORMAL: 1 / 1 / 0.5 / 0.1; HIGH and CRITICAL: always 1). Every
decision is counted, so nothing disappears silently.

### 6.6 Real-time analytics (`src/analytics.py`)
Sliding windows over event time, using one counter bucket per stream-second (900 s retained):

1. Requests per second (exact; 5 s, 60 s, peak)
2. Failed login attempts per IP (60 s evidence window)
3. HTTP error distribution (per status code, per class, per route)
4. Suspicious-IP detection by an additive score (failed logins >= 8: 4 points; >= 3 attack-signature URLs: 4; attack-tool
   user agent: 5; >= 10 responses 403/404: 3; request-rate outlier >= max(20, 15 x median): 4; suspicious at >= 4)
5. Average and 95th-percentile response time
6. Traffic trend (least-squares slope and last-10 s vs earlier change) and a robust baseline (median and MAD)

### 6.7 Alerts (`src/alerts.py`)
`failed_logins` (>= 8 per IP in 60 s), `http_errors` (ratio rule or surge rule, per failing route), `traffic_spike`
(recent rate vs. baseline), `suspicious_ip` (score), plus system alerts `load_shedding` and `data_loss`. Noise control:
freshness (only IPs active in the last 10 s), cooldown (30 s) with re-arm (10 s), clustering of botnets, no duplicate
alert for the same behaviour.

### 6.8 Storage (`src/storage.py`) - what is kept and what is discarded

| Kept | Why |
|------|-----|
| Every flagged event that survived shedding (CSV) | evidence for investigators |
| A 5 % Bernoulli sample of routine events (CSV) | an unbiased picture of normal traffic |
| All alerts, newest 1,000 (JSON, atomic write) | accountable alerting record |
| Exact counters and windows (memory) | live analytics |

| Discarded | Why |
|-----------|-----|
| Other routine events | summarised by the exact counters; storing them indefinitely has no value |
| Events shed under load | counted per priority, never stored |

The CSV rotates at 20,000 rows and keeps one archive, so disk use is bounded.

### 6.9 Dashboard (`dashboard/app.py`)
Six pages (Live traffic, Security, Pipeline, Performance, Detection results, How it works); KPI row (total requests,
requests/s, HTTP errors, failed logins, suspicious IPs, alerts); sidebar controls (start/stop/reset, event rate, attack
buttons, stress test with a slow-downstream slider and a shedding switch). It refreshes every second using
`st.fragment(run_every="1s")`. Alert markers are drawn on the traffic chart.

## 7. Design decisions and justification

The full list (D1-D12) is in `docs/ARCHITECTURE.md` section 6. The ones the CCP asks about:

* **High data rates / bursts:** bounded queue, micro-batches, 13.6 microseconds per event, load shedding.
* **Limited storage:** selective retention and rotation (6.8).
* **Latency:** measured end to end, median 1-4 ms, 95th percentile at most 8.1 ms at 2,000 events/s (no overload).
* **Data quality:** repair-or-reject ETL with quarantine and counters.
* **Retaining important events vs. reducing load:** priority-aware shedding; exact counters before shedding.
* **Concept change over time:** rolling robust baselines adapt to slow traffic changes; they are not poisoned by a single
  earlier attack (median/MAD).
* **Why a lightweight queue instead of Kafka:** the CCP allows a justified lightweight component; one process handles
  about 73,000 events/s, far above the demo's needs. Replacing `IngestionBuffer` with a Kafka consumer would not change
  the other stages.

## 8. Testing and evaluation

### 8.1 Test plan (182 automated tests, `python -m pytest`)

| CCP requirement | Tests (file) | What they check |
|-----------------|--------------|-----------------|
| Normal input | `test_generator`, `test_analytics_alerts`, `test_storage_engine` | schema, rates, healthy status mix; **no false alarms** on 3 min of normal traffic for 4 rates x 3 seeds, plus 500 events/s |
| High-rate / bursty input | `test_generator`, `test_analytics_alerts`, `test_storage_engine` | rate accuracy at 20-1,000 events/s; DDoS spike detected <= 4 s; forced overload; real-thread overload with shedding on vs. off |
| Missing / invalid records | `test_ingestion_etl` (60 tests) | every corruption kind repaired or rejected, never passed through; clean records pass untouched; record accounting |
| Threshold events | `test_analytics_alerts` | 7 failed logins no alert, 8 alert; cooldown and re-arm; error burst by route; spike; scanner; botnet cluster |
| Expected analytics outputs | `test_analytics_alerts` | exact requests/s, failed logins per IP, error distribution, averages, percentiles, trends; bounded memory |
| Sampling accuracy | `test_sampling_filtering` | Bernoulli rate; reservoir inclusion probability k/N for every item; sample estimates vs. exact; 95 % interval coverage |
| Load shedding | `test_sampling_filtering`, `test_storage_engine` | critical/high never shed; keep ratios follow the policy; kept + shed = offered |
| Storage | `test_storage_engine` | retention policy, rotation bound, valid atomic JSON |
| End to end | `test_storage_engine` | 3 seeds x 4 attacks all detected, zero false alarms, record accounting through every stage |
| Dashboard | `test_dashboard` | Streamlit AppTest renders all six pages with live data |

### 8.2 Problems found by testing and fixed

| Finding | Cause | Fix |
|---------|-------|-----|
| Alert repeated about an attack that had already ended | 60 s evidence window longer than the 30 s cooldown | alerts need fresh evidence (activity in the last 10 s) |
| A server-error alert hid a different incident | one global cooldown key | alerts keyed by failing route; one alert per failing route with a minimum error share |
| The re-arm feature had no effect | the "condition holds now" timestamp was recorded before the cooldown check read it | check first, then record |
| A new incident right after an earlier one was missed | mean-based baseline polluted by the first attack | median/MAD baselines |
| 2 false alarms in 60 min of attack-free traffic | median of small integer counts underestimates the mean | larger minimum burst for the surge rule; re-verified on 60 runs with unseen seeds |
| "Brute-force IP" also reported as a rate outlier (double alert) | two rules describe the same behaviour | no second alert for an IP just reported for failed logins |
| 500-event/s error storm too weak to see | a fixed 15 errors/s is only 3 % of traffic | storm intensity now scales with traffic (a failing backend hits a *share* of traffic); surge rule added and tested separately with the fixed-size storm |

### 8.3 Measured results

Environment: Linux x86-64, Python 3.12.3, single process (`docs/evidence/benchmark_output.txt`). **Re-run on your machine.**

**Capacity** (60,000 pre-generated events through every stage, no threads): 73,415 events/s, 13.6 microseconds per
event. Cost by stage: ETL 6.7, sampling 0.9, filtering 2.4, analytics 2.0, storage 0.5 microseconds.

**Detection quality** (deterministic simulation: 10 seeds x 2 traffic levels, 4 attacks per run = 80 attacks):

| Attack | Detected | Mean delay | Max delay |
|--------|----------|-----------|-----------|
| brute force | 20/20 | 0.88 s | 1.87 s |
| scanner | 20/20 | 0.66 s | 1.19 s |
| DDoS | 20/20 | 1.10 s | 2.00 s |
| error storm | 20/20 | 1.94 s | 6.00 s |

Alert precision 100 % (0 false-positive alerts); control runs with no attacks: 0 false alarms in 60 minutes. A further check
on 60 runs with seeds not used during tuning (20 seeds x 50, 200 and 500 events/s, 3 minutes each): 0 false alarms.

**Real-time threaded runs** (38 s each, four attacks per run):

| Input rate | Processed | Latency p50 / p95 / p99 | Queue peak | Lost | Attacks detected | False alerts |
|-----------|-----------|--------------------------|-----------|------|------------------|--------------|
| 100 events/s | 176/s* | 1.0 / 2.1 / 3.3 ms | 47 | 0 | **3 of 4** | 0 |
| 500 events/s | 870/s* | 3.8 / 7.1 / 8.0 ms | 313 | 0 | **3 of 4** | 0 |
| 2,000 events/s | 3,485/s* | 4.4 / 8.1 / 9.4 ms | 761 | 0 | 4 of 4 | 0 |

\*average over the whole run, including the attack traffic. **In this run the error storm was missed at 100 and 500
events/s.** Threaded runs vary with timing (earlier runs of the same benchmark detected all four); the deterministic
experiment above (20/20 storms) is the controlled measurement. The cause of these two misses was not investigated; one
earlier miss was traced to alert de-duplication treating a storm on a route that had just alerted as the same incident.

**Overload** (input 1,500 events/s, simulated slow downstream of 2 ms per event, so the pipeline can fully process only
about 500 events/s; 10 s):

| | Lost at queue | Shed | Throughput | Latency median / p95 | Brute-force events retained |
|--|---------------|------|-----------|----------------------|------------------------------|
| Shedding **on** | 0 | 10,605 | 1,575/s | 394 / 730 ms | 75 / 75 |
| Shedding **off** | 7,561 | 0 | 500/s | 4,106 / 7,001 ms | 50 / 50 of those that entered the queue |

With shedding the exact request counter still tallied 15,490 of 15,529 received events (the remainder were still queued
when the run stopped); without it only 5,320 of 15,567 were counted. Critical/high events shed: 0 in both runs.

## 9. Sustainable Development Goal mapping

* **SDG 16 - Peace, Justice and Strong Institutions** (primary): security-log analysis, anomaly monitoring and
  accountable alerting; the alert log and the shed/discard counters make decisions auditable.
* **SDG 9 - Industry, Innovation and Infrastructure:** resilient stream-processing infrastructure that stays available
  under bursty load (load shedding, bounded memory).
* **SDG 8 - Decent Work and Economic Growth:** operational monitoring that protects service availability and customer
  experience.

## 10. Limitations

1. **Simulated data.** Results show the algorithms work on this traffic model, not that they would be as accurate on a
   production server.
2. **Single process.** Python threads share one interpreter lock; this demonstrates stream-processing concepts, not
   cluster-scale throughput.
3. **Absolute thresholds.** For example, 8 failed logins per IP per minute. At much higher traffic a very busy legitimate
   IP could approach it (false-alarm tests covered 50-500 events/s only).
4. **Warm-up.** Spike and surge detection need about 15-20 s of history.
5. **Distributed brute force** (many IPs, a few attempts each) is not detected; the failed-login rule is per IP.
6. **De-duplication trade-off.** A second incident on the same route within about 5-10 s of the first clearing is treated
   as the same incident (a deliberate flapping guard).
7. **Weak signals.** A small error surge inside very large traffic is statistically hard to see; the detector has a
   sensitivity floor.
8. **Clock skew.** ETL accepts timestamps within 24 h of arrival; one event with a timestamp hours in the future would
   advance the stream clock and make later events look late. A real deployment should use a few minutes.
9. **Overflow policy.** If even the shed-down input exceeds capacity the queue overflows; events are lost but counted and
   alerted.
10. **Dashboard review.** The dashboard was tested automatically (Streamlit AppTest); a person should review it visually.
11. **Platform.** Developed and benchmarked on Linux; Windows support relies on standard-library paths and file handling.

## 11. Future improvements

Adaptive per-IP thresholds; detection of distributed brute force by aggregating failed logins per username and per
subnet; a learned anomaly detector (for example Isolation Forest) next to the rules; Kafka or Redis Streams for ingestion
and replay; multi-process or Spark/Flink scale-out partitioned by IP; persistent storage (SQLite/PostgreSQL); reading real
log files or syslog; alert delivery by e-mail or chat; a tighter clock-skew bound; authentication on the dashboard.

## 12. Individual contributions

| Member | Components / tasks | Can explain |
|--------|--------------------|-------------|
| _fill in_ | | |
| _fill in_ | | |
| _fill in_ | | |

## 13. Reproducing the results

```
pip install -r requirements.txt
python -m pytest                       # 182 tests
python main.py benchmark               # section 8.3 (about 3 minutes)
python main.py dashboard               # the dashboard
python main.py run --seconds 40 --eps 100 --inject brute_force@5,scanner@12,ddos@22
```

## Appendix: where the rubric evidence is

| Rubric component | Evidence |
|------------------|----------|
| Implementation | Section 6; 13 Python source files (about 3,750 lines) and about 1,500 lines of tests; running dashboard; 182 tests |
| Demonstration and technical understanding | `docs/DEMO_SCRIPT.md`, `docs/VIVA_QA.md`, burst/overload demonstration in the sidebar |
| Presentation | slide outline in `docs/DEMO_SCRIPT.md`; architecture diagram in section 5 |
| Report | this document, `docs/ARCHITECTURE.md`, `docs/evidence/` |
