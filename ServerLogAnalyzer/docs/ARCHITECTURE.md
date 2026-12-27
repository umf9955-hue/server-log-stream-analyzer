# Architecture and Data Flow

**Project:** Real-Time Server Log Stream Mining and Intelligent Security Analytics Platform
**Course:** Big Data Management and Processing (COMP-431), Complex Computing Problem

Every statement in this document describes code that exists and is covered by the test-suite
(182 tests). Where something is a limitation, it says so.

---

## 1. The problem in one paragraph

A web server writes log lines without end. Nobody can store and re-read all of them, and an
attack that is noticed an hour later is too late. The platform therefore works **while the data
flows**: it cleans each record, keeps a small representative sample, tags events with security
rules, drops low-value events when overloaded (never the important ones), computes statistics
over the *recent* past only, and raises alerts within seconds. Memory stays bounded however long
it runs.

## 2. Pipeline

```
 +-----------+  batches  +---------------+  micro-batches  +--------------------------------------------+
 | Generator |---------->|  Ingestion    |---------------->|            Processor thread                |
 |  thread   |           | bounded Queue |   (<= 500)      |                                            |
 +-----------+           +---------------+                 |  1 ETL        validate / repair / reject   |
  normal traffic            producer-consumer              |  2 Sampling   Bernoulli + reservoir (tap)  |
  + 4 attack types          back-pressure                  |  3 Explicit   rules -> tags, priority      |
  + corrupted records       overflow is counted            |  4 Exact counters  (every valid event)     |
                                                           |  5 Implicit   load shedding (by priority)  |
                                                           |  6 Detailed analytics (retained events)    |
                                                           |  7 Alerts     rules + cooldown + re-arm    |
                                                           |  8 Storage    CSV (selected) + JSON alerts |
                                                           +----------------------+---------------------+
                                                                                  |
                                                         snapshot()  (consistent, thread-safe copy)
                                                                                  v
                                                                   +-----------------------------+
                                                                   | Streamlit dashboard (reads) |
                                                                   | refresh every 1 s           |
                                                                   +-----------------------------+
```

The engine never imports Streamlit. `main.py run` and `main.py benchmark` use the same engine
without any browser, which is also how it is tested.

## 3. Module map

| File | Responsibility | Big Data concept |
|------|----------------|------------------|
| `src/generator.py` | Continuous event source: Poisson arrivals, 4 attack scenarios, corrupted records, mixed timestamp formats, runtime-adjustable rate | Velocity, Variety, Veracity |
| `src/ingestion.py` | Bounded `queue.Queue`, arrival timestamps, overflow counting | Producer-consumer, back-pressure |
| `src/etl.py` | Validate, repair or reject; standardise timestamps to UTC; derive `route`, `status_class` | Veracity, data quality |
| `src/sampling.py` | `BernoulliSampler`, `ReservoirSampler` (Algorithm R), `SamplingStage` | Stream sampling |
| `src/filtering.py` | `ExplicitFilter` (rules, priorities); `LoadMonitor`, `LoadShedder` | Explicit and implicit filtering, load shedding |
| `src/analytics.py` | Sliding-window statistics, per-IP evidence, suspicious-IP scoring, robust baselines | Windowed stream processing, RTAP |
| `src/alerts.py` | Alert rules, cooldown, re-arm, clustering | Alerting |
| `src/storage.py` | Selective CSV with rotation, atomic JSON for alerts | Retention vs. discard |
| `src/engine.py` | Wires the stages, owns the threads, `snapshot()`, controls | Stream architecture |
| `src/evaluation.py` | Compares alerts with the generator's ground truth | Evaluation |
| `src/benchmark.py` | Throughput, latency, detection and overload experiments | Measurement |
| `dashboard/app.py` | Streamlit front end (read-only apart from controls) | Visualisation |
| `main.py` | CLI: `dashboard`, `run`, `benchmark` | - |

## 4. One event's journey

A brute-force attacker sends this record (deliberately messy):

```
{"timestamp": "19/Dec/2026:10:15:32 +0000", "ip": " 6.6.6.6 ", "method": "post",
 "endpoint": "login", "status": "401", "response_time_ms": "130.2", "user_agent": "Hydra v9.5", ...}
```

1. **Ingestion** - `put_batch` stamps the arrival time and puts it in the queue (or counts an overflow).
2. **ETL** - Apache timestamp parsed to UTC epoch; `" 6.6.6.6 "` stripped; `post` -> `POST`; `login` -> `/login`;
   `"401"` -> `401`; `"130.2"` -> `130.2`. Five repairs are recorded in `repairs`; the record is *valid*.
3. **Sampling** - the Bernoulli coin flip marks it `sampled` (or not); the reservoir may keep it. Nothing is removed.
4. **Explicit filter** - `POST /login` + 401 -> tag `failed_login`; user agent contains "hydra" -> tag `attack_tool`;
   priority **CRITICAL**, category `auth_failure`.
5. **Exact counters** - total, per-second bucket, status code, per-IP request count are updated.
6. **Load shedding** - CRITICAL is never shed, at any load level.
7. **Detailed analytics** - the IP's failed-login deque grows; its suspicion score is recomputed once per stream-second.
8. **Alert** - 8 failed logins in 60 s -> `failed_logins` alert (and `suspicious_ip` because of the attack-tool user agent).
9. **Storage** - flagged events are always written to `processed_logs.csv`; the alert goes to `alerts.json`.
10. **Dashboard** - the next `snapshot()` shows the new counters, the alert marker on the traffic chart and the alert row.

## 5. Event schema

**Raw event** (what the generator emits):

| Field | Type | Notes |
|-------|------|-------|
| `event_id` | str | `evt-000000123` |
| `timestamp` | str or float | ISO-8601 (default), epoch seconds/milliseconds, or Apache `19/Dec/2026:10:15:32 +0000` |
| `ip` | str | client IPv4 (the *source*) |
| `method` | str | GET, POST, PUT, DELETE, HEAD |
| `endpoint` | str | e.g. `/products/42`, `/login` |
| `status` | int | HTTP status code |
| `response_time_ms` | float | the *measured value* |
| `user_agent`, `username` | str | `username` only on `POST /login` |
| `_truth`, `_corrupted` | str | **evaluation only** - which scenario / corruption produced the event. No detector reads these. |

**Clean event** (output of ETL, extended by later stages):

| Field | Added by | Meaning |
|-------|----------|---------|
| `ts` | ETL | event time, UTC epoch seconds (float) |
| `timestamp` | ETL | ISO-8601 UTC string |
| `route`, `status_class` | ETL | endpoint with ids/query removed (`/products/{id}`); `status // 100` |
| `repairs` | ETL | list of applied fixes |
| `sampled` | Sampling | member of the Bernoulli sample |
| `tags`, `priority`, `category`, `flagged` | Explicit filter | tags such as `failed_login`, `server_error`; priority 0-3; the event **category** (`routine`, `client_error`, `server_error`, `auth_failure`, `attack_signature`, `slow_response`) |

The CCP's "event ID / timestamp / source / category / measured value" map to `event_id` / `ts` / `ip` / `category` / `response_time_ms`.

## 6. Design decisions

**D1 Threads and a bounded `queue.Queue`.** Two threads are the simplest correct producer-consumer. The pipeline costs
13.6 microseconds per event in a single thread (about 73,000 events/s), so processes or `asyncio` would add complexity
without need. The queue is bounded so that overload is *visible* (fill ratio, waiting time) instead of silently
consuming memory.

**D2 Micro-batching.** The consumer takes up to 500 events (or whatever arrived in 100 ms). This amortises locking and
gives a natural unit for latency and throughput measurement.

**D3 Engine independent of Streamlit.** The dashboard reads `engine.snapshot()` and sends control commands. The engine is
also driven synchronously (`process_events`) by tests, with simulated time and no `sleep`.

**D4 Sampling is a non-destructive tap.** Sampling comes before filtering in the required pipeline. If it dropped events
there, a failed login could vanish before the security rules saw it. So the samplers only *observe*: the Bernoulli
sampler marks events (used by storage), the reservoir keeps a uniform fixed-size sample (used for estimates whose error
is compared with the exact value on the dashboard).

**D5 Two-tier analytics: exact counters before shedding, detail after.** Total requests, requests/s, status codes and
per-IP request counts are O(1) updates for *every* valid event, before shedding. Under load only per-event detail work
(per-IP evidence, live table, storage) is skipped. Everything a detector needs is HIGH or CRITICAL priority and is never
shed, so shedding does not blind the detectors. (Verified: detection still works at forced overload.)

**D6 Priority-aware load shedding.** Priorities: CRITICAL (failed login, attack signature, attack tool), HIGH (5xx, slow
response), NORMAL (other 4xx), LOW (routine 2xx/3xx). Only LOW and NORMAL can be shed. Every decision is counted per
priority and per load level; "critical/high shed" is shown on the dashboard and must be 0. If the queue overflows anyway
the loss is counted and raises a critical `data_loss` alert.

**D7 Ground truth for evaluation only.** The generator tags what it produced; `evaluation.py` compares that with the
alerts to compute recall, detection delay, precision and false alarms.

**D8 Event-time windows.** Windows use the event's own timestamp; the stream clock is the newest timestamp seen. This is
deterministic and testable, and identical to real time because the generator stamps events with the wall clock.

**D9 Thresholds are named configuration fields** (see section 8), not magic numbers.

**D10 Robust baselines.** The spike and error-surge detectors compare the recent rate with the *median* of the preceding
54 s and a spread from the MAD (1.4826 x median absolute deviation, floored at the Poisson value sqrt(median)). A mean
would be dragged upwards by the previous attack and hide the next one (tested).

**D11 Alerts fire on fresh evidence, are keyed by what is failing, and re-arm.** IP alerts need activity in the last 10 s
(otherwise the 60 s evidence window re-alerts about an attack that ended). `http_errors` alerts are keyed by *route*, so
a new route failing is a new incident. A repeat is suppressed for 30 s *only while the condition keeps holding*; if it
cleared for 10 s the next occurrence alerts immediately. One cluster alert replaces dozens of per-IP alerts for a botnet.

**D12 Bounded storage.** Only flagged events and the Bernoulli sample are written; the CSV rotates at 20,000 rows with
one archive; `alerts.json` keeps the newest 1,000 alerts and is written atomically.

## 7. Threads and locking

| Thread | Role |
|--------|------|
| `log-generator` | produces batches, calls `IngestionBuffer.put_batch` |
| `log-processor` | takes micro-batches and runs every stage under `engine._lock` (an `RLock`) |
| Streamlit script thread | calls `snapshot()`, which takes the same lock |

`snapshot()` waits at most for the batch being processed (milliseconds) and returns plain Python data, never live objects.

## 8. Configuration reference

| Area | Setting | Default |
|------|---------|---------|
| Generator | normal events/s | 50 (slider 10-3,000) |
| | random attacks per minute | 2 |
| | corrupted records | 2 % |
| | non-ISO timestamps | 10 % |
| Ingestion | queue capacity / overflow policy | 20,000 / drop and count |
| Engine | micro-batch size / wait | 500 / 0.1 s |
| Sampling | Bernoulli p / reservoir size | 5 % / 500 |
| Explicit filter | slow response | > 2,000 ms |
| Load shedding | level thresholds (elevated / high / overload) | 0.30 / 0.60 / 0.85 |
| | hysteresis / delay budget | 0.10 / 500 ms |
| | keep probability LOW (normal / elevated / high / overload) | 1 / 0.5 / 0.1 / 0 |
| | keep probability NORMAL | 1 / 1 / 0.5 / 0.1 |
| Analytics | per-IP rate window / evidence window | 10 s / 60 s |
| | suspicious-IP score threshold | 4 |
| | points: failed logins >= 8 / attack-signature URLs >= 3 / attack-tool UA / 403-404 >= 10 / rate outlier | 4 / 4 / 5 / 3 / 4 |
| | rate outlier | >= max(20, 15 x median over active IPs) in 10 s |
| | baseline: recent / baseline window / minimum history | 3 s / 54 s / 15 s |
| Alerts | failed logins per IP (high / critical) | >= 8 / >= 30 in 60 s |
| | server errors: ratio rule | >= 5 % of requests and >= 15 errors in 5 s |
| | server errors: surge rule | rate > baseline + 4 x spread / sqrt(3), >= 2 x baseline, >= 25 errors |
| | traffic spike | recent rate > baseline + 4 x spread, >= 2 x baseline, >= 20 req/s |
| | cooldown / re-arm / freshness | 30 s / 10 s / 10 s |
| Storage | CSV rotation / alerts kept | 20,000 rows / 1,000 |

## 9. Metric definitions

* **End-to-end latency** = time from entering the ingestion queue until the event's micro-batch finished all stages.
* **Throughput** = events leaving the processor per second (last 5 s).
* **Capacity** = events processed / time the processor was busy: the rate it could sustain on this machine.
* **Load score** = max(queue fill ratio, waiting time of the oldest event / 500 ms).
* **Detection delay** = time from the start of an injected attack to its first matching alert.

## 10. Testing

182 automated tests (`python -m pytest`, about 45 s): generator 29, ingestion + ETL 60, sampling + filtering 35,
analytics + alerts + evaluation 42, storage + engine 15 (including real-thread live runs and a shedding-on/off overload
comparison), dashboard smoke test 1 (Streamlit's headless `AppTest`). `python main.py benchmark` produces the measurements
in `docs/evidence/`.

## 11. Known limitations

See section 10 of `docs/PROJECT_REPORT.md`. The most important: the data is simulated; one Python process is limited by the
GIL; thresholds are absolute rather than adaptive; spike detection needs about 20 s of warm-up; distributed brute force
(many IPs, few attempts each) is not detected; a second incident on the *same route* within about 5-10 s of the first
clearing is treated as the same incident.
