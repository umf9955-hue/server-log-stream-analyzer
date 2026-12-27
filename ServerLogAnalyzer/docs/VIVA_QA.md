# Viva Questions and Answers

Answers describe what this project actually does. Where there is a limitation, the honest answer is given; examiners
respect "this is a limitation, and this is how I would fix it" more than a claim that everything is perfect.

## A. Concepts

**1. What is stream mining, and how is it different from analysing a CSV?**
The data is unbounded and arrives continuously; each event can be looked at once, in order, with bounded memory, and
results are needed while it flows. A CSV is finite and can be re-read. Here, new events enter all the time and the
dashboard changes as they are processed; no result is precomputed.

**2. Where are the 3 Vs in your project?**
*Velocity*: configurable 10-3,000 events/s with bursts (generator, ingestion). *Variety*: three timestamp formats
(ISO, epoch, Apache), mixed event types (ETL standardises them). *Veracity*: 2 % corrupted records that ETL repairs or
rejects. Volume is handled by sampling, shedding and selective storage.

**3. What is the operational question your platform answers?**
"Is someone attacking or is the server failing right now, which IP or route, and is the platform itself coping?"

**4. What is a Real-Time Analytics Platform (RTAP) and where is yours?**
Ingestion + stream processing + analytics + storage + dashboard + alerts working together with low latency. It is
`engine.py` wiring all stages, with `snapshot()` feeding the dashboard.

## B. Architecture

**5. Walk me through the data flow.**
Generator thread -> bounded queue -> processor thread takes micro-batches -> ETL -> sampling -> explicit filter
(tags/priority) -> exact counters -> load shedding -> detailed analytics -> alerts -> storage -> dashboard reads a
snapshot. (Section 4 of `ARCHITECTURE.md` follows one event through all ten steps.)

**6. Why a plain `queue.Queue` and not Kafka?**
The CCP allows a justified lightweight component. One Python process handles about 73,000 events/s, far above the demo
needs, and the queue still demonstrates producer-consumer, back-pressure and overflow handling. With Kafka we would gain
durability, replay and partitioned scale-out; only `IngestionBuffer` would change.

**7. Why threads and not processes or asyncio?**
The work is small per event (13.6 microseconds) and the stages share state, so one processor thread plus one producer
thread is simplest and correct. The limit is the interpreter lock, so this is not cluster-scale; the fix is processes or a
framework such as Spark Structured Streaming / Flink partitioned by IP.

**8. Why is the queue bounded?**
An unbounded queue hides overload by consuming memory until the machine fails. A bound makes overload *visible* (fill
ratio, waiting time) and gives the load shedder its signal.

**9. Why micro-batches?**
It amortises locking and per-call overhead, and it is the natural unit for measuring latency and throughput (at most 500
events or 100 ms).

**10. How is the dashboard separated from processing?**
The engine knows nothing about Streamlit. The dashboard calls `snapshot()` (a consistent copy taken under a lock) once per
second using `st.fragment(run_every="1s")` and sends control commands. The engine also runs headless (`main.py run`) and
in tests.

## C. ETL

**11. What does ETL do here, and what is the repair-or-reject rule?**
Validate, clean, standardise, transform. If the unknown information is *needed to attribute or classify* the event
(IP, status, method, endpoint) the record is rejected; if it can be fixed or safely marked unknown (formatting, timestamp,
response time) it is repaired and flagged. Rejections are counted by reason and the last ones are kept in a quarantine list.

**12. Why not fill a missing response time with 0 or the average?**
A fake value would bias the average response time and could hide a slow-server incident. The value is stored as
*unknown* and excluded from averages.

**13. How are the three timestamp formats handled?**
`parse_timestamp` tries epoch (seconds or milliseconds), ISO-8601 and Apache format and converts everything to UTC epoch
seconds. If nothing parses, the arrival time is used and the record is flagged `timestamp_imputed`.

**14. What if a timestamp is wrong but parses (e.g. next week)?**
ETL rejects the timestamp if it is more than 24 hours from arrival and uses the arrival time instead. *Limitation:* a
timestamp hours in the future would still advance the stream clock; production should use a few minutes.

## D. Sampling

**15. What is the difference between random and reservoir sampling?**
Bernoulli: keep each event independently with probability p; no memory; the sample grows with the stream (about p x N).
Reservoir: keep exactly k events; every item seen so far is in the sample with probability k/N; fixed memory; works when
the stream length is unknown. Use Bernoulli for a fixed *rate* of output, reservoir for a fixed *memory* budget.

**16. Explain why Algorithm R is uniform.**
For item n > k, draw j uniformly from 0..n-1 and replace slot j if j < k. The item enters with probability k/n; each
earlier item survives with probability 1 - (k/n)(1/k) = (n-1)/n. By induction every item has probability k/n. Our test
runs 4,000 trials and checks each position's inclusion frequency, including that early and late items are equally likely.

**17. Why is your sampling not allowed to drop events?**
Sampling comes before security filtering in the required pipeline. If it dropped events, it could drop a failed login or
attack request before the rules saw it, which violates "do not silently discard important events". So it is a tap: it marks
and records, and the dashboard shows that its estimates (for example the reservoir's error-rate estimate with its margin of error) agree with the exact numbers.

**18. What is the sample used for?**
Storage (the 5 % Bernoulli sample of routine events is written to CSV) and approximate statistics (reservoir estimates with
a 95 % margin of error, compared with the exact counters).

## E. Filtering and load shedding

**19. Explicit vs. implicit filtering?**
Explicit: a fixed rule about *what the event is* (failed login, 5xx, attack signature). Implicit: a decision about *what to
drop* based on system state (queue size, waiting time), not on the event's content, with importance used only to choose
what to drop first.

**20. How does load shedding work?**
A `LoadMonitor` computes a load score = max(queue fill ratio, waiting time of the oldest event / 500 ms) and maps it to
normal / elevated / high / overload (0.30 / 0.60 / 0.85). A `LoadShedder` keeps LOW events with probability 1 / 0.5 / 0.1 / 0
and NORMAL events with 1 / 1 / 0.5 / 0.1. HIGH and CRITICAL are never shed.

**21. Why hysteresis?**
Without it the level would flap whenever the score hovers around a threshold. The level rises immediately but falls one
step at a time and only when the score is 0.10 below the threshold.

**22. What exactly is lost when events are shed? Are your numbers wrong under load?**
Headline numbers are not affected: total requests, requests/s, status counts and per-IP request counts are exact counters
updated *before* shedding. What is skipped for shed events is per-event detail work: per-IP evidence, the live table,
storage. The detectors rely on HIGH/CRITICAL events, which are never shed.

**23. Prove that shedding helps.**
Overload experiment (input 1,500 events/s, downstream able to fully process about 500/s): with shedding 0 events lost,
throughput 1,575/s, p95 latency 730 ms, all 75 brute-force events retained; without shedding 7,561 events lost at the
queue, throughput 500/s, p95 latency 7,001 ms.

**24. What if there are more HIGH/CRITICAL events than the system can process?**
Then the queue can still overflow. Overflow is counted, shown on the dashboard and raises a critical `data_loss` alert, so
the loss is never silent. A real deployment would scale out.

## F. Analytics and detection

**25. Why event time and not processing time?**
Event time is deterministic and testable (a test can feed synthetic timestamps without `sleep`) and equals real time in
production because events are stamped when generated. The stream clock is the newest timestamp seen.

**26. How do sliding windows keep memory bounded?**
One counter bucket per stream-second, 900 retained; per-IP counts expire as they leave the 10 s window; per-IP evidence
older than 60 s is purged; the failed-login deques are pruned. A test streams 3,000 seconds and checks the structures stay
bounded.

**27. How are suspicious IPs detected?**
An additive score: failed logins >= 8 (4 points), >= 3 attack-signature URLs (4), attack-tool user agent (5), >= 10
responses 403/404 (3), request-rate outlier (4). Suspicious at >= 4. Reasons are shown, so a human sees *why*.

**28. What is the rate-outlier rule and why relative?**
An IP is an outlier if its requests in 10 s are >= max(20, 15 x the median over active IPs). A fixed number would flag busy
legitimate IPs at high traffic; the median adapts to the traffic level.

**29. Why median and MAD for the baseline?**
A mean and standard deviation are dragged upwards by the previous attack, so a second attack right after the first would
be hidden (we tested exactly this). The median is robust. The MAD is multiplied by 1.4826 so it estimates the standard
deviation for normal data, and floored at sqrt(median) (the Poisson value) for small counts.

**30. How is a traffic spike detected?**
Recent 3 s rate > baseline + 4 x spread, and >= 2 x baseline, and >= 20 req/s. It needs about 15-20 s of history first.

**31. What are the two server-error rules?**
Ratio: >= 5 % of requests and >= 15 errors in 5 s. Surge: the recent 5xx rate far above its own baseline and at least 25
errors; this catches a failing route inside very busy traffic where the ratio is diluted. Alerts are per failing route.

**32. How is the trend computed?**
Least-squares slope over the last 30 s and the change of the last 10 s against the previous 20 s (rising / stable / falling).

## G. Alerts

**33. How do you avoid alert storms?**
Freshness (only IPs active in the last 10 s), cooldown (30 s per type and key), re-arm (a new incident alerts immediately if
the condition cleared for 10 s), clustering (a botnet becomes one alert), no second alert for the same behaviour.

**34. Why re-arm?**
A fixed cooldown also hid *different* incidents. Standard alerting suppresses repeats only while the condition keeps
holding.

## H. Storage

**35. What do you store, and what do you throw away? Why?**
Stored: flagged events (evidence), a 5 % sample of routine events (representative picture), all alerts (audit). Discarded:
other routine events (summarised by counters) and shed events (counted). At 2,000 events/s the raw stream would be about
43 GB/day (at an assumed 250 bytes per line); storing everything has no value and the CSV rotates at 20,000 rows.

**36. Why is `alerts.json` written atomically?**
It is written to a temporary file and then renamed, so a reader (or a crash) never sees half a file.

## I. Testing and evaluation

**37. How do you know the detectors work?**
The generator knows which attacks it injected (`_truth`). `evaluation.py` compares that with the alerts: 80 attacks over
10 seeds and 2 traffic levels, all detected (max delay 6.0 s), alert precision 100 %, and 0 false alarms in 60 minutes of
attack-free traffic plus 180 minutes on seeds not used during tuning. Detectors never read the ground-truth fields.

**38. What bugs did testing find?**
Stale-evidence re-alerts; a global cooldown hiding a different incident; a check-before-record ordering bug that disabled
re-arming; a mean-based baseline polluted by the previous attack; two false alarms from small-count noise. Each is fixed and
has a regression test (`PROJECT_REPORT.md` section 8.2).

**39. Why did your benchmark miss an error storm in two threaded runs?**
Honestly: those two runs were not investigated. Threaded runs vary with timing; the deterministic experiment detected 20/20.
An earlier miss was caused by de-duplication: the storm hit a route that had just alerted and started within the re-arm
interval, so it was treated as the same incident.

**40. Is simulated data a weakness?**
Yes: the results show the algorithms work on this traffic model. The CCP permits simulation, and the design allows real
logs to be plugged in at the ingestion boundary; thresholds would need re-tuning on real traffic.

## J. Limits and improvements

**41. What would you improve first?**
Detection of distributed brute force (aggregate failed logins per username/subnet), adaptive per-IP thresholds, a tighter
clock-skew bound, and a learned anomaly detector next to the rules.

**42. How would it scale to real Big Data?**
Replace the queue by Kafka; partition the stream by source IP; run the ETL/filter/analytics stages as parallel workers (Spark
Structured Streaming or Flink); keep per-partition state; store to a database. The stage boundaries are already separate
modules.

**43. Does it handle concept drift?**
Slowly: the baselines are rolling and median-based, so a gradual traffic change moves the baseline. Abrupt permanent change
would first alert and then become the new normal.

---

## Cheat sheet: where is it in the code?

| Topic | Location |
|-------|----------|
| Poisson arrivals, attack scenarios | `src/generator.py` `LogGenerator.generate_tick`, `_scenario_event` |
| Corrupted records | `LogGenerator._corrupt` |
| Producer-consumer queue, overflow | `src/ingestion.py` `IngestionBuffer.put_batch`, `get_batch` |
| ETL decisions | `src/etl.py` `ETLProcessor.process`, `parse_timestamp` |
| Bernoulli sampling | `src/sampling.py` `BernoulliSampler.offer` |
| Reservoir sampling | `src/sampling.py` `ReservoirSampler.offer` |
| Explicit filtering | `src/filtering.py` `ExplicitFilter.apply` |
| Load level | `src/filtering.py` `LoadMonitor.update` |
| Load shedding | `src/filtering.py` `LoadShedder.decide` |
| Sliding windows, event time | `src/analytics.py` `record_light`, `_advance` |
| Suspicious-IP score | `src/analytics.py` `_score_ip`, `refresh` |
| Robust baseline | `src/analytics.py` `rate_baseline` |
| Alert rules, cooldown, re-arm | `src/alerts.py` `AlertManager.evaluate`, `_suppressed`, `_cooling` |
| Retention policy | `src/storage.py` `CsvLogStore.offer` |
| The pipeline loop, latency | `src/engine.py` `PipelineEngine._process_batch` |
| Detection metrics | `src/evaluation.py` `evaluate_detection` |

## Five numbers to remember

73,000 events/s capacity (13.6 microseconds per event) - 8 ms p95 latency at 2,000 events/s - 80/80 attacks detected, max delay
6 s - 0 false alarms in 60 + 180 minutes - overload: 0 lost with shedding vs 7,561 without.
