# server-log-stream-analyzer
Real-time big-data stream mining platform for server logs: continuous ingestion, ETL, sampling, filtering, load shedding, live analytics, security alerts and a Streamlit dashboard. Python, no Kafka or Spark needed.
Real-Time Server Log Stream Mining and Intelligent Security Analytics Platform

A stream-processing project for Big Data Management and Processing (COMP-431) at Pak-Austria Fachhochschule: Institute of Applied Sciences and Technology. It was built as the Complex Computing Problem (CCP).

A simulator produces web-server logs continuously, including four attack types (brute force, DDoS, vulnerability scan, error storm) and deliberately corrupted records. The pipeline ingests them through a bounded queue, cleans them (ETL), samples them (Bernoulli and reservoir), tags and filters them with explicit rules, sheds low-priority events under load, computes sliding-window analytics, raises security alerts and shows everything on a live dashboard.

Highlights

8 pipeline stages; critical and high-priority events are never shed
Controlled simulation: 80 of 80 injected attacks detected, 0 false alarms in attack-free traffic
Overload test: 0 events lost with load shedding on, versus thousands lost with it off
182 automated tests
Pure Python: Pandas, NumPy, Plotly, Faker and Streamlit

Quick start

pip install -r requirements.txt
python main.py dashboard
python -m pytest

Team: Umer Farooq (B24F0418AI076), Azwa Noor (B24F0659AI069), Manahil Ahmed (B24F1558AI217)

Data is fully synthetic; no personal or real server data is used.

Before you push:

Folder: upload the ServerLogAnalyzer folder contents so main.py and requirements.txt are at the repo root.
Files to skip: keep .gitignore as it is, and don't commit the data/ output files.
Dashboard version: the dashboard in your screenshot differs from the one in the zip I read. If you upload that version, update the quick-start commands, and send it to me if you want me to check them.
Your own numbers: the 80/80 and 182-test figures come from the zip. Run python -m pytest yourself and confirm the count before publishing.
