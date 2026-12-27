"""
dashboard/app.py - Streamlit front end. It only READS from the engine (``engine.snapshot()``) and sends
a few control commands; all processing happens in src/engine.py on its own threads.

Run from the project root:   python main.py dashboard      (or: streamlit run dashboard/app.py)

Every number and chart comes from events that were actually processed by the pipeline.
"""
from __future__ import annotations

import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pandas as pd  # noqa: E402
import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402
from plotly.subplots import make_subplots  # noqa: E402

from src.engine import EngineConfig, PipelineEngine  # noqa: E402

# ----------------------------------------------------------------------------- design tokens
INK, MUTED, PAPER, LINE = "#14202E", "#5B6B7C", "#F3F5F7", "#D9DFE6"
TEAL, AMBER, RED, INDIGO, SLATE, ORANGE = "#0F8B8D", "#D98E04", "#C8372D", "#3B4BA8", "#8A97A6", "#D9631F"
SEVERITY = {"critical": RED, "high": ORANGE, "warning": AMBER, "info": SLATE}
PRIORITY = {"critical": RED, "high": ORANGE, "normal": INDIGO, "low": SLATE}
LEVEL_COLOR = {"normal": TEAL, "elevated": AMBER, "high": ORANGE, "overload": RED}
ALERT_LABEL = {"failed_logins": "login", "http_errors": "errors", "traffic_spike": "spike",
               "suspicious_ip": "IP", "load_shedding": "shed", "data_loss": "loss"}
SCENARIO_LABEL = {"brute_force": "Brute-force login", "ddos": "Traffic flood (DDoS)",
                  "scanner": "Vulnerability scan", "error_storm": "Server error storm"}
VIEWS = ["Live traffic", "Security", "Pipeline", "Performance", "Detection results", "How it works"]

st.set_page_config(page_title="Server log stream monitor", layout="wide", initial_sidebar_state="expanded")

st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap');
html, body, [class*="st-"], .stMarkdown, button, input {{ font-family: 'IBM Plex Sans', system-ui, -apple-system, 'Segoe UI', sans-serif; }}
.block-container {{ padding-top: 4.5rem; padding-bottom: 2rem; max-width: 1500px; }}
[data-testid="stHeader"] {{ background: transparent; }}
[data-testid="stMetricValue"] {{ font-variant-numeric: tabular-nums; font-weight: 600; font-size: 1.85rem; }}
[data-testid="stMetricLabel"] p {{ color: {MUTED}; font-size: .86rem; }}
[data-testid="stMetricDelta"] {{ font-size: .8rem; }}
[data-testid="stSidebar"] {{ border-right: 1px solid {LINE}; }}
.hdr {{ display:flex; align-items:baseline; justify-content:space-between; gap:1rem; flex-wrap:wrap; margin-bottom:.2rem; }}
.hdr h1 {{ font-size:1.75rem; font-weight:600; margin:0; padding:0; letter-spacing:-.01em; }}
.hdr .sub {{ color:{MUTED}; font-size:.95rem; margin:.15rem 0 0 0; }}
.pill {{ display:inline-flex; align-items:center; gap:.5rem; padding:.3rem .8rem; border:1px solid {LINE}; border-radius:999px;
        background:#fff; font-size:.9rem; font-weight:500; white-space:nowrap; }}
.dot {{ width:.6rem; height:.6rem; border-radius:50%; display:inline-block; }}
.note {{ color:{MUTED}; font-size:.88rem; line-height:1.45; }}
.incident {{ border-left:4px solid {RED}; background:#fff; padding:.55rem .9rem; border-radius:2px; margin:.4rem 0 .8rem 0; font-size:.92rem; }}
.mono {{ font-family:'IBM Plex Mono', ui-monospace, Consolas, monospace; font-size:.85rem; }}
h3 {{ font-weight:600; letter-spacing:-.005em; }}
</style>
""", unsafe_allow_html=True)


# ----------------------------------------------------------------------------- engine (one per server process)
@st.cache_resource
def get_engine() -> PipelineEngine:
    return PipelineEngine(EngineConfig())


engine = get_engine()


# ----------------------------------------------------------------------------- small helpers
def n(value) -> str:
    return f"{int(value):,}"


def pct(value, digits=1) -> str:
    return f"{value * 100:.{digits}f}%"


def ms(value) -> str:
    return "–" if value is None else f"{value:,.0f} ms" if value >= 100 else f"{value:,.1f} ms"


def local_time(epoch: float) -> datetime:
    return datetime.fromtimestamp(epoch)


def style_fig(fig: go.Figure, height: int = 300, legend: bool = True) -> go.Figure:
    fig.update_layout(
        height=height, margin=dict(l=8, r=8, t=24, b=8), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
        font=dict(family="IBM Plex Sans, system-ui, sans-serif", color=INK, size=12), showlegend=legend,
        legend=dict(orientation="h", yanchor="bottom", y=1.0, xanchor="left", x=0, font=dict(size=11)),
        hoverlabel=dict(bgcolor="#fff", font_color=INK),
    )
    fig.update_xaxes(gridcolor=LINE, zeroline=False, linecolor=LINE)
    fig.update_yaxes(gridcolor=LINE, zeroline=False, linecolor=LINE)
    return fig


def show(fig: go.Figure, key: str) -> None:
    st.plotly_chart(fig, width="stretch", key=key, config={"displayModeBar": False})


def table(df: pd.DataFrame, height: int | None = None, styler=None) -> None:
    st.dataframe(styler if styler is not None else df, width="stretch", hide_index=True, height=height)


def color_map(styler, mapping: dict, columns: list):
    def paint(value):
        color = mapping.get(value)
        return f"color: {color}; font-weight: 600" if color else ""
    apply = getattr(styler, "map", None) or styler.applymap
    return apply(paint, subset=columns)


def empty(text: str) -> None:
    st.markdown(f"<p class='note'>{text}</p>", unsafe_allow_html=True)


# ----------------------------------------------------------------------------- sidebar controls
def apply_rate():
    engine.set_rate(st.session_state.eps)


def apply_anomalies():
    engine.set_anomalies_per_minute(st.session_state.anomalies)


def apply_dirty():
    engine.set_dirty_ratio(st.session_state.dirty / 100)


def apply_cost():
    engine.set_processing_cost(st.session_state.cost)


def apply_shedding():
    engine.set_shedding(st.session_state.shedding)


def do_reset():
    engine.reset()
    st.session_state.cost = 0
    engine.set_processing_cost(0)


controls = engine.controls()
with st.sidebar:
    st.markdown("### Pipeline")
    a, b, c = st.columns(3)
    a.button("Start", on_click=engine.start, disabled=engine.is_running, type="primary", width="stretch")
    b.button("Stop", on_click=engine.stop, disabled=not engine.is_running, width="stretch")
    c.button("Reset", on_click=do_reset, width="stretch", help="Clears all counters, windows and output files")

    st.markdown("### Traffic")
    st.slider("Events per second", 10, 3000, int(controls["events_per_second"]), step=10, key="eps", on_change=apply_rate,
              help="Rate of normal traffic produced by the generator (attacks add to it).")
    st.slider("Random attacks per minute", 0.0, 10.0, float(controls["anomalies_per_minute"]), step=0.5,
              key="anomalies", on_change=apply_anomalies, help="Attacks that start by themselves. Set to 0 for a quiet demo.")
    st.slider("Corrupted records (%)", 0, 30, int(round(controls["dirty_record_ratio"] * 100)), key="dirty",
              on_change=apply_dirty, help="Share of records with missing or invalid fields that the ETL stage must handle.")

    st.markdown("### Inject an attack now")
    for kind, label in SCENARIO_LABEL.items():
        st.button(label, key=f"inject_{kind}", on_click=engine.inject, args=(kind,), width="stretch",
                  disabled=not engine.is_running)
    st.caption("The spike detector needs about 20 s of traffic before it can judge what is unusual.")

    st.markdown("### Stress test")
    st.slider("Slow downstream (µs per event)", 0, 3000, int(controls["simulated_cost_us"]), step=100, key="cost",
              on_change=apply_cost, help="Simulates a slow database write for every retained event. "
              "At 2000 µs the pipeline can fully process only ~500 events/s, so raise the event rate above that.")
    st.toggle("Load shedding", value=bool(controls["shedding_enabled"]), key="shedding", on_change=apply_shedding,
              help="Turn off to see what happens to latency and lost events without it.")
    st.divider()
    st.toggle("Live refresh (every second)", value=True, key="live")


# ----------------------------------------------------------------------------- header + KPIs
def header(s: dict) -> None:
    status = s["status"]
    if status["running"]:
        color = LEVEL_COLOR[status["load_level"]]
        pill = f"<span class='pill'><span class='dot' style='background:{color}'></span>Running · load {status['load_level']}</span>"
    else:
        pill = f"<span class='pill'><span class='dot' style='background:{SLATE}'></span>Stopped</span>"
    st.markdown(
        f"<div class='hdr'><div><h1>Server log stream monitor</h1>"
        f"<p class='sub'>Simulated web-server traffic, processed event by event as it arrives.</p></div>{pill}</div>",
        unsafe_allow_html=True)
    active = status["active_scenarios"]
    if active:
        names = ", ".join(f"{SCENARIO_LABEL[a['kind']]} ({a['rate']:.0f} events/s)" for a in active)
        st.markdown(f"<div class='incident'><b>Demo ground truth:</b> an attack is being injected right now: {names}. "
                    f"Watch how long the detectors take to notice.</div>", unsafe_allow_html=True)
    elif not status["running"] and s["kpis"]["total_requests"] == 0:
        st.info("Press **Start** in the sidebar. Then use **Inject an attack now** to watch the platform detect it.")


def kpis(s: dict) -> None:
    k = s["kpis"]
    cols = st.columns(6)
    cols[0].metric("Total requests", n(k["total_requests"]), border=True)
    delta = k["rps_5s"] - k["rps_60s"]
    cols[1].metric("Requests per second", f"{k['rps_5s']:,.0f}", f"{delta:+,.0f} vs last minute", delta_color="off", border=True)
    cols[2].metric("HTTP errors", n(k["total_errors"]), f"{pct(k['error_rate'])} of requests; {n(k['server_errors'])} server",
                   delta_color="off", border=True)
    cols[3].metric("Failed logins", n(k["failed_logins"]), border=True)
    cols[4].metric("Suspicious IPs now", n(k["suspicious_ips"]), border=True)
    cols[5].metric("Alerts raised", n(k["alerts_total"]), border=True)


# ----------------------------------------------------------------------------- view: live traffic
def traffic_figure(s: dict) -> go.Figure:
    df = pd.DataFrame(s["series"])
    x = [local_time(t) for t in df["t"]]
    errors = df["errors_4xx"] + df["errors_5xx"]
    fig = go.Figure()
    fig.add_trace(go.Scatter(x=x, y=df["requests"], name="Requests per second", mode="lines", line=dict(color=TEAL, width=1.6),
                             fill="tozeroy", fillcolor="rgba(15,139,141,0.14)"))
    fig.add_trace(go.Scatter(x=x, y=df["requests"].rolling(8, min_periods=1).mean(), name="8 s average", mode="lines",
                             line=dict(color=INK, width=1.4, dash="dot")))
    fig.add_trace(go.Scatter(x=x, y=errors, name="HTTP errors", mode="lines", line=dict(color=AMBER, width=1.5)))
    fig.add_trace(go.Scatter(x=x, y=df["errors_5xx"], name="Server errors (5xx)", mode="lines", line=dict(color=RED, width=1.5)))

    top = max(float(df["requests"].max()), 1.0) * 1.12
    first = float(df["t"].iloc[0])
    marks = [a for a in s["alerts"] if a["ts"] >= first][:14]
    if marks:
        for a in marks:
            at = local_time(a["ts"])
            fig.add_shape(type="line", x0=at, x1=at, y0=0, y1=top, line=dict(color=SEVERITY[a["severity"]], width=1, dash="dash"))
        fig.add_trace(go.Scatter(
            x=[local_time(a["ts"]) for a in marks], y=[top] * len(marks), mode="markers+text", name="Alerts",
            text=[ALERT_LABEL.get(a["type"], a["type"]) for a in marks], textposition="top center",
            marker=dict(color=[SEVERITY[a["severity"]] for a in marks], size=9, symbol="diamond"),
            textfont=dict(size=11, color=INK), customdata=[a["message"] for a in marks],
            hovertemplate="%{customdata}<extra></extra>"))
    fig.update_yaxes(range=[0, top * 1.12], title_text="events per second")
    return style_fig(fig, height=360)


def view_live(s: dict) -> None:
    if len(s["series"]) < 3:
        empty("Collecting the first seconds of traffic…")
    else:
        show(traffic_figure(s), "traffic")
        empty("Dashed vertical lines mark when an alert fired (colour = severity). The chart shows the last "
              f"{len(s['series'])} complete seconds.")

    c1, c2, c3 = st.columns([1.25, 1.1, 0.9])
    with c1:
        st.markdown("##### HTTP error distribution")
        errs = {c: v for c, v in s["status_distribution"].items() if c >= 400}
        if errs:
            fig = go.Figure(go.Bar(x=[str(c) for c in errs], y=list(errs.values()),
                                   marker_color=[RED if c >= 500 else AMBER for c in errs],
                                   text=list(errs.values()), textposition="outside"))
            fig.update_xaxes(type="category", title_text="status code")
            show(style_fig(fig, 250, legend=False), "errors_dist")
        else:
            empty("No HTTP errors yet.")
        cls = s["class_distribution_60s"]
        tot = sum(cls.values()) or 1
        st.caption(f"Last minute: 2xx {pct(cls['2xx'] / tot)} · 3xx {pct(cls['3xx'] / tot)} · "
                   f"4xx {pct(cls['4xx'] / tot)} · 5xx {pct(cls['5xx'] / tot)}")
    with c2:
        st.markdown("##### Response time")
        df = pd.DataFrame(s["series"])
        df = df.dropna(subset=["avg_rt_ms"]) if not df.empty else df
        if len(df) > 2:
            fig = go.Figure(go.Scatter(x=[local_time(t) for t in df["t"]], y=df["avg_rt_ms"], mode="lines",
                                       line=dict(color=INDIGO, width=1.6), name="average per second"))
            fig.update_yaxes(title_text="ms")
            show(style_fig(fig, 250, legend=False), "rt")
        else:
            empty("Waiting for data…")
        k = s["kpis"]
        st.caption(f"Average {ms(k['avg_rt_all'])} overall · {ms(k['avg_rt_10s'])} last 10 s · 95th percentile {ms(k['p95_rt'])}")
    with c3:
        st.markdown("##### Traffic trend")
        t, base = s["trend"], s["baseline"]
        st.metric("Direction (last 30 s)", t["direction"].capitalize(), f"{t['change_pct']:+.0f}% vs earlier", delta_color="off")
        st.metric("Peak requests per second", f"{s['kpis']['peak_rps']:,.0f}")
        if base:
            st.caption(f"Baseline {base['baseline']:.0f} ± {base['spread']:.0f} req/s · now {base['recent_rps']:.0f} "
                       f"({base['ratio']:.1f}×)")
        else:
            st.caption("Baseline still warming up (needs ~20 s).")

    st.markdown("##### Latest requests")
    st.caption("Events that survived load shedding, newest first.")
    logs = pd.DataFrame(s["live_logs"])
    if logs.empty:
        empty("No requests yet.")
    else:
        logs = logs.rename(columns={"response_ms": "ms"})
        styler = color_map(logs.style, PRIORITY, ["priority"])
        table(logs, height=330, styler=styler)


# ----------------------------------------------------------------------------- view: security
def view_security(s: dict) -> None:
    left, right = st.columns(2)
    with left:
        st.markdown("##### Failed login attempts per IP (last 60 s)")
        rows = s["failed_by_ip"]
        if rows:
            df = pd.DataFrame(rows)
            threshold = engine.config.alerts.failed_login_threshold
            fig = go.Figure(go.Bar(x=df["failed_logins"], y=df["ip"], orientation="h",
                                   marker_color=[RED if v >= threshold else SLATE for v in df["failed_logins"]],
                                   text=df["failed_logins"], textposition="outside"))
            fig.update_yaxes(autorange="reversed", type="category")
            fig.add_vline(x=threshold, line=dict(color=RED, dash="dash", width=1))
            show(style_fig(fig, 290, legend=False), "failed_ip")
            st.caption(f"Red = at or above the alert threshold of {threshold} attempts.")
        else:
            empty("No failed logins in the last minute.")
    with right:
        st.markdown("##### Suspicious IPs")
        sus = s["suspicious"]
        if sus:
            df = pd.DataFrame(sus)[["ip", "score", "reasons", "failed_logins", "suspicious_hits", "probes_403_404", "requests_10s"]]
            df["reasons"] = df["reasons"].apply(lambda r: ", ".join(x.replace("_", " ") for x in r))
            df.columns = ["IP", "Score", "Why", "Failed logins", "Attack URLs", "403/404", "Requests (10 s)"]
            table(df, height=290)
        else:
            empty("No suspicious IPs right now. An IP is suspicious when its score reaches "
                  f"{engine.config.analytics.score_threshold}.")

    left, right = st.columns(2)
    with left:
        st.markdown("##### Busiest IPs (last 10 s)")
        top = s["top_ips"]
        if top:
            df = pd.DataFrame(top)
            fig = go.Figure(go.Bar(x=df["requests_10s"], y=df["ip"], orientation="h",
                                   marker_color=[RED if f else TEAL for f in df["suspicious"]],
                                   text=[f"{v:.1%}" for v in df["share"]], textposition="outside"))
            fig.update_yaxes(autorange="reversed", type="category")
            show(style_fig(fig, 290, legend=False), "top_ips")
            st.caption("Bar length = requests; label = share of all traffic; red = currently flagged suspicious.")
        else:
            empty("No traffic yet.")
    with right:
        st.markdown("##### Server errors by route (last 60 s)")
        routes = s["error_routes"]
        if routes:
            table(pd.DataFrame(routes).rename(columns={"route": "Route", "server_errors": "Server errors"}), height=140)
        else:
            empty("No server errors in the last minute.")
        st.markdown("##### Alerts by type")
        stats = s["alert_stats"]
        if stats["by_type"]:
            cols = st.columns(len(stats["by_type"]))
            for col, (kind, count) in zip(cols, sorted(stats["by_type"].items())):
                col.metric(kind.replace("_", " "), count)
        else:
            empty("No alerts yet.")

    st.markdown("##### Security alerts")
    alerts = s["alerts"]
    if alerts:
        df = pd.DataFrame([{"Time": time_str(a["ts"]), "Severity": a["severity"], "Type": a["type"].replace("_", " "),
                            "Message": a["message"]} for a in alerts])
        table(df, height=320, styler=color_map(df.style, SEVERITY, ["Severity"]))
        st.caption("Saved to data/alerts.json as they are raised. Repeats of the same alert are suppressed for 30 s.")
    else:
        empty("No alerts yet. Inject an attack from the sidebar.")


def time_str(epoch: float) -> str:
    return datetime.fromtimestamp(epoch).strftime("%H:%M:%S")


# ----------------------------------------------------------------------------- view: pipeline
def view_pipeline(s: dict) -> None:
    p = s["pipeline"]
    ing, etl, shed, st_logs = p["ingestion"], p["etl"], p["shedding"], p["storage"]["logs"]

    st.markdown("##### Where events go")
    stages = ["Generated", "Accepted by queue", "Valid after ETL", "Kept after load shedding", "Written to CSV"]
    values = [p["generated"], ing["accepted"], etl["valid"], shed["kept"], st_logs["stored_flagged"] + st_logs["stored_sampled"]]
    fig = go.Figure(go.Bar(y=stages, x=values, orientation="h", marker_color=[SLATE, SLATE, TEAL, TEAL, INDIGO],
                           text=[n(v) for v in values], textposition="outside"))
    fig.update_yaxes(autorange="reversed")
    fig.update_xaxes(range=[0, max(values + [1]) * 1.18])
    show(style_fig(fig, 250, legend=False), "funnel")
    lost = ing["overflow"]
    st.caption(f"Lost at the queue: **{n(lost)}** (reported, never silent) · rejected by ETL: **{n(etl['rejected'])}** · "
               f"shed under load: **{n(shed['shed'])}** · routine events discarded after sampling: **{n(st_logs['discarded_routine'])}**")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### ETL: data quality")
        m1, m2, m3 = st.columns(3)
        m1.metric("Valid", pct(etl["valid_ratio"]))
        m2.metric("Repaired", n(etl["repaired"]))
        m3.metric("Rejected", n(etl["rejected"]))
        reasons = etl["reject_reasons"]
        if reasons:
            fig = go.Figure(go.Bar(x=list(reasons.values()), y=[r.replace("_", " ") for r in reasons], orientation="h",
                                   marker_color=RED))
            fig.update_yaxes(autorange="reversed")
            show(style_fig(fig, 220, legend=False), "rejects")
        fmt = etl["timestamp_formats"]
        if fmt:
            st.caption("Timestamp formats standardised to UTC: " + ", ".join(f"{k} {n(v)}" for k, v in fmt.items()))
        if etl["repair_counts"]:
            st.caption("Repairs applied: " + ", ".join(f"{k.replace('_', ' ')} {n(v)}" for k, v in
                                                        sorted(etl["repair_counts"].items(), key=lambda kv: -kv[1])[:6]))
        with st.expander("Last rejected records (quarantine)"):
            q = p["quarantine"]
            table(pd.DataFrame(q).rename(columns={"reason": "Reason", "record": "Raw record"}) if q
                  else pd.DataFrame({"Reason": [], "Raw record": []}), height=220)
    with c2:
        st.markdown("##### Explicit filtering: rules and priorities")
        flt = p["filtering"]
        pri = flt["by_priority"]
        fig = go.Figure(go.Bar(x=[k.capitalize() for k in pri], y=list(pri.values()),
                               marker_color=[PRIORITY[k] for k in pri], text=[n(v) for v in pri.values()],
                               textposition="outside"))
        fig.update_yaxes(type="log", title_text="events (log scale)")
        show(style_fig(fig, 220, legend=False), "priority")
        tags = flt["by_tag"]
        st.caption("Rule matches: " + (", ".join(f"{k.replace('_', ' ')} {n(v)}" for k, v in
                                                  sorted(tags.items(), key=lambda kv: -kv[1])) or "none yet"))

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### Sampling")
        sp = p["sampling"]
        m1, m2 = st.columns(2)
        m1.metric("Random sample (Bernoulli)", f"{n(sp['bernoulli_sampled'])}", f"p = {sp['bernoulli_p']:.0%}", delta_color="off")
        m2.metric("Reservoir sample", f"{n(sp['reservoir_size'])} / {n(sp['reservoir_k'])}", f"of {n(sp['reservoir_seen'])} seen", delta_color="off")
        if sp["exact_total"]:
            st.markdown(
                f"<p class='note'>Sample estimates versus the exact numbers:<br>"
                f"• total requests: random sample says <b>{n(sp['bernoulli_estimated_total'])}</b>, exact count <b>{n(sp['exact_total'])}</b><br>"
                f"• error rate: reservoir says <b>{pct(sp['reservoir_error_rate'])} ± {pct(sp['reservoir_error_margin'])}</b>, "
                f"exact <b>{pct(sp['exact_error_rate'])}</b></p>", unsafe_allow_html=True)
        with st.expander("Reservoir sample preview (uniform over the whole stream so far)"):
            r = s["reservoir_preview"]
            table(pd.DataFrame(r) if r else pd.DataFrame({"ip": []}), height=240)
    with c2:
        st.markdown("##### Implicit filtering: load shedding")
        level = s["status"]["load_level"]
        m1, m2, m3 = st.columns(3)
        m1.metric("Load level", level.capitalize())
        m2.metric("Load score", f"{s['status']['load_score']:.2f}", help="max(queue fill, oldest event's wait ÷ delay budget)")
        m3.metric("Critical / high shed", n(shed["protected_events_shed"]), help="Must always be 0")
        cats = ["critical", "high", "normal", "low"]
        fig = go.Figure()
        fig.add_trace(go.Bar(x=[c.capitalize() for c in cats], y=[shed["kept_by_priority"][c] for c in cats], name="Kept", marker_color=TEAL))
        fig.add_trace(go.Bar(x=[c.capitalize() for c in cats], y=[shed["shed_by_priority"][c] for c in cats], name="Shed", marker_color=SLATE))
        fig.update_layout(barmode="group")
        fig.update_yaxes(type="log", title_text="events (log scale)")
        show(style_fig(fig, 220), "shed")
        tr = p["load_transitions"]
        if tr:
            st.caption("Recent level changes: " + " · ".join(f"{t['from']} → {t['to']}" for t in tr[:4]))
        if not shed["enabled"]:
            st.warning("Load shedding is switched off.")

    st.markdown("##### Storage: what is kept and what is discarded")
    a, b, c, d = st.columns(4)
    a.metric("Flagged events saved", n(st_logs["stored_flagged"]))
    b.metric("Sampled routine events saved", n(st_logs["stored_sampled"]))
    c.metric("Routine events discarded", n(st_logs["discarded_routine"]))
    d.metric("Rows in current CSV", f"{n(st_logs['rows_in_file'])} / {n(st_logs['max_rows'])}", f"{st_logs['rotations']} rotations",
             delta_color="off")
    st.caption(f"`data/processed_logs.csv` rotates at {n(st_logs['max_rows'])} rows (one archive kept). "
               f"`data/alerts.json` holds {n(p['storage']['alerts']['alerts_in_file'])} alerts.")


# ----------------------------------------------------------------------------- view: performance
def view_performance(s: dict) -> None:
    perf, ing = s["performance"], s["pipeline"]["ingestion"]
    lat = perf["latency_ms"]
    cols = st.columns(5)
    cols[0].metric("Throughput (5 s)", f"{perf['throughput_eps_5s']:,.0f} ev/s", border=True)
    cols[1].metric("Max sustainable", f"{perf['capacity_eps']:,.0f} ev/s", help="Events processed ÷ time the processor was busy", border=True)
    cols[2].metric("Latency median", ms(lat["p50"]), border=True)
    cols[3].metric("Latency 95th pct", ms(lat["p95"]), border=True)
    cols[4].metric("Cost per event", f"{perf['us_per_event']:.1f} µs", border=True)
    st.caption("Latency is measured per event from entering the ingestion queue until its batch finished every stage "
               f"(median over the last 20,000 events; worst ever {ms(lat['max'])}; 99th percentile {ms(lat['p99'])}).")

    hist = pd.DataFrame(perf["history"])
    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### Arrival rate versus throughput")
        if len(hist) > 2:
            x = [local_time(t) for t in hist["t"]]
            fig = go.Figure()
            fig.add_trace(go.Scatter(x=x, y=hist["arrival_eps"], name="Arriving", line=dict(color=SLATE, width=1.6)))
            fig.add_trace(go.Scatter(x=x, y=hist["throughput_eps"], name="Processed", line=dict(color=TEAL, width=1.8)))
            fig.update_yaxes(title_text="events per second")
            show(style_fig(fig, 280), "arrive_vs_tp")
        else:
            empty("Collecting history…")
    with c2:
        st.markdown("##### Queue and load level")
        if len(hist) > 2:
            x = [local_time(t) for t in hist["t"]]
            fig = make_subplots(specs=[[{"secondary_y": True}]])
            fig.add_trace(go.Scatter(x=x, y=hist["fill_ratio"] * 100, name="Queue fill (%)", fill="tozeroy",
                                     line=dict(color=INDIGO, width=1.4), fillcolor="rgba(59,75,168,0.14)"), secondary_y=False)
            fig.add_trace(go.Scatter(x=x, y=hist["load_level"], name="Load level (0 normal … 3 overload)",
                                     line=dict(color=RED, width=1.6, shape="hv")), secondary_y=True)
            fig.update_yaxes(title_text="queue fill %", range=[0, 100], secondary_y=False)
            fig.update_yaxes(range=[-0.2, 3.2], tickvals=[0, 1, 2, 3], secondary_y=True, showgrid=False)
            show(style_fig(fig, 280), "queue_level")
        else:
            empty("Collecting history…")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("##### Where the time goes (µs per event)")
        stage = perf["stage_us_per_event"]
        fig = go.Figure(go.Bar(x=list(stage.values()), y=[k.capitalize() for k in stage], orientation="h", marker_color=INDIGO,
                               text=[f"{v:.1f}" for v in stage.values()], textposition="outside"))
        fig.update_yaxes(autorange="reversed")
        fig.update_xaxes(range=[0, max(list(stage.values()) + [1]) * 1.2])
        show(style_fig(fig, 240, legend=False), "stages")
        st.caption(f"Micro-batches: average {perf['batch_avg_size']:.0f} events, {perf['batch_avg_ms']:.1f} ms each "
                   f"({n(perf['batches'])} batches so far).")
    with c2:
        st.markdown("##### Ingestion queue")
        a, b, c = st.columns(3)
        a.metric("Waiting now", n(ing["depth"]))
        b.metric("Peak", n(ing["peak_depth"]))
        c.metric("Capacity", n(ing["capacity"]))
        st.metric("Events lost to queue overflow", n(ing["overflow"]),
                  help="Only happens when load shedding cannot keep up. Raises a data_loss alert.")
        if ing["overflow"]:
            st.error("Events were lost at the queue. Load shedding was off, or the input exceeds even the shed-down capacity.")


# ----------------------------------------------------------------------------- view: detection results
def view_detection(s: dict) -> None:
    det = s["detection"]
    st.markdown("The generator knows exactly which attacks it injected; the detectors never see that. "
                "This page compares the two, which is how detection quality is measured.")
    cols = st.columns(4)
    prec = det["precision"]
    cols[0].metric("Attacks detected", f"{det['attacks_detected']} of {det['attacks_evaluated']}" if det["attacks_evaluated"] else "–",
                   help="Only attacks that finished at least 10 s ago are judged.", border=True)
    cols[1].metric("Mean detection delay", "–" if det["mean_delay_s"] is None else f"{det['mean_delay_s']:.1f} s", border=True)
    cols[2].metric("Alert precision", "–" if prec is None else pct(prec, 0), help="Alerts that belong to a real attack", border=True)
    cols[3].metric("False-positive alerts", n(det["false_positive_alerts"]), border=True)

    rows = det["scenarios"]
    if rows:
        df = pd.DataFrame([{
            "Started": time_str(r["start_ts"]), "Attack": SCENARIO_LABEL[r["kind"]], "Events": r["events"], "Status": r["state"],
            "Detected": "yes" if r["detected"] else ("not yet" if r["state"] == "in progress" else "no"),
            "Delay": "–" if r["delay_s"] is None else f"{r['delay_s']:.1f} s", "Alerts": ", ".join(r["alert_types"]) or "–",
        } for r in reversed(rows)])
        table(df, height=min(80 + 35 * len(df), 360), styler=color_map(df.style, {"yes": TEAL, "no": RED}, ["Detected"]))
    else:
        empty("No attacks injected yet. Use the buttons in the sidebar.")
    if det["false_positive_ips"]:
        st.warning("IPs alerted on that were not attackers: " + ", ".join(det["false_positive_ips"]))

    st.markdown("##### What happens to each kind of traffic under load")
    tr = s["pipeline"]["truth_retention"]
    if tr:
        df = pd.DataFrame([{"Traffic": k.replace("_", " "), "Events processed": v["seen"], "Kept after shedding": v["retained"],
                            "Share kept": (v["retained"] / v["seen"]) if v["seen"] else 1.0} for k, v in tr.items()])
        fig = go.Figure(go.Bar(x=df["Traffic"], y=df["Share kept"] * 100,
                               marker_color=[TEAL if t == "normal" else RED for t in df["Traffic"]],
                               text=[f"{v:.0%}" for v in df["Share kept"]], textposition="outside"))
        fig.update_yaxes(range=[0, 118], title_text="% of events kept")
        show(style_fig(fig, 260, legend=False), "retention")
        st.caption("Raise the event rate and the slow-downstream slider: routine traffic is shed, attack traffic is kept at 100%.")


# ----------------------------------------------------------------------------- view: how it works
def view_about(_: dict) -> None:
    st.markdown("""
**What this is.** A server produces log lines without end. This platform processes them *while they flow*:
it cleans them, keeps a small representative sample, applies security rules, drops low-value events when it is
overloaded, computes live statistics over sliding windows and raises alerts. Nothing on these pages is precomputed.
""")
    st.code("""Generator  ->  Ingestion queue  ->  ETL  ->  Sampling  ->  Explicit filter  ->  Load shedding
 (thread)      (bounded)         clean     random +      rules +            keep important,
                                 repair    reservoir     priorities         drop routine under load
                                                                                  |
                      Dashboard  <-  Storage (CSV + JSON)  <-  Alerts  <-  Real-time analytics""", language="text")
    st.markdown("""
| Concept | Where you can see it |
|---|---|
| Continuous stream, velocity | Event rate slider; generator thread |
| Stream ingestion, back-pressure | Pipeline: ingestion queue fill, lost events |
| ETL, data quality | Pipeline: valid / repaired / rejected, timestamp formats |
| Sampling | Pipeline: Bernoulli and reservoir samples vs exact numbers |
| Explicit filtering | Pipeline: rule matches and priorities |
| Implicit filtering, load shedding | Stress test in the sidebar; Pipeline: kept vs shed |
| Real-time analytics | Live traffic and Security pages |
| Alerts | Security page, dashed markers on the traffic chart |
| Evaluation | Detection results page |
""")


# ----------------------------------------------------------------------------- page
view = st.segmented_control("View", VIEWS, default=VIEWS[0], key="view", label_visibility="collapsed") or VIEWS[0]
refresh = "1s" if st.session_state.get("live", True) else None


@st.fragment(run_every=refresh)
def live() -> None:
    snap = engine.snapshot()
    header(snap)
    kpis(snap)
    st.write("")
    {"Live traffic": view_live, "Security": view_security, "Pipeline": view_pipeline, "Performance": view_performance,
     "Detection results": view_detection, "How it works": view_about}[view](snap)


live()
