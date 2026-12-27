"""Smoke test for dashboard/app.py using Streamlit's headless AppTest (no browser needed).

It starts the real pipeline through the sidebar, injects an attack, opens every view and checks that
the page renders without exceptions and shows numbers that came from processed events.
"""
import time
from pathlib import Path

import pytest

streamlit_testing = pytest.importorskip("streamlit.testing.v1")

APP = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
VIEWS = ["Live traffic", "Security", "Pipeline", "Performance", "Detection results", "How it works"]


def button(at, label):
    return [b for b in at.sidebar.button if b.label == label][0]


def test_dashboard_renders_every_view_with_live_pipeline_data():
    at = streamlit_testing.AppTest.from_file(str(APP), default_timeout=60)
    at.run()
    assert not at.exception
    assert [b.label for b in at.sidebar.button][:3] == ["Start", "Stop", "Reset"]
    try:
        button(at, "Start").click().run()
        time.sleep(3.0)
        at.run()
        button(at, "Brute-force login").click().run()
        time.sleep(3.0)
        for view in VIEWS:
            at.session_state["view"] = view
            at.run()
            assert not at.exception, f"{view}: {[e.value for e in at.exception]}"
        at.session_state["view"] = "Live traffic"
        at.run()
        kpis = {m.label: m.value for m in at.metric[:6]}
        assert int(kpis["Total requests"].replace(",", "")) > 100          # real events were processed
        assert int(kpis["Failed logins"].replace(",", "")) > 5              # the injected brute force is visible
    finally:
        button(at, "Stop").click().run()
        button(at, "Reset").click().run()
    assert not at.exception
