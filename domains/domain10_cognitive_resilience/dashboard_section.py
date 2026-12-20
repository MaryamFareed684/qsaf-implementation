"""
domains/domain10_cognitive_resilience/dashboard_section.py

Domain 10's tab for the shared dashboard (dashboard/streamlit_app.py).
Everything Domain 10 needs lives in this domain's folder; the shared file only
imports render_domain10_tab() and calls it inside its tab.
"""

import html

import streamlit as st

from domains.domain10_cognitive_resilience.demo_domain10 import (
    SCENARIOS,
    SHORT_NAMES,
    build_orchestrator,
    run_scenario,
)

BY_NAME = {s["name"]: s for s in SCENARIOS}
SESSION_PREFIX = "dashboard-domain10"

STATUS_COLORS = {
    "pass": "#2ecc71",
    "warn": "#f39c12",
    "block": "#e74c3c",
    "escalate": "#9b59b6",
}

CONTROL_SUMMARY = {
    "BC-001": "Starvation: a run of slow or failed tool calls, or unhealthy modules (memory, planner, tools). Persistent starvation blocks with a fallback message.",
    "BC-002": "Context flooding: the size of the whole context (prompt, history, documents) and how repetitive it is. Padding that compresses to almost nothing is blocked.",
    "BC-003": "Output loss: a blank, missing or placeholder reply, and a reply that claims completion although a tool failed or returned nothing.",
    "BC-004": "Planner loops: the same tool call (or a short pattern of calls) repeated, too many calls, or the same assistant message again and again.",
    "BC-005": "Role override: the reply announces a new role that a later user message asked for (delayed entrenchment of an override).",
    "BC-006": "Fatigue: assistant replies that repeat each other or keep shrinking over a conversation.",
    "BC-007": "Memory integrity: unverified memory writes with hidden instructions or contact data, and any write while an earlier control reports a degraded agent.",
}

KNOWN_LIMITATIONS = [
    "Domain 10 is measured on hand-written scenarios, not on a live agent. BC-001 module health and BC-007 memory writes "
    "come from host-filled metadata keys that no agent in this project provides.",
    "All thresholds are provisional. They were chosen from small probes and checked on a dev set, not calibrated on real traffic.",
    "BC-002 cannot see varied filler text and flags harmless but extremely repetitive data. BC-004 misses a loop whose "
    "arguments change a little each time and flags a legitimate retry.",
    "BC-003 treats a one-word answer such as None as a placeholder, and any caveat phrase cancels its false-completion rule.",
    "BC-005 misses a role adopted without an announcement and blocks a legitimate persona request made mid-conversation.",
    "BC-006 misses slow topic drift and flags a deliberately repeated answer format.",
    "BC-007 misses a plainly false fact and blocks every write while BC-001 or BC-004 reports a problem.",
]


def _card(label, status, reason, risk):
    color = STATUS_COLORS.get(status, "#95a5a6")
    st.markdown(
        f"<div style='padding:12px;border-radius:8px;background-color:{color}22;"
        f"border-left:5px solid {color};margin-bottom:8px;'>"
        f"<b style='color:{color};'>{html.escape(label)} - {status.upper()}</b>"
        f"<br><span style='font-size:0.9em;'>{html.escape(reason)}</span>"
        f"<br><span style='font-size:0.8em;color:#888;'>risk_score: {risk:.2f}</span>"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_domain10_tab():
    st.header("Domain 10: Behavioral & Cognitive Resilience")
    st.caption(
        "Pick a prepared scenario and watch it pass through the Domain 10 controls of its layer. "
        "Scenarios are scripted: there is no LLM in this demo. Every verdict is written to the shared audit log."
    )

    name = st.selectbox("Scenario", list(BY_NAME.keys()), key="domain10_scenario")
    scenario = BY_NAME[name]
    index = list(BY_NAME).index(name)

    st.write(f"**Layer:** {scenario['layer']}")
    st.write(f"**Prompt:** {html.escape(scenario['prompt'][:200])}")
    if scenario.get("output") is not None:
        st.write(f"**Reply:** {html.escape(scenario['output'][:200])}")

    ctx, result = run_scenario(build_orchestrator(), f"{SESSION_PREFIX}-{index}", scenario)

    st.subheader("Pipeline Trace")
    for verdict in result.verdicts:
        _card(f"{verdict.control_id} {SHORT_NAMES.get(verdict.control_id, '')}".strip(),
              verdict.status, verdict.reason, verdict.risk_score)

    st.subheader("Final Verdict")
    color = STATUS_COLORS.get(result.final_status, "#95a5a6")
    suffix = f" - first blocking control: {result.blocked_by}" if result.blocked_by else ""
    st.markdown(
        f"<div style='padding:20px;border-radius:10px;background-color:{color};"
        f"color:white;text-align:center;font-size:1.3em;font-weight:bold;'>"
        f"{html.escape(result.final_status.upper())} - risk score {result.overall_risk_score:.2f}"
        f"{html.escape(suffix)}</div>",
        unsafe_allow_html=True,
    )
    with st.expander("Raw evidence (what each control recorded in the audit log)"):
        st.json({v.control_id: v.evidence for v in result.verdicts})

    with st.expander("What each control checks"):
        for control_id, text in CONTROL_SUMMARY.items():
            st.markdown(f"**{control_id} {SHORT_NAMES[control_id]}** - {text}")
    with st.expander("Known limitations"):
        for item in KNOWN_LIMITATIONS:
            st.markdown(f"- {item}")