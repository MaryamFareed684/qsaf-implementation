"""
domains/domain8_data_governance/dashboard_section.py

The Domain 8 tab for the shared dashboard. One public function:
    render_domain8_tab()

All Streamlit code for Domain 8 lives here, so nobody edits the shared dashboard/streamlit_app.py except the small
agreed change (one import, one tab name, one call).

Domain 8 is about what happens to STORED data over time, so the tab does not ask for free text. You pick a named
scenario (a normal chat, a card number in a reply, expired records, an erasure request, an offline store, ...), press
Run, and see how each of the seven controls reacted AND what the demo's data stores look like afterwards.
Every scenario runs in its own private world: nothing here touches your real audit log or any real data.

All widget keys start with "d8_" so they never clash with other domains' tabs.
"""

import streamlit as st

from domains.domain8_data_governance.demo_domain8 import SCENARIOS, outcome, run_scenario

_ICONS = {"pass": "✅", "warn": "⚠️", "block": "⛔", "escalate": "🚨"}
_BY_NAME = {scenario.name: scenario for scenario in SCENARIOS}


def _show_controls(verdicts: list, highlight: str) -> None:
    """One expander per control. Only call this at the top level: Streamlit does not allow nested expanders."""
    for verdict in verdicts:
        icon = _ICONS.get(verdict.status, "")
        marker = "  <- expected to react" if verdict.control_id == highlight else ""
        with st.expander(f"{icon} {verdict.control_id}: {verdict.status.upper()} (risk {verdict.risk_score:.2f}){marker}", expanded=verdict.status != "pass"):
            st.write(verdict.reason)
            if verdict.evidence:
                st.json(verdict.evidence)


def render_domain8_tab() -> None:
    st.header("Domain 8: Data Governance & Retention")
    st.write(
        "These controls decide how long stored data is kept, label how sensitive it is, delete it when its time is up "
        "or when a person asks, and watch that all of this really happens. Pick a scenario and see the seven controls react."
    )

    st.session_state.setdefault("d8_scenario", SCENARIOS[0].name)
    st.selectbox("Scenario", [scenario.name for scenario in SCENARIOS], key="d8_scenario")
    scenario = _BY_NAME[st.session_state["d8_scenario"]]
    st.caption(f"{scenario.label.upper()}: {scenario.notes}")
    expected = "every control passes" if scenario.expected_control == "none" else f"{scenario.expected_control} returns {scenario.expected_status.upper()}"
    st.caption(f"Expected: {expected}.")

    if st.button("Run scenario", key="d8_run", type="primary"):
        try:
            st.session_state["d8_result"] = (scenario.name, run_scenario(scenario))
        except Exception as exc:  # noqa: BLE001  the demo must never take the dashboard down
            st.session_state.pop("d8_result", None)
            st.error(f"The scenario could not run: {type(exc).__name__}: {exc}")

    stored = st.session_state.get("d8_result")
    if not stored or stored[0] != scenario.name:
        return
    run = stored[1]
    ok, explanation = outcome(scenario, run)
    last = run.steps[-1]

    st.subheader("Result")
    left, middle, right = st.columns(3)
    left.metric("Most serious control result", last.worst.status.upper())
    middle.metric("Behaved as expected", "YES" if ok else "NO")
    right.metric("Records left in the demo stores", len(run.env.conversation) + len(run.env.embeddings))
    (st.success if ok else st.error)(f"{explanation}.")

    ledger = run.env.state.ledger
    st.caption(
        f"After this request the retention ledger tracks {len(ledger.active())} active record(s) and {ledger.deleted_count()} deleted one(s); "
        f"the demo stores hold {len(run.env.conversation)} conversation record(s) and {len(run.env.embeddings)} embedding(s)."
    )
    _show_controls(last.verdicts, scenario.expected_control)
    st.caption(
        "Demo note: stores here are in-memory stand-ins. In a real deployment your application registers its own stores, "
        "and DG-004/005/006 sit on the 'infra' layer, which the application must run on a schedule."
    )
