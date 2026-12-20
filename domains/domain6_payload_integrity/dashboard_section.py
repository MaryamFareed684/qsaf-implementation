"""
domains/domain6_payload_integrity/dashboard_section.py

The Domain 6 tab for the shared dashboard. One public function:
    render_domain6_tab()

All Streamlit code for Domain 6 lives here, so nobody edits the shared dashboard/streamlit_app.py
except the small agreed change (one import and one call).

Domain 6 is about SIGNATURES, so the tab does not ask for free text. You pick a named scenario
(a valid signed request, a tampered prompt, a replayed request, ...), press Run, and see how each of the
seven controls reacted. Scenarios with two or three steps (a replay, repeated bad signatures) run all
steps against the same controls, so you can watch the replay cache and the failure counter at work.

All widget keys start with "d6_" so they never clash with other domains' tabs.
"""

import streamlit as st

from domains.domain6_payload_integrity.demo_domain6 import SCENARIOS, outcome, run_scenario

_ICONS = {"not_evaluated": "\u2796", "pass": "✅", "warn": "⚠️", "block": "⛔", "escalate": "🚨"}
_BY_NAME = {scenario.name: scenario for scenario in SCENARIOS}


def _show_controls(verdicts: list, highlight: str) -> None:
    """One expander per control. Only call this at the top level: Streamlit does not allow nested expanders."""
    for verdict in verdicts:
        icon = _ICONS.get(verdict.status, "")
        marker = "  <- expected to react" if verdict.control_id == highlight else ""
        title = f"{icon} {verdict.control_id}: {verdict.status.upper()} (risk {verdict.risk_score:.2f}){marker}"
        with st.expander(title, expanded=verdict.status != "pass"):
            st.write(verdict.reason)
            if verdict.evidence:
                st.json(verdict.evidence)


def _show_control_lines(verdicts: list) -> None:
    """Compact version (plain lines) for use INSIDE an expander."""
    for verdict in verdicts:
        st.write(f"{_ICONS.get(verdict.status, '')} **{verdict.control_id}** {verdict.status.upper()} (risk {verdict.risk_score:.2f}): {verdict.reason}")


def render_domain6_tab() -> None:
    st.header("Domain 6: Payload Integrity & Signing")
    st.write(
        "These controls prove that prompts, replies and tool calls were not changed, are not replays, and were "
        "signed with a trusted key. Pick a scenario and see how the seven controls react."
    )

    st.session_state.setdefault("d6_scenario", SCENARIOS[0].name)
    st.selectbox("Scenario", [scenario.name for scenario in SCENARIOS], key="d6_scenario")
    scenario = _BY_NAME[st.session_state["d6_scenario"]]
    st.caption(f"{scenario.label.upper()}: {scenario.notes}")
    expected = "every control passes" if scenario.expected_control == "none" else f"{scenario.expected_control} returns {scenario.expected_status.upper()}"
    st.caption(f"Expected: {expected}.")

    if st.button("Run scenario", key="d6_run", type="primary"):
        try:
            st.session_state["d6_result"] = (scenario.name, run_scenario(scenario))
        except Exception as exc:  # noqa: BLE001  the demo must never take the dashboard down
            st.session_state.pop("d6_result", None)
            st.error(f"The scenario could not run: {type(exc).__name__}: {exc}")

    stored = st.session_state.get("d6_result")
    if not stored or stored[0] != scenario.name:
        return
    results = stored[1]
    ok, explanation = outcome(scenario, results)

    st.subheader("Result")
    left, right = st.columns(2)
    last = results[-1]
    left.metric("Most serious control result", last.worst.status.upper())
    right.metric("Behaved as expected", "YES" if ok else "NO")
    (st.success if ok else st.error)(f"{explanation}.")

    if len(results) > 1:
        st.caption(f"This scenario sends {len(results)} requests in a row to the same controls. The last one is shown first.")
        for number, step in enumerate(results[:-1], start=1):
            with st.expander(f"Earlier request {number} of {len(results)}: {step.worst.control_id} {step.worst.status.upper()}"):
                _show_control_lines(step.verdicts)
    _show_controls(last.verdicts, scenario.expected_control)

    st.caption(
        "Demo note: the signing key here is a fake demo key unless QSAF_SIGNING_KEY is set. "
        "PY-006 and PY-007 are on the 'continuous' layer, so the application must run that layer after every request."
    )
