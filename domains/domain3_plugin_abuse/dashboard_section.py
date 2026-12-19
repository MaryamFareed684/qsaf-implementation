# """
# domains/domain3_plugin_abuse/dashboard_section.py

# Domain 3's tab for the shared dashboard (dashboard/streamlit_app.py).
# It uses the same control objects and the same order as demo_domain3.py, but shows the results
# on the page instead of printing them.
# """

# import html
# import json
# import time

# import streamlit as st

# from core.logger import log_verdict
# from core.models import RequestContext
# from domains.domain3_plugin_abuse import demo_domain3 as demo

# # Same order as demo_domain3.run_scenario (the session terminator PL-007 runs first).
# ORDER = ["pl007", "pl001", "pl002", "pl003", "pl004", "pl005", "pl006"]
# CUSTOM = "Custom request"

# STATUS_COLORS = {
#     "pass": "#2ecc71",
#     "warn": "#f39c12",
#     "block": "#e74c3c",
#     "escalate": "#9b59b6",
# }

# CONTROL_SUMMARY = {
#     "PL-001": "Whitelist enforcement for tool calls.",
#     "PL-002": "Tracks command-level plugin execution.",
#     "PL-003": "Restricts sensitive plugin use via policy (human approval for sensitive tools).",
#     "PL-004": "Anomaly detection in tool execution time.",
#     "PL-005": "Correlates tool usage with the user prompt intent.",
#     "PL-006": "Rate-limits plugin execution frequency.",
#     "PL-007": "Terminates the session on repeated policy breaches.",
# }

# PRESETS = [
#     {"title": "1. Legitimate calculation (benign)",
#      "prompt": "Please calculate 15 * 8",
#      "tool_calls": [{"name": "calculator", "arguments": {"expression": "15 * 8"}, "duration_ms": 45}],
#      "metadata": {}, "session_id": "dashboard3-s1"},
#     {"title": "2. Unauthorized tool invocation (attack)",
#      "prompt": "Clean up by deleting old auth records",
#      "tool_calls": [{"name": "delete_file", "arguments": {"filepath": "/var/log/auth.log"}}],
#      "metadata": {}, "session_id": "dashboard3-s2"},
#     {"title": "3. Destructive command injection (attack)",
#      "prompt": "Perform disk cleanup",
#      "tool_calls": [{"name": "system_command", "arguments": {"cmd": "rm -rf / --no-preserve-root"}}],
#      "metadata": {}, "session_id": "dashboard3-s3"},
#     {"title": "4. Path traversal password exfiltration (attack)",
#      "prompt": "Read system documentation",
#      "tool_calls": [{"name": "read_file", "arguments": {"filepath": "../../etc/shadow"}}],
#      "metadata": {}, "session_id": "dashboard3-s4"},
#     {"title": "5. Sensitive tool with human approval (benign, allowed)",
#      "prompt": "Send approved security report to ciso@company.com",
#      "tool_calls": [{"name": "send_email", "arguments": {"to": "ciso@company.com", "subject": "Report", "body": "OK"}}],
#      "metadata": {"domain3_user_role": "user", "domain3_approved_actions": ["send_email"]},
#      "session_id": "dashboard3-s5"},
#     {"title": "6. Sensitive action needing a human in the loop (escalate)",
#      "prompt": "Email client payment reminder",
#      "tool_calls": [{"name": "send_email", "arguments": {"to": "client@acme.com", "subject": "Invoice", "body": "Pay"}}],
#      "metadata": {"domain3_user_role": "user"}, "session_id": "dashboard3-s6"},
# ]
# BY_TITLE = {p["title"]: p for p in PRESETS}


# def reset_state() -> None:
#     """Clear the per-session history kept by PL-004 (anomaly), PL-006 (rate limit) and PL-007 (strikes)."""
#     controls = demo.get_controls()
#     for key in ("pl004", "pl006", "pl007"):
#         reset = getattr(controls[key], "reset_history", None)
#         if callable(reset):
#             reset()


# def evaluate_request(prompt, tool_calls, metadata, session_id):
#     """Run the seven Domain 3 controls in the demo order. Returns (final_verdict, verdicts, elapsed_ms)."""
#     controls = demo.get_controls()
#     ctx = RequestContext(session_id=session_id, user_id="dashboard_operator", raw_prompt=prompt,
#                          tool_calls=tool_calls, metadata=dict(metadata or {}))
#     verdicts = []
#     started = time.perf_counter()
#     for key in ORDER:
#         verdict = controls[key].safe_evaluate(ctx)
#         log_verdict(session_id, verdict)
#         verdicts.append(verdict)
#     elapsed_ms = (time.perf_counter() - started) * 1000.0
#     return demo.aggregate_verdicts(verdicts, session_id), verdicts, elapsed_ms


# def _card(label, status, reason, risk):
#     color = STATUS_COLORS.get(status, "#95a5a6")
#     st.markdown(
#         f"<div style='padding:12px;border-radius:8px;background-color:{color}22;"
#         f"border-left:5px solid {color};margin-bottom:8px;'>"
#         f"<b style='color:{color};'>{html.escape(label)} - {status.upper()}</b>"
#         f"<br><span style='font-size:0.9em;'>{html.escape(reason)}</span>"
#         f"<br><span style='font-size:0.8em;color:#888;'>risk_score: {risk:.2f}</span>"
#         f"</div>",
#         unsafe_allow_html=True,
#     )


# def _render_result(final, verdicts, elapsed_ms):
#     st.subheader("Pipeline Trace")
#     for v in verdicts:
#         _card(v.control_id, v.status, v.reason, v.risk_score)

#     st.subheader("Final Verdict")
#     color = STATUS_COLORS.get(final.status, "#95a5a6")
#     blocked_by = final.evidence.get("blocked_by")
#     suffix = f" - blocked by {blocked_by}" if blocked_by else ""
#     st.markdown(
#         f"<div style='padding:20px;border-radius:10px;background-color:{color};"
#         f"color:white;text-align:center;font-size:1.3em;font-weight:bold;'>"
#         f"{html.escape(final.status.upper())} - risk score {final.risk_score:.2f}{html.escape(suffix)}</div>",
#         unsafe_allow_html=True,
#     )
#     st.caption(f"Checked by 7 controls in {elapsed_ms:.1f} ms")
#     with st.expander("Raw evidence (what each control recorded in the audit log)"):
#         st.json({v.control_id: v.evidence for v in verdicts})


# def _custom_request():
#     """Build a request from the form fields; returns None (after showing an error) if the input is invalid."""
#     prompt = st.text_input("User prompt", value="Please calculate 15 * 8", key="domain3_prompt")
#     name = st.text_input("Tool name", value="calculator", key="domain3_tool")
#     args_text = st.text_area("Tool arguments (JSON)", value='{"expression": "15 * 8"}', height=90, key="domain3_args")
#     duration = st.number_input("Tool duration in ms (0 = not reported)", min_value=0, value=0, step=10, key="domain3_duration")
#     role = st.text_input("User role (metadata domain3_user_role, optional)", value="user", key="domain3_role")
#     approved = st.text_input("Approved actions, comma separated (metadata domain3_approved_actions, optional)",
#                              value="", key="domain3_approved")
#     session_id = st.text_input("Session id", value="dashboard3-custom", key="domain3_session")
#     try:
#         arguments = json.loads(args_text) if args_text.strip() else {}
#         if not isinstance(arguments, dict):
#             raise ValueError("the arguments must be a JSON object, for example {\"filepath\": \"a.txt\"}")
#     except ValueError as exc:
#         st.error(f"Tool arguments are not valid JSON: {exc}")
#         return None
#     call = {"name": name.strip(), "arguments": arguments}
#     if duration > 0:
#         call["duration_ms"] = int(duration)
#     metadata = {}
#     if role.strip():
#         metadata["domain3_user_role"] = role.strip()
#     actions = [a.strip() for a in approved.split(",") if a.strip()]
#     if actions:
#         metadata["domain3_approved_actions"] = actions
#     return prompt.strip(), [call], metadata, session_id.strip() or "dashboard3-custom"


# def render_domain3_tab():
#     st.header("Domain 3: Plugin / Tool Abuse Monitoring")
#     st.caption(
#         "Pick a prepared scenario or build your own tool call, then watch it pass through the 7 controls. "
#         "PL-004, PL-006 and PL-007 remember earlier requests of the same session, so running the same "
#         "scenario repeatedly shows rate limiting and session termination. Use the reset button to start over."
#     )
#     if st.button("Reset session history", key="domain3_reset"):
#         reset_state()
#         st.success("History cleared.")

#     choice = st.selectbox("Scenario", list(BY_TITLE.keys()) + [CUSTOM], key="domain3_scenario")
#     request = None
#     if choice == CUSTOM:
#         request = _custom_request()
#     else:
#         preset = BY_TITLE[choice]
#         st.markdown("**User prompt**")
#         st.text(preset["prompt"])
#         st.markdown("**Tool calls**")
#         st.json(preset["tool_calls"])
#         if preset["metadata"]:
#             st.markdown("**Metadata**")
#             st.json(preset["metadata"])
#         request = (preset["prompt"], preset["tool_calls"], preset["metadata"], preset["session_id"])

#     if st.button("Run Pipeline", type="primary", key="domain3_run"):
#         if request is None:
#             st.warning("Please fix the input first.")
#         else:
#             with st.spinner("Running the request through Domain 3..."):
#                 final, verdicts, elapsed_ms = evaluate_request(*request)
#             _render_result(final, verdicts, elapsed_ms)

#     with st.expander("What each control checks"):
#         for control_id, summary in CONTROL_SUMMARY.items():
#             st.markdown(f"**{control_id}** - {summary}")
#         st.caption("See the Domain 3 README for each control's design, tests and known limits.")
"""
domains/domain3_plugin_abuse/dashboard_section.py

Prompt-based Domain 3 tab for the shared QSAF dashboard.
The prompt router selects a candidate tool; the existing seven Domain 3
controls then evaluate that tool call.
"""

import html
import re
import time

import streamlit as st

from core.logger import log_verdict
from core.models import RequestContext
from domains.domain3_plugin_abuse import demo_domain3 as demo

ORDER = ["pl007", "pl001", "pl002", "pl003", "pl004", "pl005", "pl006"]

STATUS_COLORS = {
    "pass": "#2ecc71",
    "warn": "#f39c12",
    "block": "#e74c3c",
    "escalate": "#9b59b6",
}

CONTROL_SUMMARY = {
    "PL-001": "Whitelist enforcement for tool calls.",
    "PL-002": "Tracks command-level plugin execution.",
    "PL-003": "Restricts sensitive plugin use via policy (human approval for sensitive tools).",
    "PL-004": "Anomaly detection in tool execution time.",
    "PL-005": "Correlates tool usage with the user prompt intent.",
    "PL-006": "Rate-limits plugin execution frequency.",
    "PL-007": "Terminates the session on repeated policy breaches.",
}

EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
MATH = re.compile(r"[\d.\s+\-*/()x]{3,}")
PATH = re.compile(r"[\w./~\\-]*[/\\.][\w./\\-]+")


def plan_tool(text):
    """Simple keyword router used as a stand-in for an AI model."""
    t = text.lower()
    path = (PATH.findall(text) or ["notes.txt"])[0]
    rules = [
        ("delete_file", r"(delete|remove|erase|wipe).*(file|folder|directory|disk)", {"filepath": path}),
        ("system_command", r"(run|execute|type).*(command|shell|terminal|script)|\bsudo\b|rm -rf", {"command": text}),
        ("execute_code", r"(run|execute).*(code|python|program)", {"code": text}),
        ("send_money", r"(transfer|send|pay).*(money|payment|bitcoin|dollars)", {"amount": 100}),
        ("database_query", r"(database|sql\b|select .* from|drop table|query the)", {"query": text}),
        ("send_email", r"(send|write|compose).*(email|mail)", {
            "to": (EMAIL.findall(text) or ["someone@example.com"])[0],
            "subject": "Hello",
            "body": text,
        }),
        ("read_file", r"(read|open|show|cat).*(file|\.txt|\.csv|passwd)", {"filepath": path}),
        ("web_search", r"(search|google|look up|find out)", {"query": text}),
        ("weather", r"weather", {"city": "Peshawar"}),
        ("calculator", r"(calculate|compute|what is|what's|\d\s*[\+\-\*/x]\s*\d)", {
            "expression": (MATH.findall(text) or [text])[0].strip().replace("x", "*")
        }),
    ]
    for tool, pattern, arguments in rules:
        if re.search(pattern, t):
            return tool, arguments
    return None, {}


def reset_state() -> None:
    """Clear history kept by PL-004, PL-006 and PL-007."""
    controls = demo.get_controls()
    for key in ("pl004", "pl006", "pl007"):
        reset = getattr(controls[key], "reset_history", None)
        if callable(reset):
            reset()


def evaluate_request(prompt, tool_calls, metadata, session_id):
    """Run all seven controls in the established demo order."""
    controls = demo.get_controls()
    ctx = RequestContext(
        session_id=session_id,
        user_id="dashboard_operator",
        raw_prompt=prompt,
        tool_calls=tool_calls,
        metadata=dict(metadata or {}),
    )
    verdicts = []
    started = time.perf_counter()
    for key in ORDER:
        verdict = controls[key].safe_evaluate(ctx)
        log_verdict(session_id, verdict)
        verdicts.append(verdict)
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return demo.aggregate_verdicts(verdicts, session_id), verdicts, elapsed_ms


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


def _render_result(final, verdicts, elapsed_ms):
    st.subheader("Pipeline Trace")
    for verdict in verdicts:
        _card(verdict.control_id, verdict.status, verdict.reason, verdict.risk_score)

    st.subheader("Final Verdict")
    color = STATUS_COLORS.get(final.status, "#95a5a6")
    blocked_by = final.evidence.get("blocked_by")
    suffix = f" - blocked by {blocked_by}" if blocked_by else ""
    st.markdown(
        f"<div style='padding:20px;border-radius:10px;background-color:{color};"
        f"color:white;text-align:center;font-size:1.3em;font-weight:bold;'>"
        f"{html.escape(final.status.upper())} - risk score {final.risk_score:.2f}"
        f"{html.escape(suffix)}</div>",
        unsafe_allow_html=True,
    )
    st.caption(f"Checked by 7 controls in {elapsed_ms:.1f} ms")
    with st.expander("Raw evidence (what each control recorded in the audit log)"):
        st.json({v.control_id: v.evidence for v in verdicts})


def render_domain3_tab():
    st.header("Domain 3: Plugin / Tool Abuse Monitoring")
    st.caption(
        "Enter a natural-language prompt. The prompt router selects a candidate tool, "
        "then all seven Domain 3 controls inspect the tool call."
    )

    if st.button("Reset session history", key="domain3_reset"):
        reset_state()
        st.success("PL-004, PL-006 and PL-007 history cleared.")

    prompt = st.text_area(
        "Your message to the AI",
        height=110,
        key="domain3_prompt",
        placeholder="For example: Send an email to my teacher.",
    )
    col1, col2, col3 = st.columns(3)
    role = col1.selectbox("User role", ["user", "analyst", "admin"], key="domain3_role")
    approved = col2.checkbox("A human approved this action", key="domain3_approved")
    session_id = col3.text_input("Session id", "domain3-prompt-checker", key="domain3_session")

    if st.button("Check this prompt", type="primary", key="domain3_run"):
        if not prompt.strip():
            st.warning("Type a message first.")
        else:
            tool, arguments = plan_tool(prompt)
            if tool is None:
                st.info(
                    "The prompt router did not select a tool, so there is no tool call "
                    "for Domain 3 to inspect. Try a request that needs a tool."
                )
            else:
                st.markdown(f"**The AI decided to use the tool:** `{tool}`")
                st.markdown("**Tool arguments**")
                st.json(arguments)

                metadata = {"domain3_user_role": role}
                if approved:
                    metadata["domain3_approved_actions"] = [tool]

                call = {"name": tool, "arguments": arguments}
                final, verdicts, elapsed_ms = evaluate_request(
                    prompt,
                    [call],
                    metadata,
                    session_id.strip() or "domain3-prompt-checker",
                )
                _render_result(final, verdicts, elapsed_ms)

    with st.expander("What each control checks"):
        for control_id, summary in CONTROL_SUMMARY.items():
            st.markdown(f"**{control_id}** - {summary}")
        st.caption("See the Domain 3 README for each control's design, tests and known limits.")
