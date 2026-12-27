"""
domains/domain3_plugin_abuse/dashboard_section.py

Prompt-based Domain 3 tab for the shared QSAF dashboard.
The prompt router plans one or more tool calls; the existing seven Domain 3
controls then evaluate each call separately. Only when the final verdict is "pass"
does the shared tool executor run the tool and show its answer.
"""

import html
import json
import re
import time

import streamlit as st

from core.logger import log_verdict
from core.models import PipelineResult, RequestContext
from domains.domain3_plugin_abuse.trust import approval_store
from domains.domain3_plugin_abuse import demo_domain3 as demo
from domains.domain3_plugin_abuse.llm_planner import plan_with_model
from domains.domain3_plugin_abuse.multi_tool import plan_tools, record_execution
from tools.tool_executor import ToolExecutor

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

DASHBOARD_USER = "dashboard_operator"


def _expression(text):
    """Pull the sum out of a message, for example "2 × 3" becomes "2 * 3"."""
    clean = text.replace("×", "*").replace("÷", "/")
    clean = re.sub(r"(?<=\d)\s*x\s*(?=\d)", " * ", clean)
    sums = [m.strip(" .") for m in MATH.findall(clean) if re.search(r"\d", m)]
    # prefer a match that has an operator, so "2 * 3" wins over a lone number
    with_operator = [m for m in sums if re.search(r"[+\-*/]", m)]
    return (with_operator or sums or [text])[0]


def _typed_arguments(text):
    """For testing: a JSON object typed in the message, such as {"expression": "("}."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        value = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def plan_tool(text):
    """Simple keyword router used as a stand-in for an AI model."""
    typed = _typed_arguments(text)
    if typed is not None:
        named = re.search(
            r"\b(calculator|web_search|read_file|weather|send_email|database_query|delete_file)\b",
            text.lower(),
        )
        if named:
            return named.group(1), typed
    t = text.lower()
    path = (PATH.findall(text) or ["notes.txt"])[0]
    rules = [
        ("delete_file", r"(delete|remove|erase|wipe).*(file|folder|directory|disk|\.txt|\.csv|\.log|\.pdf)", {"filepath": path}),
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
        ("calculator", r"(calculat|multiply|divide|compute|what is|what's|\d\s*[\+\-\*/x×÷]\s*\d)", {
            "expression": _expression(text)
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
        user_id=DASHBOARD_USER,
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


def run_tool(call, final, session_id):
    """Run the checked tool call. The executor refuses unless Domain 3 said "pass".

    The human approval box is checked by PL-003 before this verdict is made.
    """
    result = PipelineResult(
        session_id=session_id,
        final_status=final.status,
        overall_risk_score=final.risk_score,
    )
    return ToolExecutor().execute(call, result)


def check_timing(call, outcome, session_id):
    """PL-004 on the measured run time. None if the tool did not run."""
    if outcome.duration_ms is None:
        return None
    ctx = RequestContext(
        session_id=session_id,
        user_id=DASHBOARD_USER,
        raw_prompt="",
        tool_calls=[{**call, "duration_ms": outcome.duration_ms}],
    )
    verdict = demo.get_controls()["pl004"].safe_evaluate(ctx)
    log_verdict(session_id, verdict)
    return verdict


def _render_answer(outcome):
    st.subheader("Answer")
    if outcome.status == "success":
        st.success(str(outcome.output))
    elif outcome.status == "unavailable":
        st.info(f"'{outcome.tool_name}' passed the check, but this tool is not connected yet.")
    else:
        st.warning(f"No answer. {outcome.reason}")


def run_calls(prompt, calls, role, approved, session_id):
    """Check, run and record every call on its own, in order.

    A call that is stopped does not stop the others, except that PL-007 blocks
    everything once the session is terminated.
    """
    results = []
    for index, call in enumerate(calls):
        metadata = {"domain3_user_role": role, "domain3_call_offset": index}
        if approved:
            metadata["domain3_approval_ids"] = [
                approval_store.issue(DASHBOARD_USER, call["name"], call["arguments"])
            ]
        final, verdicts, elapsed_ms = evaluate_request(prompt, [call], metadata, session_id)
        outcome = run_tool(call, final, session_id)
        timing = check_timing(call, outcome, session_id)
        record = record_execution(session_id, DASHBOARD_USER, index, verdicts, final, outcome)
        results.append({"call": call, "final": final, "verdicts": verdicts, "elapsed_ms": elapsed_ms,
                        "outcome": outcome, "timing": timing, "record": record})
    return results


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

    use_model = st.checkbox("Use the real AI model (Groq) to choose tools")
    if st.button("Check this prompt", type="primary", key="domain3_run"):
        if not prompt.strip():
            st.warning("Type a message first.")
        else:
            calls = None
            if use_model:
                try:
                    calls = plan_with_model(prompt)
                except Exception as exc:  # noqa: BLE001  - never show the key or full error
                    st.error(f"The model could not be used ({type(exc).__name__}). Using the keyword router.")
            if calls is None:
                calls = plan_tools(prompt, plan_tool)
            if not calls:
                st.info(
                    "The prompt router did not select a tool, so there is no tool call "
                    "for Domain 3 to inspect. Try a request that needs a tool."
                )
            else:
                st.markdown(f"**The AI planned {len(calls)} tool call(s).**")
                results = run_calls(
                    prompt, calls, role, approved,
                    session_id.strip() or "domain3-prompt-checker",
                )
                for number, item in enumerate(results, 1):
                    st.divider()
                    st.markdown(f"### Call {number}: `{item['call']['name']}`")
                    st.json(item["call"]["arguments"])
                    _render_result(item["final"], item["verdicts"], item["elapsed_ms"])
                    _render_answer(item["outcome"])
                    if item["timing"]:
                        st.caption(
                            f"Run time {item['outcome'].duration_ms:.2f} ms. PL-004 after the run: "
                            f"{item['timing'].status.upper()} - {item['timing'].reason}"
                        )
                st.divider()
                st.subheader("All results")
                st.table([
                    {
                        "Call": number,
                        "Tool": item["call"]["name"],
                        "Verdict": item["final"].status.upper(),
                        "Execution": item["record"]["execution_status"],
                        "Answer": str(item["outcome"].output) if item["outcome"].status == "success" else "-",
                    }
                    for number, item in enumerate(results, 1)
                ])

    with st.expander("What each control checks"):
        for control_id, summary in CONTROL_SUMMARY.items():
            st.markdown(f"**{control_id}** - {summary}")
        st.caption("See the Domain 3 README for each control's design, tests and known limits.")
