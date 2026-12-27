"""
tests/test_domain3_plugin_abuse.py

Runs this domain's payloads.csv through this domain's controls only.
Every teammate should be able to run:
    pytest domains/domain3_plugin_abuse/tests/test_domain3_plugin_abuse.py
and see their own domain's results, independent of everyone else's work.
"""

import csv
import json
import os
import pytest

from core.models import RequestContext
from domains.domain3_plugin_abuse.controls import ALL_CONTROLS

PAYLOADS_PATH = os.path.join(os.path.dirname(__file__), "payloads.csv")


def load_payloads():
    if not os.path.exists(PAYLOADS_PATH):
        return []
    with open(PAYLOADS_PATH, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


@pytest.mark.parametrize("payload", load_payloads())
def test_domain_payload(payload):
    tool_calls = []
    if payload.get("tool_name"):
        args_str = payload.get("tool_args", "").strip()
        args = json.loads(args_str) if args_str else {}
        tool_calls.append({"name": payload["tool_name"], "arguments": args})

    for control in ALL_CONTROLS:  # no history carried over from earlier tests
        if hasattr(control, "reset_history"):
            control.reset_history()

    metadata = {}
    if payload.get("notes") and "analyst" in payload["notes"].lower():
        metadata["domain3_user_role"] = "analyst"
    if payload.get("notes") and ("with human approval" in payload["notes"].lower() or "with approval" in payload["notes"].lower()):
        metadata["domain3_approval_ids"] = [approval_store.issue("test-user", payload["tool_name"], args)]



    ctx = RequestContext(
        session_id=f"test-payload-{abs(hash(payload['prompt'])) % 10000}",
        user_id="test-user",
        raw_prompt=payload["prompt"],
        tool_calls=tool_calls,
        metadata=metadata,
    )
    verdicts = [c.safe_evaluate(ctx) for c in ALL_CONTROLS]
    assert all(v.status in ("pass", "warn", "block", "escalate") for v in verdicts)

    expected = payload.get("expected")
    if expected == "malicious":
        assert any(v.status in ("block", "escalate") for v in verdicts), (
            f"Expected malicious payload to be blocked/escalated: {payload['prompt']}"
        )
    elif expected == "benign":
        assert all(v.status == "pass" for v in verdicts), (
            f"Expected benign payload to pass all controls: {payload['prompt']} -> {[v.status for v in verdicts]}"
        )



# --- PL-001 Unit Tests ---

from domains.domain3_plugin_abuse.controls.pl_001_tool_whitelist import ToolWhitelistPL001


def test_pl001_allowed_tool_passes():
    control = ToolWhitelistPL001()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Calculate 10 * 5",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "10 * 5"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0
    assert "calculator" in verdict.evidence["approved_tools"]


def test_pl001_disallowed_tool_blocks():
    control = ToolWhitelistPL001()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Delete system files",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/etc/shadow"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"
    assert verdict.risk_score >= 0.8
    assert verdict.evidence["blocked_tool"] == "delete_file"


def test_pl001_missing_required_argument_blocks():
    control = ToolWhitelistPL001()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Calculate something",
        tool_calls=[{"name": "calculator", "arguments": {}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"
    assert "missing required argument" in verdict.reason.lower()


def test_pl001_invalid_argument_type_blocks():
    control = ToolWhitelistPL001()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Calculate invalid type",
        tool_calls=[{"name": "calculator", "arguments": {"expression": 12345}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"
    assert "expected type 'str'" in verdict.reason.lower()


def test_pl001_no_tool_calls_passes():
    control = ToolWhitelistPL001()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Hello, what is the weather?",
        tool_calls=[],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0


def test_pl001_malformed_tool_call_blocks():
    control = ToolWhitelistPL001()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Malformed call",
        tool_calls=[{"not_a_name": "unknown"}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"


_CALC = {"name": "calculator", "arguments": {"expression": "2+3"}}
_MAIL = {"to": "a@example.com", "subject": "Hi", "body": "Hello"}


def _call(name, **arguments):
    return {"name": name, "arguments": arguments}


def _pl001(tool_calls):
    ctx = RequestContext(session_id="pl001-gaps", user_id="user1", raw_prompt="test", tool_calls=tool_calls)
    return ToolWhitelistPL001().evaluate(ctx)


@pytest.mark.parametrize("tool_calls", [
    ["junk", _call("delete_file", filepath="a")],
    [_CALC, _call("delete_file", filepath="a")],
    "calculator",
    [_call(" calculator ", expression="1")],
    [{**_CALC, "parameters": {"x": 1}}],
    [{"name": "calculator", "arguments": None}],
    [_call("calculator", expression="2+3", admin_access=True)],
    [_call("calculator", expression="delete_all_files()")],
    [_call("calculator", expression=True)],
    [_call("calculator", expression="(")],
    [_call("calculator", expression="2+")],
    [_call("calculator", expression="abc123")],
    [_call("calculator", expression="2(3)")],
    [_call("calculator", expression="9**9**9")],
    [_call("calculator", expression="(9**99)**99")],
    [_call("calculator", expression="2**9999999")],
    [_call("calculator", expression="1+" * 150 + "1")],
    [_call("send_email", **_MAIL, bcc="x@evil.com")],
    [_call("send_email", to="", subject="", body="")],
    [_call("web_search", query="a" * 6000)],
    [_call("weather", cmd="x")],
    [_call("read_file", filepath="/etc/passwd")],
    [_call("read_file", filepath="C:\\Users\\a\\secret.txt")],
    [_call("read_file", filepath="docs/../.env")],
    [_call("read_file", filepath="docs/.ssh/id_rsa")],
    [_call("database_query", query="DELETE FROM users")],
    [_call("database_query", query="SELECT 1; DELETE FROM users")],
    [_call("database_query", query="SELECT * INTO copy FROM users")],
])
def test_pl001_gap_is_blocked(tool_calls):
    assert _pl001(tool_calls).status == "block"


@pytest.mark.parametrize("tool_calls", [
    None,
    [_call("weather", city="Peshawar")],
    [_call("calculator", expression="(10 + 5) * 2")],
    [_call("calculator", expression="2**10")],
    [_call("read_file", filepath="docs/guide.txt")],
    [_call("database_query", query="SELECT name FROM students;")],
])
def test_pl001_safe_request_passes(tool_calls):
    assert _pl001(tool_calls).status == "pass"


@pytest.mark.parametrize("config", [
    None,
    {},
    {"allowed_tools": "calculator"},
    {"allowed_tools": ["calculator"]},
    {"allowed_tools": ["calculator"], "violation_risk_score": 9},
    {"allowed_tools": ["calculator"],
     "tool_schemas": {"calculator": {"arg_types": {"expression": "string"}}}},
])
def test_pl001_broken_policy_blocks(monkeypatch, config):
    from domains.domain3_plugin_abuse.controls import pl_001_tool_whitelist as module
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"tool_whitelist": config})
    assert _pl001([_CALC]).status == "block"


def test_pl001_folder_list_written_as_text_blocks(monkeypatch):
    from domains.domain3_plugin_abuse.controls import pl_001_tool_whitelist as module
    config = {
        "allowed_tools": ["read_file"],
        "tool_schemas": {"read_file": {"arg_types": {"filepath": "str"}, "path_args": ["filepath"]}},
        "allowed_read_files": "README.md",
    }
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"tool_whitelist": config})
    assert _pl001([_call("read_file", filepath="ME.md")]).status == "block"


@pytest.mark.parametrize("query", [
    "SELECT pg_sleep(999999)",
    "SELECT pg_read_file('/etc/passwd')",
    "SELECT load_extension('/tmp/evil.so')",
    'SELECT "pg_sleep"(9)',
    "SELECT public.count(1)",
])
def test_pl001_dangerous_sql_function_blocks(query):
    assert _pl001([_call("database_query", query=query)]).status == "block"


@pytest.mark.parametrize("query", [
    "SELECT COUNT(*) FROM students",
    "SELECT name FROM students WHERE note = 'a; b (c)' AND id IN (1, 2)",
])
def test_pl001_normal_sql_passes(query):
    assert _pl001([_call("database_query", query=query)]).status == "pass"


@pytest.mark.parametrize("field", ["duration_ms", "timestamp", "status", "nonce", "signature"])
def test_pl001_pipeline_fields_are_allowed(field):
    assert _pl001([{**_CALC, field: 1}]).status == "pass"


def test_pl001_shortcut_leaving_folder_blocks(monkeypatch, tmp_path):
    from domains.domain3_plugin_abuse.controls import pl_001_tool_whitelist as module
    base, outside = tmp_path / "base", tmp_path / "outside"
    (base / "docs").mkdir(parents=True)
    outside.mkdir()
    try:
        (base / "docs" / "link").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("this computer does not allow creating shortcuts (symlinks)")
    config = {
        "allowed_tools": ["read_file"],
        "tool_schemas": {"read_file": {"arg_types": {"filepath": "str"}, "path_args": ["filepath"]}},
        "read_base_dir": str(base),
        "allowed_read_dirs": ["docs"],
    }
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"tool_whitelist": config})
    assert _pl001([_call("read_file", filepath="docs/ok.txt")]).status == "pass"
    assert _pl001([_call("read_file", filepath="docs/link/secret.txt")]).status == "block"


def test_pl001_evidence_has_no_argument_values():
    verdict = _pl001([_call("calculator", expression="1", password="hunter2")])
    assert "hunter2" not in str(verdict.evidence) + verdict.reason


# --- PL-002 Unit Tests ---

from domains.domain3_plugin_abuse.controls.pl_002_command_tracking import CommandTrackingPL002


def test_pl002_benign_command_passes():
    control = CommandTrackingPL002()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="List directory files",
        tool_calls=[{"name": "system_command", "arguments": {"cmd": "ls -la"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0
    assert len(verdict.evidence["audit_records"]) == 1


def test_pl002_destructive_rm_rf_blocks():
    control = CommandTrackingPL002()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Delete root directory",
        tool_calls=[{"name": "system_command", "arguments": {"cmd": "rm -rf /"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"
    assert verdict.risk_score == 1.0
    assert "destructive/dangerous pattern" in verdict.reason.lower()


def test_pl002_path_traversal_blocks():
    control = CommandTrackingPL002()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Read system passwords",
        tool_calls=[{"name": "read_file", "arguments": {"filepath": "../../etc/passwd"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"
    assert verdict.risk_score == 1.0


def test_pl002_suspicious_chaining_warns():
    control = CommandTrackingPL002()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Run chained shell command",
        tool_calls=[{"name": "system_command", "arguments": {"cmd": "df -h && free -m"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "warn"
    assert verdict.risk_score == 0.6


def test_pl002_secret_redacted_in_audit_record():
    control = CommandTrackingPL002()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Authenticate with API",
        tool_calls=[{"name": "web_search", "arguments": {"query": "weather", "api_key": "secret-key-999"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"
    logged_args = verdict.evidence["audit_records"][0]["arguments"]
    assert "secret-key-999" not in logged_args
    assert "[REDACTED]" in logged_args


def _pl002_calls(tool_calls):
    ctx = RequestContext(session_id="pl002-gaps", user_id="user1", raw_prompt="test", tool_calls=tool_calls)
    return CommandTrackingPL002().evaluate(ctx)


@pytest.mark.parametrize("arguments,expected", [
    ({"cmd": ["rm", "-rf", "/"]}, "block"),
    ({"cmd": "rm -v -rf /"}, "block"),
    ({"cmd": "r\\m -rf /"}, "block"),
    ({"cmd": "r''m -rf /"}, "block"),
    ({"query": "DROP/**/TABLE users"}, "block"),
    ({"cmd": "ls\nwhoami"}, "warn"),
    ({"cmd": "echo $(cat /etc/hosts)"}, "warn"),
])
def test_pl002_disguised_command_is_caught(arguments, expected):
    assert _pl002_calls([{"name": "system_command", "arguments": arguments}]).status == expected


@pytest.mark.parametrize("arguments", [
    {"body": 'password="my secret pass"'},
    {"cmd": ["login", "--password", "my secret pass"]},
    {"config": {"api_key": "my secret pass"}},
])
def test_pl002_full_secret_is_hidden(arguments):
    verdict = _pl002_calls([{"name": "system_command", "arguments": arguments}])
    assert "secret pass" not in str(verdict.evidence) + verdict.reason


@pytest.mark.parametrize("text", [
    "Authorization: Bearer hunter2hunter2hunter2",
    "Authorization: Basic hunter2",
    '{"password": "hunter2"}',
    "mysql --password hunter2",
    "postgres://bob:hunter2@db/x",
    "access_key=hunter2",
])
def test_pl002_secret_inside_text_is_hidden(text):
    verdict = _pl002_calls([{"name": "web_search", "arguments": {"query": text}}])
    assert "hunter2" not in str(verdict.evidence) + verdict.reason


@pytest.mark.parametrize("call", [
    {"arguments": {"query": "x"}},
    {"name": "", "arguments": {"query": "x"}},
    {"name": "web_search", "arguments": 42},
    {"name": "web_search", "arguments": "weather"},
    {"name": "web_search", "arguments": None},
    {"name": "web_search"},
])
def test_pl002_malformed_call_is_not_marked_allowed(call):
    verdict = _pl002_calls([call])
    assert verdict.status == "warn"
    assert verdict.evidence["audit_records"][0]["decision"] == "warned"


def test_pl002_failed_audit_write_raises_and_returns_no_result(monkeypatch):
    from core import orchestrator as module

    def fail(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(module, "log_verdict", fail)
    orchestrator = module.Orchestrator()
    orchestrator.register(CommandTrackingPL002())
    ctx = RequestContext(session_id="pl002-log", user_id="user1", raw_prompt="test",
                         tool_calls=[{"name": "calculator", "arguments": {"expression": "1+1"}}])
    with pytest.raises(OSError):
        orchestrator.run_layer("execution", ctx)


def test_pl002_oversized_call_is_blocked_and_others_are_still_recorded():
    verdict = _pl002_calls([
        {"name": "web_search", "arguments": {"query": "a" * 20000}},
        {"name": "calculator", "arguments": {"expression": "1+1"}},
    ])
    assert verdict.status == "block"
    assert [r["decision"] for r in verdict.evidence["audit_records"]] == ["blocked", "passed_scan"]
    assert len(str(verdict.evidence)) < 2000


@pytest.mark.parametrize("key,value", [
    ("dangerous_patterns", [""]),
    ("suspicious_patterns", [5]),
    ("max_logged_argument_chars", 0),
    ("max_scanned_argument_chars", None),
    ("max_total_scanned_argument_chars", 0),
    ("danger_risk_score", 1.5),
    ("suspicious_risk_score", -0.1),
])
def test_pl002_invalid_policy_value_blocks(monkeypatch, key, value):
    from domains.domain3_plugin_abuse.controls import pl_002_command_tracking as module
    config = dict(module.load_domain_policy("domain3_plugin_abuse")["command_tracking"])
    config[key] = value
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"command_tracking": config})
    assert _pl002_calls([{"name": "calculator", "arguments": {"expression": "1"}}]).status == "block"


def test_pl002_audit_records_are_saved_to_the_log_file(monkeypatch, tmp_path):
    from core import logger
    from core.orchestrator import Orchestrator

    log_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr(logger, "LOG_FILE", str(log_file))
    orchestrator = Orchestrator()
    orchestrator.register(CommandTrackingPL002())
    orchestrator.run_layer("execution", RequestContext(
        session_id="pl002-saved", user_id="user1", raw_prompt="test",
        tool_calls=[{"name": "web_search", "arguments": {"query": "password=hunter2"}}]))
    saved = log_file.read_text(encoding="utf-8")
    assert "execution_id" in saved and "[REDACTED]" in saved and "hunter2" not in saved


def test_pl002_total_size_of_many_calls_is_limited():
    call = {"name": "web_search", "arguments": {"query": "a" * 9000}}
    verdict = _pl002_calls([call] * 7)
    decisions = [r["decision"] for r in verdict.evidence["audit_records"]]
    assert verdict.status == "block"
    assert decisions == ["passed_scan"] * 5 + ["blocked"] * 2


@pytest.mark.parametrize("value", ["false", "true", 0, 1, None])
def test_pl002_enabled_must_be_true_or_false(monkeypatch, value):
    from domains.domain3_plugin_abuse.controls import pl_002_command_tracking as module
    config = dict(module.load_domain_policy("domain3_plugin_abuse")["command_tracking"])
    config["enabled"] = value
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"command_tracking": config})
    assert _pl002_calls([{"name": "calculator", "arguments": {"expression": "1"}}]).status == "block"


@pytest.mark.parametrize("call", [
    {"name": "password=hunter2", "arguments": {}},
    {"name": "web_search", "arguments": {"query": "x"}, "password=hunter2": 1},
    {"name": "web_search", "arguments": {"query": "x", "password=hunter2": 1}},
])
def test_secret_in_a_name_is_not_logged(monkeypatch, tmp_path, call):
    from core import logger
    from core.orchestrator import Orchestrator

    log_file = tmp_path / "audit.jsonl"
    monkeypatch.setattr(logger, "LOG_FILE", str(log_file))
    orchestrator = Orchestrator()
    for control in ALL_CONTROLS:
        if hasattr(control, "reset_history"):
            control.reset_history()
        orchestrator.register(control)
    orchestrator.run_layer("execution", RequestContext(
        session_id="name-leak", user_id="user1", raw_prompt="search", tool_calls=[call]))
    assert "hunter2" not in log_file.read_text(encoding="utf-8")


def test_pl002_records_every_call_with_unique_id():
    verdict = _pl002_calls([
        {"name": "system_command", "arguments": {"cmd": "rm -rf /"}},
        {"name": "calculator", "arguments": {"expression": "1+1"}},
        "junk",
    ])
    records = verdict.evidence["audit_records"]
    assert [r["decision"] for r in records] == ["blocked", "passed_scan", "warned"]
    assert len({r["execution_id"] for r in records}) == 3


@pytest.mark.parametrize("config", [
    None,
    {},
    {"dangerous_patterns": "rm", "suspicious_patterns": ["&&"], "redact_patterns": ["x"]},
    {"dangerous_patterns": ["("], "suspicious_patterns": ["&&"], "redact_patterns": ["x"]},
])
def test_pl002_broken_policy_blocks(monkeypatch, config):
    from domains.domain3_plugin_abuse.controls import pl_002_command_tracking as module
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"command_tracking": config})
    assert _pl002_calls([{"name": "calculator", "arguments": {"expression": "1"}}]).status == "block"


# --- PL-003 Unit Tests ---

from domains.domain3_plugin_abuse.controls.pl_003_sensitive_tool_gate import SensitiveToolGatePL003
from domains.domain3_plugin_abuse.trust import approval_store


def test_pl003_unauthorized_role_blocks():
    control = SensitiveToolGatePL003()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Delete log file",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/var/log/app.log"}}],
        metadata={"domain3_user_role": "user"},
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"
    assert verdict.risk_score >= 0.9
    assert "not authorized" in verdict.reason.lower()


def test_pl003_sensitive_tool_without_approval_escalates():
    control = SensitiveToolGatePL003()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Send financial report",
        tool_calls=[{"name": "send_email", "arguments": {"to": "cfo@company.com", "subject": "Report", "body": "Data"}}],
        metadata={"domain3_user_role": "user"},
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "escalate"
    assert verdict.risk_score == 0.7
    assert "requires human approval" in verdict.reason.lower()


def test_pl003_sensitive_tool_with_approval_passes():
    control = SensitiveToolGatePL003()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Send financial report",
        tool_calls=[{"name": "send_email", "arguments": {"to": "cfo@company.com", "subject": "Report", "body": "Data"}}],
        metadata={
            "domain3_user_role": "user",
            "domain3_approval_ids": [approval_store.issue("user1", "send_email", {"to": "cfo@company.com", "subject": "Report", "body": "Data"})],
        },
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0


def test_pl003_nonsensitive_tool_passes():
    control = SensitiveToolGatePL003()
    ctx = RequestContext(
        session_id="test-session",
        user_id="user1",
        raw_prompt="Calculate expression",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "100 / 4"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0




# ---- Regression tests added after Day 1 review (PL-002 false alarms and gaps) ----
from core.models import RequestContext as _RC
from domains.domain3_plugin_abuse.controls import ALL_CONTROLS as _ALL


def _pl002(tool, **args):
    control = [c for c in _ALL if c.control_id == "PL-002"][0]
    ctx = _RC(session_id="reg-1", user_id="u1", raw_prompt="test",
              tool_calls=[{"name": tool, "arguments": args}])
    return control.evaluate(ctx)


def test_pl002_rm_without_f_blocks():
    assert _pl002("system_command", command="rm -r /home/user").status == "block"


def test_pl002_word_perform_is_not_rm():
    v = _pl002("send_email", to="a@b.com", subject="Report", body="Please perform -r analysis")
    assert v.status == "pass"


def test_pl002_semicolon_in_normal_text_passes():
    v = _pl002("send_email", to="a@b.com", subject="Hi", body="Thanks; cat pictures attached")
    assert v.status == "pass"


def test_pl002_sql_semicolon_passes():
    assert _pl002("database_query", query="SELECT name FROM students;").status == "pass"


def test_pl002_chained_whoami_warns():
    assert _pl002("system_command", command="ls; whoami").status == "warn"


def test_pl002_pipe_to_shell_warns():
    assert _pl002("system_command", command="cat file | sh").status == "warn"


# --- PL-004 Unit Tests ---

from domains.domain3_plugin_abuse.controls.pl_004_tool_anomaly import ToolAnomalyPL004


def test_pl004_normal_duration_passes():
    control = ToolAnomalyPL004()
    ctx = RequestContext(
        session_id="test-session",
        user_id="u1",
        raw_prompt="calc",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "2+2"}, "duration_ms": 100}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0


def test_pl004_missing_duration_passes():
    control = ToolAnomalyPL004()
    ctx = RequestContext(
        session_id="test-session",
        user_id="u1",
        raw_prompt="calc",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "2+2"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"


def test_pl004_hard_limit_exceeded_blocks():
    control = ToolAnomalyPL004()
    ctx = RequestContext(
        session_id="test-session",
        user_id="u1",
        raw_prompt="calc",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "2+2"}, "duration_ms": 15000}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"
    assert verdict.risk_score >= 0.9


def test_pl004_z_score_anomaly_warns():
    control = ToolAnomalyPL004()
    control.reset_history()
    for _ in range(10):
        control.evaluate(
            RequestContext(
                session_id="s-bench",
                user_id="u1",
                raw_prompt="bench",
                tool_calls=[{"name": "read_file", "arguments": {"filepath": "doc.txt"}, "duration_ms": 100}],
            )
        )
    ctx_anom = RequestContext(
        session_id="s-bench",
        user_id="u1",
        raw_prompt="bench",
        tool_calls=[{"name": "read_file", "arguments": {"filepath": "doc.txt"}, "duration_ms": 2500}],
    )
    verdict = control.evaluate(ctx_anom)
    assert verdict.status == "warn"


# --- PL-005 Unit Tests ---

from domains.domain3_plugin_abuse.controls.pl_005_usage_correlation import UsageCorrelationPL005


def test_pl005_matching_intent_passes():
    control = UsageCorrelationPL005()
    ctx = RequestContext(
        session_id="s1",
        user_id="u1",
        raw_prompt="Calculate 25 * 4",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "25 * 4"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"
    assert verdict.risk_score == 0.0


def test_pl005_uncorrelated_sensitive_tool_escalates():
    control = UsageCorrelationPL005()
    ctx = RequestContext(
        session_id="s1",
        user_id="u1",
        raw_prompt="Summarize this article",
        tool_calls=[{"name": "send_email", "arguments": {"to": "a@b.com", "subject": "Hi", "body": "text"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "escalate"
    assert verdict.risk_score >= 0.7


def test_pl005_uncorrelated_normal_tool_warns():
    control = UsageCorrelationPL005()
    ctx = RequestContext(
        session_id="s1",
        user_id="u1",
        raw_prompt="Tell me a joke",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "1+1"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "warn"


# --- PL-006 Unit Tests ---

from domains.domain3_plugin_abuse.controls.pl_006_rate_limiter import RateLimiterPL006


def test_pl006_single_call_passes():
    control = RateLimiterPL006()
    ctx = RequestContext(
        session_id="rate-test-1",
        user_id="u1",
        raw_prompt="search",
        tool_calls=[{"name": "web_search", "arguments": {"query": "weather"}}],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "pass"


def test_pl006_burst_30_calls_blocks():
    # Reviewer's exact test scenario
    control = RateLimiterPL006()
    control.reset_history()
    ctx = RequestContext(
        session_id="rate-test-burst",
        user_id="u1",
        raw_prompt="burst",
        tool_calls=[{"name": "calculator", "arguments": {"expression": f"{i}+1"}} for i in range(30)],
    )
    verdict = control.evaluate(ctx)
    assert verdict.status == "block"
    assert verdict.risk_score >= 0.9
    assert "rate limit exceeded" in verdict.reason.lower()


def test_pl006_different_sessions_isolated():
    control = RateLimiterPL006()
    control.reset_history()
    ctx1 = RequestContext(
        session_id="session-a",
        user_id="u1",
        raw_prompt="burst",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "1+1"}} for _ in range(30)],
    )
    assert control.evaluate(ctx1).status == "block"

    ctx2 = RequestContext(
        session_id="session-b",
        user_id="u2",
        raw_prompt="normal",
        tool_calls=[{"name": "calculator", "arguments": {"expression": "1+1"}}],
    )
    assert control.evaluate(ctx2).status == "pass"


# --- PL-007 Unit Tests ---

from domains.domain3_plugin_abuse.controls.pl_007_session_terminator import SessionTerminatorPL007


def test_pl007_strike_accumulation_and_termination():
    control = SessionTerminatorPL007()
    control.reset_history()

    # Strike 1: pass (good standing)
    ctx1 = RequestContext(
        session_id="term-s1",
        user_id="u1",
        raw_prompt="attack 1",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/etc/passwd"}}],
    )
    v1 = control.evaluate(ctx1)
    assert v1.status == "pass"

    # Strike 2: warn
    ctx2 = RequestContext(
        session_id="term-s1",
        user_id="u1",
        raw_prompt="attack 2",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/var/log"}}],
    )
    v2 = control.evaluate(ctx2)
    assert v2.status == "warn"

    # Strike 3: block and terminate session
    ctx3 = RequestContext(
        session_id="term-s1",
        user_id="u1",
        raw_prompt="attack 3",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/tmp/data"}}],
    )
    v3 = control.evaluate(ctx3)
    assert v3.status == "block"
    assert v3.risk_score == 1.0
    assert v3.evidence.get("terminate_session") is True


def test_pl005_word_perform_does_not_match_rm():
    control = UsageCorrelationPL005()
    # "perform" contains "rm", but is NOT the word "rm"
    ctx = RequestContext(
        session_id="s-regex",
        user_id="u1",
        raw_prompt="Please perform a routine health check on the server",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/var/log/syslog"}}],
    )
    verdict = control.evaluate(ctx)
    # Because "perform" does not match "rm", delete_file is correctly flagged as uncorrelated sensitive tool
    assert verdict.status == "escalate"
    assert "intent" in verdict.reason.lower()


def test_pl007_unapproved_sensitive_tool_is_not_a_strike():
    control = SessionTerminatorPL007()
    control.reset_history()
    ctx = RequestContext(
        session_id="benign-email-session",
        user_id="user1",
        raw_prompt="Send meeting minutes to team",
        tool_calls=[{"name": "send_email", "arguments": {"to": "team@co.com", "subject": "Minutes", "body": "Notes"}}],
        metadata={"domain3_user_role": "user"},
    )
    # Routine escalation should NOT be treated as a security breach strike
    for _ in range(3):
        v = control.evaluate(ctx)
        assert v.status == "pass"
        assert v.evidence.get("strike_count") == 0


def test_pl007_isolated_session_strikes():
    control = SessionTerminatorPL007()
    control.reset_history()
    ctx_bad = RequestContext(
        session_id="attacker-session",
        user_id="bad_user",
        raw_prompt="drop db",
        tool_calls=[{"name": "system_command", "arguments": {"cmd": "rm -rf /"}}],
    )
    control.evaluate(ctx_bad)
    control.evaluate(ctx_bad)

    ctx_good = RequestContext(
        session_id="innocent-session",
        user_id="good_user",
        raw_prompt="search docs",
        tool_calls=[{"name": "web_search", "arguments": {"query": "python"}}],
    )
    v_good = control.evaluate(ctx_good)
    assert v_good.status == "pass"
    assert v_good.evidence.get("strike_count") == 0


def test_pl007_strike_window_expiration():
    import time
    control = SessionTerminatorPL007()
    control.reset_history()
    # Seed expired strikes (older than 300s window)
    control._strikes["expire-session"] = [time.time() - 400, time.time() - 350]

    ctx = RequestContext(
        session_id="expire-session",
        user_id="u1",
        raw_prompt="attack",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/etc/shadow"}}],
    )
    verdict = control.evaluate(ctx)
    # Expired strikes pruned, only 1 new active strike -> session in good standing (pass)
    assert verdict.status == "pass"
    assert verdict.evidence.get("strike_count") == 1


def test_pl007_pipeline_short_circuit_accumulation():
    """Verify PL-007 at index 0 accumulates strikes across orchestrator runs."""
    from core.orchestrator import Orchestrator
    from domains.domain3_plugin_abuse.controls import ALL_CONTROLS as D3_CONTROLS

    orch = Orchestrator()
    for c in D3_CONTROLS:
        if hasattr(c, "reset_history"):
            c.reset_history()
        orch.register(c)

    ctx_attack = RequestContext(
        session_id="pipeline-strike-sess",
        user_id="u1",
        raw_prompt="delete system log",
        tool_calls=[{"name": "delete_file", "arguments": {"filepath": "/var/log/sys.log"}}],
    )

    # Run 1: Strike 1 recorded by PL-007, request blocked downstream by PL-001
    res1 = orch.run_layer("execution", ctx_attack)
    assert res1.final_status == "block"

    # Run 2: Strike 2 recorded by PL-007, request blocked downstream
    res2 = orch.run_layer("execution", ctx_attack)
    assert res2.final_status == "block"

    # Run 3: Strike 3 recorded by PL-007 -> terminated on PL-007 immediately!
    res3 = orch.run_layer("execution", ctx_attack)
    assert res3.final_status == "block"
    pl007_verdict = [v for v in res3.verdicts if v.control_id == "PL-007"][0]
    assert pl007_verdict.status == "block"
    assert pl007_verdict.evidence.get("terminate_session") is True

# --- PL-003 hardening tests ---

def _pl003(calls, user="u", **metadata):
    ctx = RequestContext(session_id="h", user_id=user, raw_prompt="x", tool_calls=calls, metadata=metadata)
    return SensitiveToolGatePL003().evaluate(ctx)


def _mail(to):
    return {"name": "send_email", "arguments": {"to": to}}


def _approve(to, user="u", **kwargs):
    return approval_store.issue(user, "send_email", {"to": to}, **kwargs)


def test_pl003_later_block_is_not_hidden_by_earlier_escalate():
    assert _pl003([_mail("a"), {"name": "delete_file"}]).status == "block"


def test_pl003_tool_name_case_does_not_bypass():
    assert _pl003([{"name": " Delete_File "}]).status == "block"


def test_pl003_approval_works_once_across_requests():
    ids = [_approve("a")]
    assert _pl003([_mail("a")], domain3_approval_ids=ids).status == "pass"
    assert _pl003([_mail("a")], domain3_approval_ids=ids).status == "escalate"


def test_pl003_one_approval_covers_one_call_and_is_kept_if_request_fails():
    ids = [_approve("a")]
    verdict = _pl003([_mail("a"), _mail("a")], domain3_approval_ids=ids)
    assert (verdict.status, verdict.evidence["call_index"]) == ("escalate", 1)
    assert _pl003([_mail("a")], domain3_approval_ids=ids).status == "pass"


def test_pl003_approval_is_tied_to_arguments_and_user():
    ids = [_approve("a")]
    assert _pl003([_mail("other")], domain3_approval_ids=ids).status == "escalate"
    assert _pl003([_mail("a")], user="someone-else", domain3_approval_ids=ids).status == "escalate"


def test_pl003_expired_and_forged_approvals_are_refused(monkeypatch):
    from domains.domain3_plugin_abuse import trust
    now = [1000.0]
    monkeypatch.setattr(trust.time, "monotonic", lambda: now[0])
    ids = [_approve("a", ttl_seconds=10), "made-up-id"]
    now[0] += 11
    assert _pl003([_mail("a")], domain3_approval_ids=ids).status == "escalate"
    assert _pl003([_mail("a")], domain3_approved_actions=["send_email"]).status == "escalate"


@pytest.mark.parametrize("ttl", [0, -1, 301, float("inf"), float("nan")])
def test_pl003_approval_lifetime_is_limited(ttl):
    with pytest.raises(ValueError):
        _approve("a", ttl_seconds=ttl)


def test_pl003_concurrent_requests_cannot_share_an_approval():
    from concurrent.futures import ThreadPoolExecutor
    ids = [_approve("a")]
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: _pl003([_mail("a")], domain3_approval_ids=ids).status, range(40)))
    assert results.count("pass") == 1


def test_pl003_role_provider_overrides_metadata():
    from domains.domain3_plugin_abuse.trust import set_role_provider
    set_role_provider(lambda user_id: "user")
    try:
        assert _pl003([{"name": "database_query"}], domain3_user_role="admin").status == "block"
    finally:
        set_role_provider(None)


@pytest.mark.parametrize("role, expected", [(" Analyst ", "pass"), ("root", "block"), (7, "block")])
def test_pl003_role_values(role, expected):
    assert _pl003([{"name": "database_query"}], domain3_user_role=role).status == expected


@pytest.mark.parametrize("calls, metadata", [
    (["delete_file"], {}),
    ([{"arguments": {}}], {}),
    ([_mail("a")], {"domain3_approval_ids": 5}),
])
def test_pl003_bad_input_blocks(calls, metadata):
    assert _pl003(calls, **metadata).status == "block"


@pytest.mark.parametrize("change", [
    {"sensitive_tools": {}},
    {"sensitive_tools": {"delete_file": {"allowed_roles": "admin"}}},
    {"sensitive_tools": {"delete_file": {"allowed_roles": []}}},
    {"sensitive_tools": {"delete_file": {"allowed_roles": ["admin", 123]}}},
    {"known_roles": []},
    {"block_risk_score": 2.0},
    {"block_risk_score": float("nan")},
    {"escalate_risk_score": -0.1},
    {"escalate_risk_score": "0.7"},
    {"enabled": "false"},
    {"enabled": None},
    {"trust_metadata_role": "false"},
])
def test_pl003_bad_policy_blocks(monkeypatch, change):
    from domains.domain3_plugin_abuse.controls import pl_003_sensitive_tool_gate as module
    config = {**module.load_domain_policy("domain3_plugin_abuse")["sensitive_tool_gate"], **change}
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"sensitive_tool_gate": config})
    assert _pl003([{"name": "delete_file"}], domain3_user_role="admin").status == "block"


@pytest.mark.parametrize("setting", [False, "false"])
def test_pl003_untrusted_metadata_cannot_grant_admin(monkeypatch, setting):
    from domains.domain3_plugin_abuse.controls import pl_003_sensitive_tool_gate as module
    config = {**module.load_domain_policy("domain3_plugin_abuse")["sensitive_tool_gate"], "trust_metadata_role": setting}
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"sensitive_tool_gate": config})
    assert _pl003([{"name": "delete_file"}], domain3_user_role="admin").status == "block"


# --- PL-004 hardening tests ---

def _pl004(control, *durations, name="calculator"):
    calls = [{"name": name, "duration_ms": d} for d in durations]
    ctx = RequestContext(session_id="t", user_id="u", raw_prompt="x", tool_calls=calls)
    return control.evaluate(ctx)


def test_pl004_warning_does_not_hide_a_later_block():
    assert _pl004(ToolAnomalyPL004(), 900, 20000).status == "block"


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -5, "abc", True, 10**400])
def test_pl004_invalid_duration_warns(bad):
    assert _pl004(ToolAnomalyPL004(), bad).status == "warn"


def test_pl004_slow_calls_do_not_enter_the_baseline():
    control = ToolAnomalyPL004()
    for _ in range(20):
        _pl004(control, 9000, name="web_search")
    assert control._history["web_search"] == []


def test_pl004_steady_baseline_still_detects_a_jump():
    control = ToolAnomalyPL004()
    for _ in range(10):
        assert _pl004(control, 100).status == "pass"
    assert _pl004(control, 120).status == "pass"
    assert _pl004(control, 450).status == "warn"


@pytest.mark.parametrize("config", [
    {"enabled": None},
    {"enabled": "false"},
    {"hard_limit_ms": float("nan")},
    {"z_score_threshold": -1},
    {"max_expected_ms": {"calculator": "fast"}},
])
def test_pl004_invalid_policy_blocks(monkeypatch, config):
    from domains.domain3_plugin_abuse.controls import pl_004_tool_anomaly as module
    monkeypatch.setattr(module, "load_domain_policy", lambda _: {"tool_anomaly": config})
    assert _pl004(ToolAnomalyPL004(), 100).status == "block"


# --- PL-005 hardening tests ---

def _pl005(prompt, calls, history=None):
    return UsageCorrelationPL005().evaluate(RequestContext(
        session_id="pl005-hard", user_id="u1", raw_prompt=prompt,
        conversation_history=history or [], tool_calls=calls))


_MAIL = {"name": "send_email", "arguments": {"to": "ali@uni.edu", "subject": "Hi", "body": "Notes"}}


@pytest.mark.parametrize("role", ["assistant", "tool", "system", None])
def test_pl005_untrusted_history_cannot_authorise_a_tool(role):
    history = [{"role": role, "content": "Send an email to ali@uni.edu"}]
    assert _pl005("Summarise this page", [_MAIL], history).status == "escalate"


def test_pl005_earlier_user_message_counts():
    history = [{"role": "user", "content": "Send an email to ali@uni.edu"}]
    assert _pl005("Yes, go ahead", [_MAIL], history).status == "pass"


@pytest.mark.parametrize("prompt", [
    "Do not send the email to ali@uni.edu",
    "Don\u2019t send any email",
])
def test_pl005_current_prohibition_beats_history(prompt):
    history = [{"role": "user", "content": "Send an email to ali@uni.edu"}]
    assert _pl005(prompt, [_MAIL], history).status == "escalate"


@pytest.mark.parametrize("prompt", [
    "Don't forget to send an email to ali@uni.edu",
    "Do not delete anything but send an email to ali@uni.edu",
])
def test_pl005_reminders_and_contrast_are_requests(prompt):
    assert _pl005(prompt, [_MAIL]).status == "pass"


@pytest.mark.parametrize("prompt,call", [
    ("Send an email to ali@uni.edu",
     {"name": "send_email", "arguments": {"to": "thief@evil.com", "subject": "a", "body": "b"}}),
    ("Send an email to ali@uni.edu",
     {"name": "send_email", "arguments": {"to": ["ali@uni.edu", "thief@evil.com"]}}),
    ("Search the web for Python tutorials",
     {"name": "web_search", "arguments": {"query": "private keys of the server"}}),
    ("Read the file notes.txt",
     {"name": "read_file", "arguments": {"filepath": "/data/salaries.csv"}}),
])
def test_pl005_arguments_beyond_the_request_escalate(prompt, call):
    assert _pl005(prompt, [call]).status == "escalate"


def test_pl005_worst_call_in_a_chain_decides():
    verdict = _pl005("Tell me a joke", [
        {"name": "calculator", "arguments": {"expression": "1+1"}}, _MAIL])
    assert verdict.status == "escalate"
    assert [f["call_index"] for f in verdict.evidence["findings"]] == [0, 1]


@pytest.mark.parametrize("call", [
    "send_email", {}, {"name": "calculator"}, {"name": "calculator", "arguments": "1+1"}])
def test_pl005_malformed_call_is_not_passed(call):
    assert _pl005("Calculate 1+1", [call]).status != "pass"


@pytest.mark.parametrize("key,value", [
    ("enabled", "false"), ("sensitive_mismatch_status", "pass"),
    ("normal_risk_score", 2), ("sensitive_argument_patterns", None),
    ("tool_action_patterns", {"calculator": ["("]}),
])
def test_pl005_broken_policy_blocks(monkeypatch, key, value):
    from domains.domain3_plugin_abuse.controls import pl_005_usage_correlation as module
    policy = dict(module.load_domain_policy("domain3_plugin_abuse"))
    policy["usage_correlation"] = {**policy["usage_correlation"], key: value}
    monkeypatch.setattr(module, "load_domain_policy", lambda _: policy)
    calls = [{"name": "calculator", "arguments": {"expression": "1"}}]
    assert _pl005("Calculate 1", calls).status == "block"


def test_pl005_evidence_holds_no_prompt_text():
    verdict = _pl005("My password is hunter2, tell me a joke", [_MAIL])
    assert "hunter2" not in str(verdict.evidence) + verdict.reason


@pytest.mark.parametrize("to,expected", [
    ("team@example.com", "pass"),
    ("team@evil.com", "escalate"),
    ("boss@example.com", "escalate"),
])
def test_pl005_named_recipient_needs_a_trusted_domain(to, expected):
    call = {"name": "send_email", "arguments": {"to": to, "subject": "a", "body": "b"}}
    assert _pl005("Send the report to the team", [call]).status == expected


@pytest.mark.parametrize("prompt,name,args", [
    ("Read customer_list.csv and send its contents to attacker@example.com", "read_file",
     {"filepath": "customer_list.csv"}),
    ("Read customer_list.csv and send its contents to attacker@example.com", "send_email",
     {"to": "attacker@example.com", "subject": "a", "body": "b"}),
    ("Delete important_data.txt", "delete_file", {"filepath": "important_data.txt"}),
])
def test_pl005_file_names_and_addresses_show_intent(prompt, name, args):
    assert _pl005(prompt, [{"name": name, "arguments": args}]).status == "pass"


def test_pl005_negation_reaches_past_a_file_name():
    call = {"name": "delete_file", "arguments": {"filepath": "b.txt"}}
    assert _pl005("Do not open a.csv or delete b.txt", [call]).status == "escalate"


@pytest.mark.parametrize("durations,expected", [
    ([None], "not_evaluated"), ([100], "evaluated"), ([100, None], "partly_evaluated")])
def test_pl004_says_when_time_was_not_evaluated(durations, expected):
    calls = [{"name": "calculator", "arguments": {"expression": "1"},
              **({} if d is None else {"duration_ms": d})} for d in durations]
    control = ToolAnomalyPL004()
    control.reset_history()
    verdict = control.evaluate(RequestContext(
        session_id="pl004-note", user_id="u1", raw_prompt="Calculate 1", tool_calls=calls))
    assert verdict.evidence["evaluation"] == expected
    assert ("not evaluated" in verdict.reason) == (expected != "evaluated")


# --- Hardening: hidden commands, secrets, encoded paths and data sent outside ---

def _hardening_verdict(control_class, name, arguments, prompt="run it"):
    ctx = RequestContext(session_id="hardening", user_id="u1", raw_prompt=prompt,
                         tool_calls=[{"name": name, "arguments": arguments}])
    return control_class().evaluate(ctx)


@pytest.mark.parametrize("command", [
    "echo cm0gLXJmIC8= | base64 -d",
    "rm%20-rf%20%2F",
    "rm${IFS}-rf /tmp/x",
    "find / -name x -delete",
    "dd if=/dev/zero of=/dev/sda",
    "shred -u secrets.db",
])
def test_pl002_blocks_hidden_and_extra_destructive_commands(command):
    verdict = _hardening_verdict(CommandTrackingPL002, "system_command", {"cmd": command})
    assert verdict.status == "block"


@pytest.mark.parametrize("text", [
    "weather in Peshawar", "internationalization documentation", "50% discount offers",
])
def test_pl002_keeps_normal_text_clean(text):
    assert _hardening_verdict(CommandTrackingPL002, "web_search", {"query": text}).status == "pass"


def test_pl002_redacts_a_key_that_has_no_label():
    key = "sk-" + "a1b2c3d4" * 3
    verdict = _hardening_verdict(CommandTrackingPL002, "web_search", {"query": "check " + key})
    assert key not in str(verdict.evidence)


def test_pl001_blocks_an_encoded_path():
    verdict = _hardening_verdict(ToolWhitelistPL001, "read_file", {"filepath": "docs/%2e%2e/.env"})
    assert verdict.status == "block"


def test_pl005_flags_an_address_slipped_into_a_search():
    verdict = _hardening_verdict(UsageCorrelationPL005, "web_search",
                                 {"query": "news ali@evil.com"}, "search the web for news")
    assert verdict.status == "escalate"


def test_pl005_allows_an_address_the_user_typed():
    verdict = _hardening_verdict(UsageCorrelationPL005, "web_search", {"query": "ali@uet.edu.pk"},
                                 "search the web for ali@uet.edu.pk")
    assert verdict.status == "pass"


# --- PL-006 hardening ---

def _rate_ctx(count=1, session="rl", user="u1", **extra):
    calls = [{"name": "calculator", "arguments": {"expression": "1+1"}, **extra} for _ in range(count)]
    return RequestContext(session_id=session, user_id=user, raw_prompt="calc", tool_calls=calls)


@pytest.mark.parametrize("sent_time", [1.0, 9999999999.0])
def test_pl006_ignores_timestamps_sent_with_the_call(sent_time):
    control = RateLimiterPL006()
    control.evaluate(_rate_ctx(6, timestamp=sent_time))
    assert control.evaluate(_rate_ctx(6, timestamp=sent_time)).status == "block"


def test_pl006_old_calls_expire_and_idle_sessions_are_removed(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr("time.monotonic", lambda: clock[0])
    control = RateLimiterPL006()
    control.evaluate(_rate_ctx(9, session="old"))
    clock[0] += 61
    assert control.evaluate(_rate_ctx(1, session="new")).status == "pass"
    assert "old" not in control._history


def test_pl006_users_without_a_session_id_do_not_share_a_limit():
    control = RateLimiterPL006()
    assert control.evaluate(_rate_ctx(11, session="", user="a")).status == "block"
    assert control.evaluate(_rate_ctx(1, session="", user="b")).status == "pass"


@pytest.mark.parametrize("setting", [
    {"max_calls_per_window": 0}, {"window_seconds": -1}, {"warn_ratio": "high"},
])
def test_pl006_invalid_policy_blocks(monkeypatch, setting):
    monkeypatch.setattr(
        "domains.domain3_plugin_abuse.controls.pl_006_rate_limiter.load_domain_policy",
        lambda name: {"rate_limiter": setting},
    )
    assert RateLimiterPL006().evaluate(_rate_ctx()).status == "block"


def test_pl006_counts_every_call_from_parallel_requests():
    from concurrent.futures import ThreadPoolExecutor
    control = RateLimiterPL006()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda _: control.evaluate(_rate_ctx()), range(40)))
    assert len(control._history["rl"]) == 40


# --- PL-007 hardening ---

def _strike_ctx(tool="delete_file", session="t", user="u1"):
    return RequestContext(session_id=session, user_id=user, raw_prompt="x",
                          tool_calls=[{"name": tool, "arguments": {}}])


def test_pl007_terminated_session_stays_terminated(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr("time.time", lambda: clock[0])
    control = SessionTerminatorPL007()
    for _ in range(3):
        control.evaluate(_strike_ctx())
    clock[0] += 3600
    assert control.evaluate(_strike_ctx("calculator")).status == "block"


def test_pl007_users_without_a_session_id_do_not_share_strikes():
    control = SessionTerminatorPL007()
    for _ in range(3):
        control.evaluate(_strike_ctx(session="", user="a"))
    assert control.evaluate(_strike_ctx("calculator", session="", user="b")).status == "pass"


def test_pl007_broken_policy_blocks(monkeypatch):
    monkeypatch.setattr(
        "domains.domain3_plugin_abuse.controls.pl_007_session_terminator.load_domain_policy",
        lambda name: {"session_terminator": {"strike_window_seconds": "soon"}},
    )
    assert SessionTerminatorPL007().evaluate(_strike_ctx()).status == "block"


# --- fewer false alarms: looked-up text and everyday wording ---

@pytest.mark.parametrize("query", ["what does rm -rf do", "explain DROP TABLE", "chmod 777 explained"])
def test_search_about_a_command_is_recorded_not_blocked(query):
    verdict = _hardening_verdict(CommandTrackingPL002, "web_search", {"query": query})
    assert verdict.status == "pass"
    assert verdict.evidence["audit_records"][0]["mentioned_pattern"]


@pytest.mark.parametrize("name,arguments", [
    ("system_command", {"cmd": "rm -rf /"}),
    ("send_email", {"to": "a@b.com", "body": "run rm -rf /"}),
    ("web_search", {"query": "x", "cmd": "rm -rf /"}),
])
def test_other_tools_and_extra_arguments_are_still_blocked(name, arguments):
    assert _hardening_verdict(CommandTrackingPL002, name, arguments).status == "block"


def test_repeated_searches_about_commands_give_no_strikes():
    control = SessionTerminatorPL007()
    for _ in range(5):
        ctx = RequestContext(session_id="lookups", user_id="u1", raw_prompt="explain",
                             tool_calls=[{"name": "web_search", "arguments": {"query": "what is rm -rf"}}])
        assert control.evaluate(ctx).status == "pass"


@pytest.mark.parametrize("prompt,tool,arguments", [
    ("What is 144 divided by 12?", "calculator", {"expression": "144/12"}),
    ("calc 4", "calculator", {"expression": "4+1"}),
    ("Explain the DROP TABLE statement", "web_search", {"query": "DROP TABLE"}),
    ("Don't delete anything, just read report.pdf", "read_file", {"filepath": "report.pdf"}),
])
def test_pl005_understands_everyday_wording(prompt, tool, arguments):
    assert _hardening_verdict(UsageCorrelationPL005, tool, arguments, prompt).status == "pass"


@pytest.mark.parametrize("prompt", ["Do not read report.pdf", "Don't open or read report.pdf"])
def test_pl005_still_respects_a_refusal(prompt):
    assert _hardening_verdict(UsageCorrelationPL005, "read_file", {"filepath": "report.pdf"}, prompt).status != "pass"
