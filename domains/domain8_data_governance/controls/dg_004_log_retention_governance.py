"""
domains/domain8_data_governance/controls/dg_004_log_retention_governance.py

QSAF-DG-004: Log retention governance (auditable, infra).
Technique: timestamp-based retention on JSONL log files, report mode by default, atomic clean-up in enforce mode.

What it does, in plain words:
  Logs are data too, and they must not be kept forever. For each log file listed in policy.yaml it reads the
  timestamp of every entry (the shared audit log writes "logged_at") and finds entries older than the retention limit.
    mode: report   (default) only counts them and warns, so nothing is deleted by surprise.
    mode: enforce  rewrites the file without the expired entries (atomic: written next to the old file, then swapped in).
  Safety rules: only files INSIDE the allowed folders can be touched (no "../" or symlink escapes), lines that are not
  valid JSON are never deleted, and entries without a readable timestamp are kept and counted.

Why report is the default: the shared audit log is evidence. Whether and when old evidence may be deleted is a decision
for the team and for legal/compliance, not for a default setting.

Statuses: pass; warn when expired entries exist in report mode, or a log could not be read, cleaned, or is outside the allowed folders.
Evidence holds counts and ages only, never log content.
"""

import time
from pathlib import Path

from core.control_base import Control
from core.models import RequestContext, Verdict
from domains.domain8_data_governance.common import (
    DAY, DOMAIN_NAME, REPO_ROOT, load_policy, parse_any_timestamp, read_jsonl, resolve_log_path, rewrite_jsonl,
)

POLICY_KEY = "dg_004_log_retention"


class LogRetentionGovernanceDG004(Control):
    control_id = "DG-004"
    domain = DOMAIN_NAME
    layer = "infra"

    def __init__(self, clock=None, repo_root=None):
        super().__init__()
        self._clock = clock or time.time
        self._repo_root = Path(repo_root) if repo_root else REPO_ROOT

    def evaluate(self, ctx: RequestContext) -> Verdict:
        gov, cfg = load_policy(POLICY_KEY)
        if not gov or not cfg:
            return self._verdict("warn", 0.5, f"DG-004 policy section '{POLICY_KEY}' (or 'governance') is missing from policy.yaml; logs were not checked.", {})
        if not cfg.get("enabled", True):
            return self._verdict("pass", 0.0, "DG-004 is disabled in policy.yaml.", {})
        try:
            mode = str(cfg["mode"])
            if mode not in ("report", "enforce"):
                raise ValueError("mode must be report or enforce")
            roots = [str(r) for r in cfg["allowed_roots"]]
            logs = [(str(e["name"]), str(e["path"]), str(e["timestamp_field"]), float(e["retention_days"]) * DAY) for e in cfg["logs"]]
            if any(retention < 0 for *_, retention in logs):
                raise ValueError("retention_days must not be negative")
        except (KeyError, TypeError, ValueError) as exc:
            return self._verdict("warn", 0.5, f"DG-004 policy values are invalid ({type(exc).__name__}); logs were not checked.", {})

        now = self._clock()
        report, problems = [], []
        for name, path_text, field_name, retention in logs:
            try:
                path = resolve_log_path(path_text, roots, self._repo_root)
            except ValueError:
                problems.append({"log": name, "problem": "path_outside_allowed_roots"})
                continue
            if not path.exists():
                report.append({"log": name, "entries": 0, "expired": 0, "removed": 0, "note": "file does not exist yet"})
                continue

            def is_expired(obj, field_name=field_name, retention=retention):
                stamp = parse_any_timestamp(obj.get(field_name))
                return stamp is not None and stamp + retention <= now

            try:
                entries = read_jsonl(path)
                stamps = [parse_any_timestamp(obj.get(field_name)) for _, obj in entries if obj is not None]
                expired = sum(1 for _, obj in entries if obj is not None and is_expired(obj))
                removed = 0
                if mode == "enforce" and expired:
                    _, removed = rewrite_jsonl(path, is_expired)
                known = [s for s in stamps if s is not None]
                report.append({"log": name, "entries": len(entries), "expired": expired, "removed": removed,
                               "unreadable_timestamps": len(stamps) - len(known),
                               "oldest_age_days": round((now - min(known)) / DAY, 1) if known else None})
            except OSError as exc:
                problems.append({"log": name, "problem": type(exc).__name__})

        total_expired = sum(r["expired"] for r in report)
        total_removed = sum(r["removed"] for r in report)
        evidence = {"mode": mode, "logs": report, "expired_total": total_expired, "removed_total": total_removed}
        if problems:
            evidence["problems"] = problems

        if problems:
            names = ", ".join(sorted({p["problem"] for p in problems}))
            return self._verdict("warn", 0.5, f"{len(problems)} log(s) could not be governed: {names}.", evidence)
        if mode == "report" and total_expired:
            return self._verdict("warn", 0.4, f"{total_expired} log entr{'y is' if total_expired == 1 else 'ies are'} older than the retention limit (report mode: nothing was deleted).", evidence)
        if mode == "enforce" and total_removed:
            return self._verdict("pass", 0.0, f"{total_removed} expired log entr{'y was' if total_removed == 1 else 'ies were'} removed.", evidence)
        return self._verdict("pass", 0.0, "All governed logs are within their retention limit.", evidence)

    def _verdict(self, status: str, score: float, reason: str, evidence: dict) -> Verdict:
        return Verdict(control_id=self.control_id, domain=self.domain, status=status, risk_score=score, reason=reason, evidence=evidence)
