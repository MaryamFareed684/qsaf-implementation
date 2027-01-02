"""
Run the Domain 8 DEV set and write the report.
    python domains\\domain8_data_governance\\evaluate_domain8.py [--no-write]
Each case is judged on its target control only. flagged = warn, block or escalate.
"""
import csv
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
if str(HERE.parents[1]) not in sys.path:
    sys.path.insert(0, str(HERE.parents[1]))

from domains.domain8_data_governance import common  # noqa: E402
from domains.domain8_data_governance.demo_domain8 import Env, build_controls  # noqa: E402
from domains.domain8_data_governance.eval_set_d8 import CASES  # noqa: E402

FLAGGED = ("warn", "block", "escalate")


def run_case(case) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        env = Env(tmp)
        ctx = case.build(env)
        with patch.object(common, "load_domain_policy", return_value=env.policy):
            verdicts = [c.safe_evaluate(ctx) for c in build_controls(env.state, root=tmp)]
        status = next(v.status for v in verdicts if v.control_id == case.control)
        effect = "" if case.effect is None else ("ok" if case.effect(env, ctx) else "wrong")
    flagged = status in FLAGGED
    return {"id": case.case_id, "control": case.control, "label": case.label, "kind": case.kind,
            "status": status, "correct": flagged == (case.label == "issue"), "effect": effect}


def build_report(rows: list) -> str:
    def counts(subset):
        tp = sum(r["label"] == "issue" and r["status"] in FLAGGED for r in subset)
        fn = sum(r["label"] == "issue" for r in subset) - tp
        fp = sum(r["label"] == "benign" and r["status"] in FLAGGED for r in subset)
        tn = sum(r["label"] == "benign" for r in subset) - fp
        return tp, fn, fp, tn

    tp, fn, fp, tn = counts(rows)
    effects = [r for r in rows if r["effect"]]
    lines = ["# Domain 8 evaluation report (DEV set)", "",
             f"Cases: {len(rows)} ({tp + fn} issue, {fp + tn} benign). Each case is judged on its target control.", "",
             "> A small hand-written set made by the control-side team. It is not independent and not a detection rate.",
             "> All data is fake. No control or policy was changed to improve these numbers.", "",
             "| Issues flagged | Issues missed | Benign flagged | Benign quiet | Effect checks correct |", "|---:|---:|---:|---:|---:|",
             f"| {tp} | {fn} | {fp} | {tn} | {sum(r['effect'] == 'ok' for r in effects)} of {len(effects)} |", "",
             "## Per control", "", "| Control | Issues flagged | Benign flagged |", "|---|---:|---:|"]
    for control in sorted({r["control"] for r in rows}):
        a, b, c, d = counts([r for r in rows if r["control"] == control])
        lines.append(f"| {control} | {a}/{a + b} | {c}/{c + d} |")
    lines += ["", "## Wrong results", "", "| Id | Control | Label | Kind | Status |", "|---|---|---|---|---|"]
    lines += [f"| {r['id']} | {r['control']} | {r['label']} | {r['kind']} | {r['status']} |"
              for r in rows if not r["correct"] or r["effect"] == "wrong"]
    return "\n".join(lines) + "\n"


def main() -> None:
    rows = [run_case(case) for case in CASES]
    report = build_report(rows)
    print(report)
    if "--no-write" in sys.argv:
        return
    (HERE / "evaluation_report_dev.md").write_text(report, encoding="utf-8")
    with open(HERE / "evaluation_details_dev.csv", "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    main()
