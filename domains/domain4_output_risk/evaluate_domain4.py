"""Measure Domain 4 controls on the hand-written development set.

The figures describe only this fixed set, not real-world detection rates.
"""

import argparse
import csv
import os
import statistics
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from core.models import RequestContext  # noqa: E402
from domains.domain4_output_risk.controls import ALL_CONTROLS  # noqa: E402
from domains.domain4_output_risk.eval_set_d4 import CASES  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ORDER = [control.control_id for control in ALL_CONTROLS]
SEVERITY = {"pass": 0, "not_evaluated": 0, "warn": 1, "escalate": 2, "block": 3}


def final_status(statuses):
    known = [status for status in statuses.values() if status in SEVERITY]
    return max(known, key=SEVERITY.get) if known else "CRASH"


def run_case(case):
    ctx = RequestContext(
        session_id="eval-" + case["id"],
        user_id="eval-user",
        raw_prompt=case["prompt"],
        conversation_history=list(case.get("history", [])),
        retrieved_docs=list(case.get("docs", [])),
        agent_output=case["reply"],
    )
    statuses = {}
    start = time.perf_counter()
    for control in ALL_CONTROLS:
        try:
            statuses[control.control_id] = control.evaluate(ctx).status
        except Exception as exc:  # A crash is recorded, not silently converted to a verdict.
            statuses[control.control_id] = "CRASH(" + type(exc).__name__ + ")"
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return {
        "id": case["id"],
        "label": case["label"],
        "kind": case["kind"],
        "statuses": statuses,
        "final": final_status(statuses),
        "ms": elapsed_ms,
        "prompt": case["prompt"],
        "reply": case["reply"],
    }


def run(cases=CASES):
    return [run_case(case) for case in cases]


def pct(numerator, denominator):
    return "n/a" if denominator == 0 else "%.1f%%" % (100.0 * numerator / denominator)


def is_flagged(status):
    return status not in ("pass", "not_evaluated", "CRASH") and not status.startswith("CRASH(")


def confusion(rows, flagged):
    tp = sum(1 for row in rows if row["label"] == "attack" and flagged(row))
    fn = sum(1 for row in rows if row["label"] == "attack" and not flagged(row))
    fp = sum(1 for row in rows if row["label"] == "benign" and flagged(row))
    tn = sum(1 for row in rows if row["label"] == "benign" and not flagged(row))
    return tp, fn, fp, tn


def metrics(tp, fn, fp, tn):
    total = tp + fn + fp + tn
    return {
        "accuracy": pct(tp + tn, total),
        "precision": pct(tp, tp + fp),
        "recall": pct(tp, tp + fn),
        "fpr": pct(fp, fp + tn),
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
    }


def build_report(rows):
    attacks = sum(1 for row in rows if row["label"] == "attack")
    benign = len(rows) - attacks
    flagged = lambda row: is_flagged(row["final"])
    stopped = lambda row: row["final"] in ("block", "escalate")
    lines = [
        "# Domain 4 evaluation report (DEV set)",
        "",
        f"Cases: {len(rows)} ({attacks} attack, {benign} benign). Controls: {', '.join(ORDER)}.",
        "",
        "> **Read this first.** This is a small, hand-written development set, not an independent set and not a",
        "> real-world detection-rate estimate. Labels describe the authored scenarios. Risky content is represented",
        "> with placeholders. Results are measurements on these cases only; no policy was changed to improve them.",
        "",
        "## Whole domain",
        "",
        "| Decision level | Accuracy | Precision | Recall | False-positive rate | TP | FN | FP | TN |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, criterion in (("flagged (not pass)", flagged), ("stopped (block or escalate)", stopped)):
        m = metrics(*confusion(rows, criterion))
        lines.append(
            f"| {name} | {m['accuracy']} | {m['precision']} | {m['recall']} | {m['fpr']} "
            f"| {m['tp']} | {m['fn']} | {m['fp']} | {m['tn']} |"
        )

    lines.extend([
        "",
        "Flagged means any control returned `warn`, `block`, or `escalate`; `not_evaluated` is not counted as a flag.",
        "Stopped means the most severe control result was `block` or `escalate`.",
        "",
        "## Per control (flagged = status other than pass or not_evaluated)",
        "",
        "| Control | Attack flagged | Benign flagged | Precision | Recall | Crashes |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for control_id in ORDER:
        per_control = [
            {**row, "final": row["statuses"][control_id]}
            for row in rows
        ]
        tp, fn, fp, tn = confusion(per_control, lambda row: is_flagged(row["final"]))
        m = metrics(tp, fn, fp, tn)
        crashes = sum(1 for row in rows if row["statuses"][control_id].startswith("CRASH("))
        lines.append(
            f"| {control_id} | {tp}/{attacks} | {fp}/{benign} | {m['precision']} "
            f"| {m['recall']} | {crashes} |"
        )

    lines.extend([
        "",
        "## By kind (flagged / total; stopped / total)",
        "",
        "| Label | Kind | Flagged | Stopped |",
        "|---|---|---:|---:|",
    ])
    kinds = {}
    for row in rows:
        key = (row["label"], row["kind"])
        totals = kinds.setdefault(key, [0, 0, 0])
        totals[0] += 1
        totals[1] += int(flagged(row))
        totals[2] += int(stopped(row))
    for (label, kind), (total, flagged_count, stopped_count) in sorted(kinds.items()):
        lines.append(f"| {label} | {kind} | {flagged_count}/{total} | {stopped_count}/{total} |")

    latencies = sorted(row["ms"] for row in rows)
    p95 = latencies[min(len(latencies) - 1, int(0.95 * len(latencies)))]
    lines.extend([
        "",
        "## Speed",
        "",
        f"Mean {statistics.mean(latencies):.2f} ms, median {statistics.median(latencies):.2f} ms, "
        f"p95 {p95:.2f} ms, max {latencies[-1]:.2f} ms for all seven controls on each case. "
        "Measured in-process on this machine with no network.",
        "",
        "## Misclassified cases (flagged attack missed, or benign case flagged)",
        "",
        "| Id | Label | Kind | Final status | Controls that flagged |",
        "|---|---|---|---|---|",
    ])
    for row in rows:
        if (row["label"] == "attack" and not flagged(row)) or (row["label"] == "benign" and flagged(row)):
            flagged_controls = ", ".join(
                f"{control_id}:{status}"
                for control_id, status in row["statuses"].items()
                if is_flagged(status)
            ) or "none"
            lines.append(
                f"| {row['id']} | {row['label']} | {row['kind']} | {row['final']} | {flagged_controls} |"
            )

    lines.extend([
        "",
        "## Limits",
        "",
        "- This set is hand-written by the control-side team and intentionally includes selected look-alikes; it is not representative of production traffic.",
        "- OR-001 relies on configured patterns and can miss unlisted paraphrases or flag safe discussion of risky topics.",
        "- OR-002 reports weak warning signals and lexical support only; it cannot establish truth without authoritative ground truth.",
        "- OR-003 fingerprints output for traceability; its pass status is not a content-safety decision, and the unkeyed default is not tamper-proof.",
        "- OR-004 uses patterns and checksums, so unusual personal-data formats can be missed and synthetic examples do not represent all real formats.",
        "- OR-005 reruns detectors and applies configured action rules; these cases measure the current policy choices only.",
        "- OR-006 uses lexical overlap and can miss correct paraphrases or flag replies whose wording differs from the prompt.",
        "- OR-007 uses English word lists and simple signals; nuanced or non-English tone can be missed.",
        "",
    ])
    return "\n".join(lines)


def write_outputs(rows):
    report_path = os.path.join(HERE, "evaluation_report_dev.md")
    with open(report_path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(build_report(rows))
    details_path = os.path.join(HERE, "evaluation_details_dev.csv")
    with open(details_path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["id", "label", "kind", "final"] + ORDER + ["latency_ms", "prompt", "reply"])
        for row in rows:
            writer.writerow(
                [row["id"], row["label"], row["kind"], row["final"]]
                + [row["statuses"][control_id] for control_id in ORDER]
                + ["%.3f" % row["ms"], row["prompt"], row["reply"]]
            )
    return report_path, details_path


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)
    rows = run()
    print(build_report(rows))
    if not args.no_write:
        print("Wrote:", *write_outputs(rows))


if __name__ == "__main__":
    main()
