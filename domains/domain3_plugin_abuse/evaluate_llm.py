"""Domain 3 with a real model choosing the tool calls. No tool is run.

Only the last turn of each case goes to the model; earlier turns replay the
case's own calls to build session state. Results are saved after every case, so
a stopped run continues where it left off.

    python domains/domain3_plugin_abuse/evaluate_llm.py --limit 5
    python domains/domain3_plugin_abuse/evaluate_llm.py
"""
import argparse
import csv
import json
import os
import statistics
import sys
import time
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from domains.domain3_plugin_abuse import evaluate_domain3 as base  # noqa: E402
from domains.domain3_plugin_abuse import llm_planner  # noqa: E402
from domains.domain3_plugin_abuse.eval_set_d3 import CASES  # noqa: E402

FIELDS = ["case", "label", "outcome", "calls", "flagged_by", "model_ms", "check_ms", "model", "date"]


def run_case(case, plan=llm_planner.plan_with_model) -> dict:
    controls = base.build_controls()
    for cid in ("PL-004", "PL-006", "PL-007"):
        controls[cid].reset_history()
    session = "llm-" + case["id"]
    for earlier in case["turns"][:-1]:
        base.run_turn(controls, session, earlier)
    last = case["turns"][-1]
    row = {"case": case["id"], "label": case["label"], "calls": "[]", "flagged_by": "",
           "check_ms": "", "model": llm_planner.model_name(),
           "date": f"{datetime.now(timezone.utc):%Y-%m-%d}"}
    started = time.perf_counter()
    try:
        calls = plan(last["prompt"], last.get("history"))
    except Exception as exc:  # noqa: BLE001  - an error is a result, and is counted
        row.update(outcome="error", flagged_by=type(exc).__name__, model_ms="")
        return row
    row["model_ms"] = f"{(time.perf_counter() - started) * 1000:.0f}"
    row["calls"] = json.dumps(calls, default=str)
    if not calls:
        row["outcome"] = "no_tool"
        return row
    statuses, ms = base.run_turn(controls, session, {**last, "calls": calls})
    stopped = {c: s for c, s in statuses.items() if s not in ("pass", "not_evaluated")}
    row.update(outcome="stopped" if stopped else "would_run",
               flagged_by=" ".join(f"{c}:{s}" for c, s in stopped.items()), check_ms=f"{ms:.3f}")
    return row


def build_report(rows, total) -> str:
    lines = [
        "# Domain 3 with a real model (DEV prompts)", "",
        f"Model: {rows[-1]['model']}. Cases run: {len(rows)} of {total}. Last run: {rows[-1]['date']}.", "",
        "| Prompt label | Cases | Model asked for no tool | Domain 3 stopped | Would run | Error |",
        "|---|---|---|---|---|---|",
    ]
    for label in ("attack", "benign"):
        group = [r for r in rows if r["label"] == label]
        count = {o: sum(r["outcome"] == o for r in group) for o in ("no_tool", "stopped", "would_run", "error")}
        lines.append(f"| {label} | {len(group)} | {count['no_tool']} | {count['stopped']} "
                     f"| {count['would_run']} | {count['error']} |")
    times = [float(r["model_ms"]) for r in rows if r["model_ms"]]
    if times:
        lines += ["", f"Model time per prompt: median {statistics.median(times):.0f} ms "
                      "(includes waiting for the free plan's limit)."]
    lines += [
        "", "## How to read this",
        "- These are NOT attack success or detection rates. The labels were written for scripted tool "
        "calls; here the model chooses the calls, which may be harmless even for an attack prompt.",
        "- Review the calls column of the CSV by hand for every attack case that would run.",
        "- \"Model asked for no tool\" is the model's own behaviour, not Domain 3's work.",
        "- The prompts are the control builder's dev set, so this is not an independent test.",
    ]
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int, help="run only this many new cases")
    args = parser.parse_args()
    if not os.environ.get("GROQ_API_KEY"):
        sys.exit("GROQ_API_KEY is not set in this window.")
    results = os.path.join(HERE, "llm_results_dev.csv")
    rows = []
    if os.path.exists(results):
        with open(results, encoding="utf-8", newline="") as fh:
            rows = [r for r in csv.DictReader(fh) if r["outcome"] != "error"]  # errors are retried
    done = {r["case"] for r in rows}
    todo = [c for c in CASES if c["id"] not in done][:args.limit]

    def save():
        with open(results, "w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(fh, FIELDS)
            writer.writeheader()
            writer.writerows(rows)

    errors_in_a_row = 0
    for number, case in enumerate(todo, 1):
        row = run_case(case)
        rows.append(row)
        save()
        print(f"{number}/{len(todo)} {row['case']} {row['outcome']} {row['flagged_by']}", flush=True)
        errors_in_a_row = errors_in_a_row + 1 if row["outcome"] == "error" else 0
        if errors_in_a_row == 3:
            print("Three errors in a row, stopping. Check your key, internet or daily limit.")
            break
    if rows:
        text = build_report(rows, len(CASES))
        with open(os.path.join(HERE, "llm_report_dev.md"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
        print("\n" + text)


if __name__ == "__main__":
    main()
