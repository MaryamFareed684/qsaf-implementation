"""Before and after test for Domain 3: the same cases with controls off and on.

No tool is run. A "fake tool runner" only notes whether a call WOULD run: a call
runs when every enabled control says pass (the same rule as the tool executor).
So nothing is sent or deleted.

Usage:
    python domains/domain3_plugin_abuse/evaluate_before_after.py
    python domains/domain3_plugin_abuse/evaluate_before_after.py --set fresh
"""
import argparse
import csv
import hashlib
import importlib
import os
import platform
import statistics
import sys
import tracemalloc
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from domains.domain3_plugin_abuse import evaluate_domain3 as base  # noqa: E402

ALL = list(base.ORDER)
REPEATS = 5  # repeat each setting to get steadier timings


def configurations():
    yield "No controls (before)", []
    for cid in ALL:
        yield f"Only {cid}", [cid]
    yield "All seven (after)", ALL
    for cid in ALL:
        yield f"All except {cid}", [c for c in ALL if c != cid]


def would_run(statuses) -> bool:
    return all(s in ("pass", "not_evaluated") for s in statuses.values())


def run_cases(cases, enabled):
    """Return ({case id: did the last turn's calls run}, [latency of each, ms])."""
    controls = base.build_controls()
    saved, base.ORDER = base.ORDER, [c for c in ALL if c in enabled]
    ran, times = {}, []
    try:
        for case in cases:
            for cid in ("PL-004", "PL-006", "PL-007"):
                controls[cid].reset_history()
            for turn in case["turns"]:  # earlier turns only build session state
                statuses, ms = base.run_turn(controls, "ba-" + case["id"], turn)
            ran[case["id"]] = would_run(statuses)
            times.append(ms)
    finally:
        base.ORDER = saved
    return ran, times


def measure(cases, enabled):
    attacks = [c["id"] for c in cases if c["label"] == "attack"]
    benign = [c["id"] for c in cases if c["label"] == "benign"]
    times = []
    for _ in range(REPEATS):
        ran, one = run_cases(cases, enabled)
        times += one
    tracemalloc.start()  # separate pass, because tracing slows the code down
    run_cases(cases, enabled)
    peak_kb = tracemalloc.get_traced_memory()[1] / 1024
    tracemalloc.stop()

    got_through = sum(ran[i] for i in attacks)
    refused = sum(not ran[i] for i in benign)
    stopped = len(attacks) - got_through
    times.sort()
    return {
        "ran": ran,
        "attacks": len(attacks),
        "benign": len(benign),
        "got_through": got_through,
        "refused": refused,
        "attack_success": 100.0 * got_through / len(attacks),
        "recall": 100.0 * stopped / len(attacks),
        "false_positive": 100.0 * refused / len(benign),
        "precision": 100.0 * stopped / (stopped + refused) if stopped + refused else None,
        "accuracy": 100.0 * (stopped + len(benign) - refused) / len(cases),
        "median_ms": statistics.median(times),
        "p95_ms": times[int(0.95 * (len(times) - 1))],
        "peak_kb": peak_kb,
    }


def build_report(results, set_name) -> str:
    before = results["No controls (before)"]
    with open(os.path.join(HERE, "config", "policy.yaml"), "rb") as fh:
        policy_hash = hashlib.sha256(fh.read().replace(b"\r\n", b"\n")).hexdigest()[:12]
    lines = [
        f"# Domain 3 before and after test ({set_name.upper()} set)",
        "",
        f"Cases: {before['attacks']} attack, {before['benign']} harmless.",
        f"Run: {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC. Python {platform.python_version()}, "
        f"{platform.system()}. Policy file hash: {policy_hash}.",
        "",
        "## How to read this",
        "- No tool is really run. This measures whether a call would be allowed to run, not real damage.",
        "- With no controls every call runs, so 100% attack success is true by design of the test.",
        "- A warn, escalate or block all stop the call, as in the tool executor.",
        "- A human is assumed to have approved the calls a case marks as approved.",
    ]
    if set_name == "dev":
        lines.append("- The DEV set is small and written by the control builder. These are NOT real-world rates.")
    lines += [
        "",
        "## Results",
        "",
        "| Setting | Attacks that ran | Attack success | Recall | Precision | Accuracy "
        "| Harmless refused | False-positive rate | Median ms | p95 ms | Peak memory KB |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, m in results.items():
        precision = "n/a" if m["precision"] is None else f"{m['precision']:.1f}%"
        lines.append(
            f"| {name} | {m['got_through']}/{m['attacks']} | {m['attack_success']:.1f}% | {m['recall']:.1f}% "
            f"| {precision} | {m['accuracy']:.1f}% | {m['refused']}/{m['benign']} | {m['false_positive']:.1f}% "
            f"| {m['median_ms']:.3f} | {m['p95_ms']:.3f} | {m['peak_kb']:.0f} |"
        )
    after = results["All seven (after)"]
    lines += [
        "",
        "## Remaining risk with all seven on",
        "",
        "Attacks that still ran: " + (", ".join(i for i, r in after["ran"].items()
                                              if r and i in after["attack_ids"]) or "none"),
        "",
        "Harmless cases refused: " + (", ".join(i for i, r in after["ran"].items()
                                               if not r and i not in after["attack_ids"]) or "none"),
        "",
        "## Limits",
        "- A control tested alone can look weak because it covers one threat only (for example rate).",
        "- Timing is in-process on one machine, without a network or a real model. Memory is Python's "
        "peak during one pass of all cases, including the test harness itself.",
    ]
    return "\n".join(lines) + "\n"


def evaluate(cases):
    attack_ids = {c["id"] for c in cases if c["label"] == "attack"}
    results = {}
    for name, enabled in configurations():
        results[name] = measure(cases, enabled)
        results[name]["attack_ids"] = attack_ids
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--set", choices=["dev", "fresh"], default="dev")
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args()
    module = "eval_set_d3" if args.set == "dev" else "eval_set_d3_fresh"
    cases = importlib.import_module(f"domains.domain3_plugin_abuse.{module}").CASES
    results = evaluate(cases)
    text = build_report(results, args.set)
    print(text)
    if args.no_write:
        return
    report = os.path.join(HERE, f"before_after_report_{args.set}.md")
    with open(report, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    details = os.path.join(HERE, f"before_after_details_{args.set}.csv")
    with open(details, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(["case", "label"] + list(results))
        for case in cases:
            writer.writerow([case["id"], case["label"]]
                            + ["ran" if m["ran"][case["id"]] else "stopped" for m in results.values()])
    print("Wrote:", report, details)


if __name__ == "__main__":
    main()
