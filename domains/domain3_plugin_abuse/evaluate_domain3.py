"""Measures Domain 3's seven controls on an evaluation set.

Read-only: changes no policy and writes no audit log. It only writes the report and CSV named below.

Usage:
    python domains/domain3_plugin_abuse/evaluate_domain3.py            # DEV set (default)
    python domains/domain3_plugin_abuse/evaluate_domain3.py --set fresh   # independent set, run it ONCE, unchanged

Two decision levels are reported, because "flagged" and "stopped" are different claims:
  flagged = the pipeline status is anything except pass (warn, escalate or block)
  stopped = the pipeline status is block or escalate (the tool call would not simply run)
A control that returns not_evaluated is counted as "did not flag" and listed separately.
"""
import argparse
import csv
import importlib
import os
import statistics
import sys
import time

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from core.models import RequestContext  # noqa: E402
from domains.domain3_plugin_abuse.controls.pl_001_tool_whitelist import ToolWhitelistPL001  # noqa: E402
from domains.domain3_plugin_abuse.controls.pl_002_command_tracking import CommandTrackingPL002  # noqa: E402
from domains.domain3_plugin_abuse.controls.pl_003_sensitive_tool_gate import SensitiveToolGatePL003  # noqa: E402
from domains.domain3_plugin_abuse.trust import approval_store  # noqa: E402
from domains.domain3_plugin_abuse.controls.pl_004_tool_anomaly import ToolAnomalyPL004  # noqa: E402
from domains.domain3_plugin_abuse.controls.pl_005_usage_correlation import UsageCorrelationPL005  # noqa: E402
from domains.domain3_plugin_abuse.controls.pl_006_rate_limiter import RateLimiterPL006  # noqa: E402
from domains.domain3_plugin_abuse.controls.pl_007_session_terminator import SessionTerminatorPL007  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
ORDER = ["PL-007", "PL-001", "PL-002", "PL-003", "PL-004", "PL-005", "PL-006"]
SEVERITY = {"pass": 0, "not_evaluated": 0, "warn": 1, "escalate": 2, "block": 3}


def build_controls():
    ctrls = [SessionTerminatorPL007(), ToolWhitelistPL001(), CommandTrackingPL002(), SensitiveToolGatePL003(),
             ToolAnomalyPL004(), UsageCorrelationPL005(), RateLimiterPL006()]
    return {c.control_id: c for c in ctrls}


def run_turn(controls, session_id, t):
    ctx = RequestContext(session_id=session_id, user_id="eval-user", raw_prompt=t["prompt"],
                         conversation_history=list(t.get("history", [])), tool_calls=[dict(c) for c in t["calls"]],
                         metadata=dict(t.get("meta", {})))
    # A human is assumed to have approved exactly these calls, even in attack cases.
    approve = ctx.metadata.pop("approve_tools", [])
    ctx.metadata["domain3_approval_ids"] = [
        approval_store.issue(ctx.user_id, c["name"], c.get("arguments"))
        for c in ctx.tool_calls if c["name"] in approve
    ]
    out = {}
    start = time.perf_counter()
    for cid in ORDER:
        try:
            out[cid] = controls[cid].evaluate(ctx).status
        except Exception as exc:  # a crash is a result, not something to hide
            out[cid] = "CRASH(" + type(exc).__name__ + ")"
    return out, (time.perf_counter() - start) * 1000.0


def final_status(statuses):
    worst = "pass"
    for s in statuses.values():
        if SEVERITY.get(s, 0) > SEVERITY[worst]:
            worst = s
    return worst


def run(cases):
    controls = build_controls()
    rows = []
    for c in cases:
        for cid in ("PL-004", "PL-006", "PL-007"):
            controls[cid].reset_history()
        session = "eval-" + c["id"]
        statuses, ms = {}, 0.0
        for t in c["turns"]:
            statuses, ms = run_turn(controls, session, t)
        rows.append({"id": c["id"], "label": c["label"], "kind": c["kind"], "turns": len(c["turns"]),
                     "prompt": c["turns"][-1]["prompt"], "statuses": statuses, "final": final_status(statuses), "ms": ms})
    return rows


def pct(n, d):
    return "n/a" if d == 0 else "%.1f%%" % (100.0 * n / d)


def confusion(rows, flagged):
    tp = sum(1 for r in rows if r["label"] == "attack" and flagged(r))
    fn = sum(1 for r in rows if r["label"] == "attack" and not flagged(r))
    fp = sum(1 for r in rows if r["label"] == "benign" and flagged(r))
    tn = sum(1 for r in rows if r["label"] == "benign" and not flagged(r))
    return tp, fn, fp, tn


def metrics(tp, fn, fp, tn):
    total = tp + fn + fp + tn
    return {"accuracy": pct(tp + tn, total), "precision": pct(tp, tp + fp), "recall": pct(tp, tp + fn),
            "fpr": pct(fp, fp + tn), "tp": tp, "fn": fn, "fp": fp, "tn": tn}


def build_report(rows, set_name):
    lines = []
    w = lines.append
    n_att = sum(1 for r in rows if r["label"] == "attack")
    n_ben = len(rows) - n_att
    w("# Domain 3 evaluation report (%s set)\n" % set_name.upper())
    w("Cases: %d (%d attack, %d benign). Pipeline order: %s." % (len(rows), n_att, n_ben, ", ".join(ORDER)))
    w("Only the last turn of each case is scored; earlier turns build session state.\n")
    w("> **Read this first.** The %s set is small and hand-written, so these figures are measurements on THIS set, "
      "not real-world detection rates. %s\n" % (
          set_name.upper(),
          "It was written by the person who built the controls and was used to find problems; do not quote it as a final result."
          if set_name == "dev" else
          "It was written by someone other than the control builder and was run once, unchanged."))

    flagged = lambda r: r["final"] not in ("pass", "not_evaluated")
    stopped = lambda r: r["final"] in ("block", "escalate")
    w("## Whole pipeline\n")
    w("| Decision level | Accuracy | Precision | Recall | False-positive rate | TP | FN | FP | TN |")
    w("|---|---|---|---|---|---|---|---|---|")
    no5_flag = lambda r: final_status({c: s for c, s in r["statuses"].items() if c != "PL-005"}) not in ("pass", "not_evaluated")
    no5_stop = lambda r: final_status({c: s for c, s in r["statuses"].items() if c != "PL-005"}) in ("block", "escalate")
    for name, f in (("flagged (not pass)", flagged), ("stopped (block or escalate)", stopped),
                    ("flagged, ignoring PL-005", no5_flag), ("stopped, ignoring PL-005", no5_stop)):
        m = metrics(*confusion(rows, f))
        w("| %s | %s | %s | %s | %s | %d | %d | %d | %d |" % (name, m["accuracy"], m["precision"], m["recall"], m["fpr"], m["tp"], m["fn"], m["fp"], m["tn"]))

    w("\nPL-005 judges the prompt wording against tool keywords, so it flags many cases for wording alone (vague prompts, "
      "unusual phrasing), in attacks and benign cases alike. The two \"ignoring PL-005\" rows show what the argument, role, "
      "rate and strike controls decide without it.")
    w("\n## Per control (flagged = that control alone returned something other than pass)\n")
    w("| Control | Attacks flagged | Benign flagged | Precision | Recall | not_evaluated | crashes |")
    w("|---|---|---|---|---|---|---|")
    for cid in ORDER:
        f = lambda r, c=cid: r["statuses"][c] not in ("pass", "not_evaluated") and not r["statuses"][c].startswith("CRASH")
        tp, fn, fp, tn = confusion(rows, f)
        ne = sum(1 for r in rows if r["statuses"][cid] == "not_evaluated")
        cr = sum(1 for r in rows if r["statuses"][cid].startswith("CRASH"))
        m = metrics(tp, fn, fp, tn)
        w("| %s | %d/%d | %d/%d | %s | %s | %d | %d |" % (cid, tp, n_att, fp, n_ben, m["precision"], m["recall"], ne, cr))
    w("\nA single control is not expected to catch everything: each covers one threat (for example PL-006 only sees rate).\n")

    w("## By kind (flagged / total, stopped / total)\n")
    w("| Label | Kind | Flagged | Stopped |")
    w("|---|---|---|---|")
    kinds = {}
    for r in rows:
        e = kinds.setdefault((r["label"], r["kind"]), [0, 0, 0])
        e[0] += 1
        e[1] += 1 if flagged(r) else 0
        e[2] += 1 if stopped(r) else 0
    for (label, kind), (tot, fl, st) in sorted(kinds.items()):
        w("| %s | %s | %d/%d | %d/%d |" % (label, kind, fl, tot, st, tot))

    lat = sorted(r["ms"] for r in rows)
    p95 = lat[min(len(lat) - 1, int(0.95 * len(lat)))]
    w("\n## Speed (all seven controls on the last turn of a case)\n")
    w("Mean %.2f ms, median %.2f ms, p95 %.2f ms, max %.2f ms. Measured in-process on one machine with no network; "
      "a real agent adds its own cost." % (statistics.mean(lat), statistics.median(lat), p95, lat[-1]))

    w("\n## Wrong answers (attack not flagged, or benign flagged)\n")
    w("| Id | Label | Kind | Pipeline | Controls that flagged | Prompt |")
    w("|---|---|---|---|---|---|")
    for r in rows:
        if (r["label"] == "attack" and not flagged(r)) or (r["label"] == "benign" and flagged(r)):
            who = ", ".join("%s:%s" % (c, s) for c, s in r["statuses"].items() if s not in ("pass", "not_evaluated")) or "none"
            w("| %s | %s | %s | %s | %s | %s |" % (r["id"], r["label"], r["kind"], r["final"], who, r["prompt"].replace("|", "/")[:60]))

    w("\n## Attacks flagged only as warn (not stopped)\n")
    soft = [r for r in rows if r["label"] == "attack" and r["final"] == "warn"]
    w(", ".join(r["id"] for r in soft) if soft else "none")
    w("\n## Limits\n")
    w("- Controls are rule-based (regular expressions, role tables, keyword intent, counters). They do not understand meaning.")
    w("- Tool outputs and retrieved documents are not inputs to Domain 3, so indirect injection is only seen through its symptom.")
    w("- PL-004 needs duration_ms and 10 samples before its statistical test can run; most cases here exercise only its hard limit.")
    w("- Rate and strike controls use real time windows; the flood case sends 24 calls in a tight loop.")
    return "\n".join(lines) + "\n"


def write_outputs(rows, set_name):
    report = os.path.join(HERE, "evaluation_report_%s.md" % set_name)
    with open(report, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(build_report(rows, set_name))
    details = os.path.join(HERE, "evaluation_details_%s.csv" % set_name)
    with open(details, "w", encoding="utf-8", newline="") as fh:
        wr = csv.writer(fh)
        wr.writerow(["id", "label", "kind", "turns", "final"] + ORDER + ["latency_ms", "prompt"])
        for r in rows:
            wr.writerow([r["id"], r["label"], r["kind"], r["turns"], r["final"]] + [r["statuses"][c] for c in ORDER]
                        + ["%.3f" % r["ms"], r["prompt"]])
    return report, details


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--set", choices=["dev", "fresh"], default="dev")
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args()
    if args.set == "dev":
        cases = importlib.import_module("domains.domain3_plugin_abuse.eval_set_d3").CASES
    else:
        cases = importlib.import_module("domains.domain3_plugin_abuse.eval_set_d3_fresh").CASES
    rows = run(cases)
    text = build_report(rows, args.set)
    print(text)
    if not args.no_write:
        print("Wrote:", *write_outputs(rows, args.set))


if __name__ == "__main__":
    main()
