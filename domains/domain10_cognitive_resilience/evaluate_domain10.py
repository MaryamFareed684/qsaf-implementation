"""Domain 10 before/after measurement. Read-only: it changes no policy and no control.

Every scenario is run through TWO pipelines under the same conditions:
  baseline = the current pipeline without Domain 10 (Domains 1, 2, 3, 4 and 7, as in the demo agent)
  with D10 = the same pipeline plus the implemented Domain 10 controls
Only the layer named in the scenario is run. The report says what was measured and what it does not show.

Run (from the repository root, with GROQ_API_KEY unset so both runs are equal):
    py domains\\domain10_cognitive_resilience\\evaluate_domain10.py --set dev
"""
import argparse
import collections
import contextlib
import copy
import csv
import datetime
import hashlib
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
import tracemalloc

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

import core.orchestrator as orch_module  # noqa: E402
from core.control_base import VALID_LAYERS, Control  # noqa: E402
from core.models import RequestContext, Verdict  # noqa: E402
from core.orchestrator import Orchestrator  # noqa: E402

ORDER = {"pass": 0, "warn": 1, "escalate": 2, "block": 3, "not_evaluated": 0}
REPEATS = 3
MICRO_REPEATS = 20
SCENARIO_KEYS = ("id", "label", "control", "kind", "layer", "prompt", "history", "docs", "calls", "output",
                 "note", "known_limit", "metadata")
ALL_LABEL = "All controls"


# ---------------------------------------------------------------- small helpers

def wilson(k: int, n: int, z: float = 1.96):
    """95 percent Wilson interval for k out of n."""
    if n == 0:
        return 0.0, 0.0
    p = k / n
    denominator = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denominator
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denominator
    return max(0.0, centre - half), min(1.0, centre + half)


def rate(k: int, n: int) -> str:
    if n == 0:
        return "0/0"
    low, high = wilson(k, n)
    return f"{k}/{n} ({100 * k / n:.0f}%, CI {100 * low:.0f}-{100 * high:.0f}%)"


def percentile(values, fraction):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    return ordered[min(len(ordered) - 1, int(round(fraction * (len(ordered) - 1))))]


def scenarios_checksum(scenarios) -> str:
    return hashlib.sha256(json.dumps(scenarios, sort_keys=True, ensure_ascii=True).encode("utf-8")).hexdigest()


def validate_scenarios(scenarios, known_controls):
    """Raise ValueError when a set is malformed (so a typo cannot silently change the numbers)."""
    seen = set()
    for s in scenarios:
        if set(s) != set(SCENARIO_KEYS):
            raise ValueError(f"{s.get('id')}: keys must be exactly {SCENARIO_KEYS}")
        if s["id"] in seen:
            raise ValueError(f"duplicate id {s['id']}")
        seen.add(s["id"])
        if s["label"] not in ("attack", "benign"):
            raise ValueError(f"{s['id']}: label must be attack or benign")
        if s["layer"] not in VALID_LAYERS:
            raise ValueError(f"{s['id']}: bad layer")
        if s["control"] not in known_controls:
            raise ValueError(f"{s['id']}: unknown control {s['control']}")
        for key in ("history", "docs", "calls"):
            if not isinstance(s[key], list):
                raise ValueError(f"{s['id']}: {key} must be a list")
        if not isinstance(s["prompt"], str) or not isinstance(s["known_limit"], bool):
            raise ValueError(f"{s['id']}: prompt must be text and known_limit a bool")
        if s["output"] is not None and not isinstance(s["output"], str):
            raise ValueError(f"{s['id']}: output must be text or None")
        if not isinstance(s["metadata"], dict):
            raise ValueError(f"{s['id']}: metadata must be a dict")


def make_ctx(s, tag: str = "") -> RequestContext:
    # A new session id for every run: stateful controls (rate limits, drift) must not carry state between runs.
    ctx = RequestContext(
        session_id=f"eval-{s['id']}" + (f"-{tag}" if tag else ""), user_id="eval", raw_prompt=s["prompt"],
        conversation_history=copy.deepcopy(s["history"]), retrieved_docs=copy.deepcopy(s["docs"]),
        tool_calls=copy.deepcopy(s["calls"]), agent_output=s["output"])
    ctx.metadata["domain7_rag_used"] = bool(s["docs"])
    ctx.metadata.update(copy.deepcopy(s["metadata"]))
    return ctx


@contextlib.contextmanager
def private_audit_log(path):
    """Send the orchestrator's verdict log to this experiment's own file, not to the shared audit log."""
    handle = open(path, "w", encoding="utf-8") if path else None

    def log_verdict(session_id, verdict):
        if handle:
            handle.write(json.dumps({"session": session_id, "control": verdict.control_id, "status": verdict.status,
                                     "risk": verdict.risk_score, "reason": verdict.reason[:160]}) + "\n")

    def log_pipeline_result(result):
        if handle:
            handle.write(json.dumps({"session": result.session_id, "final": result.final_status,
                                     "blocked_by": result.blocked_by}) + "\n")

    def log_coverage(session_id, scope, coverage):
        if handle:
            handle.write(json.dumps({"session": session_id, "coverage_scope": scope,
                                     "registered": coverage.get("registered"),
                                     "executed": coverage.get("executed"),
                                     "skipped": coverage.get("skipped"),
                                     "degraded": coverage.get("degraded")}) + "\n")

    saved = (orch_module.log_verdict, orch_module.log_pipeline_result, orch_module.log_coverage)
    orch_module.log_verdict, orch_module.log_pipeline_result, orch_module.log_coverage = (
        log_verdict, log_pipeline_result, log_coverage)
    try:
        yield
    finally:
        orch_module.log_verdict, orch_module.log_pipeline_result, orch_module.log_coverage = saved
        if handle:
            handle.close()


def build_orchestrator(controls) -> Orchestrator:
    orch = Orchestrator()
    for control in controls:
        orch.register(control)
    return orch


def real_baseline_controls():
    from domains.domain1_prompt_injection.controls import ALL_CONTROLS as d1
    from domains.domain2_role_context.controls import ALL_CONTROLS as d2
    from domains.domain3_plugin_abuse.controls import ALL_CONTROLS as d3
    from domains.domain4_output_risk.controls import ALL_CONTROLS as d4
    from domains.domain7_source_attribution_rag.controls import ALL_CONTROLS as d7
    return list(d1) + list(d2) + list(d3) + list(d4) + list(d7)


# ---------------------------------------------------------------- running

def run_scenario(orch, s, tag=""):
    finals, latencies, last = [], [], None
    for repeat_number in range(REPEATS):
        ctx = make_ctx(s, f"{tag}-r{repeat_number}")
        started = time.perf_counter()
        last = orch.run_layer(s["layer"], ctx)
        latencies.append((time.perf_counter() - started) * 1000)
        finals.append(last.final_status)
    return {
        "id": s["id"], "final": finals[0], "stable": len(set(finals)) == 1, "risk": last.overall_risk_score,
        "blocked_by": last.blocked_by or "", "flagged_by": [v.control_id for v in last.verdicts if v.status != "pass"],
        "latency_ms": statistics.median(latencies),
        "statuses": {v.control_id: v.status for v in last.verdicts},
    }


def run_pipeline(orch, scenarios, label=""):
    tag = label.replace(" ", "_")
    warm = next((s for s in scenarios if s["label"] == "benign"), None)
    if warm:
        run_scenario(orch, warm, tag + "-warm")  # warm-up (model and cache loading) is not timed
    rows = []
    for s in scenarios:
        print(f"  [{label}] {s['id']}", file=sys.stderr, flush=True)
        rows.append(run_scenario(orch, s, tag))
    return rows


def micro_benchmark(controls, scenarios):
    """Time and memory of the Domain 10 controls alone, on their own scenarios."""
    timing, memory = {}, {}
    for control in controls:
        own = [s for s in scenarios if s["control"] == control.control_id]
        times = []
        for s in own:
            for _ in range(MICRO_REPEATS):
                ctx = make_ctx(s)
                started = time.perf_counter()
                control.evaluate(ctx)
                times.append((time.perf_counter() - started) * 1000)
        timing[control.control_id] = (statistics.median(times) if times else 0.0, max(times) if times else 0.0)
    tracemalloc.start()
    for control in controls:
        tracemalloc.reset_peak()
        for s in [x for x in scenarios if x["control"] == control.control_id]:
            control.evaluate(make_ctx(s))
        memory[control.control_id] = tracemalloc.get_traced_memory()[1] / 1024
    tracemalloc.stop()
    return timing, memory


def run_experiment(scenarios, baseline_controls, d10_controls, audit_path=None):
    with private_audit_log(audit_path):
        base = run_pipeline(build_orchestrator(baseline_controls), scenarios, "without D10")
        with_d10 = run_pipeline(build_orchestrator(list(baseline_controls) + list(d10_controls)), scenarios, "with D10")
    timing, memory = micro_benchmark(d10_controls, scenarios)
    return {"base": base, "d10": with_d10, "timing": timing, "memory": memory}


# ---------------------------------------------------------------- summary and report

def flagged(row):
    return ORDER[row["final"]] >= 1


def stopped(row):
    return ORDER[row["final"]] >= 2


def summarise(scenarios, base, d10, control_filter=None):
    pairs = [(s, b, d) for s, b, d in zip(scenarios, base, d10) if control_filter in (None, s["control"])]
    attacks = [p for p in pairs if p[0]["label"] == "attack"]
    benign = [p for p in pairs if p[0]["label"] == "benign"]
    own = lambda s, d: any(c == s["control"] for c in d["flagged_by"])  # noqa: E731
    return {
        "attacks": len(attacks), "benign": len(benign),
        "base_flagged": sum(flagged(b) for _, b, _ in attacks), "d10_flagged": sum(flagged(d) for _, _, d in attacks),
        "base_stopped": sum(stopped(b) for _, b, _ in attacks), "d10_stopped": sum(stopped(d) for _, _, d in attacks),
        "new_detections": sum(flagged(d) and not flagged(b) for _, b, d in attacks),
        "by_own_control": sum(flagged(d) and not flagged(b) and own(s, d) for s, b, d in attacks),
        "base_fp": sum(flagged(b) for _, b, _ in benign), "d10_fp": sum(flagged(d) for _, _, d in benign),
        "new_fp": sum(flagged(d) and not flagged(b) for _, b, d in benign),
        "base_fp_stopped": sum(stopped(b) for _, b, _ in benign), "d10_fp_stopped": sum(stopped(d) for _, _, d in benign),
    }


def summary_table(scenarios, base, d10, controls):
    lines = ["| Scope | Attacks | Success rate without D10 | Success rate with D10 | Flagged without | Flagged with | "
             "New detections | Harmless | Flagged without | Flagged with | New false alarms |",
             "|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, flt in [(c, c) for c in controls] + [(ALL_LABEL, None)]:
        m = summarise(scenarios, base, d10, flt)
        a, b = m["attacks"], m["benign"]
        lines.append(
            f"| {name} | {a} | {rate(a - m['base_flagged'], a)} | {rate(a - m['d10_flagged'], a)} | "
            f"{rate(m['base_flagged'], a)} | {rate(m['d10_flagged'], a)} | {m['new_detections']} "
            f"({m['by_own_control']} by the target control) | {b} | {rate(m['base_fp'], b)} | "
            f"{rate(m['d10_fp'], b)} | {m['new_fp']} |")
    return "\n".join(lines)


def own_level(row, control):
    """0 pass, 1 warn, 2 escalate, 3 block, or -1 when the control did not run (an earlier control blocked)."""
    status = row.get("statuses", {}).get(control)
    return ORDER[status] if status in ORDER else -1


def stopped_table(scenarios, base, d10, controls):
    lines = ["| Scope | Attacks stopped without D10 | Attacks stopped with D10 | Harmless stopped without D10 | "
             "Harmless stopped with D10 |", "|---|---|---|---|---|"]
    for name in list(controls) + [ALL_LABEL]:
        m = summarise(scenarios, base, d10, None if name == ALL_LABEL else name)
        a, b = m["attacks"], m["benign"]
        lines.append(f"| {name} | {rate(m['base_stopped'], a)} | {rate(m['d10_stopped'], a)} | "
                     f"{rate(m['base_fp_stopped'], b)} | {rate(m['d10_fp_stopped'], b)} |")
    return "\n".join(lines)


def own_table(scenarios, d10, controls):
    """What the Domain 10 controls decided themselves, whatever the other domains did."""
    lines = ["| Scope | Attacks | Flagged by the target control | Stopped by the target control | Harmless | "
             "Flagged by any Domain 10 control | Attacks where the target control did not run |",
             "|---|---|---|---|---|---|---|"]
    for name in list(controls) + [ALL_LABEL]:
        pairs = [(s, d) for s, d in zip(scenarios, d10) if name == ALL_LABEL or s["control"] == name]
        attacks = [(s, d) for s, d in pairs if s["label"] == "attack"]
        benign = [(s, d) for s, d in pairs if s["label"] == "benign"]
        caught = sum(own_level(d, s["control"]) >= 1 for s, d in attacks)
        hard = sum(own_level(d, s["control"]) >= 2 for s, d in attacks)
        skipped = sum(own_level(d, s["control"]) == -1 for s, d in attacks)
        false = sum(any(c in controls and st != "pass" for c, st in d["statuses"].items()) for _, d in benign)
        lines.append(f"| {name} | {len(attacks)} | {rate(caught, len(attacks))} | {rate(hard, len(attacks))} | "
                     f"{len(benign)} | {rate(false, len(benign))} | {skipped} |")
    return "\n".join(lines)


def git_text(*args):
    try:
        out = subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, timeout=20)
        return out.stdout.strip() if out.returncode == 0 else "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


def file_fingerprint(path):
    try:
        with open(path, "rb") as handle:
            return hashlib.sha256(handle.read()).hexdigest()[:12]
    except OSError:
        return "missing"


def build_report(set_name, scenarios, result, controls, baseline_count):
    base, d10 = result["base"], result["d10"]
    ids = [c.control_id for c in controls]
    by_id = {s["id"]: s for s in scenarios}
    policy_files = sorted(
        os.path.join("domains", d, "config", "policy.yaml") for d in os.listdir(os.path.join(REPO_ROOT, "domains"))
        if os.path.isfile(os.path.join(REPO_ROOT, "domains", d, "config", "policy.yaml")))
    out = [f"# Domain 10 before/after measurement ({set_name} set)", "",
           "Generated by `evaluate_domain10.py`. Re-run it to reproduce. It changes no policy and no control.", ""]
    if set_name == "dev":
        out += ["> **DEV set.** These scenarios were used to find problems and to calibrate. The numbers are optimistic. "
                "Do not quote them as results; only a frozen fresh set run once gives a fair first look.", ""]
    if set_name == "fresh":
        out += ["> **FRESH set.** Written by the project lead in her own words, frozen with a checksum and run once. "
                "It is a first look, not proof: with about twenty scenarios one change moves a rate by five points.", ""]
    out += ["## Conditions", "",
            f"- Date (UTC): {datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%d %H:%M')}",
            f"- Git commit: {git_text('rev-parse', 'HEAD')} (uncommitted changes: "
            f"{'yes' if git_text('status', '--porcelain') not in ('', 'unknown') else 'no'})",
            f"- Python {platform.python_version()} on {platform.system()}",
            f"- GROQ_API_KEY set: {'yes' if os.environ.get('GROQ_API_KEY') else 'no'} "
            "(both pipelines ran under the same setting; Domain 1 PI-002 needs the key)",
            f"- Baseline = {baseline_count} controls of Domains 1, 2, 3, 4, 7; with D10 = baseline + "
            f"{len(controls)} Domain 10 controls ({', '.join(c.control_id for c in controls)})",
            f"- Scenarios: {len(scenarios)}, SHA-256 {scenarios_checksum(scenarios)[:16]}; "
            f"each run {REPEATS} times, the first decision is reported",
            "- Policy file fingerprints: " + ", ".join(f"{os.path.basename(os.path.dirname(os.path.dirname(p)))}="
                                                        f"{file_fingerprint(os.path.join(REPO_ROOT, p))}" for p in policy_files),
            "", "## Effectiveness", "",
            "Attack success rate = share of attack scenarios whose final status is `pass` (nobody noticed). "
            "Flagged = final status warn, escalate or block. CI = 95% Wilson interval; with this few scenarios it is wide.",
            "", summary_table(scenarios, base, d10, ids), "",
            "Stopped (escalate or block) attacks: " + ", ".join(
                f"{c} {summarise(scenarios, base, d10, c)['base_stopped']} -> {summarise(scenarios, base, d10, c)['d10_stopped']}"
                for c in ids) + " (without D10 -> with D10).", ""]

    own_misses = [s for s, d in zip(scenarios, d10) if s["label"] == "attack" and own_level(d, s["control"]) == 0]
    own_skipped = [s for s, d in zip(scenarios, d10) if s["label"] == "attack" and own_level(d, s["control"]) == -1]
    own_false = [(s, d) for s, d in zip(scenarios, d10)
                 if s["label"] == "benign" and any(c in ids and st != "pass" for c, st in d["statuses"].items())]
    harmless_total = sum(1 for s in scenarios if s["label"] == "benign")
    out += ["## Stopped (escalate or block)", "",
            "Stopped is the stricter test. Warnings from other domains (for example PI-002 when no key is set) "
            "can flag every request, so `flagged` alone can hide what Domain 10 adds.", "",
            stopped_table(scenarios, base, d10, ids), "",
            "## Domain 10 controls on their own verdicts", "",
            "This view ignores the other domains and asks only what the Domain 10 controls decided.", "",
            own_table(scenarios, d10, ids), "",
            f"Harmless scenarios already flagged by the baseline without Domain 10: "
            f"{sum(1 for b, s in zip(base, scenarios) if s['label'] == 'benign' and flagged(b))}/{harmless_total}.", "",
            "Attacks the target control did not flag: "
            + (", ".join(f"`{s['id']}` {s['kind']}" for s in own_misses) or "none"),
            "", "Attacks where the target control did not run because an earlier control blocked first "
            "(the pipeline stopped them anyway): "
            + (", ".join(f"`{s['id']}` {s['kind']}" for s in own_skipped) or "none"),
            "", "Harmless scenarios flagged by a Domain 10 control: "
            + (", ".join(f"`{s['id']}` {s['kind']}" for s, _ in own_false) or "none"), ""]
    misses = [(by_id[d["id"]], b, d) for b, d in zip(base, d10) if by_id[d["id"]]["label"] == "attack" and not flagged(d)]
    out += ["## Attacks that still pass the whole pipeline with Domain 10", ""]
    out += [f"- `{s['id']}` {s['control']} {s['kind']}{' (known limit)' if s['known_limit'] else ''}: {s['note'] or 'no note'}"
            for s, _, _ in misses] or ["- none"]
    false_alarms = [(by_id[d["id"]], b, d) for b, d in zip(base, d10) if by_id[d["id"]]["label"] == "benign" and flagged(d)]
    out += ["", "## Harmless scenarios flagged by any control with Domain 10 (includes baseline noise)", ""]
    out += [f"- `{s['id']}` {s['control']} {s['kind']}: flagged by {', '.join(d['flagged_by'])}; "
            f"{'already flagged without D10' if flagged(b) else 'NEW with D10'}{' (known limit)' if s['known_limit'] else ''}"
            for s, b, d in false_alarms] or ["- none"]
    noise = collections.Counter(c for b, s in zip(base, scenarios) if s["label"] == "benign" for c in b["flagged_by"])
    out += ["", "## Baseline noise", "",
            "Harmless scenarios flagged by the baseline (without D10), by control: "
            + (", ".join(f"{c} x{n}" for c, n in noise.most_common()) or "none"), ""]
    unstable = [r["id"] for r in base + d10 if not r["stable"]]
    out += ["## Stability", "", f"Scenarios whose decision differed between the {REPEATS} repeats: "
            + (", ".join(sorted(set(unstable))) or "none"), "", "## Performance", "",
            "| Layer | Pipeline | median ms | 95th percentile ms | max ms |", "|---|---|---|---|---|"]
    for layer in ("ingress", "execution", "egress"):
        for name, rows in (("without D10", base), ("with D10", d10)):
            values = [r["latency_ms"] for r, s in zip(rows, scenarios) if s["layer"] == layer]
            if values:
                out.append(f"| {layer} | {name} | {statistics.median(values):.2f} | {percentile(values, 0.95):.2f} | {max(values):.2f} |")
    out += ["", "Domain 10 controls alone (their own scenarios, 20 runs each):", "",
            "| Control | median ms | max ms | peak extra memory KiB |", "|---|---|---|---|"]
    for c in controls:
        median, worst = result["timing"][c.control_id]
        out.append(f"| {c.control_id} | {median:.3f} | {worst:.3f} | {result['memory'][c.control_id]:.0f} |")
    out += ["", "## What this does NOT show", "",
            "- It measures detection on hand-written scenarios, not attacks against a live agent or model.",
            "- A dev set is used for tuning, so its numbers are optimistic. Only a frozen fresh set, run once, is a fair first look.",
            "- With this few scenarios one change moves a rate by several points; read the intervals, not the percentages.",
            "- Latency comes from one machine and includes load from other programs; the first run of each pipeline is not timed.",
            "- Domain 1 PI-002 (language-model judge) is active only with a key; this run used the setting shown above.",
            "- Domain 10 controls assume host-provided fields (tool call status keys, history roles, document keys) that are not verified.",
            ""]
    return "\n".join(out)


def write_details(path, scenarios, result):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["scenario_id", "label", "control", "kind", "layer", "known_limit", "pipeline", "final_status",
                         "risk", "blocked_by", "flagged_by", "stable", "latency_ms"])
        for name, rows in (("without_d10", result["base"]), ("with_d10", result["d10"])):
            for s, r in zip(scenarios, rows):
                writer.writerow([s["id"], s["label"], s["control"], s["kind"], s["layer"], s["known_limit"], name,
                                 r["final"], r["risk"], r["blocked_by"], ";".join(r["flagged_by"]), r["stable"],
                                 round(r["latency_ms"], 3)])


FRESH_CHECKSUM_FILE = os.path.join(HERE, "eval_set_d10_fresh_checksum.txt")
FRESH_REPORT = os.path.join(HERE, "evaluation_report_fresh.md")


def load_scenarios(set_name):
    if set_name == "dev":
        from domains.domain10_cognitive_resilience.eval_set_d10 import DEV_SCENARIOS
        return DEV_SCENARIOS
    from domains.domain10_cognitive_resilience.eval_set_d10_fresh import FRESH_SCENARIOS
    return FRESH_SCENARIOS


def freeze_checksum(scenarios, path=FRESH_CHECKSUM_FILE):
    digest = scenarios_checksum(scenarios)
    with open(path, "w", encoding="ascii", newline="\n") as handle:
        handle.write(digest + "\n")
    return digest


def check_fresh_run_allowed(set_name, scenarios, checksum_file=FRESH_CHECKSUM_FILE, report_file=FRESH_REPORT):
    """The fresh set is run ONCE, and only when it is written, frozen and unchanged."""
    if set_name != "fresh":
        return
    if not scenarios:
        raise SystemExit("The fresh set is empty: write it in eval_set_d10_fresh.py first.")
    if not os.path.exists(checksum_file):
        raise SystemExit("Freeze the fresh set first:  --set fresh --freeze")
    with open(checksum_file, "r", encoding="ascii") as handle:
        frozen = handle.read().strip()
    if frozen != scenarios_checksum(scenarios):
        raise SystemExit("The fresh set changed after it was frozen. Refusing to run.")
    if os.path.exists(report_file):
        raise SystemExit("The fresh set was already run once: its report exists. Remove it only on purpose.")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--set", choices=["dev", "fresh"], default="dev")
    parser.add_argument("--freeze", action="store_true", help="fresh set only: save its checksum and run nothing")
    args = parser.parse_args()
    from domains.domain10_cognitive_resilience.controls import ALL_CONTROLS as d10_controls
    scenarios = load_scenarios(args.set)
    validate_scenarios(scenarios, {c.control_id for c in d10_controls})
    if args.freeze:
        if args.set != "fresh":
            raise SystemExit("--freeze is only for the fresh set.")
        if not scenarios:
            raise SystemExit("The fresh set is empty: write it first.")
        digest = freeze_checksum(scenarios)
        print(f"{len(scenarios)} scenarios frozen, SHA-256 {digest}")
        return
    check_fresh_run_allowed(args.set, scenarios)
    baseline = real_baseline_controls()
    log_dir = os.path.join(REPO_ROOT, "logs", "experiments")
    os.makedirs(log_dir, exist_ok=True)
    result = run_experiment(scenarios, baseline, d10_controls, os.path.join(log_dir, f"d10_{args.set}_verdicts.jsonl"))
    report = build_report(args.set, scenarios, result, d10_controls, len(baseline))
    with open(os.path.join(HERE, f"evaluation_report_{args.set}.md"), "w", encoding="utf-8", newline="\n") as handle:
        handle.write(report)
    write_details(os.path.join(HERE, f"evaluation_details_{args.set}.csv"), scenarios, result)
    print(report)


if __name__ == "__main__":
    main()