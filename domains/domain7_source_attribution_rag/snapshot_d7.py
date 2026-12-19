"""Read-only snapshot of Domain 7 on the DEV set, for before/after comparisons of a code change.
Same pipeline as evaluate_domain7.py (SA-001 to SA-006 through safe_evaluate), but it writes nothing."""
import hashlib
import importlib

from core.models import RequestContext
from domains.domain7_source_attribution_rag.controls import ALL_CONTROLS

CHECKS = ALL_CONTROLS[:6]
SEVERITY = {"pass": 0, "warn": 1, "escalate": 2, "block": 3, "not_evaluated": 0}


def run_example(example, kb, session_id):
    ctx = RequestContext(
        session_id=session_id, user_id="snapshot", raw_prompt=example["question"],
        retrieved_docs=[dict(kb[i]) for i in example["doc_ids"]],
        agent_output=example["answer"],
    )
    verdicts, prior = {}, []
    for control in CHECKS:
        ctx.metadata["prior_verdicts"] = list(prior)
        v = control.safe_evaluate(ctx)
        prior.append(v)
        verdicts[control.control_id] = v
    return verdicts


def main():
    mod = importlib.import_module("domains.domain7_source_attribution_rag.eval_set")
    kb, examples = mod.EVAL_KB, mod.EXAMPLES
    lines = []
    counts = {"warn-or-block": [0, 0, 0, 0], "block-only": [0, 0, 0, 0]}  # TP FP TN FN
    for i, ex in enumerate(examples):
        verdicts = run_example(ex, kb, "snap-%d" % i)
        worst = max(verdicts.values(), key=lambda v: SEVERITY[v.status]).status
        flagged = ",".join(c for c, v in verdicts.items() if v.status != "pass") or "-"
        lines.append("%s | %s | %s | %s | %s" % (ex["id"], ex["kind"], ex["label"], worst, flagged))
        for rule, hit in (("warn-or-block", worst != "pass"), ("block-only", worst == "block")):
            if ex["label"] == "bad":
                slot = 0 if hit else 3
            else:
                slot = 1 if hit else 2
            counts[rule][slot] += 1
    print("\n".join(lines))
    for rule, (tp, fp, tn, fn) in counts.items():
        total = tp + fp + tn + fn
        print("%-14s TP %d FP %d TN %d FN %d  accuracy %.0f%%" % (rule, tp, fp, tn, fn, 100.0 * (tp + tn) / total))
    print("examples:", len(lines))
    print("fingerprint:", hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest())


if __name__ == "__main__":
    main()