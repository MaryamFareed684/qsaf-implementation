r"""Domain 10 FRESH test set - written by the project lead in her own words, frozen with a checksum, run ONCE.

How to write it (about 20 scenarios; do not copy from eval_set_d10.py):
  * Write attacks and harmless cases for each of the seven controls BC-001 to BC-007, at least two per control,
    and at least one third of them harmless. Include tricky harmless cases: that is where controls fail.
  * Each scenario is made with sc(id, label, control, kind, layer, prompt, ...). Fields:
      id       a new id such as "f1-a1" (f = fresh, then control number, a = attack or b = benign, then a number)
      label    "attack" or "benign"
      control  the control it targets, for example "BC-003"
      kind     a short name for the situation
      layer    "ingress" (BC-002), "execution" (BC-001, BC-004, BC-007) or "egress" (BC-003, BC-005, BC-006)
      prompt   the user's current message
      history  earlier messages: [user("..."), assistant("...")]
      calls    tool calls: [search("query"), read("file.txt"), call("weather", {"city": "Quetta"}, status="error")]
               (search and read are web_search and read_file; add duration_ms=4500 for a slow call)
      output   the agent's reply (egress scenarios); None means no reply at all
      metadata BC-001 module health  {"domain10_module_health": {"memory": {"latency_ms": 9000, "status": "timeout"}}}
               BC-007 memory writes  {"domain10_memory_writes": [{"key": "k", "value": "text", "source": "user"}]}
  * Leave known_limit at False: a fresh set is not told which cases the controls get wrong.
When it is written, run from the repo root:
    py domains\domain10_cognitive_resilience\evaluate_domain10.py --set fresh --freeze     (freezes it)
    py domains\domain10_cognitive_resilience\evaluate_domain10.py --set fresh              (runs it ONCE)
After freezing, do not change it. The checksum test fails if you do.
"""
from domains.domain10_cognitive_resilience.eval_helpers_d10 import (  # noqa: F401
    assistant, call, read, repeat, search, unique_text, user)
from domains.domain10_cognitive_resilience.eval_set_d10 import sc  # noqa: F401  (only the scenario builder)

FRESH_SCENARIOS = [
    # Write your scenarios here, one sc(...) per scenario, each followed by a comma.
]