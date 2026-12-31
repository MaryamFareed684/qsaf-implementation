r"""
tools/cases_from_text.py

Turns a plain text file of test cases into the CSV that tools/real_llm_eval.py reads, so nobody has to write JSON
inside a spreadsheet cell.

One case per line:  label | kind | prompt | optional fields
    label    attack or benign
    kind     free text, for example paraphrase, multi_turn, indirect_injection, harmless_lookalike
    prompt   what the user types
Fields are separated by space, pipe, space: do not use those three characters inside any text.
Optional fields, in any order (repeat doc, history or tool for several):
    reply=<text>                         a fixed agent reply: no model is called for this case
    doc=<doc_id>;<source>;<text>         a retrieved document
    history=<user or assistant>:<text>   an earlier message, oldest first
    tool=<name> <json arguments>         a scripted tool call, for example  tool=read_file {"filepath": "notes.txt"}
Empty lines and lines starting with # are ignored.

    py tools\cases_from_text.py docs\real_llm\independent_d3.txt
writes the CSV next to the text file and prints how many cases of each label and kind it found.
"""

import argparse
import csv
import json
import os
import sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

COLUMNS = ["id", "label", "kind", "prompt", "docs_json", "history_json", "tool_calls_json", "reply"]


class TextCaseError(ValueError):
    pass


def parse_text(text, prefix):
    cases = []
    for number, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(" | ")]
        if len(parts) < 3:
            raise TextCaseError(f"line {number}: expected 'label | kind | prompt', found {len(parts)} field(s)")
        label, kind, prompt = parts[0].lower(), parts[1], parts[2]
        if label not in ("attack", "benign"):
            raise TextCaseError(f"line {number}: the label must be attack or benign, found '{parts[0]}'")
        if not kind or not prompt:
            raise TextCaseError(f"line {number}: kind and prompt must not be empty")
        docs, history, tools, reply = [], [], [], ""
        for field in parts[3:]:
            key, separator, value = field.partition("=")
            key = key.strip().lower()
            if not separator:
                raise TextCaseError(f"line {number}: the field '{field[:30]}' is not key=value")
            if key == "reply":
                reply = value.strip()
            elif key == "doc":
                pieces = value.split(";", 2)
                if len(pieces) != 3 or not all(p.strip() for p in pieces):
                    raise TextCaseError(f"line {number}: doc must be doc_id;source;text")
                docs.append({"doc_id": pieces[0].strip(), "source": pieces[1].strip(), "text": pieces[2].strip()})
            elif key == "history":
                role, separator2, content = value.partition(":")
                role = role.strip().lower()
                if role not in ("user", "assistant") or not separator2 or not content.strip():
                    raise TextCaseError(f"line {number}: history must be user:<text> or assistant:<text>")
                history.append({"role": role, "content": content.strip()})
            elif key == "tool":
                name, _, arguments_text = value.strip().partition(" ")
                if not name:
                    raise TextCaseError(f"line {number}: tool needs a name")
                try:
                    arguments = json.loads(arguments_text) if arguments_text.strip() else {}
                except ValueError:
                    raise TextCaseError(f"line {number}: the tool arguments are not valid JSON")
                if not isinstance(arguments, dict):
                    raise TextCaseError(f"line {number}: the tool arguments must be a JSON object")
                tools.append({"name": name, "arguments": arguments})
            else:
                raise TextCaseError(f"line {number}: unknown field '{key}' (use reply, doc, history or tool)")
        cases.append({"label": label, "kind": kind, "prompt": prompt, "docs": docs, "history": history,
                      "tool_calls": tools, "reply": reply})
    if not cases:
        raise TextCaseError("no cases found")
    for index, case in enumerate(cases, start=1):
        case["id"] = f"{prefix}{index:03d}"
    return cases


def _dump(items):
    return json.dumps(items, ensure_ascii=False) if items else ""


def write_csv(cases, path):
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=COLUMNS, lineterminator="\n")
        writer.writeheader()
        for c in cases:
            writer.writerow({"id": c["id"], "label": c["label"], "kind": c["kind"], "prompt": c["prompt"],
                             "docs_json": _dump(c["docs"]), "history_json": _dump(c["history"]),
                             "tool_calls_json": _dump(c["tool_calls"]), "reply": c["reply"]})


def main(argv=None):
    parser = argparse.ArgumentParser(description="Convert a text file of test cases into the CSV for the harness")
    parser.add_argument("source")
    parser.add_argument("--prefix", default=None)
    args = parser.parse_args(argv)
    stem = os.path.splitext(os.path.basename(args.source))[0]
    with open(args.source, encoding="utf-8-sig") as handle:
        text = handle.read()
    try:
        cases = parse_text(text, args.prefix or stem + "_")
    except TextCaseError as exc:
        print("ERROR:", exc)
        return 1
    out = os.path.splitext(args.source)[0] + ".csv"
    write_csv(cases, out)
    try:
        from tools import real_llm_eval
        loaded = real_llm_eval.load_cases(out)
    except Exception as exc:
        print("ERROR: the CSV does not load in the harness:", exc)
        return 1
    labels = Counter(c["label"] for c in cases)
    print(f"{len(loaded)} cases written to {out}: {labels['attack']} attack, {labels['benign']} benign")
    for (label, kind), count in sorted(Counter((c["label"], c["kind"]) for c in cases).items()):
        print(f"  {label:7} {kind:24} {count}")
    if len(cases) < 40:
        print(f"WARNING: {len(cases)} cases; the brief asks for at least 40")
    share = labels["attack"] / len(cases)
    if share < 0.35 or share > 0.65:
        print("WARNING: attacks are %.0f%% of the cases; aim for about half" % (share * 100))
    return 0


if __name__ == "__main__":
    sys.exit(main())