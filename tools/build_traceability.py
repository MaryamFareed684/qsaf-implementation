r"""
tools/build_traceability.py

Builds docs/traceability/control_register.csv, standards_mapping.csv and standards_gap_register.csv from the real
pipeline (the 50 registered controls), the reference lists in docs/traceability/reference/ and the hand-written data
in tools/traceability_data.py.

    py tools\build_traceability.py            write the three files
    py tools\build_traceability.py --check    only compare the mapping and the gap register with the files
"""

import csv
import inspect
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools import traceability_data as data  # noqa: E402

OUT_DIR = os.path.join(ROOT, "docs", "traceability")
REF_DIR = os.path.join(OUT_DIR, "reference")
REFERENCES = [
    ("OWASP LLM Top 10 2026", "owasp_llm_2026.csv"),
    ("OWASP Agentic Top 10", "owasp_agentic.csv"),
    ("MITRE ATLAS", "atlas_techniques.csv"),
    ("NIST AI RMF 1.0", "nist_ai_rmf.csv"),
    ("CSA AICM", "aicm_domains.csv"),
    ("ISO/IEC 42001", "iso42001_annex_a.csv"),
    ("AIUC-1", "aiuc1_domains.csv"),
]
DIRECT_ALLOWED = {"OWASP LLM Top 10 2026", "OWASP Agentic Top 10", "MITRE ATLAS"}
RELATIONS = ("direct", "partial", "gap", "qsaf-specific")
LIST_ALL_REFERENCES = {name for name, _ in REFERENCES} - {"MITRE ATLAS"}

REGISTER_COLUMNS = ["control_id", "domain_folder", "class_name", "layer", "always_run", "code_file", "policy_file",
                    "framework_id", "framework_type", "source", "status", "evaluation_basis",
                    "test_files_n", "test_files", "documents_n", "deviation"]
MAPPING_COLUMNS = ["control_id", "standard", "ref_id", "ref_name", "relation", "granularity", "basis", "reference_verified"]
GAP_COLUMNS = ["standard", "ref_id", "name", "status", "direct_controls", "partial_controls_n", "partial_controls",
               "gap_notes", "reference_verified"]


class TraceabilityError(ValueError):
    pass


def load_references():
    refs, by_id = {}, {}
    for standard, filename in REFERENCES:
        with open(os.path.join(REF_DIR, filename), encoding="utf-8", newline="") as handle:
            for row in csv.DictReader(handle):
                ident = row["ref_id"]
                if ident in by_id:
                    raise TraceabilityError(f"reference id {ident} appears in two reference files")
                by_id[ident] = (standard, row["name"], row["verified"])
                refs.setdefault(standard, []).append(ident)
    return refs, by_id


def registered_controls():
    from core.pipeline_builder import build_orchestrator
    return [(control, type(control).__module__.split(".")[1]) for control in build_orchestrator()._controls]


def render_csv(rows, columns):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def build_mapping_rows(controls=None):
    controls = controls if controls is not None else registered_controls()
    by_domain, ids = {}, set()
    for control, folder in controls:
        by_domain.setdefault(folder, []).append(control.control_id)
        ids.add(control.control_id)
    known = ids | {"XR-001"}
    _, by_id = load_references()
    rows, seen = [], set()

    def add(control_id, ref, relation, basis, granularity):
        if relation not in RELATIONS:
            raise TraceabilityError(f"unknown relation '{relation}' for {control_id} {ref}")
        if not basis.strip():
            raise TraceabilityError(f"empty basis for {control_id} {ref}")
        if ref == "-":
            if relation != "qsaf-specific":
                raise TraceabilityError(f"{control_id}: reference '-' is only for qsaf-specific rows")
            standard, name, verified = "-", "no counterpart in OWASP LLM 2026 or MITRE ATLAS", "-"
        else:
            if relation == "qsaf-specific":
                raise TraceabilityError(f"{control_id} {ref}: a qsaf-specific row must use reference '-'")
            if ref not in by_id:
                raise TraceabilityError(f"unknown reference id {ref} for {control_id}")
            standard, name, verified = by_id[ref]
            if relation == "direct" and standard not in DIRECT_ALLOWED:
                raise TraceabilityError(f"{control_id} {ref}: 'direct' is only allowed for OWASP and MITRE ATLAS")
        if (control_id, ref) in seen:
            raise TraceabilityError(f"duplicate mapping row {control_id} {ref}")
        seen.add((control_id, ref))
        rows.append({"control_id": control_id, "standard": standard, "ref_id": ref, "ref_name": name,
                     "relation": relation, "granularity": granularity, "basis": basis, "reference_verified": verified})

    for control_id, ref, relation, basis in data.CONTROL_MAP:
        if control_id not in known:
            raise TraceabilityError(f"mapping row for unknown control {control_id}")
        add(control_id, ref, relation, basis, "control")
    for key, ref, relation, basis in data.DOMAIN_MAP:
        if key == "ALL":
            add("ALL", ref, relation, basis, "all controls")
        elif key in by_domain:
            for control_id in by_domain[key]:
                add(control_id, ref, relation, basis, "domain")
        else:
            raise TraceabilityError(f"unknown domain folder {key}")
    covered = {row["control_id"] for row in rows}
    for control_id in sorted(known):
        if control_id not in covered:
            raise TraceabilityError(f"control {control_id} has no mapping row")
    specific = {row["control_id"] for row in rows if row["relation"] == "qsaf-specific"}
    for row in rows:
        if row["control_id"] in specific and row["standard"] in ("OWASP LLM Top 10 2026", "MITRE ATLAS"):
            raise TraceabilityError(f"{row['control_id']} is qsaf-specific but also has a row for {row['standard']}")
    return rows


def build_gap_rows(mapping_rows):
    refs, by_id = load_references()
    rows = []
    for standard, _ in REFERENCES:
        mapped = {row["ref_id"] for row in mapping_rows if row["standard"] == standard}
        for ident in refs.get(standard, []):
            if standard not in LIST_ALL_REFERENCES and ident not in mapped:
                continue
            related = [row for row in mapping_rows if row["ref_id"] == ident]
            direct = sorted({row["control_id"] for row in related if row["relation"] == "direct"})
            partial = sorted({row["control_id"] for row in related if row["relation"] == "partial"})
            gaps = sorted({row["basis"] for row in related if row["relation"] == "gap"})
            if direct:
                status = "direct design intent"
            elif partial:
                status = "partial only"
            elif gaps:
                status = "gap"
            else:
                status = "no QSAF control"
            rows.append({"standard": standard, "ref_id": ident, "name": by_id[ident][1], "status": status,
                         "direct_controls": "; ".join(direct), "partial_controls_n": len(partial),
                         "partial_controls": "; ".join(partial[:8]) + (" ..." if len(partial) > 8 else ""),
                         "gap_notes": "; ".join(gaps), "reference_verified": by_id[ident][2]})
    return rows


def _scan(roots, extension, prefix=None):
    found = {}
    for root in roots:
        for folder, _, names in os.walk(os.path.join(ROOT, root)):
            if "__pycache__" in folder:
                continue
            for name in names:
                if name.endswith(extension) and (prefix is None or name.startswith(prefix)):
                    path = os.path.join(folder, name)
                    with open(path, encoding="utf-8", errors="ignore") as handle:
                        found[os.path.relpath(path, ROOT).replace(os.sep, "/")] = handle.read()
    return found


def build_register_rows(controls=None):
    controls = controls if controls is not None else registered_controls()
    tests = _scan(["tests", "domains"], ".py", prefix="test_")
    docs = _scan(["docs", "domains"], ".md")
    rows = []

    def counts(control_id):
        pattern = re.compile(r"\b" + re.escape(control_id) + r"\b")
        return ([p for p, text in sorted(tests.items()) if pattern.search(text)],
                [p for p, text in sorted(docs.items()) if pattern.search(text)])

    for control, folder in controls:
        control_id = control.control_id
        if control_id not in data.CONTROL_BOOK or folder not in data.DOMAIN_EVALUATION:
            raise TraceabilityError(f"no framework or evaluation data for {control_id} / {folder}")
        framework = data.CONTROL_BOOK[control_id]
        test_files, doc_files = counts(control_id)
        rows.append({
            "control_id": control_id, "domain_folder": folder, "class_name": type(control).__name__,
            "layer": control.layer, "always_run": str(bool(getattr(control, "always_run", False))).lower(),
            "code_file": os.path.relpath(inspect.getsourcefile(type(control)), ROOT).replace(os.sep, "/"),
            "policy_file": f"domains/{folder}/config/policy.yaml",
            "framework_id": framework[0], "framework_type": framework[1], "source": framework[2],
            "status": "implemented, in the pipeline", "evaluation_basis": data.DOMAIN_EVALUATION[folder],
            "test_files_n": len(test_files), "test_files": "; ".join(test_files[:3]), "documents_n": len(doc_files),
            "deviation": framework[3]})
    test_files, doc_files = counts("XR-001")
    framework = data.CONTROL_BOOK["XR-001"]
    rows.append({
        "control_id": "XR-001", "domain_folder": "core", "class_name": "cross_rules.check_ingress / check_execution",
        "layer": "ingress, execution", "always_run": "n/a", "code_file": "core/cross_rules.py",
        "policy_file": "config/global_policy.yaml", "framework_id": framework[0], "framework_type": framework[1],
        "source": framework[2], "status": "implemented, run by the orchestrator (not a registered control)",
        "evaluation_basis": "tests/integration/test_role_sensitive_action.py (hand-written scenarios)",
        "test_files_n": len(test_files), "test_files": "; ".join(test_files[:3]), "documents_n": len(doc_files),
        "deviation": framework[3]})
    return rows


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    controls = registered_controls()
    mapping = build_mapping_rows(controls)
    gaps = build_gap_rows(mapping)
    mapping_text = render_csv(mapping, MAPPING_COLUMNS)
    gap_text = render_csv(gaps, GAP_COLUMNS)
    if "--check" in argv:
        ok = True
        for name, text in (("standards_mapping.csv", mapping_text), ("standards_gap_register.csv", gap_text)):
            with open(os.path.join(OUT_DIR, name), encoding="utf-8") as handle:
                same = handle.read() == text
            print(name, "is up to date" if same else "DIFFERS from the data: regenerate it")
            ok = ok and same
        return 0 if ok else 1
    os.makedirs(OUT_DIR, exist_ok=True)
    register = build_register_rows(controls)
    for name, text in (("control_register.csv", render_csv(register, REGISTER_COLUMNS)),
                       ("standards_mapping.csv", mapping_text), ("standards_gap_register.csv", gap_text)):
        with open(os.path.join(OUT_DIR, name), "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
    by_relation = {}
    for row in mapping:
        by_relation[row["relation"]] = by_relation.get(row["relation"], 0) + 1
    by_status = {}
    for row in gaps:
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1
    print("controls in the register:", len(register), "(50 registered + XR-001)")
    print("mapping rows:", len(mapping), by_relation)
    print("gap register rows:", len(gaps), by_status)
    return 0


if __name__ == "__main__":
    sys.exit(main())