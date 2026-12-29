r"""
tools/build_tracker.py

Builds docs/control_tracker_all.csv: one row per registered control (50): implementation, tests, validation status,
evidence and residual risks. Domain 10 rows come from docs/control_tracker.csv and Domain 3 rows from
docs/control_tracker_domain3_rows.csv (kept by their authors); the other rows come from tools/tracker_data.py.
The layer, the test files and the evaluation reports are read from the real pipeline and the repository.

    py tools\build_tracker.py            write the file
    py tools\build_tracker.py --check    only compare
"""

import csv
import glob
import io
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from tools import build_traceability as bt  # noqa: E402
from tools import tracker_data as td  # noqa: E402

OUT = os.path.join(ROOT, "docs", "control_tracker_all.csv")
EXISTING = [
    ("docs/control_tracker.csv",
     "Domain 10 scenario sets (dev, and a frozen fresh set of 21 scenarios run once), written by the control author"),
    ("docs/control_tracker_domain3_rows.csv",
     "domain level: Domain 3 dev set, written by the control author; the independent fresh set has not been run"),
]
COLUMNS = ["control_id", "domain_folder", "name", "layer", "implementation", "tests", "validation",
           "evaluation_scope", "evidence", "residual_risks"]


class TrackerError(ValueError):
    pass


def read_existing():
    rows = {}
    for relative, scope in EXISTING:
        with open(os.path.join(ROOT, relative), encoding="utf-8-sig", newline="") as handle:
            for row in csv.DictReader(handle):
                control_id = row["control_id"]
                if control_id in rows:
                    raise TrackerError(f"{control_id} appears in two tracker files")
                row["_scope"] = scope
                rows[control_id] = row
    return rows


def _evidence(folder, register_row):
    paths = []
    readme = f"domains/{folder}/README.md"
    if os.path.exists(os.path.join(ROOT, readme)):
        paths.append(readme)
    paths += [p for p in register_row["test_files"].split("; ") if p]
    for found in sorted(glob.glob(os.path.join(ROOT, "domains", folder, "evaluation_report*.md"))):
        paths.append(os.path.relpath(found, ROOT).replace(os.sep, "/"))
    return "; ".join(paths)


def build_rows(register=None):
    register = register if register is not None else bt.build_register_rows()
    by_id = {r["control_id"]: r for r in register if r["control_id"] != "XR-001"}
    existing = read_existing()
    unknown = sorted(set(existing) - set(by_id))
    if unknown:
        raise TrackerError(f"tracker rows for controls that are not registered: {unknown}")
    rows = []
    for control_id, reg in by_id.items():
        folder = reg["domain_folder"]
        if control_id in existing:
            old = existing[control_id]
            rows.append({"control_id": control_id, "domain_folder": folder, "name": old["name"],
                         "layer": reg["layer"], "implementation": old["implementation"], "tests": old["tests"],
                         "validation": old["validation"], "evaluation_scope": old["_scope"],
                         "evidence": old["evidence"], "residual_risks": old["residual_risks"]})
            continue
        if control_id not in td.ROWS:
            raise TrackerError(f"no tracker data for {control_id}")
        row_folder, name, residual = td.ROWS[control_id]
        if row_folder != folder:
            raise TrackerError(f"{control_id} is in {folder} but the tracker data says {row_folder}")
        validation, scope = td.DOMAIN_DEFAULTS[folder]
        rows.append({"control_id": control_id, "domain_folder": folder, "name": name, "layer": reg["layer"],
                     "implementation": "implemented",
                     "tests": "unit_tested" if int(reg["test_files_n"]) > 0 else "no_tests_found",
                     "validation": validation, "evaluation_scope": scope,
                     "evidence": _evidence(folder, reg), "residual_risks": residual})
    rows.sort(key=lambda r: (r["domain_folder"], r["control_id"]))
    return rows


def render_csv(rows):
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue()


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    text = render_csv(build_rows())
    if "--check" in argv:
        with open(OUT, encoding="utf-8") as handle:
            same = handle.read() == text
        print("control_tracker_all.csv is up to date" if same else "control_tracker_all.csv DIFFERS: regenerate it")
        return 0 if same else 1
    with open(OUT, "w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    rows = build_rows()
    by_validation = {}
    for row in rows:
        by_validation[row["validation"]] = by_validation.get(row["validation"], 0) + 1
    print("tracker rows:", len(rows), by_validation)
    return 0


if __name__ == "__main__":
    sys.exit(main())