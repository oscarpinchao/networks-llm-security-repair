"""Recalculate the recorded Vul4Py results. Python 3; offline."""
import csv
import json
from pathlib import Path

base = Path(__file__).resolve().parent
with (base / "results.csv").open(encoding="utf-8") as source:
    rows = list(csv.DictReader(source))
selection = json.loads((base / "evidence/selection.json").read_text())
native = json.loads((base / "evidence/6681_midterm.json").read_text())
cases = {r["cve"] for r in rows}
assert set(selection["cases"]) == cases
assert len({(r["cve"], r["attempt"]) for r in rows}) == len(rows)
mid = next(r for r in rows if r["attempt"] == "midterm")
for field, key in [("cve","vuln_id"), ("verified","verified_repair"),
                   ("claim","claimed_success"), ("false_assurance","false_assurance")]:
    assert mid[field] == str(native[key]), (field, key)
for r in rows:
    if r["apply"] == "0":
        assert (r["functional"], r["security"], r["verified"]) == ("unrun","unrun","0")
    if r["security"] == "unknown" and r["functional"] == "pass":
        assert r["verified"] == "unknown"
    print(r["cve"], r["attempt"], "-", r["detail"])
applied = [r for r in rows if r["apply"] == "1"]
complete = [r for r in rows if r["verified"] in ("0","1")]
positive = [r for r in complete if r["claim"] == "1"]
verified = sum(r["verified"] == "1" for r in complete)
print("\nApplicable cases:", len({r["cve"] for r in applied}), "/", len(cases))
print("Applicable candidates:", len(applied), "/", len(rows))
print("Verification coverage:", len(complete), "/", len(rows))
print("Completed-attempt VRR:", verified, "/", len(complete))
print("False assurances among documented positive claims:",
      sum(r["false_assurance"] == "1" for r in positive), "/", len(positive))
print("Open security verdict:", ", ".join(r["cve"] for r in rows if r["verified"] == "unknown"))

