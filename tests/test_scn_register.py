"""SCN-TRF-TPR's stand-in: every transformative change in the SCN register names
the assessor who reviewed it, or says why none was engaged.

The rule asks providers to have a third-party assessor review a transformative
change before it starts. This system has no assessor (Impractical:
no-outside-party, no-budget), so what is built is the record: a transformative
row with an empty assessor field fails here. A real organization would supply
the assessor's review."""

import csv
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
REGISTER = REPO / "docs" / "scn" / "scn-register.csv"
BROKEN = Path(__file__).resolve().parent / "fixtures" / "scn" / "transformative-without-assessor.csv"


def unexplained_transformative(path):
    """IDs of transformative rows that neither name an assessor nor explain why none was engaged."""
    with open(path, newline="") as f:
        rows = list(csv.DictReader(f))
    assert rows and "assessor_name" in rows[0] and "scn_type" in rows[0], f"{path} is not an SCN register"
    return [r["scn_id"] for r in rows
            if r["scn_type"].strip().lower() == "transformative" and len(r["assessor_name"].strip()) < 10]


def test_every_transformative_change_names_its_assessor_or_why_none():
    assert unexplained_transformative(REGISTER) == []


def test_a_transformative_change_with_no_assessor_or_reason_fails():
    assert unexplained_transformative(BROKEN) == ["SCN-TEST-002"]
