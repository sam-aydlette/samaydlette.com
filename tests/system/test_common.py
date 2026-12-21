"""Unit tests for scripts/lib/_common.py — the shared generator helpers.

These helpers were extracted from verbatim duplicates across the generators. The
extraction was verified output-neutral by byte-diffing regenerated artifacts, but
that check needs build products; these tests pin the behavior itself so a future
edit to a shared helper cannot quietly change what four artifacts assert.
"""
import hashlib
import sys
import uuid
from pathlib import Path


REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts" / "system"))
sys.path.insert(0, str(REPO / "scripts" / "package"))
sys.path.insert(0, str(REPO / "scripts" / "trust"))
sys.path.insert(0, str(REPO / "scripts" / "lib"))

import _common as c  # noqa: E402


# ---------------------------------------------------------------------------
# sha256_file
# ---------------------------------------------------------------------------
def test_sha256_file_matches_hashlib(tmp_path):
    f = tmp_path / "a.bin"
    f.write_bytes(b"the quick brown fox")
    assert c.sha256_file(f) == hashlib.sha256(b"the quick brown fox").hexdigest()


def test_sha256_file_spans_the_chunk_boundary(tmp_path):
    """Reads in 64 KiB chunks, so a payload larger than one chunk is the case
    that would break if the loop were wrong."""
    payload = bytes(range(256)) * 1024  # 256 KiB
    f = tmp_path / "big.bin"
    f.write_bytes(payload)
    assert c.sha256_file(f) == hashlib.sha256(payload).hexdigest()


def test_sha256_file_handles_empty(tmp_path):
    f = tmp_path / "empty"
    f.write_bytes(b"")
    assert c.sha256_file(f) == hashlib.sha256(b"").hexdigest()


# ---------------------------------------------------------------------------
# sid
# ---------------------------------------------------------------------------
NS_A = uuid.UUID("a1b2c3d4-e5f6-5a7b-8c9d-0e1f2a3b4c5d")
NS_B = uuid.UUID("b1b2c3d4-e5f6-5a7b-8c9d-0e1f2a3b4c5d")


def test_sid_is_deterministic():
    assert c.sid(NS_A, "map", "ac-1") == c.sid(NS_A, "map", "ac-1")


def test_sid_matches_uuid5_over_colon_joined_parts():
    assert c.sid(NS_A, "map", "ac-1") == str(uuid.uuid5(NS_A, "map:ac-1"))


def test_sid_namespace_is_load_bearing():
    """The namespace is a parameter precisely so two generators cannot collide
    into one another's UUID space."""
    assert c.sid(NS_A, "map", "ac-1") != c.sid(NS_B, "map", "ac-1")


def test_sid_parts_are_not_ambiguous():
    assert c.sid(NS_A, "a", "b") != c.sid(NS_A, "ab")
