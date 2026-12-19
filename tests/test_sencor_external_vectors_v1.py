"""External vectors contributed by Sencor (run of 23 Nov 2026).

Pins the bytes as received and the verifier's answer for each packet,
including the fail-closed SCOPE_UNDERIVABLE result for the merchant pair.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VEC = ROOT / "conformance" / "external" / "sencor_2026-11-23"
EXPECTED = json.loads((VEC / "expected.json").read_text())


def test_files_match_pinned_hashes():
    lines = (VEC / "files.sha256").read_text().splitlines()
    assert len(lines) == 24
    for line in lines:
        digest, rel = line.split("  ", 1)
        data = (VEC / rel).read_bytes()
        assert hashlib.sha256(data).hexdigest() == digest, rel


def test_no_unpinned_files():
    pinned = {l.split("  ", 1)[1][2:] for l in (VEC / "files.sha256").read_text().splitlines()}
    present = {
        p.relative_to(VEC).as_posix()
        for p in VEC.rglob("*")
        if p.is_file() and p.parent != VEC
    }
    assert present == pinned


@pytest.mark.parametrize("name", sorted(EXPECTED["packets"]))
def test_packet_result(name):
    exp = EXPECTED["packets"][name]
    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "verify.py"),
            str(VEC / name),
            "--receipt-public-key",
            EXPECTED["receipt_public_key"],
            "--settlement-public-key",
            EXPECTED["settlement_public_key"],
        ],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    assert result.returncode == exp["exit_code"], result.stdout + result.stderr
    first = result.stdout.splitlines()[0]
    assert first.startswith(exp["first_line_prefix"])
    for s in exp["must_include"]:
        assert s in result.stdout, s


def test_one_byte_edit_to_amount_is_caught(tmp_path):
    """Field-tamper check: raising the scope limit in the over-limit packet
    without re-signing must not turn it into a pass."""
    import shutil

    dst = tmp_path / "p"
    shutil.copytree(VEC / "scope100_over_limit", dst)
    for f in dst.iterdir():
        t = f.read_text()
        if '"max_amount_minor": 10000' in t:
            f.write_text(t.replace('"max_amount_minor": 10000', '"max_amount_minor": 15000'))
        elif '"max_amount_minor":10000' in t:
            f.write_text(t.replace('"max_amount_minor":10000', '"max_amount_minor":15000'))
    result = subprocess.run(
        [sys.executable, str(ROOT / "verify.py"), str(dst),
         "--receipt-public-key", EXPECTED["receipt_public_key"],
         "--settlement-public-key", EXPECTED["settlement_public_key"]],
        capture_output=True, text=True, cwd=ROOT,
    )
    assert result.returncode != 0, result.stdout
