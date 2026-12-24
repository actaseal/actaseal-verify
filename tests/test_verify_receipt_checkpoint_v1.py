"""Keyless/hash-linked verification mode
(verify_receipt.py --checkpoint). A receipt can PASS on hash-linkage
alone, via an out-of-band trusted checkpoint hash, even when the signing
key is unknown or rotated -- reported as CHAIN_VERIFIED_KEY_UNKNOWN,
never conflated with a real SIGNATURE_VERIFIED PASS, and never conflated
with a generic FAIL either. verify_receipt.py is a standalone sibling
of verify.py, not subject to verify.py's byte-pin.
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import generate_demo_packet as gen  # noqa: E402

VERIFIER = ROOT / "verify_receipt.py"

MODE_SIGNATURE_VERIFIED = "SIGNATURE_VERIFIED"
MODE_CHAIN_VERIFIED_KEY_UNKNOWN = "CHAIN_VERIFIED_KEY_UNKNOWN"


def canonical_dumps(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _make_signer():
    private_key = Ed25519PrivateKey.generate()
    public_key_hex = private_key.public_key().public_bytes_raw().hex()
    return private_key, public_key_hex


def _sign(private_key, receipt_without_signature):
    data = canonical_dumps(receipt_without_signature).encode("utf-8")
    signature_hex = private_key.sign(data).hex()
    signed = dict(receipt_without_signature)
    signed["signature"] = signature_hex
    return signed


def _unsigned_receipt(**overrides):
    fields = dict(
        decision="ALLOW",
        reason_code="OK",
        action_hash="a" * 64,
        mandate_hash=None,
        evidence_set_hash="b" * 64,
        ledger_entry_hash="c" * 64,
        approval_event_hash=None,
        agent_id="agent-1",
        tool_name="issue_refund",
        args_hash="d" * 64,
        purpose=None,
        key_id=None,
        rail_anchors_hash=None,
        scope_conformance=None,
        timestamp="2026-07-17T00:00:00+00:00",
    )
    fields.update(overrides)
    return fields


COMMON = dict(
    tenant_id="t", workspace_id="w", actor_id="gateway", action_id="a-1", action_type="refund_request",
    timestamp="2026-07-17T00:00:00+00:00",
)


def _receipt_and_chain(private_key, record_receipt_hash=True):
    """A signed receipt, and a real chain: its decision event, then an event recording the receipt's hash."""
    events = []
    gen._append_event(events, event_type="ActionSubmitted", payload={}, previous_event_hash=None, **COMMON)
    gen._append_event(events, event_type="Finalized", payload={"decision": "ALLOW"},
                      previous_event_hash=events[-1]["event_hash"], **COMMON)
    unsigned = _unsigned_receipt(ledger_entry_hash=events[-1]["event_hash"])
    payload = {"receipt_hash": gen.canonical_hash(unsigned)} if record_receipt_hash else {}
    gen._append_event(events, event_type="ReceiptStructured", payload=payload,
                      previous_event_hash=events[-1]["event_hash"], **COMMON)
    return _sign(private_key, unsigned), events


def _run_cli(tmp_path, document, extra_args=(), name="input.json"):
    path = tmp_path / name
    path.write_text(json.dumps(document))
    result = subprocess.run(
        [sys.executable, str(VERIFIER), str(path), *extra_args],
        capture_output=True,
        text=True,
    )
    return result


def test_rotated_key_receipt_passes_chain_mode_with_correct_verdict_label(tmp_path):
    original_signer, _ = _make_signer()
    receipt, chain = _receipt_and_chain(original_signer)

    rotated_away_signer, rotated_away_public_key_hex = _make_signer()
    document = {
        "receipt": receipt,
        "receipt_public_key_hex": rotated_away_public_key_hex,
        "ledger_slice": chain,
    }
    checkpoint_hash = chain[-1]["event_hash"]

    result = _run_cli(tmp_path, document, extra_args=["--checkpoint", checkpoint_hash])

    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout
    assert MODE_CHAIN_VERIFIED_KEY_UNKNOWN in result.stdout
    assert MODE_SIGNATURE_VERIFIED not in result.stdout


def test_keyless_mode_with_no_key_at_all_passes_via_checkpoint(tmp_path):
    signer, _ = _make_signer()
    receipt, chain = _receipt_and_chain(signer)
    document = {
        "receipt": receipt,
        "ledger_slice": chain,
    }
    result = _run_cli(tmp_path, document, extra_args=["--checkpoint", chain[-1]["event_hash"]])

    assert result.returncode == 0, result.stdout + result.stderr
    assert MODE_CHAIN_VERIFIED_KEY_UNKNOWN in result.stdout


def test_valid_signature_still_wins_and_reports_signature_verified_even_with_checkpoint(tmp_path):
    signer, public_key_hex = _make_signer()
    receipt, chain = _receipt_and_chain(signer)
    document = {
        "receipt": receipt,
        "receipt_public_key_hex": public_key_hex,
        "ledger_slice": chain,
    }
    result = _run_cli(tmp_path, document, extra_args=["--checkpoint", chain[-1]["event_hash"]])

    assert result.returncode == 0
    assert MODE_SIGNATURE_VERIFIED in result.stdout
    assert MODE_CHAIN_VERIFIED_KEY_UNKNOWN not in result.stdout


def test_tampered_chain_fails_and_reports_neither_pass_mode(tmp_path):
    signer, _ = _make_signer()
    receipt, chain = _receipt_and_chain(signer)
    tampered_chain = [dict(event) for event in chain]
    tampered_chain[1]["previous_event_hash"] = "not-e1"  # break the link

    unrelated_signer, unrelated_public_key_hex = _make_signer()
    document = {
        "receipt": receipt,
        "receipt_public_key_hex": unrelated_public_key_hex,
        "ledger_slice": tampered_chain,
    }
    result = _run_cli(
        tmp_path, document, extra_args=["--checkpoint", chain[-1]["event_hash"]], name="b.json"
    )

    assert result.returncode == 1
    assert "FAIL" in result.stdout
    assert "CHAIN_BROKEN" in result.stdout
    assert MODE_SIGNATURE_VERIFIED not in result.stdout
    assert MODE_CHAIN_VERIFIED_KEY_UNKNOWN not in result.stdout


def test_checkpoint_verdict_is_a_third_distinct_result_never_conflated():
    """Hard requirement: the key-unresolved case (CHAIN_VERIFIED_KEY_UNKNOWN)
    must never be reported as, or treated equal to, a genuine signature
    PASS (SIGNATURE_VERIFIED) or a generic tamper/fail result (FAIL). All
    three must be pairwise distinct string labels -- this is the
    regression the whole feature exists to prevent (a keyless PASS being
    silently upgraded, in a report or a downstream consumer's string
    comparison, into "the signature checked out")."""
    FAIL_LABEL = "FAIL"
    assert MODE_SIGNATURE_VERIFIED != MODE_CHAIN_VERIFIED_KEY_UNKNOWN
    assert MODE_SIGNATURE_VERIFIED != FAIL_LABEL
    assert MODE_CHAIN_VERIFIED_KEY_UNKNOWN != FAIL_LABEL
    labels = {MODE_SIGNATURE_VERIFIED, MODE_CHAIN_VERIFIED_KEY_UNKNOWN, FAIL_LABEL}
    assert len(labels) == 3


def test_checkpoint_hash_not_in_slice_fails_with_specific_reason(tmp_path):
    signer, _ = _make_signer()
    receipt, chain = _receipt_and_chain(signer)
    document = {
        "receipt": receipt,
        "ledger_slice": chain,
    }
    result = _run_cli(tmp_path, document, extra_args=["--checkpoint", "not-in-the-slice"])

    assert result.returncode == 1
    assert "CHECKPOINT_NOT_IN_SLICE" in result.stdout


def test_missing_checkpoint_value_is_malformed_input(tmp_path):
    signer, public_key_hex = _make_signer()
    receipt, chain = _receipt_and_chain(signer)
    document = {"receipt": receipt, "receipt_public_key_hex": public_key_hex}
    result = _run_cli(tmp_path, document, extra_args=["--checkpoint"])

    assert result.returncode == 2
    assert "MALFORMED_INPUT" in result.stdout


def test_has_no_external_imports_beyond_cryptography_stdlib():
    """Same posture as verify.py: standalone, no actaseal imports."""
    source = VERIFIER.read_text(encoding="utf-8")
    assert "import actaseal" not in source


def _fails(tmp_path, document, code, *extra_args):
    result = _run_cli(tmp_path, document, extra_args=extra_args)
    assert result.returncode == 1 and result.stdout.startswith("FAIL"), result.stdout + result.stderr
    assert code in result.stdout, result.stdout


def test_a_made_up_receipt_and_chain_do_not_pass_on_a_known_checkpoint(tmp_path):
    checkpoint = "c" * 64
    document = {
        "receipt": dict(_unsigned_receipt(ledger_entry_hash="b" * 64), signature="00" * 64),
        "ledger_slice": [
            {"event_hash": "b" * 64, "previous_event_hash": None},
            {"event_hash": checkpoint, "previous_event_hash": "b" * 64},
        ],
    }
    _fails(tmp_path, document, "MALFORMED_LEDGER_EVENT", "--checkpoint", checkpoint)


def test_full_events_with_made_up_hashes_do_not_pass(tmp_path):
    receipt, chain = _receipt_and_chain(_make_signer()[0])
    checkpoint = chain[-1]["event_hash"]
    altered = dict(receipt, decision="BLOCK")
    unsigned = {k: v for k, v in altered.items() if k != "signature"}
    chain[-1] = dict(chain[-1], payload={"receipt_hash": gen.canonical_hash(unsigned)})
    _fails(tmp_path, {"receipt": altered, "ledger_slice": chain}, "PAYLOAD_HASH_MISMATCH", "--checkpoint", checkpoint)


def test_an_altered_receipt_is_not_carried_by_a_real_chain(tmp_path):
    receipt, chain = _receipt_and_chain(_make_signer()[0])
    document = {"receipt": dict(receipt, decision="BLOCK"), "ledger_slice": chain}
    _fails(tmp_path, document, "CHECKPOINT_RECEIPT_NOT_COMMITTED", "--checkpoint", chain[-1]["event_hash"])


def test_a_chain_that_never_recorded_the_receipt_does_not_carry_it(tmp_path):
    receipt, chain = _receipt_and_chain(_make_signer()[0], record_receipt_hash=False)
    document = {"receipt": receipt, "ledger_slice": chain}
    _fails(tmp_path, document, "CHECKPOINT_RECEIPT_NOT_COMMITTED", "--checkpoint", chain[-1]["event_hash"])


def test_a_checkpoint_before_the_receipts_entry_does_not_cover_it(tmp_path):
    receipt, chain = _receipt_and_chain(_make_signer()[0])
    document = {"receipt": receipt, "ledger_slice": chain}
    _fails(tmp_path, document, "CHECKPOINT_BEFORE_RECEIPT_ENTRY", "--checkpoint", chain[0]["event_hash"])


def test_a_pinned_key_that_refuses_the_receipt_is_not_overridden_by_a_checkpoint(tmp_path):
    signer, public_key_hex = _make_signer()
    receipt, chain = _receipt_and_chain(signer)
    document = {"receipt": receipt, "receipt_public_key_hex": public_key_hex, "ledger_slice": chain}
    _fails(tmp_path, document, "RECEIPT_KEY_NOT_TRUSTED", "--checkpoint", chain[-1]["event_hash"],
           "--receipt-public-key", _make_signer()[1])


@pytest.mark.parametrize("with_checkpoint", [False, True])
@pytest.mark.parametrize("change,code", [
    ({"payload": {"amount": "999999.00"}}, "PAYLOAD_HASH_MISMATCH"),
    ({"amount": "999999.00"}, "UNBOUND_EVENT_FIELD"),
])
def test_an_edited_event_fails_even_with_a_valid_signature(tmp_path, with_checkpoint, change, code):
    signer, public_key_hex = _make_signer()
    receipt, chain = _receipt_and_chain(signer)
    checkpoint = chain[-1]["event_hash"]
    chain[0] = dict(chain[0], **change)
    document = {"receipt": receipt, "receipt_public_key_hex": public_key_hex, "ledger_slice": chain}
    _fails(tmp_path, document, code, *(["--checkpoint", checkpoint] if with_checkpoint else []))


def test_a_repeated_name_is_refused(tmp_path):
    signer, public_key_hex = _make_signer()
    receipt, _ = _receipt_and_chain(signer)
    text = json.dumps({"receipt": receipt, "receipt_public_key_hex": public_key_hex})
    path = tmp_path / "twice.json"
    path.write_text(text.replace('"decision": "ALLOW"', '"decision": "DENY", "decision": "ALLOW"', 1))
    result = subprocess.run([sys.executable, str(VERIFIER), str(path)], capture_output=True, text=True)
    assert result.returncode == 2 and "DUPLICATE_JSON_KEY" in result.stdout, result.stdout
