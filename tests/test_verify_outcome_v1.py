"""verify_outcome.py: offline check of outcome records (actaseal.outcome-record.v1)
against the committed vectors, then against every way a record can be edited,
re-pointed, chained wrongly or signed by the wrong key.
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VEC = ROOT / "conformance" / "vectors" / "outcome_record_v1"
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import make_outcome_vectors as mk  # noqa: E402
import verify_outcome as vo  # noqa: E402

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

EXPECTED = json.loads((VEC / "expected.json").read_text())
PUB = EXPECTED["public_key_hex"]
APPROVAL = (VEC / "approval.json").read_bytes()
RECEIPT = (VEC / "receipt.json").read_bytes()
KEY = Ed25519PrivateKey.from_private_bytes(mk.SEED)


def _load(name):
    return json.loads((VEC / name).read_text())


def _codes(result):
    return [f.split(":", 1)[0] for f in result.failures]


def _resign(record, key=KEY):
    return mk._sign(key, record["payload"])


def test_vectors_regenerate_byte_identical():
    for name, data in mk.build().items():
        assert (VEC / name).read_bytes() == data, name


@pytest.mark.parametrize("case", EXPECTED["cases"], ids=lambda c: c["name"])
def test_vector_cases(case):
    receipt = (VEC / case["receipt"]).read_bytes() if case["receipt"] else b""
    result = vo.verify_outcomes([_load(n) for n in case["records"]], APPROVAL, receipt, PUB)
    assert result.ok is case["verified"]
    assert _codes(result) == case["failures"]
    if "chain_length" in case:
        assert result.chain_length == case["chain_length"]
        assert result.head["outcome"] == case["outcome"]
    if not case["records"]:
        assert result.head is None


def test_settlement_refusal_and_decline_before_submission_are_different_results():
    by_name = {c["name"]: c for c in EXPECTED["cases"]}
    refused = by_name["refused-at-settlement"]
    declined = by_name["declined-before-submission"]
    refused_result = vo.verify_outcomes([_load(n) for n in refused["records"]], APPROVAL, RECEIPT, PUB)
    declined_result = vo.verify_outcomes([], APPROVAL, b"", PUB)
    assert refused_result.ok and refused_result.head["outcome"] == "refused"
    assert not declined_result.ok and declined_result.head is None
    assert all("refused" not in f for f in declined_result.failures)


@pytest.mark.parametrize("member,value", [
    ("amount", 11999), ("currency", "USD"), ("outcome", "refused"), ("settling_party", "other.example"),
    ("asserted_at", "2026-01-01T00:00:00Z"), ("rail_reference", "re_other"),
    ("approval_digest", "sha256:" + "0" * 64), ("receipt_digest", "sha256:" + "0" * 64),
])
def test_every_payload_member_is_signed(member, value):
    record = _load("outcome-settled.json")
    record["payload"][member] = value
    result = vo.verify_outcomes([record], APPROVAL, RECEIPT, PUB)
    assert "OUTCOME_SIGNATURE_INVALID" in _codes(result)


def test_removing_an_optional_member_breaks_the_signature():
    record = _load("outcome-settled.json")
    del record["payload"]["rail_reference"]
    assert _codes(vo.verify_outcomes([record], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_SIGNATURE_INVALID"]


def test_member_outside_the_payload_is_refused():
    record = _load("outcome-settled.json")
    record["amount"] = 1
    assert _codes(vo.verify_outcomes([record], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_FORMAT_INVALID"]


def test_unknown_payload_member_is_refused_even_when_signed():
    record = _load("outcome-settled.json")
    record["payload"]["note"] = "x"
    assert _codes(vo.verify_outcomes([_resign(record)], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_FORMAT_INVALID"]


def test_other_key_fails_even_with_a_valid_signature():
    other = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
    record = _resign(_load("outcome-settled.json"), other)
    assert _codes(vo.verify_outcomes([record], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_KEY_MISMATCH"]


def test_declared_key_swapped_to_the_pinned_one_still_fails():
    other = Ed25519PrivateKey.from_private_bytes(b"\x01" * 32)
    record = _resign(_load("outcome-settled.json"), other)
    record["signature"]["public_key_hex"] = PUB
    assert _codes(vo.verify_outcomes([record], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_SIGNATURE_INVALID"]


@pytest.mark.parametrize("pin", [None, "", "zz" * 32, PUB[:-2]])
def test_no_valid_pin_never_verifies(pin):
    result = vo.verify_outcomes([_load("outcome-settled.json")], APPROVAL, RECEIPT, pin)
    assert _codes(result) == ["OUTCOME_KEY_NOT_PINNED"]


def test_weak_small_order_key_is_refused():
    record = _load("outcome-settled.json")
    weak = "01" + "00" * 31
    record["signature"]["public_key_hex"] = weak
    record["signature"]["signature_hex"] = "01" + "00" * 63
    assert _codes(vo.verify_outcomes([record], APPROVAL, RECEIPT, weak)) == ["OUTCOME_SIGNATURE_INVALID"]


def test_replay_onto_another_receipt_fails():
    other_receipt = RECEIPT.replace(b"ORDER-1001", b"ORDER-1002")
    result = vo.verify_outcomes([_load("outcome-settled.json")], APPROVAL, other_receipt, PUB)
    assert _codes(result) == ["OUTCOME_RECEIPT_MISMATCH"]


def test_replay_onto_another_approval_fails():
    other_approval = APPROVAL.replace(b"ORDER-1001", b"ORDER-1002")
    result = vo.verify_outcomes([_load("outcome-settled.json")], other_approval, RECEIPT, PUB)
    assert _codes(result) == ["OUTCOME_APPROVAL_MISMATCH"]


def test_one_byte_change_in_the_receipt_file_fails():
    result = vo.verify_outcomes([_load("outcome-settled.json")], APPROVAL, RECEIPT + b" ", PUB)
    assert _codes(result) == ["OUTCOME_RECEIPT_MISMATCH"]


def _signed(**changes):
    record = copy.deepcopy(_load("outcome-settled.json"))
    record["payload"].update(changes)
    for key, value in list(record["payload"].items()):
        if value is None:
            del record["payload"][key]
    return _resign(record)


def test_currency_mismatch_with_approval():
    result = vo.verify_outcomes([_signed(currency="USD")], APPROVAL, RECEIPT, PUB)
    assert _codes(result) == ["OUTCOME_CURRENCY_MISMATCH", "OUTCOME_CURRENCY_MISMATCH"]


def test_partial_settlement_below_receipt_is_a_note_not_a_failure():
    result = vo.verify_outcomes([_signed(outcome="partially_settled", amount=8000)], APPROVAL, RECEIPT, PUB)
    assert result.ok
    assert any("Partially settled: 8000 of the 12000" in n for n in result.notes)


def test_settled_below_receipt_is_a_failure():
    result = vo.verify_outcomes([_signed(amount=8000)], APPROVAL, RECEIPT, PUB)
    assert _codes(result) == ["OUTCOME_AMOUNT_DIFFERS"]


def test_refused_with_money_fails_and_without_passes():
    assert _codes(vo.verify_outcomes([_signed(outcome="refused")], APPROVAL, RECEIPT, PUB)) == [
        "OUTCOME_AMOUNT_INVALID"]
    assert vo.verify_outcomes([_signed(outcome="refused", amount=None, currency=None)],
                              APPROVAL, RECEIPT, PUB).ok


@pytest.mark.parametrize("changes", [
    {"amount": True}, {"amount": -1}, {"amount": 1.5}, {"amount": "12000"}, {"currency": "eur"},
    {"currency": None}, {"amount": None, "currency": None}, {"outcome": "paid"},
    {"approval_digest": "sha256:ABC"}, {"supersedes": "nope"}, {"settling_party": ""}, {"type": "receipt"},
])
def test_malformed_payload_is_refused(changes):
    assert _codes(vo.verify_outcomes([_signed(**changes)], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_FORMAT_INVALID"]


def test_amounts_not_in_approval_or_receipt_are_reported_not_passed():
    bare = b'{"action": "refund"}\n'
    settled = _load("outcome-settled.json")
    settled["payload"]["approval_digest"] = vo.file_digest(bare)
    settled["payload"]["receipt_digest"] = vo.file_digest(bare)
    result = vo.verify_outcomes([_resign(settled)], bare, bare, PUB)
    assert result.ok
    assert any("no top-level max_amount" in n for n in result.notes)
    assert any("no top-level amount" in n for n in result.notes)
    assert result.gaps == ["approval limit not checked", "receipt amount not compared"]


def test_reversal_without_its_target_breaks_the_chain():
    result = vo.verify_outcomes([_load("outcome-reversed.json")], APPROVAL, RECEIPT, PUB)
    assert _codes(result) == ["OUTCOME_CHAIN_BROKEN"]


def test_chain_order_given_does_not_matter():
    result = vo.verify_outcomes([_load("outcome-reversed.json"), _load("outcome-settled.json")],
                                APPROVAL, RECEIPT, PUB)
    assert result.ok and result.head["outcome"] == "reversed"


def test_two_records_superseding_one_is_a_fork():
    settled = _load("outcome-settled.json")
    second = _signed(outcome="reversed", asserted_at="2026-12-21T00:00:00Z",
                     supersedes=vo.record_digest(settled["payload"]))
    result = vo.verify_outcomes([settled, _load("outcome-reversed.json"), second], APPROVAL, RECEIPT, PUB)
    assert "OUTCOME_CHAIN_FORK" in _codes(result)


def test_two_unlinked_records_are_not_one_chain():
    result = vo.verify_outcomes([_load("outcome-settled.json"), _signed(asserted_at="2026-12-06T00:00:00Z")],
                                APPROVAL, RECEIPT, PUB)
    assert _codes(result) == ["OUTCOME_CHAIN_BROKEN"]


def test_duplicate_record_is_refused():
    record = _load("outcome-settled.json")
    assert _codes(vo.verify_outcomes([record, record], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_CHAIN_BROKEN"]


def test_chain_member_for_another_receipt_fails():
    other_receipt = RECEIPT.replace(b"ORDER-1001", b"ORDER-1002")
    stray = _signed(outcome="reversed", receipt_digest=vo.file_digest(other_receipt),
                    supersedes=vo.record_digest(_load("outcome-settled.json")["payload"]))
    result = vo.verify_outcomes([_load("outcome-settled.json"), stray], APPROVAL, RECEIPT, PUB)
    assert "OUTCOME_RECEIPT_MISMATCH" in _codes(result)


@pytest.mark.parametrize("record", [None, [], "x", {"format": "actaseal.outcome-record.v1"}])
def test_non_record_json_is_refused(record):
    assert _codes(vo.verify_outcomes([record], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_FORMAT_INVALID"]


def _cli(*args):
    return subprocess.run([sys.executable, str(ROOT / "verify_outcome.py"), *args],
                          capture_output=True, text=True)


def test_cli_exit_codes():
    base = ["--approval", str(VEC / "approval.json"), "--receipt", str(VEC / "receipt.json"), "--public-key", PUB]
    assert _cli(*base, str(VEC / "outcome-settled.json")).returncode == 0
    over = _cli(*base, str(VEC / "outcome-over-limit.json"), "--json")
    assert over.returncode == 1 and json.loads(over.stdout)["verified"] is False
    assert _cli(*base).returncode == 1
    assert _cli(*base, str(VEC / "missing.json")).returncode == 2


def test_cli_rejects_oversized_record(tmp_path):
    big = tmp_path / "big.json"
    big.write_bytes(b" " * 1_000_001)
    base = ["--approval", str(VEC / "approval.json"), "--receipt", str(VEC / "receipt.json"), "--public-key", PUB]
    assert _cli(*base, str(big)).returncode == 2


def test_no_imports_beyond_stdlib_and_cryptography():
    import ast
    tree = ast.parse((ROOT / "verify_outcome.py").read_text())
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    assert names <= {"__future__", "argparse", "hashlib", "json", "re", "sys", "dataclasses", "pathlib",
                     "typing", "cryptography", "verify"}


def _over(**changes):
    return _signed(amount=15000, **changes)


def test_duplicate_payload_member_in_record_file_is_refused(tmp_path):
    good = (VEC / "outcome-settled.json").read_text()
    forged = '{"payload": {"amount": 99999},' + good.lstrip()[1:]
    path = tmp_path / "dup.json"
    path.write_text(forged)
    base = ["--approval", str(VEC / "approval.json"), "--receipt", str(VEC / "receipt.json"), "--public-key", PUB]
    run = _cli(*base, str(path))
    assert run.returncode == 1 and "OUTCOME_FORMAT_INVALID" in run.stdout


@pytest.mark.parametrize("approval", [
    b'{"max_amount": 100, "max_amount": 99999, "currency": "EUR"}',
    b'{"currency": "EUR", "max_amount": 99999, "currency": "EUR"}',
])
def test_duplicate_member_in_approval_fails(approval):
    record = _over(approval_digest=vo.file_digest(approval))
    assert _codes(vo.verify_outcomes([record], approval, RECEIPT, PUB)) == ["OUTCOME_INPUT_AMBIGUOUS"]


@pytest.mark.parametrize("approval", [
    b'{"max_amount": 100.0, "currency": "EUR"}',
    b'{"max_amount": "100", "currency": "EUR"}',
    b'{"max_amount": 100, "currency": "EUR\\n"}',
    b'{"max_amount": 100}',
    b'not json but says max_amount 100',
])
def test_unreadable_limit_fails_closed(approval):
    record = _over(approval_digest=vo.file_digest(approval))
    assert "OUTCOME_LIMIT_UNREADABLE" in _codes(vo.verify_outcomes([record], approval, RECEIPT, PUB))


def test_bom_in_front_of_approval_is_still_read():
    approval = b"\xef\xbb\xbf" + APPROVAL
    record = _over(approval_digest=vo.file_digest(approval))
    assert "OUTCOME_EXCEEDS_APPROVAL" in _codes(vo.verify_outcomes([record], approval, RECEIPT, PUB))


def test_nested_limit_is_shown_as_not_checked_on_the_verdict_line(tmp_path):
    approval = b'{"limits": {"max_amount": 100, "currency": "EUR"}}'
    (tmp_path / "a.json").write_bytes(approval)
    record = _signed(approval_digest=vo.file_digest(approval))
    (tmp_path / "o.json").write_text(json.dumps(record))
    run = _cli("--approval", str(tmp_path / "a.json"), "--receipt", str(VEC / "receipt.json"),
               "--public-key", PUB, str(tmp_path / "o.json"))
    first = run.stdout.splitlines()[0]
    assert "NOT CHECKED: approval limit not checked" in first


@pytest.mark.parametrize("outcome", ["refused", "reversed", "settled"])
def test_verdict_line_names_the_outcome(tmp_path, outcome):
    changes = {"outcome": outcome}
    if outcome == "refused":
        changes.update(amount=None, currency=None)
    (tmp_path / "o.json").write_text(json.dumps(_signed(**changes)))
    run = _cli("--approval", str(VEC / "approval.json"), "--receipt", str(VEC / "receipt.json"),
               "--public-key", PUB, str(tmp_path / "o.json"))
    assert run.stdout.splitlines()[0].startswith("VERIFIED: outcome " + outcome)


def test_earlier_record_over_the_limit_fails_the_chain():
    first = _over()
    second = _signed(asserted_at="2026-12-06T00:00:00Z", supersedes=vo.record_digest(first["payload"]))
    assert "OUTCOME_EXCEEDS_APPROVAL" in _codes(vo.verify_outcomes([first, second], APPROVAL, RECEIPT, PUB))


def test_nothing_may_follow_a_reversal():
    reversed_ = _load("outcome-reversed.json")
    again = _signed(asserted_at="2026-12-21T00:00:00Z", supersedes=vo.record_digest(reversed_["payload"]))
    result = vo.verify_outcomes([_load("outcome-settled.json"), reversed_, again], APPROVAL, RECEIPT, PUB)
    assert _codes(result) == ["OUTCOME_CHAIN_ORDER"]


def test_time_may_not_go_backwards_along_a_chain():
    settled = _load("outcome-settled.json")
    early = _signed(outcome="reversed", asserted_at="2026-12-01T00:00:00Z",
                    supersedes=vo.record_digest(settled["payload"]))
    assert _codes(vo.verify_outcomes([settled, early], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_CHAIN_ORDER"]


@pytest.mark.parametrize("value", ["2026-12-05", "2026-12-05T10:00:00+05:30", "yesterday", "2026-12-05T10:00:00Z\n"])
def test_asserted_at_must_be_utc(value):
    assert _codes(vo.verify_outcomes([_signed(asserted_at=value)], APPROVAL, RECEIPT, PUB)) == [
        "OUTCOME_FORMAT_INVALID"]


def test_trailing_newline_in_digest_is_refused():
    record = _signed(approval_digest=vo.file_digest(APPROVAL) + "\n")
    assert _codes(vo.verify_outcomes([record], APPROVAL, RECEIPT, PUB)) == ["OUTCOME_FORMAT_INVALID"]


def test_earlier_record_in_another_currency_fails_the_chain():
    earlier = _signed(currency="USD", amount=999999)
    later = _signed(outcome="reversed", asserted_at="2026-12-20T09:00:00Z",
                    supersedes=vo.record_digest(earlier["payload"]))
    result = vo.verify_outcomes([earlier, later], APPROVAL, RECEIPT, PUB)
    assert not result.ok
    assert "OUTCOME_CURRENCY_MISMATCH" in _codes(result)


def test_refused_record_over_an_empty_receipt_is_not_read_as_refused():
    payload = dict(_load("outcome-refused.json")["payload"], receipt_digest=vo.file_digest(b""))
    result = vo.verify_outcomes([_resign({"payload": payload})], APPROVAL, b"", PUB)
    assert not result.ok and result.head is None
    assert _codes(result) == ["OUTCOME_RECEIPT_MISSING"]


def test_refused_with_zero_in_another_currency_fails():
    payload = dict(_load("outcome-refused.json")["payload"], amount=0, currency="USD")
    result = vo.verify_outcomes([_resign({"payload": payload})], APPROVAL, RECEIPT, PUB)
    assert _codes(result) == ["OUTCOME_CURRENCY_MISMATCH"]


def test_refusal_cannot_supersede_a_settlement():
    settled = _load("outcome-settled.json")
    payload = dict(_load("outcome-refused.json")["payload"], asserted_at="2026-12-06T10:00:00Z",
                   supersedes=vo.record_digest(settled["payload"]))
    result = vo.verify_outcomes([settled, _resign({"payload": payload})], APPROVAL, RECEIPT, PUB)
    assert _codes(result) == ["OUTCOME_CHAIN_ORDER"]
