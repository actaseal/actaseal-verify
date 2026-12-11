#!/usr/bin/env python3
"""Write conformance/vectors/outcome_record_v1 from a fixed test key.

The key is derived from a public label, so it is a test key only: anyone can
re-create it. Ed25519 signing is deterministic, so re-running this script
gives byte-identical files; tests/test_verify_outcome_v1.py checks that.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat  # noqa: E402

import verify_outcome as vo  # noqa: E402

OUT = ROOT / "conformance" / "vectors" / "outcome_record_v1"
SEED = hashlib.sha256(b"actaseal outcome-record v1 public test key, never use for real records").digest()


def _dump(value) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _sign(key, payload):
    public_hex = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return {"format": vo.RECORD_FORMAT, "payload": payload,
            "signature": {"algorithm": "ed25519", "public_key_hex": public_hex,
                          "signature_hex": key.sign(vo.signing_bytes(payload)).hex()}}


def build() -> dict:
    key = Ed25519PrivateKey.from_private_bytes(SEED)
    approval = _dump({"action": "refund", "order": "ORDER-1001", "max_amount": 12000, "currency": "EUR"})
    receipt = _dump({"action": "refund", "order": "ORDER-1001", "amount": 12000, "currency": "EUR"})
    base = {"type": "outcome", "approval_digest": vo.file_digest(approval),
            "receipt_digest": vo.file_digest(receipt), "settling_party": "processor.example",
            "asserted_at": "2026-12-05T10:00:00Z", "rail_reference": "re_test_0001"}
    settled = _sign(key, dict(base, outcome="settled", amount=12000, currency="EUR"))
    over = _sign(key, dict(base, outcome="settled", amount=15000, currency="EUR"))
    reversed_ = _sign(key, dict(base, outcome="reversed", amount=12000, currency="EUR",
                                asserted_at="2026-12-20T09:00:00Z",
                                supersedes=vo.record_digest(settled["payload"])))
    refused = _sign(key, dict(base, outcome="refused"))
    files = {"approval.json": approval, "receipt.json": receipt,
             "outcome-settled.json": _dump(settled), "outcome-over-limit.json": _dump(over),
             "outcome-reversed.json": _dump(reversed_), "outcome-refused.json": _dump(refused)}
    files["expected.json"] = _dump({
        "public_key_hex": settled["signature"]["public_key_hex"],
        "cases": [
            {"name": "settled", "records": ["outcome-settled.json"], "receipt": "receipt.json",
             "verified": True, "failures": [], "chain_length": 1, "outcome": "settled"},
            {"name": "settled-over-limit", "records": ["outcome-over-limit.json"],
             "receipt": "receipt.json", "verified": False,
             "failures": ["OUTCOME_EXCEEDS_APPROVAL", "OUTCOME_AMOUNT_DIFFERS"]},
            {"name": "reversed-after-settlement",
             "records": ["outcome-settled.json", "outcome-reversed.json"],
             "receipt": "receipt.json", "verified": True,
             "failures": [], "chain_length": 2, "outcome": "reversed"},
            {"name": "refused-at-settlement", "records": ["outcome-refused.json"],
             "receipt": "receipt.json", "verified": True, "failures": [],
             "chain_length": 1, "outcome": "refused"},
            {"name": "no-outcome-record", "records": [], "receipt": "receipt.json",
             "verified": False, "failures": ["OUTCOME_NOT_PROVEN"]},
            # The operator declined before submission, so no receipt and no outcome record
            # exist ("receipt": null means an empty receipt). verify_outcome.py must not
            # report that as "refused"; showing the decline needs the operator's own
            # refusal record, which this script does not check.
            {"name": "declined-before-submission", "records": [], "receipt": None,
             "verified": False, "failures": ["OUTCOME_RECEIPT_MISSING", "OUTCOME_NOT_PROVEN"]},
        ],
    })
    return files


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    for name, data in build().items():
        (OUT / name).write_bytes(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
