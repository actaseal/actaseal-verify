#!/usr/bin/env python3
"""verify_outcome.py -- verify an outcome record yourself, offline.

An outcome record (format actaseal.outcome-record.v1) is signed by the party
that settled, refused or reversed an action an agent took -- a processor, a
bank, a marketplace. It names, by SHA-256 of the exact file bytes, the
approval the action ran under and the execution receipt it answers. This
script checks, without ActaSeal and without a network call:

  * the Ed25519 signature, by the settling party's key you supply
    (--public-key); a key carried only inside the record is never accepted;
  * the record names this approval and this receipt;
  * the outcome amount and currency against the approval's limit, and
    against the amount the receipt states;
  * a chain of records (a reversal supersedes a settlement): links resolve,
    no forks, no loops; the latest record is the one judged.

Usage:
  python verify_outcome.py --approval APPROVAL --receipt RECEIPT
                           --public-key HEX [OUTCOME.json ...] [--json]

With no outcome record the result is OUTCOME_NOT_PROVEN: a missing outcome is
never read as settled. An empty receipt fails OUTCOME_RECEIPT_MISSING: an action
declined before submission has no receipt and is never read as refused. A
refused record can only be the first in a chain.

Exit codes: 0 verified, 1 a check failed, 2 could not run (unreadable input,
missing dependency).

Limits: the record proves what the settling party signed, not that money
moved on the rail; asserted_at is the signer's claim, not an independent
time. Approval and receipt amounts are read from the top-level JSON members
max_amount / amount and currency (integers in minor units). If those members
are absent, the VERIFIED line says NOT CHECKED; if they are present but
unreadable, or any JSON repeats a member name, the check fails. Every record
in a chain is held to the approval limit and currency; refused and reversed are final, and
asserted_at may not go backwards along a chain. The IETF
text describes the same record as a COSE_Sign1 Signed Statement; this file
checks the JSON form, which needs nothing beyond `cryptography`.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

RECORD_FORMAT = "actaseal.outcome-record.v1"
SIGNATURE_DOMAIN = b"actaseal.outcome-record.v1\x00"
OUTCOMES = ("settled", "partially_settled", "refused", "reversed", "released")
REQUIRED = ("type", "approval_digest", "receipt_digest", "settling_party", "outcome", "asserted_at")
OPTIONAL = ("amount", "currency", "rail_reference", "supersedes")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}")
CURRENCY_RE = re.compile(r"[A-Z]{3}")
HEX_KEY_RE = re.compile(r"[0-9a-fA-F]{64}")
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z")
FINAL_OUTCOMES = ("refused", "reversed")


class MissingDependency(Exception):
    pass


class DuplicateKey(ValueError):
    pass


def _no_duplicates(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise DuplicateKey(key)
        seen[key] = value
    return seen


@dataclass
class OutcomeVerification:
    failures: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    gaps: List[str] = field(default_factory=list)
    head: Optional[Dict[str, Any]] = None
    chain_length: int = 0

    @property
    def ok(self) -> bool:
        return not self.failures


def file_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _canonical(value: Any) -> bytes:
    from verify import canonical_dumps

    return canonical_dumps(value).encode("utf-8")


def record_digest(payload: Dict[str, Any]) -> str:
    return file_digest(_canonical(payload))


def signing_bytes(payload: Dict[str, Any]) -> bytes:
    return SIGNATURE_DOMAIN + _canonical(payload)


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _payload_problems(payload: Any) -> List[str]:
    if not isinstance(payload, dict):
        return ["payload is not an object"]
    problems = []
    missing = [k for k in REQUIRED if k not in payload]
    if missing:
        problems.append("missing %s" % ", ".join(missing))
    extra = sorted(set(payload) - set(REQUIRED) - set(OPTIONAL))
    if extra:
        problems.append("unknown members %s" % ", ".join(extra))
    if payload.get("type") != "outcome":
        problems.append("type is not \"outcome\"")
    for key in ("approval_digest", "receipt_digest"):
        if key in payload and not (isinstance(payload[key], str) and DIGEST_RE.fullmatch(payload[key])):
            problems.append("%s is not sha256:<64 hex>" % key)
    if "supersedes" in payload and not (isinstance(payload["supersedes"], str) and DIGEST_RE.fullmatch(payload["supersedes"])):
        problems.append("supersedes is not sha256:<64 hex>")
    if payload.get("outcome") not in OUTCOMES:
        problems.append("outcome is not one of %s" % ", ".join(OUTCOMES))
    if "settling_party" in payload and not (isinstance(payload["settling_party"], str) and payload["settling_party"]):
        problems.append("settling_party is not a non-empty string")
    if "asserted_at" in payload and not (isinstance(payload["asserted_at"], str) and TIME_RE.fullmatch(payload["asserted_at"])):
        problems.append("asserted_at is not a UTC time like 2026-12-05T10:00:00Z")
    if "rail_reference" in payload and not isinstance(payload["rail_reference"], str):
        problems.append("rail_reference is not a string")
    has_amount, has_currency = "amount" in payload, "currency" in payload
    if has_amount != has_currency:
        problems.append("amount and currency must appear together")
    if has_amount and not (_is_int(payload["amount"]) and payload["amount"] >= 0):
        problems.append("amount is not a non-negative integer (minor units)")
    if has_currency and not (isinstance(payload["currency"], str) and CURRENCY_RE.fullmatch(payload["currency"])):
        problems.append("currency is not an ISO 4217 code")
    if payload.get("outcome") in ("settled", "partially_settled", "released") and not has_amount:
        problems.append("a %s outcome must state amount and currency" % payload.get("outcome"))
    return problems


def _check_signature(record: Any, public_key_hex: str) -> Optional[str]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise MissingDependency("checking the signature needs cryptography (pip install cryptography)") from exc
    from verify import _ed25519_verify

    signature = record.get("signature")
    if not isinstance(signature, dict) or set(signature) != {"algorithm", "public_key_hex", "signature_hex"} \
            or signature.get("algorithm") != "ed25519":
        return "OUTCOME_SIGNATURE_INVALID: signature is not {algorithm: ed25519, public_key_hex, signature_hex}"
    declared = str(signature.get("public_key_hex") or "")
    if declared.lower() != public_key_hex.lower():
        return "OUTCOME_KEY_MISMATCH: signed with %s, not the --public-key you supplied" % declared
    crypto = {"ed25519_public_key_cls": Ed25519PublicKey}
    try:
        _ed25519_verify(crypto, bytes.fromhex(public_key_hex),
                        bytes.fromhex(str(signature.get("signature_hex") or "")),
                        signing_bytes(record["payload"]))
    except (InvalidSignature, ValueError, TypeError):
        return "OUTCOME_SIGNATURE_INVALID: signature does not verify over the payload"
    return None


ABSENT = "absent"


def _amounts(doc: Any, raw: bytes, amount_key: str):
    """(amount, currency), ABSENT, or None when the file states an amount this script cannot read."""
    if doc is _UNPARSED:
        return None if amount_key.encode() in raw else ABSENT
    if not isinstance(doc, dict):
        return ABSENT
    if amount_key not in doc and "currency" not in doc:
        return ABSENT
    amount, currency = doc.get(amount_key), doc.get("currency")
    if _is_int(amount) and amount >= 0 and isinstance(currency, str) and CURRENCY_RE.fullmatch(currency):
        return amount, currency
    return None


_UNPARSED = object()


def _parse(data: bytes) -> Any:
    """Strict JSON: a repeated member name raises DuplicateKey, since two readers could
    take different values from it. Anything else unreadable returns _UNPARSED."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return _UNPARSED
    if text.startswith("\ufeff"):
        text = text[1:]
    try:
        return json.loads(text, object_pairs_hook=_no_duplicates)
    except DuplicateKey:
        raise
    except ValueError:
        return _UNPARSED


def verify_outcomes(records: List[Any], approval_bytes: bytes, receipt_bytes: bytes,
                    public_key_hex: Optional[str]) -> OutcomeVerification:
    result = OutcomeVerification()
    if not public_key_hex or not HEX_KEY_RE.fullmatch(public_key_hex):
        result.failures.append(
            "OUTCOME_KEY_NOT_PINNED: pass the settling party's published Ed25519 key as --public-key "
            "(64 hex); a key carried inside the record is self-asserted")
        return result
    if not receipt_bytes:
        result.failures.append(
            "OUTCOME_RECEIPT_MISSING: the execution receipt is empty, so no record can be tied to an "
            "executed action; an action declined before submission has no receipt and no outcome")
    if not records:
        result.failures.append(
            "OUTCOME_NOT_PROVEN: no outcome record was given, so nothing shows what happened to this action")
    if result.failures:
        return result

    approval_digest, receipt_digest = file_digest(approval_bytes), file_digest(receipt_bytes)
    by_digest: Dict[str, Dict[str, Any]] = {}
    for index, record in enumerate(records, 1):
        label = "record %d" % index
        if not isinstance(record, dict) or record.get("format") != RECORD_FORMAT \
                or set(record) != {"format", "payload", "signature"}:
            result.failures.append(
                "OUTCOME_FORMAT_INVALID: %s is not {format: %s, payload, signature} "
                "(nothing may sit outside the signed payload)" % (label, RECORD_FORMAT))
            continue
        problems = _payload_problems(record["payload"])
        if problems:
            result.failures.append("OUTCOME_FORMAT_INVALID: %s: %s" % (label, "; ".join(problems)))
            continue
        bad_signature = _check_signature(record, public_key_hex)
        if bad_signature:
            result.failures.append("%s (%s)" % (bad_signature, label))
            continue
        payload = record["payload"]
        if payload["approval_digest"] != approval_digest:
            result.failures.append("OUTCOME_APPROVAL_MISMATCH: %s names a different approval" % label)
        if payload["receipt_digest"] != receipt_digest:
            result.failures.append("OUTCOME_RECEIPT_MISMATCH: %s names a different execution receipt" % label)
        digest = record_digest(payload)
        if digest in by_digest:
            result.failures.append("OUTCOME_CHAIN_BROKEN: %s is given twice" % label)
            continue
        by_digest[digest] = payload
    if result.failures:
        return result

    superseded = {}
    for digest, payload in by_digest.items():
        target = payload.get("supersedes")
        if target is None:
            continue
        if target not in by_digest:
            result.failures.append(
                "OUTCOME_CHAIN_BROKEN: a record supersedes %s, which was not given" % target)
        elif target in superseded:
            result.failures.append("OUTCOME_CHAIN_FORK: two records supersede %s" % target)
        else:
            superseded[target] = digest
    heads = [d for d in by_digest if d not in superseded]
    roots = [d for d, p in by_digest.items() if "supersedes" not in p]
    if not result.failures and (len(heads) != 1 or len(roots) != 1):
        result.failures.append(
            "OUTCOME_CHAIN_BROKEN: the records do not form one chain (%d latest, %d first)" % (len(heads), len(roots)))
    if result.failures:
        return result
    length, cursor = 1, heads[0]
    while "supersedes" in by_digest[cursor]:
        cursor = by_digest[cursor]["supersedes"]
        length += 1
    if length != len(by_digest):
        result.failures.append("OUTCOME_CHAIN_BROKEN: not every record is on the chain to the latest one")
        return result

    chain = [heads[0]]
    while "supersedes" in by_digest[chain[-1]]:
        chain.append(by_digest[chain[-1]]["supersedes"])
    chain.reverse()
    for earlier, later in zip(chain, chain[1:]):
        before, after = by_digest[earlier], by_digest[later]
        if after["outcome"] == "refused":
            result.failures.append(
                "OUTCOME_CHAIN_ORDER: a refused record supersedes a %s one; a refusal can only be "
                "the first record (money that moved is undone by a reversal)" % before["outcome"])
        if before["outcome"] in FINAL_OUTCOMES:
            result.failures.append(
                "OUTCOME_CHAIN_ORDER: a %s record is superseded by a %s one; refused and reversed are final"
                % (before["outcome"], after["outcome"]))
        if after["asserted_at"] < before["asserted_at"]:
            result.failures.append(
                "OUTCOME_CHAIN_ORDER: a record asserted at %s supersedes one asserted at %s"
                % (after["asserted_at"], before["asserted_at"]))

    parsed = []
    for name, raw in (("approval", approval_bytes), ("receipt", receipt_bytes)):
        try:
            parsed.append(_parse(raw))
        except DuplicateKey as exc:
            result.failures.append(
                "OUTCOME_INPUT_AMBIGUOUS: the %s repeats the member %r, so readers can disagree on its value"
                % (name, str(exc)))
            parsed.append(_UNPARSED)
    if result.failures:
        return result
    approval, receipt = parsed
    head = by_digest[heads[0]]
    result.head, result.chain_length = head, length
    limit = _amounts(approval, approval_bytes, "max_amount")
    for digest in chain[:-1]:
        earlier = by_digest[digest]
        if isinstance(limit, tuple) and "amount" in earlier and earlier["currency"] != limit[1]:
            result.failures.append(
                "OUTCOME_CURRENCY_MISMATCH: an earlier record in the chain is in %s, the approval in %s"
                % (earlier["currency"], limit[1]))
        elif isinstance(limit, tuple) and "amount" in earlier and earlier["amount"] > limit[0]:
            result.failures.append(
                "OUTCOME_EXCEEDS_APPROVAL: an earlier record in the chain states %d, over the approved %d %s"
                % (earlier["amount"], limit[0], limit[1]))
    _check_amounts(result, head, limit, _amounts(receipt, receipt_bytes, "amount"))
    result.notes.append(
        "asserted_at (%s) is the settling party's own claim; the record does not prove when money moved."
        % head["asserted_at"])
    if length == 1:
        result.notes.append(
            "Only one record was given; a later reversal you were not given would not show here.")
    return result


def _check_amounts(result: OutcomeVerification, head: Dict[str, Any], limit: Any, stated: Any) -> None:
    if head["outcome"] == "refused":
        if head.get("amount", 0) != 0:
            result.failures.append("OUTCOME_AMOUNT_INVALID: a refused outcome states a non-zero amount")
        elif "currency" in head and isinstance(limit, tuple) and head["currency"] != limit[1]:
            result.failures.append(
                "OUTCOME_CURRENCY_MISMATCH: refused outcome is in %s, the approval in %s"
                % (head["currency"], limit[1]))
        return
    if head["outcome"] == "reversed":
        result.notes.append("The latest record says the action was reversed.")
    if "amount" not in head:
        result.gaps.append("amounts not compared")
        result.notes.append("The latest record states no amount; amounts were not compared.")
        return
    amount, currency = head["amount"], head["currency"]

    if limit is None:
        result.failures.append(
            "OUTCOME_LIMIT_UNREADABLE: the approval states a max_amount this script cannot read "
            "(it must be top-level JSON, an integer in minor units, with an ISO 4217 currency)")
    elif limit is ABSENT:
        result.gaps.append("approval limit not checked")
        result.notes.append("The approval states no top-level max_amount; the limit was not checked.")
    elif currency != limit[1]:
        result.failures.append(
            "OUTCOME_CURRENCY_MISMATCH: outcome is in %s, the approval in %s" % (currency, limit[1]))
    elif amount > limit[0]:
        result.failures.append(
            "OUTCOME_EXCEEDS_APPROVAL: outcome amount %d exceeds the approved %d %s" % (amount, limit[0], currency))

    if stated is None:
        result.failures.append(
            "OUTCOME_LIMIT_UNREADABLE: the receipt states an amount this script cannot read "
            "(it must be top-level JSON, an integer in minor units, with an ISO 4217 currency)")
    elif stated is ABSENT:
        result.gaps.append("receipt amount not compared")
        result.notes.append("The receipt states no top-level amount; it was not compared with the outcome.")
    elif currency != stated[1]:
        result.failures.append(
            "OUTCOME_CURRENCY_MISMATCH: outcome is in %s, the receipt in %s" % (currency, stated[1]))
    elif amount != stated[0]:
        if head["outcome"] == "partially_settled" and amount < stated[0]:
            result.notes.append(
                "Partially settled: %d of the %d %s the receipt states." % (amount, stated[0], currency))
        else:
            result.failures.append(
                "OUTCOME_AMOUNT_DIFFERS: outcome amount %d, receipt states %d %s" % (amount, stated[0], currency))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify ActaSeal outcome records offline.")
    parser.add_argument("records", nargs="*", help="outcome record JSON files (a chain may be several)")
    parser.add_argument("--approval", required=True, help="the approval file, exact bytes")
    parser.add_argument("--receipt", required=True, help="the execution receipt file, exact bytes")
    parser.add_argument("--public-key", help="the settling party's published Ed25519 key, 64 hex")
    parser.add_argument("--json", action="store_true", help="print the result as JSON")
    args = parser.parse_args(argv)
    try:
        approval_bytes = Path(args.approval).read_bytes()
        receipt_bytes = Path(args.receipt).read_bytes()
        records = []
        for path in args.records:
            raw = Path(path).read_bytes()
            if len(raw) > 1_000_000:
                print("could not run: %s is larger than 1 MB" % path, file=sys.stderr)
                return 2
            try:
                parsed = _parse(raw)
            except DuplicateKey:
                parsed = None
            records.append(None if parsed is _UNPARSED else parsed)
        result = verify_outcomes(records, approval_bytes, receipt_bytes, args.public_key)
    except OSError as exc:
        print("could not run: %s" % exc, file=sys.stderr)
        return 2
    except MissingDependency as exc:
        print("could not run: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps({"verified": result.ok, "failures": result.failures, "notes": result.notes,
                          "chain_length": result.chain_length, "not_checked": result.gaps,
                          "outcome": result.head.get("outcome") if result.head else None}, indent=2))
    else:
        if result.ok:
            line = "VERIFIED: outcome %s" % result.head["outcome"]
            if "amount" in result.head:
                line += " %d %s (minor units)" % (result.head["amount"], result.head["currency"])
            if result.gaps:
                line += " -- NOT CHECKED: " + ", ".join(result.gaps)
            print(line)
        else:
            print("FAILED")
        for line in result.failures:
            print("  FAIL " + line)
        for line in result.notes:
            print("  NOTE " + line)
    return 0 if result.ok else 1


if __name__ == "__main__":
    sys.exit(main())
