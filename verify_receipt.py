#!/usr/bin/env python3
"""Standalone verifier for a single ActaSeal receipt JSON.

Lighter-weight sibling of verify.py: that script verifies a full
dispute EVIDENCE PACKET (manifest.json + receipt.json + ledger_slice.ndjson
+ FRE 901/902 authentication docs, as a directory). This script verifies
just a RECEIPT -- no packet, no manifest, no authentication docs required.
Useful when a counterparty has nothing but a receipt JSON (e.g. pasted from
an email, attached to a chargeback response) and wants to check it is
genuinely signed by the claimed key, without needing the full dispute
packet machinery.

Standalone by design, same posture as verify.py: no actaseal
imports. Requires only the Python standard library plus the
'cryptography' package (Ed25519 + ECDSA P-256/SHA-256).

Input JSON shape (one object, read from a file path argument or stdin):
    {
      "receipt": { ... PolicyDecisionReceipt.to_dict() shape ... },
      "receipt_public_key_hex": "<hex>",
      "ledger_slice": [ { ...ledger event... }, ... ]   # optional
    }
"receipt_public_key_hex" is a top-level sibling of "receipt" (not embedded
inside it) -- same convention as verify.py's manifest.json
carrying receipt_public_key_hex alongside receipt.json rather than inside
it. Compare it out of band against the gateway operator's published key: a
receipt re-signed end to end with a different key is internally
consistent and will still PASS this check alone.

"ledger_slice" is optional. When present, it is a list of ledger event
dicts in the same shape as verify.py's ledger_slice.ndjson
events (each carrying event_hash / previous_event_hash / event_id /
payload / payload_hash). When present, this script additionally checks
the slice is an unbroken hash chain and that the receipt's
ledger_entry_hash names an event_hash present in the slice. When absent,
this check is skipped entirely -- a bare receipt with no chain data still
gets a full PASS on signature alone. Every event's payload_hash, event_id
and event_hash are recomputed from its own content.

Keyless / hash-linked verification mode. `--checkpoint <hex>`
supplies a trusted checkpoint hash OUT OF BAND (a CLI flag, never read
from the document itself -- a checkpoint embedded in the same JSON a
tamperer controls would prove nothing). When given, a receipt can PASS
purely on hash-linkage even with an unknown or rotated signing key: if
`ledger_slice` is present, forms an unbroken chain whose hashes
recompute from its events, contains the receipt's `ledger_entry_hash`,
the supplied checkpoint hash names an event at or after that entry, AND
an event between the two records this receipt's own hash, the verdict
mode is CHAIN_VERIFIED_KEY_UNKNOWN, a pass that is distinct from, and
never conflated with, a genuine signature check. This is the same
rule as verify.py's --checkpoint. A key or keyring the caller supplies
and that refuses the receipt is never overridden by a checkpoint, and a
checkpoint that does not hold fails the receipt even when its signature
verifies. `receipt_public_key_hex`
becomes optional in the input document when `--checkpoint` is supplied
(a caller in keyless mode may not have a key at all); if it is present
anyway and the signature independently verifies, the stronger verdict
mode SIGNATURE_VERIFIED wins and is reported instead. Without
`--checkpoint`, behavior is unchanged from before this mode existed:
`receipt_public_key_hex` is required, and `ledger_slice` (if present)
is checked as before.

The "trusted checkpoint" here is intentionally a bare hash, not a full
transparency-log inclusion proof (e.g. a Merkle audit path against a
published tree head). The operator's own chain-head anchoring is the
real source of a checkpoint hash a caller would treat as trusted. This
script only checks the checkpoint names a hash present in the supplied
slice; it does not itself fetch or validate any transparency log.

Usage: python verify_receipt.py [receipt_file.json] [--checkpoint <hex>]
                                 [--trust-material-complete] [--emit-result]
                                 [--receipt-public-key <hex> | --receipt-keyring <path>]

`--receipt-keyring <path>` takes the operator's full key history (its
/.well-known/actaseal-keys.json) and checks the receipt against the key
its own key_id names. The result names that key_id with one of
RECEIPT_KEY_CURRENT, RECEIPT_KEY_ROTATED_OUT (genuine, signed under a
retired key), RECEIPT_KEY_UNKNOWN (verdict NOT_EVALUATED; REFUSED_BY_POLICY
under --trust-material-complete), RECEIPT_SIGNATURE_INVALID or
RECEIPT_KEY_REVOKED, and --emit-result adds a `receipt_key` member
{key_id, status}.

`--receipt-public-key <hex>` pins the operator's published signing key:
the document's receipt_public_key_hex must equal it (RECEIPT_KEY_NOT_TRUSTED
otherwise). Independently of that, a receipt's signed signer_pubkey_hash
must hash-match the document's key (RECEIPT_SIGNER_PUBKEY_HASH_MISMATCH),
so a receipt re-signed with a swapped-in key fails. Without the pin, a PASS
says the key was not independently checked.
  receipt_file.json defaults to stdin when omitted.
Exit codes: 0 PASS, 1 FAIL (signature and/or chain check failed),
2 malformed input (unreadable JSON, missing required fields, missing
'cryptography' package).

SCITT-aligned structured result (IETF draft-ietf-scitt-architecture /
the completeness requirements discussed in PR #463 against it): by
default this script's output and exit codes are UNCHANGED from before
this paragraph existed -- the two flags below are purely additive.

`--emit-result` additionally prints ONE line of JSON to stdout, schema
`actaseal-verify-result.v1`, carrying a `verdict` (CRYPTOGRAPHICALLY_VALID
/ CRYPTOGRAPHICALLY_INVALID / NOT_EVALUATED) that describes ONLY the
cryptographic outcome, separately from a `disposition` (ACCEPTED /
REFUSED_BY_POLICY) that describes what a relying party should do about
it. A verdict NEVER changes because of a policy decision; disposition
never carries a crypto outcome. See `_build_structured_result`'s own
docstring for the exact decision table.

`--trust-material-complete` (boolean, DEFAULT FALSE) is a relying-party
declaration that the trust material it supplied (here: a single
`receipt_public_key_hex`, or none) is a COMPLETE account of the keys it
is willing to trust -- not merely "no key was supplied." Omitting the
flag is NOT a declaration of completeness; the emitted
`trust_material_complete` field says so explicitly (`false`) rather
than being absent. This matters specifically for the keyless/
`--checkpoint` path (CHAIN_VERIFIED_KEY_UNKNOWN in the human-readable
output below): without the declaration, an unresolvable key is simply
not yet evaluated (NOT_EVALUATED / ACCEPTED -- nothing has been
refused, the check just hasn't run); WITH the declaration, the relying
party has said this key is definitively outside its trust boundary,
which is a policy refusal (NOT_EVALUATED / REFUSED_BY_POLICY) -- the
verdict itself still does not change, because the cryptographic check
still never ran.

`integrity_protection` in the emitted result is always the literal
string `"none"`: this is a standalone, offline, unauthenticated script
with no separately trusted verifier identity of its own, so signing its
own output would bind the signature to nothing a relying party could
anchor trust in. State this honestly rather than implying a protection
that does not exist.
"""
from __future__ import annotations

import hashlib
import json
import sys

# The values a receipt's `algorithm` field carries; the same names
# verify.py uses.
ALGORITHM_ED25519 = "ed25519"
ALGORITHM_ECDSA_P256_SHA256 = "ecdsa-p256-sha256"
# Recognized but OPTIONAL -- verifying this algorithm needs the
# 'oqs' package (liboqs-python), which this standalone script does NOT
# hard-depend on (its own docstring promises stdlib + 'cryptography'
# only). A receipt naming this algorithm is a recognized, well-formed
# case -- distinct from a genuinely unknown algorithm string -- that
# fails closed with ALGORITHM_UNSUPPORTED when 'oqs' isn't importable
# here, rather than the generic RECEIPT_SIGNATURE_ALGORITHM_UNKNOWN.
ALGORITHM_ML_DSA_65 = "ml-dsa-65"
# CNSA 2.0 profile, same optional-'oqs' posture as
# ALGORITHM_ML_DSA_65 immediately below.
ALGORITHM_ML_DSA_87 = "ml-dsa-87"
# Hybrid classical+PQ. Signature and public key are both
# "<ed25519_hex>.<ml_dsa_65_hex>" -- PASS requires BOTH halves to verify
# independently (stripping the PQ half to present a bare Ed25519 signature
# must not verify as hybrid), within this script's own
# stdlib+cryptography(+optional oqs)-only dependency posture.
ALGORITHM_HYBRID_ED25519_ML_DSA_65 = "hybrid-ed25519-ml-dsa-65"
HYBRID_PART_SEPARATOR = "."

EVENT_ID_BASIS = "ledger_event_id.v1"
EVENT_MATERIAL_FIELDS = (
    "event_type",
    "tenant_id",
    "workspace_id",
    "actor_id",
    "action_id",
    "action_type",
    "timestamp",
    "schema_version",
    "payload",
    "payload_hash",
    "previous_event_hash",
)
EVENT_FIELDS = frozenset(EVENT_MATERIAL_FIELDS) | {"event_id", "event_hash"}


def _no_duplicate_names(pairs):
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("DUPLICATE_JSON_KEY: %r appears twice in the same object" % name)
        result[name] = value
    return result


def _no_constants(name):
    raise ValueError("NON_STANDARD_JSON_VALUE: %s is not JSON" % name)


def strict_json_loads(text):
    return json.loads(text, object_pairs_hook=_no_duplicate_names, parse_constant=_no_constants)


def canonical_dumps(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_hash(value):
    return hashlib.sha256(canonical_dumps(value).encode("utf-8")).hexdigest()


def verify_signature(receipt, public_key_hex, failures, crypto):
    unsigned = dict(receipt)
    signature = unsigned.pop("signature", "")
    # tsa_anchor (T1) is stapled onto a receipt AFTER signing -- the
    # signature covers signing_bytes(), which excludes it -- so it must
    # be excluded here too, the same way "signature" itself is.
    unsigned.pop("tsa_anchor", None)
    algorithm = receipt.get("algorithm") or ALGORITHM_ED25519
    try:
        data = canonical_dumps(unsigned).encode("utf-8")
        signature_bytes = bytes.fromhex(signature)
        if algorithm == ALGORITHM_ED25519:
            public_key = crypto["ed25519_public_key_cls"].from_public_bytes(bytes.fromhex(public_key_hex))
            public_key.verify(signature_bytes, data)
        elif algorithm == ALGORITHM_ECDSA_P256_SHA256:
            ecdsa_public_key = crypto["load_der_public_key"](bytes.fromhex(public_key_hex))
            ecdsa_public_key.verify(signature_bytes, data, crypto["ecdsa_sha256"])
        elif algorithm == ALGORITHM_ML_DSA_65:
            try:
                import oqs
            except ImportError:
                failures.append(
                    "ALGORITHM_UNSUPPORTED: ml-dsa-65 requires the optional 'oqs' package "
                    "(pip install liboqs-python), which is not installed in this environment"
                )
                return
            try:
                with oqs.Signature("ML-DSA-65") as verifier:
                    if not verifier.verify(data, signature_bytes, bytes.fromhex(public_key_hex)):
                        failures.append("RECEIPT_SIGNATURE_INVALID")
            except Exception:
                failures.append("RECEIPT_SIGNATURE_INVALID")
        elif algorithm == ALGORITHM_ML_DSA_87:
            try:
                import oqs
            except ImportError:
                failures.append(
                    "ALGORITHM_UNSUPPORTED: ml-dsa-87 requires the optional 'oqs' package "
                    "(pip install liboqs-python), which is not installed in this environment"
                )
                return
            try:
                with oqs.Signature("ML-DSA-87") as verifier:
                    if not verifier.verify(data, signature_bytes, bytes.fromhex(public_key_hex)):
                        failures.append("RECEIPT_SIGNATURE_INVALID")
            except Exception:
                failures.append("RECEIPT_SIGNATURE_INVALID")
        elif algorithm == ALGORITHM_HYBRID_ED25519_ML_DSA_65:
            # signature/public_key_hex are this script's own raw-bytes
            # hex convention; the hybrid signer's "<ed>.<pq>" hex-pair
            # format lives one layer inside that, as plain ASCII bytes
            # (the hybrid algorithm's own convention).
            try:
                dotted_signature = bytes.fromhex(signature).decode("ascii")
                dotted_public_key = bytes.fromhex(public_key_hex).decode("ascii")
                ed_sig_hex, pq_sig_hex = dotted_signature.split(HYBRID_PART_SEPARATOR)
                ed_pub_hex, pq_pub_hex = dotted_public_key.split(HYBRID_PART_SEPARATOR)
                if not ed_sig_hex.strip() or not pq_sig_hex.strip() or not ed_pub_hex.strip() or not pq_pub_hex.strip():
                    raise ValueError("empty hybrid part")
            except (ValueError, UnicodeDecodeError):
                failures.append(
                    "INVALID_HYBRID_FORMAT: expected '<ed25519_hex>.<ml_dsa_65_hex>' for both "
                    "signature and public_key"
                )
                return
            try:
                ed_public_key = crypto["ed25519_public_key_cls"].from_public_bytes(bytes.fromhex(ed_pub_hex))
                ed_public_key.verify(bytes.fromhex(ed_sig_hex), data)
            except (crypto["invalid_signature_error"], ValueError):
                failures.append("RECEIPT_SIGNATURE_INVALID")
                return
            try:
                import oqs
            except ImportError:
                failures.append(
                    "ALGORITHM_UNSUPPORTED: hybrid-ed25519-ml-dsa-65's PQ half requires the "
                    "optional 'oqs' package (pip install liboqs-python), which is not installed "
                    "in this environment"
                )
                return
            try:
                with oqs.Signature("ML-DSA-65") as verifier:
                    if not verifier.verify(data, bytes.fromhex(pq_sig_hex), bytes.fromhex(pq_pub_hex)):
                        failures.append("RECEIPT_SIGNATURE_INVALID")
            except Exception:
                failures.append("RECEIPT_SIGNATURE_INVALID")
        else:
            failures.append("RECEIPT_SIGNATURE_ALGORITHM_UNKNOWN: %r" % algorithm)
            return
    except (
        crypto["invalid_signature_error"],
        crypto["unsupported_algorithm_error"],
        ValueError,
        KeyError,
        TypeError,
    ):
        failures.append("RECEIPT_SIGNATURE_INVALID")


def verify_receipt_key_binding(receipt, public_key_hex, failures, pinned_public_key_hex=None):
    """The document supplies its own receipt_public_key_hex, so a valid
    signature alone proves nothing about WHO signed. Two checks:
    the signed signer_pubkey_hash (sha256 of the public key bytes, same
    for every algorithm) must match the document's key, and an optional
    relying-party pin (--receipt-public-key) must equal it."""
    declared_hash = receipt.get("signer_pubkey_hash")
    if declared_hash:
        try:
            actual_hash = hashlib.sha256(bytes.fromhex(public_key_hex)).hexdigest()
        except ValueError:
            actual_hash = None
        if actual_hash != declared_hash:
            failures.append(
                "RECEIPT_SIGNER_PUBKEY_HASH_MISMATCH: the signed receipt names signer_pubkey_hash %s, "
                "but receipt_public_key_hex hashes to %s" % (declared_hash, actual_hash)
            )
    if pinned_public_key_hex is not None:
        if pinned_public_key_hex.strip().lower() != public_key_hex.strip().lower():
            failures.append(
                "RECEIPT_KEY_NOT_TRUSTED: document declares receipt key %s, --receipt-public-key is %s"
                % (public_key_hex, pinned_public_key_hex)
            )


def load_receipt_keyring(path):
    # The operator's /.well-known/actaseal-keys.json: every key_id, current
    # and historical, revoked flagged rather than omitted.
    from pathlib import Path

    document = strict_json_loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("keys"), list):
        raise ValueError("expected an object with a 'keys' list (actaseal-keys.v1)")
    keyring = {}
    for entry in document["keys"]:
        if not isinstance(entry, dict) or not entry.get("kid") or not entry.get("public_key_hex"):
            raise ValueError("every key entry needs 'kid' and 'public_key_hex'")
        keyring[str(entry["kid"])] = entry
    return keyring


def classify_receipt_key(receipt, keyring, signature_ok, failures):
    """With a keyring, a receipt is checked against the key its own key_id
    names, never the key the document declares. A genuine receipt under a
    rotated-out key and a forged one must never share an outcome."""
    kid = receipt.get("key_id")
    entry = keyring.get(str(kid)) if kid else None
    if entry is None:
        failures.append(
            "RECEIPT_KEY_UNKNOWN: receipt was signed under key_id %r, which is not in the supplied "
            "--receipt-keyring; get that key from the operator to check this receipt" % kid
        )
        return "RECEIPT_KEY_UNKNOWN"
    if not signature_ok:
        failures.append(
            "RECEIPT_SIGNATURE_INVALID: receipt does not verify under key_id %r from --receipt-keyring "
            "(tampered, or signed by a different key)" % kid
        )
        return "RECEIPT_SIGNATURE_INVALID"
    if entry.get("revoked"):
        failures.append(
            "RECEIPT_KEY_REVOKED: receipt verifies under key_id %r, but that key was revoked at %s (%s)"
            % (kid, entry.get("revoked_at"), entry.get("revoked_reason"))
        )
        return "RECEIPT_KEY_REVOKED"
    if entry.get("active"):
        return "RECEIPT_KEY_CURRENT"
    return "RECEIPT_KEY_ROTATED_OUT"


def _chain_hashes(ledger_slice, failures):
    """Shared chain walk used by both verify_chain (no --checkpoint) and
    verify_checkpoint_chain. Every event's payload_hash, event_id and
    event_hash are recomputed from its own content, exactly as verify.py
    does: links between hashes nobody recomputed prove nothing. Returns
    the event_hash values in order, or None if the slice is malformed
    (failures already populated in that case)."""
    if not isinstance(ledger_slice, list) or not ledger_slice:
        failures.append("EMPTY_LEDGER_SLICE")
        return None
    previous_hash = None
    for index, event in enumerate(ledger_slice):
        try:
            if index > 0 and event["previous_event_hash"] != previous_hash:
                failures.append("CHAIN_BROKEN: event %d" % index)
            previous_hash = event["event_hash"]
            material = {field: event[field] for field in EVENT_MATERIAL_FIELDS}
            unbound = sorted(set(event) - EVENT_FIELDS)
            if unbound:
                failures.append("UNBOUND_EVENT_FIELD: event %d carries %r, which no hash covers" % (index, unbound))
            if canonical_hash(event["payload"]) != event["payload_hash"]:
                failures.append("PAYLOAD_HASH_MISMATCH: event %d" % index)
            if canonical_hash(dict(material, event_id_basis=EVENT_ID_BASIS)) != event["event_id"]:
                failures.append("EVENT_ID_MISMATCH: event %d" % index)
            if canonical_hash(dict(material, event_id=event["event_id"])) != event["event_hash"]:
                failures.append("EVENT_HASH_MISMATCH: event %d" % index)
        except KeyError as exc:
            failures.append("MALFORMED_LEDGER_EVENT: event %d has no %s" % (index, exc))
            return None
        except (AttributeError, TypeError, ValueError) as exc:
            failures.append("MALFORMED_LEDGER_EVENT: event %d: %s" % (index, exc))
            return None
    return [event["event_hash"] for event in ledger_slice]


def verify_chain(receipt, ledger_slice, failures):
    """Optional check: only runs when ledger_slice is present. Verifies
    the slice is an unbroken hash chain whose hashes recompute from its
    content, and that the receipt's ledger_entry_hash names an event_hash
    present in the slice."""
    slice_hashes = _chain_hashes(ledger_slice, failures)
    if slice_hashes is None:
        return
    if receipt.get("ledger_entry_hash") not in slice_hashes:
        failures.append("RECEIPT_LEDGER_ENTRY_NOT_IN_SLICE")


def _receipt_hash(receipt):
    return canonical_hash({k: v for k, v in receipt.items() if k not in ("signature", "tsa_anchor")})


def verify_checkpoint_chain(receipt, ledger_slice, checkpoint_hash, failures, need_content=True):
    """Keyless/hash-linked verification, the same rule as verify.py's
    --checkpoint. Like verify_chain, but also requires the
    out-of-band-supplied `checkpoint_hash` to name an event at or after
    the receipt's own ledger entry (a hash chain commits backwards only).
    With `need_content` (no signature to rely on), an event between the
    two, for the same action, must also record this receipt's own hash.
    Without that the chain says where a receipt sits but not what it
    says, and anyone could write one.
    Appends to failures (does not raise) on any missing piece; an empty
    failures list on return means the receipt is chain-verified."""
    slice_hashes = _chain_hashes(ledger_slice, failures)
    if slice_hashes is None:
        return
    entry_hash = receipt.get("ledger_entry_hash")
    if entry_hash not in slice_hashes:
        failures.append("RECEIPT_LEDGER_ENTRY_NOT_IN_SLICE")
    if checkpoint_hash not in slice_hashes:
        failures.append("CHECKPOINT_NOT_IN_SLICE")
    if entry_hash not in slice_hashes or checkpoint_hash not in slice_hashes:
        return
    entry_index, checkpoint_index = slice_hashes.index(entry_hash), slice_hashes.index(checkpoint_hash)
    if checkpoint_index < entry_index:
        failures.append(
            "CHECKPOINT_BEFORE_RECEIPT_ENTRY: a checkpoint earlier than the receipt's ledger entry does not cover it"
        )
        return
    if not need_content:
        return
    own_hash = _receipt_hash(receipt)
    action_id = ledger_slice[entry_index]["action_id"]
    for event in ledger_slice[entry_index : checkpoint_index + 1]:
        payload = event["payload"]
        if isinstance(payload, dict) and payload.get("receipt_hash") == own_hash and event["action_id"] == action_id:
            return
    failures.append(
        "CHECKPOINT_RECEIPT_NOT_COMMITTED: no event between the receipt's ledger entry and the checkpoint records "
        "this receipt's hash (%s), so the chain does not commit to what this receipt says" % own_hash
    )


VALIDATION_MATERIAL_MISSING = "VALIDATION_MATERIAL_MISSING"


def check_validation_material(document, warnings, failures):
    """LTA-style embedded validation material: a packet may
    carry a top-level "validation_material" object (signing-key/chain
    refs, key-registry snapshot, anchor certs, algorithm identifiers)
    so it verifies decades later with zero external lookups. Its
    absence is only a hard failure when the document explicitly marks
    itself as requiring it (`validation_material_required: true`,
    the posture new packets should set); older packets that predate
    this field get a warning, never a failure."""
    present = document.get("validation_material") is not None
    if present:
        return
    required = bool(document.get("validation_material_required"))
    message = (
        "%s: no embedded validation_material -- this packet cannot be "
        "re-verified offline decades from now without external lookups" % VALIDATION_MATERIAL_MISSING
    )
    if required:
        failures.append(message)
    else:
        warnings.append(message)


# ARCHIVE_ATTESTATION structural verification.
#
# Merkle Tree Hash per RFC 9162 §2 (hash construction unchanged from
# RFC 6962), domain-separated leaf/node hashing. Carried here rather
# than imported, same standalone-script posture as everything else in
# this file (verify.py has its own copy of the same primitives).
def _leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).digest()


def _node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _merkle_root(leaves):
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    return _node_hash(_merkle_root(leaves[:split]), _merkle_root(leaves[split:]))


def _workpaper_set_subject_hashes(workpaper_hashes):
    leaves = [_leaf_hash(bytes.fromhex(value)) for value in sorted(workpaper_hashes)]
    sha256_root_hex = _merkle_root(leaves).hex()
    sha3_256_hex = hashlib.sha3_256(bytes.fromhex(sha256_root_hex)).hexdigest()
    return {"sha256": sha256_root_hex, "sha3-256": sha3_256_hex}


def verify_archive_attestation_document(document, failures):
    """Structural check ONLY: recomputes the workpaper-set subject hash
    from `current_workpaper_hashes` and confirms at least one chain in
    the attested EvidenceRecord still names that subject as its root --
    the "did the workpaper set change since archival" question,
    answered standalone.

    Deliberately NOT a full cryptographic re-verification of the TSA
    token or the STH/inclusion-proof signature -- that requires CA
    cert-chain parsing and transparency-log signature checks, which this
    lighter-weight script does not carry. A structural match here means
    "the workpaper set is unchanged from what was attested"; it does
    NOT independently confirm the attestation's own anchors are
    genuine. For a full cryptographic check, run verify.py with
    --archive-export on the full export, not this script.
    """
    attestation = document.get("archive_attestation")
    current_workpaper_hashes = document.get("current_workpaper_hashes")
    if not isinstance(attestation, dict):
        failures.append("MALFORMED_INPUT: missing or non-object 'archive_attestation' field")
        return False
    if not isinstance(current_workpaper_hashes, list) or not current_workpaper_hashes:
        failures.append("MALFORMED_INPUT: missing or empty 'current_workpaper_hashes' field")
        return False
    try:
        evidence_record = attestation["evidence_record"]
        chains = evidence_record["chains"]
    except (KeyError, TypeError):
        failures.append("MALFORMED_INPUT: archive_attestation missing evidence_record.chains")
        return False

    current_subject_hashes = _workpaper_set_subject_hashes(current_workpaper_hashes)
    any_root_matches = False
    for chain in chains:
        algorithm = chain.get("hash_algorithm")
        reduced_hashtree = chain.get("reduced_hashtree") or []
        root = reduced_hashtree[-1] if reduced_hashtree else None
        expected = current_subject_hashes.get(algorithm)
        if root is not None and expected is not None and root == expected:
            any_root_matches = True

    if not any_root_matches:
        failures.append("WORKPAPER_SET_CHANGED: no attested chain's root matches the current workpaper set")
        return False
    return True


DOCUMENT_FIELDS = frozenset((
    "receipt", "receipt_public_key_hex", "ledger_slice", "validation_material", "validation_material_required",
))


def describe_unchecked_content(document, receipt, checkpoint_hash=None):
    notes = []
    if document.get("ledger_slice"):
        hashes = [event["event_hash"] for event in document["ledger_slice"]]
        covered = hashes.index(receipt["ledger_entry_hash"])
        if checkpoint_hash is not None:
            covered = max(covered, hashes.index(checkpoint_hash))
        if covered + 1 < len(hashes):
            notes.append(
                "EVENTS_AFTER_RECEIPT_UNSIGNED: events %d to %d of the ledger slice come after the last event that "
                "the receipt or a checkpoint covers; they can be added, changed or removed and this still passes"
                % (covered + 2, len(hashes))
            )
    unknown = sorted(set(document) - DOCUMENT_FIELDS)
    if unknown:
        notes.append("UNCHECKED_FIELD: the document carries %r, which nothing here signs or checks" % unknown)
    if document.get("validation_material") is not None:
        notes.append("UNCHECKED_FIELD: validation_material is present; its content was not checked")
    if "tsa_anchor" in receipt:
        notes.append(
            "UNCHECKED_FIELD: receipt.tsa_anchor is added after signing. The receipt signature does not cover it "
            "and no timestamp was checked here"
        )
    return notes


def load_input(source):
    text = source.read_text(encoding="utf-8") if hasattr(source, "read_text") else source.read()
    return strict_json_loads(text)


RESULT_SCHEMA = "actaseal-verify-result.v1"

VERDICT_VALID = "CRYPTOGRAPHICALLY_VALID"
VERDICT_INVALID = "CRYPTOGRAPHICALLY_INVALID"
VERDICT_NOT_EVALUATED = "NOT_EVALUATED"

DISPOSITION_ACCEPTED = "ACCEPTED"
DISPOSITION_REFUSED = "REFUSED_BY_POLICY"

OUTCOME_ACCEPTED = "ACCEPTED"
OUTCOME_REJECTED = "REJECTED"

# The sole `failed_checks` entry for every exit-2 "could not even attempt
# verification" branch (missing 'cryptography', unreadable/invalid JSON,
# missing required fields): none of the four named checks
# (signature/checkpoint/legacy_chain/validation_material) ever got far
# enough to run, so `checks` is `[]`, but `failed_checks` must still name
# SOMETHING on a real rejection rather than silently reading as empty.
MALFORMED_INPUT_CHECK = "malformed_input"
# Same idea for the archive_attestation document branch -- a different
# artifact type with no receipt/signature in it at all, whose own
# structural check either passed ([]) or failed (this one identifier).
ARCHIVE_ATTESTATION_CHECK = "archive_attestation"


def _check_entry(name, attempted, failures):
    if not attempted:
        return {"check": name, "status": "not_attempted", "detail": None}
    if failures:
        return {"check": name, "status": "failed", "detail": "; ".join(failures)}
    return {"check": name, "status": "passed", "detail": None}


def _material_check_entry(warnings, failures):
    if failures:
        return {"check": "validation_material", "status": "failed", "detail": "; ".join(failures)}
    if warnings:
        return {"check": "validation_material", "status": "warning", "detail": "; ".join(warnings)}
    return {"check": "validation_material", "status": "passed", "detail": None}


def _build_structured_result(*, trust_material_complete, checks, exit_code,
                              raw_signature_valid=False, signature_attempted=False,
                              raw_checkpoint_valid=False, failed_checks_override=None):
    """Decision table (see this module's docstring for the policy
    rationale). Evaluated in this exact order -- a confirmed failure
    always outranks "never evaluated," and "never evaluated" is reached
    the same way whether that's because a keyless/checkpoint PASS
    succeeded with no key to check, or because no check of any kind
    could even be attempted:

        raw_signature_valid                -> CRYPTOGRAPHICALLY_VALID / ACCEPTED
        signature_attempted (and failed)   -> CRYPTOGRAPHICALLY_INVALID / ACCEPTED
        raw_checkpoint_valid (keyless PASS) -> NOT_EVALUATED / (REFUSED_BY_POLICY if declared complete else ACCEPTED)
        otherwise (nothing could run)       -> NOT_EVALUATED / (REFUSED_BY_POLICY if declared complete else ACCEPTED)

    `raw_signature_valid`/`raw_checkpoint_valid` are deliberately FROZEN
    snapshots taken by the caller immediately after the raw cryptographic
    check ran, before `legacy_chain_failures`/`material_failures` are
    allowed to override the human-readable PASS/FAIL verdict for
    non-cryptographic reasons (a broken ledger chain, missing required
    validation material). This is intentional and produces a narrow,
    documented divergence: a receipt whose signature math genuinely
    verifies but whose separately-supplied ledger_slice is broken still
    reports CRYPTOGRAPHICALLY_VALID here (the signature check itself
    really did pass).

    THIS divergence is exactly why `verdict` alone is not safe for a
    consumer to read as "should this receipt be accepted": that receipt
    is CRYPTOGRAPHICALLY_VALID yet still REJECTED overall (broken chain).
    `outcome` (ACCEPTED/REJECTED, mapped directly and only from the real
    `exit_code` this process is about to return -- 0 is ACCEPTED,
    anything else is REJECTED, no third value) and `failed_checks` (the
    `checks` entries with status "failed", or `failed_checks_override`
    for branches where `checks` itself is empty but something was still
    rejected) exist so a consumer never has to infer acceptability from
    `verdict` alone -- `verdict` stays the pure cryptographic fact,
    `outcome`/`exit_code`/`failed_checks` carry the overall, consumable
    result."""
    if raw_signature_valid:
        verdict, disposition = VERDICT_VALID, DISPOSITION_ACCEPTED
    elif signature_attempted:
        verdict, disposition = VERDICT_INVALID, DISPOSITION_ACCEPTED
    else:
        # raw_checkpoint_valid or not, this is the same "no genuine
        # crypto evaluation occurred" case reached via two different
        # paths (a keyless-but-chain-verified PASS, or nothing to check
        # at all) -- both resolve identically against the completeness
        # declaration, intentionally collapsed into one branch rather
        # than written out twice.
        verdict = VERDICT_NOT_EVALUATED
        disposition = DISPOSITION_REFUSED if trust_material_complete else DISPOSITION_ACCEPTED
    if failed_checks_override is not None:
        failed_checks = list(failed_checks_override)
    else:
        failed_checks = [c["check"] for c in checks if c["status"] == "failed"]
    outcome = OUTCOME_ACCEPTED if exit_code == 0 else OUTCOME_REJECTED
    return {
        "schema": RESULT_SCHEMA,
        "verdict": verdict,
        "disposition": disposition,
        "trust_material_complete": bool(trust_material_complete),
        "integrity_protection": "none",
        "checks": checks,
        "outcome": outcome,
        "exit_code": exit_code,
        "failed_checks": failed_checks,
    }


def _print_structured_result(emit_result, result):
    if emit_result:
        print(canonical_dumps(result))


def _say(line):
    """Print one line. Values from the input are shown inside it, and must
    not be able to start a line of their own or steer a terminal."""
    text = "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in line)
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"  # a Windows console may not have every letter
    print(text.encode(encoding, "backslashreplace").decode(encoding))


def main(argv):
    if any(a in ("-h", "--help") for a in argv[1:]):
        print((globals().get("__doc__") or "").strip())
        return 0
    # Parsed first, before anything else can fail/return early: both are
    # boolean presence flags (no value), so every downstream early-return
    # path (missing 'cryptography', malformed JSON, etc.) still knows
    # whether to emit a structured result and what trust_material_complete
    # to report -- --trust-material-complete's value is honored even on
    # an input that never got far enough to be cryptographically checked.
    args = list(argv[1:])
    emit_result = "--emit-result" in args
    args = [a for a in args if a != "--emit-result"]
    trust_material_complete = "--trust-material-complete" in args
    args = [a for a in args if a != "--trust-material-complete"]

    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_der_public_key
    except ImportError:
        _say("UNABLE_TO_RUN: the 'cryptography' package is required (pip install cryptography)")
        _print_structured_result(emit_result, _build_structured_result(
            trust_material_complete=trust_material_complete, checks=[], exit_code=2,
            failed_checks_override=[MALFORMED_INPUT_CHECK],
        ))
        return 2
    crypto = {
        "ed25519_public_key_cls": Ed25519PublicKey,
        "invalid_signature_error": InvalidSignature,
        "unsupported_algorithm_error": UnsupportedAlgorithm,
        "load_der_public_key": load_der_public_key,
        "ecdsa_sha256": ec.ECDSA(hashes.SHA256()),
    }

    checkpoint_hash = None
    if "--checkpoint" in args:
        flag_index = args.index("--checkpoint")
        try:
            checkpoint_hash = args[flag_index + 1]
        except IndexError:
            _say("FAIL")
            _say("  MALFORMED_INPUT: --checkpoint requires a value")
            _print_structured_result(emit_result, _build_structured_result(
                trust_material_complete=trust_material_complete, checks=[], exit_code=2,
                failed_checks_override=[MALFORMED_INPUT_CHECK],
            ))
            return 2
        args = args[:flag_index] + args[flag_index + 2 :]

    pinned_public_key_hex = None
    if "--receipt-public-key" in args:
        flag_index = args.index("--receipt-public-key")
        try:
            pinned_public_key_hex = args[flag_index + 1]
        except IndexError:
            _say("FAIL")
            _say("  MALFORMED_INPUT: --receipt-public-key requires a value")
            _print_structured_result(emit_result, _build_structured_result(
                trust_material_complete=trust_material_complete, checks=[], exit_code=2,
                failed_checks_override=[MALFORMED_INPUT_CHECK],
            ))
            return 2
        args = args[:flag_index] + args[flag_index + 2 :]

    receipt_keyring = None
    if "--receipt-keyring" in args:
        flag_index = args.index("--receipt-keyring")
        try:
            keyring_path = args[flag_index + 1]
        except IndexError:
            keyring_path = None
        problem = None
        if keyring_path is None:
            problem = "--receipt-keyring requires a path"
        elif pinned_public_key_hex is not None:
            problem = "pass either --receipt-keyring or --receipt-public-key, not both"
        else:
            try:
                receipt_keyring = load_receipt_keyring(keyring_path)
            except (OSError, ValueError) as exc:
                problem = "unreadable --receipt-keyring %s: %s" % (keyring_path, exc)
        if problem:
            _say("FAIL")
            _say("  MALFORMED_INPUT: " + problem)
            _print_structured_result(emit_result, _build_structured_result(
                trust_material_complete=trust_material_complete, checks=[], exit_code=2,
                failed_checks_override=[MALFORMED_INPUT_CHECK],
            ))
            return 2
        args = args[:flag_index] + args[flag_index + 2 :]

    try:
        if args:
            from pathlib import Path

            document = strict_json_loads(Path(args[0]).read_text(encoding="utf-8"))
        else:
            document = strict_json_loads(sys.stdin.read())
    except (OSError, ValueError) as exc:
        _say("FAIL")
        _say("  MALFORMED_INPUT: unreadable or invalid JSON: %s" % exc)
        _print_structured_result(emit_result, _build_structured_result(
            trust_material_complete=trust_material_complete, checks=[], exit_code=2,
            failed_checks_override=[MALFORMED_INPUT_CHECK],
        ))
        return 2

    if not isinstance(document, dict):
        _say("FAIL")
        _say("  MALFORMED_INPUT: top-level JSON must be an object")
        _print_structured_result(emit_result, _build_structured_result(
            trust_material_complete=trust_material_complete, checks=[], exit_code=2,
            failed_checks_override=[MALFORMED_INPUT_CHECK],
        ))
        return 2

    # A document carrying "archive_attestation" is
    # a different document shape entirely (no receipt, no signature) --
    # branch out to its own verdict before the receipt-required checks
    # below, which do not apply here.
    if "archive_attestation" in document:
        # A different document shape with no PolicyDecisionReceipt
        # signature in it at all -- there is no cryptographic signature
        # check for the structured result to describe either way, PASS
        # or FAIL, so both report NOT_EVALUATED / ACCEPTED (nothing was
        # refused; the result format's single-receipt cryptographic
        # question simply does not apply to this artifact type).
        attestation_failures = []
        if verify_archive_attestation_document(document, attestation_failures):
            _say("PASS")
            _say("  verdict: ARCHIVE_ATTESTATION_VERIFIED")
            _say("  NOTE: structural check only -- workpaper set matches the attested subject. "
                  "Anchor cryptography (TSA/STH) not independently re-verified by this script; "
                  "run verify.py --archive-export on the full export for that.")
            _print_structured_result(emit_result, _build_structured_result(
                trust_material_complete=trust_material_complete, checks=[], exit_code=0,
            ))
            return 0
        _say("FAIL")
        _say("  verdict: ARCHIVE_ATTESTATION_FAILED")
        for failure in attestation_failures:
            _say("  " + failure)
        _print_structured_result(emit_result, _build_structured_result(
            trust_material_complete=trust_material_complete, checks=[], exit_code=1,
            failed_checks_override=[ARCHIVE_ATTESTATION_CHECK],
        ))
        return 1

    receipt = document.get("receipt")
    public_key_hex = document.get("receipt_public_key_hex")
    if not isinstance(receipt, dict):
        _say("FAIL")
        _say("  MALFORMED_INPUT: missing or non-object 'receipt' field")
        _print_structured_result(emit_result, _build_structured_result(
            trust_material_complete=trust_material_complete, checks=[], exit_code=2,
            failed_checks_override=[MALFORMED_INPUT_CHECK],
        ))
        return 2
    # receipt_public_key_hex is required UNLESS a --checkpoint was
    # supplied -- keyless mode may have no key at all to offer.
    have_key = bool(public_key_hex) and isinstance(public_key_hex, str)
    declared_public_key_hex = public_key_hex if have_key else None
    if receipt_keyring is not None:
        kid = receipt.get("key_id")
        keyring_entry = receipt_keyring.get(str(kid)) if kid else None
        have_key = keyring_entry is not None
        public_key_hex = keyring_entry["public_key_hex"] if keyring_entry else None
    if not have_key and checkpoint_hash is None and receipt_keyring is None:
        _say("FAIL")
        _say("  MALFORMED_INPUT: missing 'receipt_public_key_hex' field")
        _print_structured_result(emit_result, _build_structured_result(
            trust_material_complete=trust_material_complete, checks=[], exit_code=2,
            failed_checks_override=[MALFORMED_INPUT_CHECK],
        ))
        return 2

    ledger_slice = document.get("ledger_slice")

    signature_failures = []
    signature_attempted = have_key
    if have_key:
        verify_signature(receipt, public_key_hex, signature_failures, crypto)
        verify_receipt_key_binding(receipt, public_key_hex, signature_failures, pinned_public_key_hex)
    receipt_key_status = None
    receipt_key_failures = []
    if receipt_keyring is not None:
        signature_ok = signature_attempted and "RECEIPT_SIGNATURE_INVALID" not in signature_failures
        signature_failures = [f for f in signature_failures if f != "RECEIPT_SIGNATURE_INVALID"]
        classified = []
        receipt_key_status = classify_receipt_key(receipt, receipt_keyring, signature_ok, classified)
        if receipt_key_status == "RECEIPT_SIGNATURE_INVALID":
            signature_failures.extend(classified)
        else:
            receipt_key_failures.extend(classified)
        if (
            signature_ok
            and declared_public_key_hex
            and declared_public_key_hex.strip().lower() != public_key_hex.strip().lower()
        ):
            receipt_key_failures.append(
                "RECEIPT_DOCUMENT_KEY_MISMATCH: document declares receipt key %s, but key_id %r in "
                "--receipt-keyring is %s" % (declared_public_key_hex, receipt.get("key_id"), public_key_hex)
            )
    signature_verified = signature_attempted and not signature_failures and not receipt_key_failures
    # Frozen snapshot of the RAW cryptographic outcome, taken before
    # legacy_chain_failures/material_failures (below) are allowed to
    # override signature_verified for non-cryptographic reasons. The
    # structured --emit-result verdict describes ONLY this raw outcome
    # -- see _build_structured_result's docstring for why that is a
    # deliberate, documented divergence from the human-readable PASS/
    # FAIL decided further down in this function.
    raw_signature_valid = signature_attempted and not signature_failures

    checkpoint_failures = []
    checkpoint_attempted = checkpoint_hash is not None
    if checkpoint_attempted:
        verify_checkpoint_chain(
            receipt, ledger_slice, checkpoint_hash, checkpoint_failures, need_content=not signature_verified
        )
    checkpoint_verified = checkpoint_attempted and not checkpoint_failures
    # Same frozen-snapshot reasoning as raw_signature_valid above.
    raw_checkpoint_valid = checkpoint_verified

    # Legacy (no --checkpoint) chain check: ledger_slice, if present, is
    # still validated as an unbroken chain containing the receipt's
    # ledger_entry_hash -- unchanged from before T5 -- but only when
    # checkpoint mode isn't already covering that same slice (avoids
    # double-reporting the same chain walk under two different failure
    # lists).
    legacy_chain_failures = []
    legacy_chain_attempted = not checkpoint_attempted and ledger_slice is not None
    if legacy_chain_attempted:
        verify_chain(receipt, ledger_slice, legacy_chain_failures)

    # A signature-only PASS must still respect the legacy (non-checkpoint)
    # chain check, exactly as before T5 existed: a valid signature over a
    # receipt whose supplied ledger_slice is broken is still a FAIL.
    # The same holds for a checkpoint the caller asked for and did not get.
    if signature_verified and (legacy_chain_failures or checkpoint_failures):
        signature_verified = False
    # A key the caller supplied and that says no is never overridden by a
    # checkpoint. A key_id the caller's keyring does not know is not a no.
    if (pinned_public_key_hex is not None or receipt_keyring is not None) and (
        signature_failures or any(not f.startswith("RECEIPT_KEY_UNKNOWN") for f in receipt_key_failures)
    ):
        checkpoint_verified = False

    material_warnings = []
    material_failures = []
    check_validation_material(document, material_warnings, material_failures)
    if material_failures:
        signature_verified = False
        checkpoint_verified = False

    checks = [
        _check_entry("signature", signature_attempted, signature_failures),
        _check_entry("checkpoint", checkpoint_attempted, checkpoint_failures),
        _check_entry("legacy_chain", legacy_chain_attempted, legacy_chain_failures),
        _material_check_entry(material_warnings, material_failures),
    ]
    if receipt_key_status is not None:
        checks.append(_check_entry("receipt_key", True, receipt_key_failures))
        if receipt_key_status == "RECEIPT_KEY_REVOKED":
            checkpoint_verified = False

    def _result_for(exit_code):
        # Built fresh at each return site with the REAL exit code that
        # site is about to return, rather than computed once and reused
        # across branches with different codes -- outcome/exit_code must
        # never drift from what main() actually returns.
        result = _build_structured_result(
            trust_material_complete=trust_material_complete,
            checks=checks,
            exit_code=exit_code,
            raw_signature_valid=raw_signature_valid,
            signature_attempted=signature_attempted,
            raw_checkpoint_valid=raw_checkpoint_valid,
        )
        if receipt_key_status is not None:
            result["receipt_key"] = {"key_id": receipt.get("key_id"), "status": receipt_key_status}
        return result

    def _print_receipt_key_status():
        if receipt_key_status is not None:
            _say("  %s: receipt signed under key_id %r, checked against --receipt-keyring"
                  % (receipt_key_status, receipt.get("key_id")))

    if signature_verified:
        # Strongest available verdict: a real signature check passed.
        # Reported regardless of whether --checkpoint was also supplied.
        _say("PASS")
        _say("  verdict: %s" % receipt.get("decision"))
        _say("  mode: SIGNATURE_VERIFIED")
        if receipt_key_status is not None:
            _print_receipt_key_status()
        elif pinned_public_key_hex is not None:
            _say("  receipt key matches --receipt-public-key (checked against the key you supplied)")
        else:
            _say("  receipt key NOT checked against an independent key (no --receipt-public-key given); "
                  "the document itself declares %s -- compare it with the operator's published key" % public_key_hex)
        for warning in material_warnings + describe_unchecked_content(document, receipt, checkpoint_hash):
            _say("  WARNING: " + warning)
        _print_structured_result(emit_result, _result_for(0))
        return 0

    if checkpoint_verified:
        # Keyless/hash-linked PASS: chain-of-custody proven against a
        # trusted, out-of-band checkpoint even though the signing key is
        # unknown or rotated (have_key may be False, or the signature
        # check above may have failed). Never reported as
        # SIGNATURE_VERIFIED -- these are deliberately distinct verdicts.
        _say("PASS")
        _say("  verdict: %s" % receipt.get("decision"))
        _say("  mode: CHAIN_VERIFIED_KEY_UNKNOWN")
        _print_receipt_key_status()
        for warning in material_warnings + describe_unchecked_content(document, receipt, checkpoint_hash):
            _say("  WARNING: " + warning)
        _print_structured_result(emit_result, _result_for(0))
        return 0

    _say("FAIL")
    _say("  verdict: %s" % receipt.get("decision"))
    for failure in signature_failures:
        _say("  " + failure)
    for failure in receipt_key_failures:
        _say("  " + failure)
    for failure in checkpoint_failures:
        _say("  " + failure)
    for failure in legacy_chain_failures:
        _say("  " + failure)
    for failure in material_failures:
        _say("  " + failure)
    _print_structured_result(emit_result, _result_for(1))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
