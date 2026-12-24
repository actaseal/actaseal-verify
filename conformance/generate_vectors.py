#!/usr/bin/env python3
"""Regenerates conformance/vectors/ and its integrity pin
(conformance/vectors.sha256).

Every vector is built from generate_demo_packet.build_packet() -- the
same self-contained, dependency-free packet builder the top-level demo
packets come from (no import of any private ActaSeal code, no reuse of
real signing keys). Tampered vectors take a freshly built valid packet
and mutate exactly one field with plain JSON/string edits -- never by
calling into signing code -- so this script proves nothing that
generate_demo_packet.py + verify.py didn't already independently prove;
it only recombines them into the specific bad-input shapes a
third-party implementer's own verifier should also reject.

Run: python conformance/generate_vectors.py
Then review the diff under conformance/vectors/ before committing --
vectors.sha256 is a content pin (like the verifier_sha256 pin inside
every packet): it catches hand-edited vector files that were
never regenerated through this script.

Deterministic: every signing key this script uses is a fixed,
PUBLISHED TEST KEY (see _fixed_ed25519_key below), not a freshly minted
one -- regenerating with no underlying content change now produces
byte-identical output. This matters specifically because this repo is
PUBLIC and this exact corpus is what third-party implementers pin: a
fresh random key on every run used to churn every single vector file on
every regeneration (confirmed directly -- 593c2e0 touched 23+ files, two
lines each, purely because the embedded verifier's own self-digest
changed), which made a genuinely hand-edited vector and a routine,
no-op regeneration produce IDENTICAL-LOOKING diffs, defeating the "review
the diff before committing" review this docstring itself asks for, and
meant every regeneration was a false breakage for whoever pins this
corpus. generate_demo_packet.build_packet() keeps its own default
behavior unchanged (a fresh random key on every call, unless this script
passes signing_key= explicitly) -- see that function's own docstring.

One known, real exception, checked rather than assumed: none. This
corpus contains no PQ/ML-DSA signing at all (grepped: neither
generate_demo_packet.py nor this file import liboqs/oqs or reference
ML-DSA) and no ECDSA either (Ed25519 only, throughout) -- so there is no
hedged-signature caveat to document here.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from generate_demo_packet import _append_event, build_packet, canonical_dumps, canonical_hash  # noqa: E402

VECTORS_DIR = Path(__file__).resolve().parent / "vectors"


def _fixed_ed25519_key(label: str) -> Ed25519PrivateKey:
    """PUBLISHED TEST KEY -- NOT A REAL CREDENTIAL, NOT A SECRET.
    Deterministically derives an Ed25519 private key from a fixed,
    hardcoded, PUBLIC label string below. Anyone can recompute this
    exact key from the label alone by reading this function -- there is
    nothing to protect and nothing resembling real key material. Used
    only to make this PUBLIC conformance corpus reproducible across
    regenerations (see this module's own docstring); never reuse this
    key, or this derivation scheme, for anything that needs to be
    trusted or kept secret, in this repo or any other."""
    seed = hashlib.sha256(("actaseal-verify-conformance-PUBLISHED-TEST-KEY:" + label).encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)
PIN_FILE = Path(__file__).resolve().parent / "vectors.sha256"

PACKET_FILES = (
    "manifest.json",
    "receipt.json",
    "acquisition.json",
    "custody.json",
    "authentication.json",
    "ledger_slice.ndjson",
)


def _write_packet(directory: Path, manifest, receipt, events, acquisition, custody, authentication) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "manifest.json").write_text(canonical_dumps(manifest), encoding="utf-8")
    (directory / "receipt.json").write_text(canonical_dumps(receipt), encoding="utf-8")
    (directory / "acquisition.json").write_text(canonical_dumps(acquisition), encoding="utf-8")
    (directory / "custody.json").write_text(canonical_dumps(custody), encoding="utf-8")
    (directory / "authentication.json").write_text(canonical_dumps(authentication), encoding="utf-8")
    (directory / "ledger_slice.ndjson").write_text(
        "\n".join(canonical_dumps(event) for event in events) + "\n", encoding="utf-8"
    )


def _write_expected(directory: Path, *, verified: bool, must_include: list[str], proves: str) -> None:
    (directory / "expected.json").write_text(
        json.dumps(
            {
                "verified": verified,
                "exit_code": 0 if verified else 1,
                "must_include_failure_substrings": must_include,
                "proves": proves,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def _load_events(directory: Path) -> list[dict]:
    lines = (directory / "ledger_slice.ndjson").read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _write_events(directory: Path, events: list[dict]) -> None:
    (directory / "ledger_slice.ndjson").write_text(
        "\n".join(canonical_dumps(event) for event in events) + "\n", encoding="utf-8"
    )


def build_valid_vector() -> None:
    manifest, receipt, events, acquisition, custody, authentication = build_packet(
        anchored=True, signing_key=_fixed_ed25519_key("valid")
    )
    directory = VECTORS_DIR / "valid"
    _write_packet(directory, manifest, receipt, events, acquisition, custody, authentication)
    _write_expected(
        directory,
        verified=True,
        must_include=[],
        proves="A well-formed packet, produced with no tampering, verifies cleanly end to end "
        "(hash chain, receipt signature, authentication docs, scope conformance, settlement anchor).",
    )


def build_tampered_payload_vector() -> None:
    manifest, receipt, events, acquisition, custody, authentication = build_packet(
        anchored=True, signing_key=_fixed_ed25519_key("tampered_payload")
    )
    directory = VECTORS_DIR / "tampered_payload"
    _write_packet(directory, manifest, receipt, events, acquisition, custody, authentication)

    events = _load_events(directory)
    # Mutate one event's payload in place without recomputing payload_hash
    # / event_id / event_hash -- exactly what an attacker editing a stored
    # ledger record (not re-deriving it) would produce.
    events[1]["payload"] = dict(events[1]["payload"], tampered="true")
    _write_events(directory, events)
    _write_expected(
        directory,
        verified=False,
        must_include=["PAYLOAD_HASH_MISMATCH", "EVENT_ID_MISMATCH", "EVENT_HASH_MISMATCH"],
        proves="A ledger event whose payload was edited after the fact fails payload_hash "
        "recomputation, which cascades into event_id and event_hash for that event.",
    )


def build_tampered_chain_vector() -> None:
    manifest, receipt, events, acquisition, custody, authentication = build_packet(
        anchored=True, signing_key=_fixed_ed25519_key("tampered_chain")
    )
    directory = VECTORS_DIR / "tampered_chain"
    _write_packet(directory, manifest, receipt, events, acquisition, custody, authentication)

    events = _load_events(directory)
    # Rewrite the middle event's previous_event_hash to point somewhere
    # else -- payload/event_hash of every event stays internally
    # self-consistent; only the link between events is severed.
    events[1]["previous_event_hash"] = "0" * 64
    _write_events(directory, events)
    _write_expected(
        directory,
        verified=False,
        must_include=["CHAIN_BROKEN"],
        proves="A ledger slice where one event's previous_event_hash no longer matches the "
        "prior event's event_hash fails chain-continuity verification, even though every "
        "individual event is internally self-consistent.",
    )


def build_wrong_signature_vector() -> None:
    manifest, receipt, events, acquisition, custody, authentication = build_packet(
        anchored=True, signing_key=_fixed_ed25519_key("wrong_signature")
    )
    directory = VECTORS_DIR / "wrong_signature"
    _write_packet(directory, manifest, receipt, events, acquisition, custody, authentication)

    receipt_path = directory / "receipt.json"
    receipt_on_disk = json.loads(receipt_path.read_text(encoding="utf-8"))
    good_sig = receipt_on_disk["signature"]
    # Flip one hex nibble -- still valid hex, still the right length, just
    # not a signature that verifies against this manifest's public key.
    flipped_char = "0" if good_sig[0] != "0" else "1"
    receipt_on_disk["signature"] = flipped_char + good_sig[1:]
    receipt_path.write_text(canonical_dumps(receipt_on_disk), encoding="utf-8")
    _write_expected(
        directory,
        verified=False,
        must_include=["RECEIPT_SIGNATURE_INVALID"],
        proves="A receipt whose signature bytes were altered fails Ed25519 verification against "
        "the manifest's pinned public key, even though every other field is untouched.",
    )


def build_rotated_key_still_verifies_vector() -> None:
    # Two independently-keyed packets (two distinct fixed test keys, see
    # _fixed_ed25519_key) both verify on their own terms -- the property
    # this demonstrates is that verify.py's trust root is the
    # *manifest's own* receipt_public_key_hex, not a single hardcoded key, so
    # rotating the operator's signing key never invalidates packets issued
    # under the old key: each packet keeps carrying (and gets checked
    # against) the key that actually signed it.
    directory = VECTORS_DIR / "rotated_key_still_verifies"
    directory.mkdir(parents=True, exist_ok=True)

    manifest_old, receipt_old, events_old, acq_old, cust_old, auth_old = build_packet(
        anchored=False, signing_key=_fixed_ed25519_key("rotated_key_still_verifies:before")
    )
    manifest_new, receipt_new, events_new, acq_new, cust_new, auth_new = build_packet(
        anchored=True, signing_key=_fixed_ed25519_key("rotated_key_still_verifies:after")
    )
    assert manifest_old["receipt_public_key_hex"] != manifest_new["receipt_public_key_hex"], (
        "expected two independently generated packets to carry different signing keys"
    )

    old_dir = directory / "issued_before_rotation"
    new_dir = directory / "issued_after_rotation"
    _write_packet(old_dir, manifest_old, receipt_old, events_old, acq_old, cust_old, auth_old)
    _write_packet(new_dir, manifest_new, receipt_new, events_new, acq_new, cust_new, auth_new)

    (directory / "expected.json").write_text(
        json.dumps(
            {
                "issued_before_rotation": {"verified": True, "exit_code": 0},
                "issued_after_rotation": {"verified": True, "exit_code": 0},
                "proves": "Each packet's manifest.json pins the public key that actually signed "
                "its receipt. Verifying issued_before_rotation/ and issued_after_rotation/ -- "
                "signed under two different keys -- both succeed, because verify.py's trust "
                "root is per-packet, not a single hardcoded key: rotating the operator's live "
                "signing key does not retroactively invalidate receipts issued under the key "
                "that was live when they were signed.",
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def build_verifier_digest_valid_vector() -> None:
    """manifest.json's
    "verifier_sha256" pin, registered as a real conformance vector --
    the previous pass added the field and the self-check in verify.py
    but never a vector proving a correctly-pinned packet verifies. The
    digest is computed the SAME way verify.py's own
    verifier_body_sha256 does (strips leading '#' lines), over the
    REAL verify.py this conformance suite's subprocess actually runs."""
    from verify import verifier_body_sha256

    manifest, receipt, events, acquisition, custody, authentication = build_packet(
        anchored=True, signing_key=_fixed_ed25519_key("verifier_digest_valid")
    )
    manifest = dict(manifest, verifier_sha256=verifier_body_sha256((REPO_ROOT / "verify.py").read_bytes()))
    directory = VECTORS_DIR / "verifier_digest_valid"
    _write_packet(directory, manifest, receipt, events, acquisition, custody, authentication)
    _write_expected(
        directory,
        verified=True,
        must_include=[],
        proves="A packet whose manifest.json declares the correct verifier_sha256 (the digest "
        "pin) verifies cleanly -- the running verify.py's own body hash matches the pin.",
    )


def build_verifier_digest_tampered_vector() -> None:
    manifest, receipt, events, acquisition, custody, authentication = build_packet(
        anchored=True, signing_key=_fixed_ed25519_key("verifier_digest_tampered")
    )
    # Well-formed 64-char hex, deliberately wrong -- distinct from
    # VERIFIER_DIGEST_MALFORMED (a not-hex-shaped value), which this
    # vector set deliberately does NOT also cover: MALFORMED is a
    # format check covered by the producer's own tests, not duplicated
    # here.
    manifest = dict(manifest, verifier_sha256="0" * 64)
    directory = VECTORS_DIR / "verifier_digest_tampered"
    _write_packet(directory, manifest, receipt, events, acquisition, custody, authentication)
    _write_expected(
        directory,
        verified=False,
        must_include=["VERIFIER_DIGEST_MISMATCH"],
        proves="A packet whose manifest.json declares a verifier_sha256 that does not match the "
        "running verify.py's own body hash fails closed -- catches a swapped-out verify.py "
        "before any of its other checks are trusted.",
    )


def _canonical_receipt_dumps(value):
    return canonical_dumps(value)


def _sign_receipt_fields(private_key, receipt_without_signature):
    data = _canonical_receipt_dumps(receipt_without_signature).encode("utf-8")
    signed = dict(receipt_without_signature)
    signed["signature"] = private_key.sign(data).hex()
    return signed


def _unsigned_checkpoint_receipt():
    return dict(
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


def _receipt_in_chain(private_key, *, record_receipt_hash=True, **overrides):
    """A signed receipt and the ledger events around it, the way a
    gateway writes them: the decision event the receipt names, then an
    event recording the receipt's own hash. Returns (receipt, events);
    the last event's hash is the checkpoint."""
    fields = _unsigned_checkpoint_receipt()
    common = dict(
        tenant_id="demo-tenant", workspace_id="demo-workspace", actor_id="gateway",
        action_id="refund-demo-001", action_type="refund_request",
    )
    events: list[dict] = []
    _append_event(events, event_type="ActionSubmitted", timestamp="2026-07-17T00:00:00+00:00",
                  payload={"action_packet_hash": fields["action_hash"]}, previous_event_hash=None, **common)
    _append_event(events, event_type="Finalized", timestamp="2026-07-17T00:00:01+00:00",
                  payload={"action_packet_hash": fields["action_hash"], "decision": fields["decision"]},
                  previous_event_hash=events[-1]["event_hash"], **common)
    fields.update(ledger_entry_hash=events[-1]["event_hash"], **overrides)
    payload = {"action_packet_hash": fields["action_hash"], "signed": True}
    if record_receipt_hash:
        payload["receipt_hash"] = canonical_hash(fields)
    _append_event(events, event_type="ReceiptStructured", timestamp="2026-07-17T00:00:02+00:00",
                  payload=payload, previous_event_hash=events[-1]["event_hash"], **common)
    return _sign_receipt_fields(private_key, fields), events


def _write_receipt_vector(directory: Path, document: dict, *, checkpoint: str, mode: str, exit_code: int, proves: str,
                           must_include: list[str] | None = None) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "input.json").write_text(_canonical_receipt_dumps(document), encoding="utf-8")
    (directory / "expected.json").write_text(
        json.dumps(
            {
                "checkpoint": checkpoint,
                "exit_code": exit_code,
                "mode": mode,
                "must_include_substrings": must_include or [],
                "proves": proves,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def build_receipt_checkpoint_signature_verified_vector() -> None:
    """verify_receipt.py's T5 checkpoint mode: a key that DOES resolve
    independently of the checkpoint wins outright -- SIGNATURE_VERIFIED,
    the strongest verdict, reported even though --checkpoint was also
    supplied and would independently pass on its own."""
    private_key = _fixed_ed25519_key("receipt_checkpoint:signature_verified")
    public_key_hex = private_key.public_key().public_bytes_raw().hex()
    receipt, events = _receipt_in_chain(private_key)
    document = {
        "receipt": receipt,
        "receipt_public_key_hex": public_key_hex,
        "ledger_slice": events,
    }
    directory = VECTORS_DIR / "receipt_checkpoint" / "signature_verified"
    _write_receipt_vector(
        directory,
        document,
        checkpoint=events[-1]["event_hash"],
        mode="SIGNATURE_VERIFIED",
        exit_code=0,
        proves="A receipt whose signing key resolves and independently verifies passes as "
        "SIGNATURE_VERIFIED -- the strongest verdict -- even when a --checkpoint hash that "
        "would also independently pass is supplied alongside it.",
    )


def build_receipt_checkpoint_key_unknown_vector() -> None:
    """The signing key is NOT independently resolvable (a different,
    unrelated key is presented, simulating rotation) but the ledger
    slice forms an unbroken chain containing both the receipt's
    ledger_entry_hash and the supplied --checkpoint hash -- PASSes on
    hash-linkage alone, reported as the distinct CHAIN_VERIFIED_KEY_UNKNOWN
    verdict, never as SIGNATURE_VERIFIED."""
    signing_key = _fixed_ed25519_key("receipt_checkpoint:key_unknown:signing")
    receipt, events = _receipt_in_chain(signing_key)

    unrelated_key = _fixed_ed25519_key("receipt_checkpoint:key_unknown:unrelated")
    unrelated_public_key_hex = unrelated_key.public_key().public_bytes_raw().hex()
    document = {
        "receipt": receipt,
        "receipt_public_key_hex": unrelated_public_key_hex,
        "ledger_slice": events,
    }
    directory = VECTORS_DIR / "receipt_checkpoint" / "key_unknown"
    _write_receipt_vector(
        directory,
        document,
        checkpoint=events[-1]["event_hash"],
        mode="CHAIN_VERIFIED_KEY_UNKNOWN",
        exit_code=0,
        proves="A receipt presented with an unresolvable/rotated-away signing key still PASSes "
        "when the unbroken, recomputed chain holds its ledger_entry_hash, then an event that "
        "records the receipt's own hash, and the out-of-band --checkpoint at or after both -- reported as CHAIN_VERIFIED_KEY_UNKNOWN, a third "
        "verdict distinct from SIGNATURE_VERIFIED and never conflated with it.",
    )


def build_receipt_checkpoint_tampered_vector() -> None:
    """Tampering the chain (breaking previous_event_hash) defeats BOTH
    the legacy chain check and checkpoint mode -- neither PASS verdict
    is reachable, the generic FAIL applies, distinct from both PASS
    modes."""
    signing_key = _fixed_ed25519_key("receipt_checkpoint:tampered:signing")
    receipt, events = _receipt_in_chain(signing_key)

    unrelated_key = _fixed_ed25519_key("receipt_checkpoint:tampered:unrelated")
    unrelated_public_key_hex = unrelated_key.public_key().public_bytes_raw().hex()
    tampered_chain = [dict(event) for event in events]
    tampered_chain[1]["previous_event_hash"] = "0" * 64
    document = {
        "receipt": receipt,
        "receipt_public_key_hex": unrelated_public_key_hex,
        "ledger_slice": tampered_chain,
    }
    directory = VECTORS_DIR / "receipt_checkpoint" / "tampered"
    _write_receipt_vector(
        directory,
        document,
        checkpoint=events[-1]["event_hash"],
        mode="FAIL",
        exit_code=1,
        must_include=["CHAIN_BROKEN"],
        proves="A tampered ledger slice (broken previous_event_hash link) combined with an "
        "unresolvable signing key fails outright -- neither SIGNATURE_VERIFIED nor "
        "CHAIN_VERIFIED_KEY_UNKNOWN is reachable.",
    )


def build_receipt_checkpoint_forgery_vectors() -> None:
    """Without a usable signature the chain has to carry what the receipt
    says. Two ways it does not: links between hashes nobody recomputed,
    and a real chain that never recorded this receipt."""
    signing_key = _fixed_ed25519_key("receipt_checkpoint:forgery")
    checkpoint = "c" * 64
    forged = dict(_unsigned_checkpoint_receipt(), ledger_entry_hash="b" * 64, signature="00" * 64)
    _write_receipt_vector(
        VECTORS_DIR / "receipt_checkpoint" / "made_up_chain",
        {
            "receipt": forged,
            "ledger_slice": [
                {"event_hash": "b" * 64, "previous_event_hash": None},
                {"event_hash": checkpoint, "previous_event_hash": "b" * 64},
            ],
        },
        checkpoint=checkpoint,
        mode="FAIL",
        exit_code=1,
        must_include=["MALFORMED_LEDGER_EVENT"],
        proves="Anyone who has seen a published checkpoint hash can write two objects whose hashes "
        "link to it. The events must recompute to those hashes, or nothing has been shown.",
    )
    receipt, events = _receipt_in_chain(signing_key, record_receipt_hash=False)
    _write_receipt_vector(
        VECTORS_DIR / "receipt_checkpoint" / "receipt_hash_never_recorded",
        {"receipt": receipt, "ledger_slice": events},
        checkpoint=events[-1]["event_hash"],
        mode="FAIL",
        exit_code=1,
        must_include=["CHECKPOINT_RECEIPT_NOT_COMMITTED"],
        proves="A genuine chain that never recorded the receipt's hash fixes where the receipt sits "
        "but not what it says. Without a usable signature that is not enough.",
    )
    receipt, events = _receipt_in_chain(signing_key)
    _write_receipt_vector(
        VECTORS_DIR / "receipt_checkpoint" / "receipt_altered",
        {"receipt": dict(receipt, decision="BLOCK"), "ledger_slice": events},
        checkpoint=events[-1]["event_hash"],
        mode="FAIL",
        exit_code=1,
        must_include=["CHECKPOINT_RECEIPT_NOT_COMMITTED"],
        proves="The receipt's decision was changed, so it no longer matches the hash the chain recorded.",
    )


SCITT_RESULT_VECTORS_DIR = VECTORS_DIR / "receipt_scitt_result"
VERIFY_RECEIPT_PY = REPO_ROOT / "verify_receipt.py"


def _run_verify_receipt_emit_result(input_path: Path, *, checkpoint: str | None,
                                     trust_material_complete: bool) -> tuple[int, dict]:
    """Invokes the real verify_receipt.py as a subprocess and parses its
    --emit-result JSON line -- the vector's pinned expected result is
    always literally what the script just produced, not a hand-computed
    guess of what it should produce, so a future accidental regression
    in verify_receipt.py's own decision logic is caught by THIS
    regeneration step (the assertions in each build_scitt_* function
    below) rather than only much later in the separate conformance test
    file."""
    import subprocess

    cmd = [sys.executable, str(VERIFY_RECEIPT_PY), str(input_path), "--emit-result"]
    if checkpoint is not None:
        cmd += ["--checkpoint", checkpoint]
    if trust_material_complete:
        cmd.append("--trust-material-complete")
    completed = subprocess.run(cmd, capture_output=True, text=True)
    result_line = next(line for line in completed.stdout.splitlines() if line.startswith("{"))
    return completed.returncode, json.loads(result_line)


def _write_scitt_result_vector(directory: Path, document: dict, *, checkpoint: str | None,
                                trust_material_complete: bool, proves: str) -> dict:
    """Paired input + pinned expected-result vector for the SCITT-aligned
    structured --emit-result output (actaseal-verify-result.v1). Unlike
    _write_receipt_vector's hand-authored expected.json, `expected_result`
    is the actual subprocess output captured by
    _run_verify_receipt_emit_result -- see that function's docstring."""
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "input.json").write_text(_canonical_receipt_dumps(document), encoding="utf-8")
    exit_code, result = _run_verify_receipt_emit_result(
        directory / "input.json", checkpoint=checkpoint, trust_material_complete=trust_material_complete,
    )
    meta = {"checkpoint": checkpoint, "trust_material_complete": trust_material_complete}
    (directory / "meta.json").write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    expected = {"exit_code": exit_code, "result": result, "proves": proves}
    (directory / "expected_result.json").write_text(
        json.dumps(expected, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    return result


def build_scitt_default_not_evaluated_vector() -> None:
    """(a) The unresolvable-key case in its default posture: no
    receipt_public_key_hex at all, a --checkpoint that DOES resolve
    (unbroken chain, contains both the receipt's ledger_entry_hash and
    the checkpoint hash). --trust-material-complete is NOT given (the
    default, False). The cryptographic check never ran -- there was no
    key to check -- and nothing was refused: NOT_EVALUATED / ACCEPTED."""
    signing_key = _fixed_ed25519_key("scitt_result:default_not_evaluated")
    receipt, events = _receipt_in_chain(signing_key)
    document = {"receipt": receipt, "ledger_slice": events}
    directory = SCITT_RESULT_VECTORS_DIR / "default_not_evaluated"
    result = _write_scitt_result_vector(
        directory, document,
        checkpoint=events[-1]["event_hash"], trust_material_complete=False,
        proves="No receipt_public_key_hex at all, a --checkpoint that resolves via hash-linkage, "
        "and no --trust-material-complete declaration (the default): verdict NOT_EVALUATED "
        "(no key existed to check), disposition ACCEPTED (the default is incomplete trust "
        "material, which refuses nothing by itself).",
    )
    assert result["verdict"] == "NOT_EVALUATED" and result["disposition"] == "ACCEPTED", result


def build_scitt_declared_complete_refused_vector() -> None:
    """(b) SAME artifact and SAME supplied key material as (a) -- here,
    none at all -- only the --trust-material-complete declaration
    differs. The relying party has now declared its (empty) key set
    complete, so the unresolved key is definitively outside its trust
    boundary: still NOT_EVALUATED (the crypto check still never ran),
    but now REFUSED_BY_POLICY instead of ACCEPTED."""
    signing_key = _fixed_ed25519_key("scitt_result:default_not_evaluated")
    receipt, events = _receipt_in_chain(signing_key)
    document = {"receipt": receipt, "ledger_slice": events}
    directory = SCITT_RESULT_VECTORS_DIR / "declared_complete_refused"
    result = _write_scitt_result_vector(
        directory, document,
        checkpoint=events[-1]["event_hash"], trust_material_complete=True,
        proves="Identical input and checkpoint to default_not_evaluated/ -- only "
        "--trust-material-complete differs. verdict stays NOT_EVALUATED (the verdict never "
        "changes because of a policy declaration); disposition becomes REFUSED_BY_POLICY.",
    )
    assert result["verdict"] == "NOT_EVALUATED" and result["disposition"] == "REFUSED_BY_POLICY", result


def build_scitt_empty_trust_refused_vector() -> None:
    """(c) The case implementations most often get wrong: an EMPTY
    declared-complete trust list (here: no receipt_public_key_hex, and
    no --checkpoint given either, so there is no key material of any
    kind to check against) with --trust-material-complete declared.
    Every key is outside the (empty) boundary -- this must still be
    NOT_EVALUATED / REFUSED_BY_POLICY, the same policy-refusal shape as
    (b), NOT CRYPTOGRAPHICALLY_INVALID: nothing was cryptographically
    attempted and failed, a relying party simply declared it will not
    trust what (nothing) it was given."""
    signing_key = _fixed_ed25519_key("scitt_result:empty_trust")
    receipt, events = _receipt_in_chain(signing_key)
    document = {"receipt": receipt}
    directory = SCITT_RESULT_VECTORS_DIR / "empty_trust_refused"
    result = _write_scitt_result_vector(
        directory, document,
        checkpoint=None, trust_material_complete=True,
        proves="No receipt_public_key_hex, no --checkpoint, --trust-material-complete declared "
        "anyway: every key (there are none) is outside the declared-complete boundary. "
        "NOT_EVALUATED / REFUSED_BY_POLICY -- explicitly NOT CRYPTOGRAPHICALLY_INVALID, the "
        "mistake this vector exists to catch.",
    )
    assert result["verdict"] == "NOT_EVALUATED" and result["disposition"] == "REFUSED_BY_POLICY", result


def build_scitt_signature_invalid_vector() -> None:
    """(d) A genuine signature failure (the signature is tampered, not
    merely an unresolvable key) must report CRYPTOGRAPHICALLY_INVALID
    under BOTH --trust-material-complete values -- an established
    cryptographic failure outranks and is never softened by a
    completeness declaration. Two sibling directories, same tampered
    artifact, differing only in the flag."""
    signing_key = _fixed_ed25519_key("scitt_result:signature_invalid")
    receipt, events = _receipt_in_chain(signing_key)
    tampered_signature = bytes.fromhex(receipt["signature"])
    tampered_signature = bytes([tampered_signature[0] ^ 0xFF]) + tampered_signature[1:]
    receipt = dict(receipt, signature=tampered_signature.hex())
    document = {"receipt": receipt, "receipt_public_key_hex": signing_key.public_key().public_bytes_raw().hex()}

    for trust_material_complete, name in ((False, "default"), (True, "declared_complete")):
        directory = SCITT_RESULT_VECTORS_DIR / "signature_invalid" / name
        result = _write_scitt_result_vector(
            directory, document,
            checkpoint=None, trust_material_complete=trust_material_complete,
            proves="A tampered signature over a resolvable key fails cryptographically regardless "
            "of --trust-material-complete: CRYPTOGRAPHICALLY_INVALID / ACCEPTED either way -- an "
            "established failure is never softened by, or dependent on, the completeness "
            "declaration.",
        )
        assert result["verdict"] == "CRYPTOGRAPHICALLY_INVALID" and result["disposition"] == "ACCEPTED", result


def build_scitt_valid_signature_broken_chain_vector() -> None:
    """The case that motivated adding outcome/exit_code/failed_checks to
    actaseal-verify-result.v1: a GENUINELY valid signature (raw crypto
    math really does pass) over a receipt whose separately-supplied
    ledger_slice is tampered (a broken previous_event_hash link, no
    --checkpoint supplied so the legacy chain check runs). verdict stays
    CRYPTOGRAPHICALLY_VALID -- the signature check itself really did
    pass, verdict describes only that -- but outcome is REJECTED,
    exit_code is 1, and failed_checks names "legacy_chain", so a
    consumer reading the full result (not verdict alone) never mistakes
    this for an acceptable receipt. Independent of
    --trust-material-complete: the signature IS checked and valid, so
    that flag plays no role in this branch at all (raw_signature_valid
    takes the first branch in _build_structured_result's decision table
    regardless of the flag's value) -- generated once, under the
    default (False), not as a flag-paired pair like (d) above."""
    signing_key = _fixed_ed25519_key("scitt_result:valid_signature_broken_chain")
    receipt, events = _receipt_in_chain(signing_key)
    tampered_chain = [dict(event) for event in events]
    tampered_chain[1]["previous_event_hash"] = "0" * 64
    document = {
        "receipt": receipt,
        "receipt_public_key_hex": signing_key.public_key().public_bytes_raw().hex(),
        "ledger_slice": tampered_chain,
    }
    directory = SCITT_RESULT_VECTORS_DIR / "valid_signature_broken_chain"
    result = _write_scitt_result_vector(
        directory, document,
        checkpoint=None, trust_material_complete=False,
        proves="A genuinely valid signature over a receipt whose separately-supplied "
        "ledger_slice is tampered (broken previous_event_hash): verdict stays "
        "CRYPTOGRAPHICALLY_VALID (the signature math itself really did pass) but outcome is "
        "REJECTED, exit_code is 1, and failed_checks names legacy_chain -- this is why a "
        "consumer must read the full result, not verdict alone, to know whether to accept a "
        "receipt. Independent of --trust-material-complete (not generated as a flag-paired "
        "pair): the signature IS checked and valid here, so the completeness declaration plays "
        "no role in this branch of the decision table at all.",
    )
    assert result["verdict"] == "CRYPTOGRAPHICALLY_VALID", result
    assert result["outcome"] == "REJECTED", result
    assert result["exit_code"] == 1, result
    assert "legacy_chain" in result["failed_checks"], result


def _write_checkpoint_case(name: str, parts, *, args: list[str], verified: bool, must_include: list[str],
                           must_not_include: list[str], proves: str) -> None:
    directory = VECTORS_DIR / "packet_checkpoint" / name
    _write_packet(directory, *parts)
    (directory / "expected.json").write_text(
        json.dumps(
            {
                "args": args,
                "verified": verified,
                "exit_code": 0 if verified else 1,
                "must_include_output_substrings": must_include,
                "must_not_include_output_substrings": must_not_include,
                "proves": proves,
            },
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )


def build_packet_checkpoint_vectors() -> None:
    """verify.py --checkpoint: the keyless packet check. Every case is a
    packet whose chain records the receipt's own hash (the events a
    producing gateway writes after a decision), run with a checkpoint
    given on the command line."""
    other_key_hex = _fixed_ed25519_key("packet-checkpoint-other").public_key().public_bytes_raw().hex()

    def fresh():
        return build_packet(anchored=False, signing_key=_fixed_ed25519_key("packet-checkpoint"), receipt_events=True)

    def with_unknown_key(parts):
        manifest = dict(parts[0], receipt_public_key_hex=other_key_hex)
        return (manifest, *parts[1:])

    parts = fresh()
    last = parts[2][-1]["event_hash"]
    first = parts[2][0]["event_hash"]

    _write_checkpoint_case(
        "signature_valid_with_checkpoint", parts, args=["--checkpoint", last], verified=True,
        must_include=["receipt signature valid", "checkpoint " + last], must_not_include=["CHAIN_VERIFIED_KEY_UNKNOWN"],
        proves="With a signature that verifies, a checkpoint in the chain at or after the receipt's ledger "
        "entry is one more check; the ordinary signature result is reported.",
    )
    _write_checkpoint_case(
        "key_unknown_valid", with_unknown_key(parts), args=["--checkpoint", last], verified=True,
        must_include=["CHAIN_VERIFIED_KEY_UNKNOWN", "signature was NOT verified"],
        must_not_include=["receipt signature valid"],
        proves="The packet's declared key is not the key that signed the receipt (as after a rotation, "
        "or when the key is simply not known). The chain is intact, the trusted checkpoint is in it "
        "after the receipt's entry, and an event under the checkpoint records the receipt's hash: "
        "the packet passes on the chain alone and says so.",
    )
    _write_checkpoint_case(
        "checkpoint_not_in_slice", parts, args=["--checkpoint", "ab" * 32], verified=False,
        must_include=["CHECKPOINT_NOT_IN_SLICE"], must_not_include=[],
        proves="A checkpoint that names no event in the packet's slice fails, even though the "
        "signature verifies: the caller asked for an anchor the packet does not contain.",
    )
    _write_checkpoint_case(
        "checkpoint_before_receipt_entry", parts, args=["--checkpoint", first], verified=False,
        must_include=["CHECKPOINT_BEFORE_RECEIPT_ENTRY"], must_not_include=[],
        proves="A hash chain commits backwards only. A checkpoint earlier than the receipt's ledger "
        "entry says nothing about that entry and is refused.",
    )
    altered = with_unknown_key(parts)
    altered = (altered[0], dict(altered[1], decision="BLOCK"), *altered[2:])
    _write_checkpoint_case(
        "key_unknown_receipt_altered", altered, args=["--checkpoint", last], verified=False,
        must_include=["CHECKPOINT_RECEIPT_NOT_COMMITTED"], must_not_include=["CHAIN_VERIFIED_KEY_UNKNOWN"],
        proves="With no usable signature, the receipt's content is held by the hash of it that the "
        "chain recorded. A receipt whose decision was changed no longer matches that hash and fails.",
    )
    never = build_packet(anchored=False, signing_key=_fixed_ed25519_key("packet-checkpoint"))
    _write_checkpoint_case(
        "key_unknown_receipt_hash_never_recorded", with_unknown_key(never),
        args=["--checkpoint", never[2][-1]["event_hash"]], verified=False,
        must_include=["CHECKPOINT_RECEIPT_NOT_COMMITTED"], must_not_include=["CHAIN_VERIFIED_KEY_UNKNOWN"],
        proves="A chain that never recorded the receipt's hash fixes where the receipt sits but not "
        "what it says. Without a usable signature that is not enough.",
    )


def build_unbound_content_vectors() -> None:
    """Content no hash or signature covers must not sit in a packet that
    verifies as if it were part of the evidence. Each case takes a valid
    packet and adds or removes one thing; no hash is changed."""
    def fresh(name):
        return build_packet(anchored=True, signing_key=_fixed_ed25519_key(name))

    def write(name, parts, code, proves):
        directory = VECTORS_DIR / name
        _write_packet(directory, *parts)
        _write_expected(directory, verified=False, must_include=[code], proves=proves)
        return directory

    manifest, receipt, events, *docs = fresh("unbound_event_field")
    events = [dict(events[0]), dict(events[1], amount="999999.00"), *events[2:]]
    write("unbound_event_field", (manifest, receipt, events, *docs), "UNBOUND_EVENT_FIELD",
          "A ledger event with one extra top-level field. Its hashes still recompute, because they are "
          "taken over the named fields only, so the extra field must fail by name.")

    manifest, *rest = fresh("unbound_settlement_field")
    manifest = dict(manifest, settlement_anchor=dict(manifest["settlement_anchor"], amount_usd="999999.00"))
    write("unbound_settlement_field", (manifest, *rest), "SETTLEMENT_ANCHOR_INVALID",
          "An extra field beside a signed settlement anchor, outside what the signature covers.")

    manifest, *rest = fresh("chain_start_missing")
    manifest = {k: v for k, v in manifest.items() if k != "chain_start_previous_event_hash"}
    write("chain_start_missing", (manifest, *rest), "CHAIN_START_MISSING",
          "A manifest that does not say where the slice starts. A slice that starts at the beginning of the "
          "ledger says so with null; leaving the field out is not the same statement.")

    directory = write("duplicate_json_key", fresh("duplicate_json_key"), "DUPLICATE_JSON_KEY",
                      "receipt.json names decision twice, first DENY and then the signed ALLOW. A person reads the "
                      "first, most parsers keep the last. Input that two readers can read differently is refused.")
    text = (directory / "receipt.json").read_text(encoding="utf-8")
    (directory / "receipt.json").write_text('{"decision":"DENY",' + text[1:], encoding="utf-8")


def write_pin() -> None:
    entries = []
    for path in sorted(VECTORS_DIR.rglob("*")):
        if path.is_file():
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            entries.append(f"{digest}  {path.relative_to(VECTORS_DIR.parent).as_posix()}")
    PIN_FILE.write_text("\n".join(entries) + "\n", encoding="utf-8")


DISPUTE_PACKET_VECTOR_NAMES = (
    "valid",
    "tampered_payload",
    "tampered_chain",
    "wrong_signature",
    "rotated_key_still_verifies",
    "verifier_digest_valid",
    "verifier_digest_tampered",
    "unbound_event_field",
    "unbound_settlement_field",
    "chain_start_missing",
    "duplicate_json_key",
)


def main() -> int:
    # Only remove the dispute-packet vectors THIS script actually
    # regenerates (DISPUTE_PACKET_VECTOR_NAMES) -- a bare
    # shutil.rmtree(VECTORS_DIR) here would also delete
    # archive_attestation_v1/ (the separate RFC 3161 / SCITT-receipt
    # vector set test_archive_attestation_conformance.py owns) and
    # file_seal_v1/ (seals written by ActaSeal itself, which
    # tests/test_verify_seal_v1.py owns), which this script has no logic
    # to rebuild. Both are still pinned by write_pin().
    if VECTORS_DIR.exists():
        import shutil

        for name in DISPUTE_PACKET_VECTOR_NAMES:
            child = VECTORS_DIR / name
            if child.exists():
                shutil.rmtree(child)
        receipt_checkpoint_dir = VECTORS_DIR / "receipt_checkpoint"
        if receipt_checkpoint_dir.exists():
            shutil.rmtree(receipt_checkpoint_dir)
        if SCITT_RESULT_VECTORS_DIR.exists():
            shutil.rmtree(SCITT_RESULT_VECTORS_DIR)
    build_valid_vector()
    build_tampered_payload_vector()
    build_tampered_chain_vector()
    build_wrong_signature_vector()
    build_rotated_key_still_verifies_vector()
    build_verifier_digest_valid_vector()
    build_verifier_digest_tampered_vector()
    build_receipt_checkpoint_signature_verified_vector()
    build_receipt_checkpoint_key_unknown_vector()
    build_receipt_checkpoint_tampered_vector()
    build_receipt_checkpoint_forgery_vectors()
    build_unbound_content_vectors()
    build_scitt_default_not_evaluated_vector()
    build_scitt_declared_complete_refused_vector()
    build_scitt_empty_trust_refused_vector()
    build_scitt_signature_invalid_vector()
    build_scitt_valid_signature_broken_chain_vector()
    build_packet_checkpoint_vectors()
    write_pin()
    print(f"Wrote vectors to {VECTORS_DIR}")
    print(f"Pinned {PIN_FILE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
