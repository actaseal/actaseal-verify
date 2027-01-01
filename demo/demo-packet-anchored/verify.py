#!/usr/bin/env python3
"""Offline verifier for an ActaSeal dispute evidence packet or an AS 1215
archive inspection pack.

Standalone by design: no actaseal imports, so a counterparty can re-check
the evidence without installing or trusting ActaSeal code. Requires only
the Python standard library plus the 'cryptography' package (Ed25519).

Dual-version ledger_root support: this verifier declares which
ledger_root_hash algorithm versions it can check via
VERIFIER_SUPPORTS_ROOT_VERSIONS below. A packet producer reads this exact
marker to decide whether a v2 root may be emitted into a
third-party-verified artifact at all, so its name and meaning are part
of this file's contract.

Checks, all of which must hold:
- every file is strict JSON: a name repeated in one object, or a value
  such as NaN, makes the packet unreadable;
- every ledger event's payload_hash, event_id, and event_hash recompute
  from its own content (sha256 over canonical JSON: sorted keys, compact
  separators, no NaN), and an event carries no field those hashes miss;
- the slice is an unbroken hash chain (each previous_event_hash matches
  the prior event) anchored to the manifest's declared chain start;
- the manifest's action_id, event_count, and chain start match the slice;
- the receipt's Ed25519 signature verifies against the manifest's public
  key over the canonical JSON of the receipt minus its signature field;
- the receipt is bound into the slice: its ledger_entry_hash names an
  included event of the manifest's action, and that event's recorded
  action_packet_hash (when present) matches the receipt's action_hash;
- the FRE 901/902 authentication documents are present and consistent:
  acquisition.json names its tool, clock source, and custodian;
  custody.json's events are time-ordered and each bound to a ledger
  event hash that exists in the slice; authentication.json's declared
  hash algorithm, signer key_id, pubkey hash, and mandate_hash match
  the receipt, and its anchor log id matches the acquisition report.
  A missing or inconsistent document fails, naming that document.
- the manifest's scope_conformance_headline is present and consistent
  with the receipt's scope_conformance and the ScopeEvaluated ledger
  event (verdict, breach dimensions, recorded scope/action hashes), and
  the verdict is re-derived from the recorded intent_scope vs
  executed_action (draft-xg-payment-dispute-profile-02 s8.2); missing,
  mismatched or underivable fails naming SCOPE_*.

Trust root: receipt_public_key_hex in manifest.json. It must match the
signed receipt's signer_pubkey_hash. Pin the gateway operator's
published key with --receipt-public-key HEX; without it, VERIFIED says
the key was not independently checked, because a packet re-signed end
to end with a different key is internally consistent.

Or pass the operator's full key history with --receipt-keyring PATH (its
/.well-known/actaseal-keys.json). The receipt is then checked against
the key its own key_id names, and the result names that key_id with one
of RECEIPT_KEY_CURRENT, RECEIPT_KEY_ROTATED_OUT (genuine, signed under a
retired key), RECEIPT_KEY_UNKNOWN, RECEIPT_SIGNATURE_INVALID or
RECEIPT_KEY_REVOKED. A pinned current key alone cannot tell a receipt
from before a rotation apart from a forgery.

Keyless check with --checkpoint HEX: when the signing key cannot be
trusted or is not known (rotated out, lost, never published to you),
supply the hash of a ledger event you already trust, obtained out of
band (for example from the operator's published anchor), never from the
packet. The packet then passes on the chain alone, reported as
CHAIN_VERIFIED_KEY_UNKNOWN and never as a signature check, if that hash
is in the packet's unbroken slice at or after the receipt's own ledger
entry AND an event under it records this receipt's hash. Every other
check still runs. With a signature that does verify, --checkpoint is one
more check and the ordinary result is reported. A key or keyring you
supply is never overridden by a checkpoint.

Usage: python verify.py [packet_dir_or_zip] [--anchors PATH]
  [--archive-export] [--tsa-ca-cert PATH ...] [--sth-public-key HEX]
  [--receipt-public-key HEX | --receipt-keyring PATH] [--checkpoint HEX]
  [--settlement-public-key HEX]
  packet_dir_or_zip accepts EITHER a .zip packet (extracted into a fresh
  temp directory automatically, with zip-slip, decompression-bomb and
  symlink-member protections) OR an already-extracted directory -- and defaults to
  this script's own directory if omitted. --anchors is optional: when given, also
  confirms this packet's ledger_root_hash was witnessed by a successful
  entry in the named anchor log (a jsonl file of transparency-anchor
  records published by the packet's producer).

  Which mode runs is detected automatically from packet_dir's own
  manifest.json (its schema_version names which artifact type it is) --
  an inspector never needs to know or pass --archive-export. That flag
  still exists for an explicit call (e.g. a script that wants to fail
  loudly if the directory turns out not to be an archive export, rather
  than silently falling back to the dispute-packet checks). When given,
  --tsa-ca-cert applies only in archive-export mode. --sth-public-key
  verifies the embedded SCITT receipt in archive-export mode and, in a
  dispute packet, pins the key a continuity checkpoint (checkpoint.json)
  must be signed with; without it that checkpoint's key is only the one
  the packet itself carries. All are optional.
Exit codes: 0 verified, 1 verification failed or packet unreadable,
2 unable to run (missing 'cryptography'). Both modes use the same three
codes.
"""
import datetime
import decimal
import hashlib
import json
import os
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

# Receipt signature algorithms this verifier knows how to check. These
# names are the values a receipt's `algorithm` field carries. The Ed25519/ECDSA
# branches use only the 'cryptography' package this script already
# requires (see module docstring). The ML-DSA / hybrid branches below
# need the optional 'oqs' package (liboqs-python) -- lazily imported only
# when a receipt actually names one of those algorithms, so a packet
# signed classically still verifies on a machine without liboqs
# installed, and this script's baseline dependency claim stays true.
ALGORITHM_ED25519 = "ed25519"
ALGORITHM_ECDSA_P256_SHA256 = "ecdsa-p256-sha256"
ALGORITHM_ML_DSA_65 = "ml-dsa-65"
ALGORITHM_ML_DSA_87 = "ml-dsa-87"
# Hybrid classical+PQ: signature
# and public_key_hex are each this verifier's own raw-bytes hex, one layer
# outside a "<ed25519_hex>.<ml_dsa_65_hex>" ASCII-encoded pair -- PASS
# requires BOTH halves to verify independently. Stripping the PQ half to
# present a bare Ed25519 signature under this algorithm tag must fail the
# format check before either half's crypto is even touched (downgrade
# resistance is the whole point of a hybrid mode).
ALGORITHM_HYBRID_ED25519_ML_DSA_65 = "hybrid-ed25519-ml-dsa-65"
HYBRID_PART_SEPARATOR = "."

# Continuity-checkpoint failure codes. These names are part of this
# file's output contract.
ANCHOR_INCLUSION_PROOF_INVALID = "ANCHOR_INCLUSION_PROOF_INVALID"
CHECKPOINT_MISSING = "CHECKPOINT_MISSING"
CHECKPOINT_KEY_MISMATCH = "CHECKPOINT_KEY_MISMATCH"
CHECKPOINT_KEY_NOT_PINNED = "CHECKPOINT_KEY_NOT_PINNED"
CONSISTENCY_PROOF_NOT_AT_SIGNED_HEAD = "CONSISTENCY_PROOF_NOT_AT_SIGNED_HEAD"
CONSISTENCY_OLD_ROOT_NOT_CHECKED = "CONSISTENCY_OLD_ROOT_NOT_CHECKED"
ANCHOR_CONSISTENCY_PROOF_INVALID = "ANCHOR_CONSISTENCY_PROOF_INVALID"
ANCHOR_CHECKPOINT_MISMATCH = "ANCHOR_CHECKPOINT_MISMATCH"
STH_SIGNATURE_INVALID = "STH_SIGNATURE_INVALID"
ENTRY_POSITION_AMBIGUOUS = "ENTRY_POSITION_AMBIGUOUS"

# RFC 3161 token + SCITT (RFC 9943) receipt
# verification, additive to this file's existing dispute-packet checks
# above -- used by verify_archive_export below for a different artifact
# type (an AS 1215 archive inspection pack, not a money-action dispute
# packet). main() now auto-detects which of the two a given packet_dir
# is from its own manifest.json, so this is wired into the CLI; no
# existing conformance vector's behavior changes since detection only
# ever routes an inspection-pack manifest to this path, never a
# dispute-packet one.
TSA_TOKEN_HASH_MISMATCH = "TSA_TOKEN_HASH_MISMATCH"
TSA_TOKEN_INVALID = "TSA_TOKEN_INVALID"
TSA_TOKEN_NO_TRUSTED_ROOT = "TSA_TOKEN_NO_TRUSTED_ROOT"

# Ledger-root v1->v2 migration: versions this verifier can check.
# A packet declaring a version NOT in this tuple fails loudly
# (LEDGER_ROOT_VERSION_UNKNOWN) -- never silently treated as v1 or
# silently passed through. v1 keeps its exact byte-level meaning
# forever; a packet with NO ledger_root_version field at all predates
# this field and means v1 (old packets must keep verifying exactly as
# they always did).
VERIFIER_SUPPORTS_ROOT_VERSIONS = ("v1", "v2")
LEDGER_ROOT_VERSION_V1 = "v1"
LEDGER_ROOT_VERSION_UNKNOWN = "LEDGER_ROOT_VERSION_UNKNOWN"

# 21 CFR 11.50: approval payload_version values this
# verifier knows how to field-check for the three 11.50(a) manifestation
# fields (signature_meaning, signer_printed_name, payload_version
# itself). "v1" -- the pre-11.50 shape every pre-existing
# approver client already signs -- carries none of these fields and is
# never checked, same pre-migration posture as
# VERIFIER_SUPPORTS_ROOT_VERSIONS's missing-field case. A packet
# declaring a payload_version NOT in this tuple fails loudly
# (APPROVAL_PAYLOAD_VERSION_UNKNOWN), never silently treated as v1 or
# passed through unchecked. Same capability-declaration pattern as
# VERIFIER_SUPPORTS_ROOT_VERSIONS above: a packet producer reads THIS
# marker and does not emit an approval manifestation the pinned verifier
# cannot check.
VERIFIER_SUPPORTS_APPROVAL_PAYLOAD_VERSIONS = ("v1", "v2")
APPROVAL_SIGNATURE_MEANINGS = ("approval", "review", "responsibility", "authorship")
APPROVAL_PAYLOAD_VERSION_UNKNOWN = "APPROVAL_PAYLOAD_VERSION_UNKNOWN"
APPROVAL_MANIFESTATION_FIELD_MISSING = "APPROVAL_MANIFESTATION_FIELD_MISSING"
APPROVAL_SIGNATURE_MEANING_INVALID = "APPROVAL_SIGNATURE_MEANING_INVALID"
APPROVAL_MANIFESTATION_INCONSISTENT = "APPROVAL_MANIFESTATION_INCONSISTENT"

SCHEMA_VERSION = "dispute_packet.v1"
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
    # Two members with one name: a person or another parser can read the
    # first value while a hash or signature here covers the last.
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("DUPLICATE_JSON_KEY: %r appears twice in the same object" % name)
        result[sys.intern(name)] = value
    return result


def _no_constants(name):
    raise ValueError("NON_STANDARD_JSON_VALUE: %s is not JSON" % name)


def strict_json_loads(text):
    return json.loads(text, object_pairs_hook=_no_duplicate_names, parse_constant=_no_constants)


def _plain_int(value, name):
    if type(value) is not int:
        raise ValueError("%s is not a whole number: %r" % (name, value))
    return value


def _entry_index(value):
    # Transparency logs write entry_id as decimal text ("2"). int() alone
    # would also read 5.9, " 5 " and "05" as an index.
    if isinstance(value, str) and value.isascii() and value.isdigit() and value == str(int(value)):
        return int(value)
    return _plain_int(value, "entry_id")


def canonical_dumps(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def canonical_hash(value):
    return hashlib.sha256(canonical_dumps(value).encode("utf-8")).hexdigest()


# --- safe zip extraction (a packet's most likely real-world shape is a
# .zip someone downloaded, not an already-extracted directory).
# Self-contained on purpose: this file imports no ActaSeal code, so a
# counterparty can run it without installing or trusting any.
UNSAFE_ZIP_MEMBER_NAME = "UNSAFE_ZIP_MEMBER_NAME"
UNSAFE_ZIP_MEMBER_TYPE = "UNSAFE_ZIP_MEMBER_TYPE"
DUPLICATE_ZIP_MEMBER = "DUPLICATE_ZIP_MEMBER"
ZIP_MEMBER_TOO_LARGE = "ZIP_MEMBER_TOO_LARGE"
ZIP_TOTAL_TOO_LARGE = "ZIP_TOTAL_TOO_LARGE"
ZIP_TOO_MANY_MEMBERS = "ZIP_TOO_MANY_MEMBERS"
ZIP_COMPRESSION_RATIO_TOO_HIGH = "ZIP_COMPRESSION_RATIO_TOO_HIGH"

_ZIP_MAX_MEMBER_BYTES = 100 * 1024 * 1024  # 100MB
_ZIP_MAX_TOTAL_BYTES = 250 * 1024 * 1024  # 250MB
_ZIP_MAX_MEMBERS = 1000
_ZIP_MAX_COMPRESSION_RATIO = 100  # inflated:compressed

# Unix symlink mode bit, packed into ZipInfo.external_attr's high 16 bits.
_S_IFLNK = 0o120000
_S_IFMT_MASK = 0o170000


class UnsafeZipError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _is_symlink_member(info):
    mode = info.external_attr >> 16
    return (mode & _S_IFMT_MASK) == _S_IFLNK


def _is_unsafe_zip_path(name):
    if name.startswith("/") or name.startswith("\\"):
        return True
    parts = name.replace("\\", "/").split("/")
    return ".." in parts


def _zip_target(name):
    # "./manifest.json", "Manifest.json" and "manifest.json" can all land on
    # one file when extracted, so they count as the same member.
    return "/".join(part for part in name.replace("\\", "/").split("/") if part not in ("", ".")).casefold()


def _validate_zip_members(zf):
    infos = zf.infolist()
    if len(infos) > _ZIP_MAX_MEMBERS:
        raise UnsafeZipError(ZIP_TOO_MANY_MEMBERS, "zip has %d members, exceeding the cap of %d" % (len(infos), _ZIP_MAX_MEMBERS))
    seen_names = set()
    total_uncompressed = 0
    for info in infos:
        if _zip_target(info.filename) in seen_names:
            raise UnsafeZipError(DUPLICATE_ZIP_MEMBER, "duplicate member name: %r" % info.filename)
        seen_names.add(_zip_target(info.filename))
        if _is_unsafe_zip_path(info.filename):
            raise UnsafeZipError(UNSAFE_ZIP_MEMBER_NAME, "unsafe member path: %r" % info.filename)
        if _is_symlink_member(info):
            raise UnsafeZipError(UNSAFE_ZIP_MEMBER_TYPE, "member is a symlink, not a regular file: %r" % info.filename)
        if info.file_size > _ZIP_MAX_MEMBER_BYTES:
            raise UnsafeZipError(
                ZIP_MEMBER_TOO_LARGE,
                "member %r is %d bytes uncompressed, exceeding the per-member cap of %d"
                % (info.filename, info.file_size, _ZIP_MAX_MEMBER_BYTES),
            )
        if info.compress_size > 0 and info.file_size / info.compress_size > _ZIP_MAX_COMPRESSION_RATIO:
            raise UnsafeZipError(
                ZIP_COMPRESSION_RATIO_TOO_HIGH,
                "member %r has compression ratio %.0f:1, exceeding the cap of %d:1 (likely a decompression bomb)"
                % (info.filename, info.file_size / info.compress_size, _ZIP_MAX_COMPRESSION_RATIO),
            )
        total_uncompressed += info.file_size
        if total_uncompressed > _ZIP_MAX_TOTAL_BYTES:
            raise UnsafeZipError(ZIP_TOTAL_TOO_LARGE, "zip's total uncompressed size exceeds the cap of %d bytes" % _ZIP_MAX_TOTAL_BYTES)


def resolve_packet_base(path_str, extracted=None):
    """Turns the caller's positional argument into a directory to read
    manifest.json (etc.) from -- extracting a .zip into a fresh temp
    directory first if that's what was given. This is the actual shape
    a packet ships in; a bare directory (from a caller who already
    extracted it themselves) still works unchanged. Never silently
    guesses: a path that is neither a valid zip nor a directory (or
    doesn't exist at all) raises a clear, specific error naming what
    was expected -- not the confusing NotADirectoryError/errno 20 that
    naively joining "<path>/manifest.json" onto a .zip file used to
    produce (indistinguishable from a tampered packet to a reader who
    doesn't already know what errno 20 means).

    The temp directory a .zip was extracted into is appended to
    `extracted`, when given, for the caller to delete."""
    path = Path(path_str)
    if path.is_dir():
        return path
    if path.is_file():
        if zipfile.is_zipfile(path):
            extract_dir = Path(tempfile.mkdtemp(prefix="actaseal-verify-"))
            if extracted is not None:
                extracted.append(extract_dir)
            with zipfile.ZipFile(path) as zf:
                _validate_zip_members(zf)
                zf.extractall(extract_dir)
            return extract_dir
        raise ValueError(
            "%r is a file but not a zip archive -- pass either a .zip packet or an already-extracted directory"
            % str(path)
        )
    raise ValueError("no such file or directory: %r" % str(path))


def _load_ledger_slice(base):
    # Line by line, not splitlines(): that also splits on characters such as
    # U+2028, which are legal unescaped inside a JSON string.
    events = []
    with open(base / "ledger_slice.ndjson", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                event = strict_json_loads(line)
                if not isinstance(event, dict):
                    raise ValueError("each ledger_slice.ndjson line must be a JSON object, got %s" % type(event).__name__)
                events.append(event)
    return events


def load_packet(base):
    manifest = strict_json_loads((base / "manifest.json").read_text(encoding="utf-8"))
    receipt = strict_json_loads((base / "receipt.json").read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("manifest.json must be a JSON object, got %s" % type(manifest).__name__)
    if not isinstance(receipt, dict):
        raise ValueError("receipt.json must be a JSON object, got %s" % type(receipt).__name__)
    return manifest, receipt, _load_ledger_slice(base)


def verify_events(manifest, events, failures):
    if manifest.get("schema_version") != SCHEMA_VERSION:
        failures.append("MANIFEST_SCHEMA_MISMATCH")
    if type(manifest.get("event_count")) is not int or manifest["event_count"] != len(events):
        failures.append("EVENT_COUNT_MISMATCH: manifest=%r slice=%d" % (manifest.get("event_count"), len(events)))
    if not events:
        failures.append("EMPTY_LEDGER_SLICE")
        return
    if "chain_start_previous_event_hash" not in manifest:
        failures.append("CHAIN_START_MISSING: manifest.json does not say where this slice starts")
    elif events[0].get("previous_event_hash") != manifest["chain_start_previous_event_hash"]:
        failures.append("CHAIN_START_MISMATCH")
    previous_hash = None
    for index, event in enumerate(events):
        try:
            material = {field: event[field] for field in EVENT_MATERIAL_FIELDS}
            unbound = sorted(set(event) - EVENT_FIELDS)
            if unbound:
                failures.append("UNBOUND_EVENT_FIELD: event %d carries %r, which no hash covers" % (index, unbound))
            if canonical_hash(event["payload"]) != event["payload_hash"]:
                failures.append("PAYLOAD_HASH_MISMATCH: event %d" % index)
            expected_id = canonical_hash(dict(material, event_id_basis=EVENT_ID_BASIS))
            if expected_id != event["event_id"]:
                failures.append("EVENT_ID_MISMATCH: event %d" % index)
            expected_hash = canonical_hash(dict(material, event_id=event["event_id"]))
            if expected_hash != event["event_hash"]:
                failures.append("EVENT_HASH_MISMATCH: event %d" % index)
            if index > 0 and event["previous_event_hash"] != previous_hash:
                failures.append("CHAIN_BROKEN: event %d" % index)
            previous_hash = event["event_hash"]
        except Exception as exc:
            failures.append("MALFORMED_EVENT: event %d: %s" % (index, exc))
            return
    action_id = manifest.get("action_id")
    if not any(event.get("action_id") == action_id for event in events):
        failures.append("ACTION_NOT_IN_SLICE: %r" % action_id)


def verify_receipt_key_binding(manifest, receipt, failures, pinned_public_key_hex=None):
    """The receipt signature is checked against manifest.json's
    receipt_public_key_hex, a key the packet supplies itself. Two extra
    checks keep that from being a free choice for whoever built the
    packet:

    - the signed receipt's signer_pubkey_hash (sha256 of the raw signer
      public key, inside the signature) must match that manifest key, so
      swapping in a different key without re-issuing the receipt's own
      signed fields fails;
    - if the relying party pins the operator's published key with
      --receipt-public-key, the manifest key must equal it.

    A receipt with no signer_pubkey_hash (issued before the field existed)
    skips only the first check; the unpinned VERIFIED output still says
    the key was not independently checked."""
    manifest_key_hex = str(manifest.get("receipt_public_key_hex") or "")
    declared_hash = receipt.get("signer_pubkey_hash")
    if declared_hash:
        try:
            actual_hash = hashlib.sha256(bytes.fromhex(manifest_key_hex)).hexdigest()
        except ValueError:
            actual_hash = None
        if actual_hash != declared_hash:
            failures.append(
                "RECEIPT_SIGNER_PUBKEY_HASH_MISMATCH: the signed receipt names signer_pubkey_hash %s, "
                "but manifest.json's receipt_public_key_hex hashes to %s" % (declared_hash, actual_hash)
            )
    if pinned_public_key_hex is not None:
        if pinned_public_key_hex.strip().lower() != manifest_key_hex.strip().lower():
            failures.append(
                "RECEIPT_KEY_NOT_TRUSTED: packet declares receipt key %s, --receipt-public-key is %s"
                % (manifest_key_hex, pinned_public_key_hex)
            )


# --- Ed25519 strictness ------------------------------------------------------
# The library underneath accepts public keys and signature R values that a strict verifier must not:
# the small-order points, a prime-order point plus a torsion point ("mixed order", L times the point is
# not the identity), and a y coordinate >= p (a second way to write a point). Two verifiers can then
# disagree about the same signature. Everything below is plain integer arithmetic.
_ED_P = 2**255 - 19
_ED_D = -121665 * pow(121666, _ED_P - 2, _ED_P) % _ED_P
_ED_D2 = 2 * _ED_D % _ED_P
_ED_L = 2**252 + 27742317777372353535851937790883648493
_ED_COFACTOR_DOUBLINGS = 3  # the cofactor is 8 = 2**3
_ED_POINT_LENGTH = 32
_ED_SIGNATURE_LENGTH = 64


def _ed_decode(encoded):
    """The (x, y) of a canonical 32-byte point encoding, or None if it is not one."""
    if len(encoded) != _ED_POINT_LENGTH:
        return None
    value = int.from_bytes(encoded, "little")
    sign, y = value >> 255, value & ((1 << 255) - 1)
    if y >= _ED_P:
        return None
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_P - 2, _ED_P) % _ED_P
    x = pow(xx, (_ED_P + 3) // 8, _ED_P)
    if (x * x - xx) % _ED_P:
        x = x * pow(2, (_ED_P - 1) // 4, _ED_P) % _ED_P
    if (x * x - xx) % _ED_P:
        return None
    if x == 0 and sign == 1:
        return None
    if x % 2 != sign:
        x = _ED_P - x
    return x, y


def _ed_add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    p = _ED_P
    c1 = (y1 - x1) * (y2 - x2) % p
    c2 = (y1 + x1) * (y2 + x2) % p
    c3 = t1 * _ED_D2 * t2 % p
    c4 = 2 * z1 * z2 % p
    e, f, g, h = c2 - c1, c4 - c3, c4 + c3, c2 + c1
    return e * f % p, g * h % p, f * g % p, e * h % p


def _ed_is_identity(point):
    return point[0] % _ED_P == 0 and (point[1] - point[2]) % _ED_P == 0


def _ed_encoding_is_weak(encoded):
    """True unless `encoded` is the canonical encoding of a point in the prime-order subgroup."""
    point = _ed_decode(bytes(encoded))
    if point is None:
        return True
    x, y = point
    start = (x, y, 1, x * y % _ED_P)
    small = start
    for _ in range(_ED_COFACTOR_DOUBLINGS):
        small = _ed_add(small, small)
    if _ed_is_identity(small):
        return True
    acc = (0, 1, 1, 0)
    for bit in bin(_ED_L)[2:]:
        acc = _ed_add(acc, acc)
        if bit == "1":
            acc = _ed_add(acc, start)
    return not _ed_is_identity(acc)


_ED_WEAK_KEY_CACHE: dict[bytes, bool] = {}


def _ed25519_verify(crypto, public_key_bytes, signature_bytes, data):
    """Ed25519 verification that refuses a weak public key or a weak R before asking the library.
    Raises ValueError for those (callers already turn ValueError into a failed signature)."""
    key = bytes(public_key_bytes)
    if key not in _ED_WEAK_KEY_CACHE:
        _ED_WEAK_KEY_CACHE[key] = _ed_encoding_is_weak(key)
    if _ED_WEAK_KEY_CACHE[key]:
        raise ValueError("weak or non-canonical Ed25519 public key")
    if len(signature_bytes) != _ED_SIGNATURE_LENGTH or _ed_encoding_is_weak(signature_bytes[:_ED_POINT_LENGTH]):
        raise ValueError("weak or non-canonical Ed25519 signature R")
    crypto["ed25519_public_key_cls"].from_public_bytes(key).verify(signature_bytes, data)


def verify_receipt(manifest, receipt, events, failures, crypto):
    unsigned = dict(receipt)
    signature = unsigned.pop("signature", "")
    # tsa_anchor is stapled onto a receipt AFTER signing -- the signature
    # covers the receipt's signing bytes, which exclude it -- so it must
    # be excluded here too, the same way "signature" itself is.
    unsigned.pop("tsa_anchor", None)
    algorithm = receipt.get("algorithm") or ALGORITHM_ED25519
    try:
        data = canonical_dumps(unsigned).encode("utf-8")
        signature_bytes = bytes.fromhex(signature)
        public_key_hex = manifest["receipt_public_key_hex"]
        if algorithm == ALGORITHM_ED25519:
            _ed25519_verify(crypto, bytes.fromhex(public_key_hex), signature_bytes, data)
        elif algorithm == ALGORITHM_ECDSA_P256_SHA256:
            ecdsa_public_key = crypto["load_der_public_key"](bytes.fromhex(public_key_hex))
            ecdsa_public_key.verify(signature_bytes, data, crypto["ecdsa_sha256"])
        elif algorithm in (ALGORITHM_ML_DSA_65, ALGORITHM_ML_DSA_87):
            try:
                import oqs
            except ImportError:
                failures.append(
                    "ALGORITHM_UNSUPPORTED: %s requires the optional 'oqs' package "
                    "(pip install liboqs-python), which is not installed in this environment" % algorithm
                )
                return
            oqs_name = "ML-DSA-65" if algorithm == ALGORITHM_ML_DSA_65 else "ML-DSA-87"
            try:
                with oqs.Signature(oqs_name) as verifier:
                    if not verifier.verify(data, signature_bytes, bytes.fromhex(public_key_hex)):
                        failures.append("RECEIPT_SIGNATURE_INVALID")
            except Exception:
                failures.append("RECEIPT_SIGNATURE_INVALID")
        elif algorithm == ALGORITHM_HYBRID_ED25519_ML_DSA_65:
            try:
                dotted_signature = signature_bytes.decode("ascii")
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
                _ed25519_verify(crypto, bytes.fromhex(ed_pub_hex), bytes.fromhex(ed_sig_hex), data)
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
    except (crypto["invalid_signature_error"], crypto["unsupported_algorithm_error"], ValueError, KeyError, TypeError):
        failures.append("RECEIPT_SIGNATURE_INVALID")

    bound_event = next(
        (event for event in events if event.get("event_hash") == receipt.get("ledger_entry_hash")), None
    )
    if bound_event is None:
        failures.append("RECEIPT_LEDGER_ENTRY_NOT_IN_SLICE")
        return
    if bound_event.get("action_id") != manifest.get("action_id"):
        failures.append("RECEIPT_BOUND_TO_DIFFERENT_ACTION")
    recorded_action_hash = bound_event.get("payload", {}).get("action_packet_hash")
    if recorded_action_hash is not None and recorded_action_hash != receipt.get("action_hash"):
        failures.append("RECEIPT_ACTION_HASH_MISMATCH")


def load_receipt_keyring(path):
    # The operator's /.well-known/actaseal-keys.json: every key_id, current
    # and historical, revoked flagged rather than omitted.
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
    names, never the key the artifact declares. A genuine receipt under a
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


def verify_receipt_with_keyring(manifest, receipt, events, failures, crypto, keyring):
    kid = receipt.get("key_id")
    entry = keyring.get(str(kid)) if kid else None
    receipt_failures = []
    if entry is None:
        # The chain-binding checks still run; only the signature is unevaluable.
        verify_receipt(manifest, receipt, events, receipt_failures, crypto)
        failures.extend(f for f in receipt_failures if f != "RECEIPT_SIGNATURE_INVALID")
        return classify_receipt_key(receipt, keyring, False, failures)
    verify_receipt(dict(manifest, receipt_public_key_hex=entry["public_key_hex"]), receipt, events, receipt_failures, crypto)
    signature_ok = "RECEIPT_SIGNATURE_INVALID" not in receipt_failures
    failures.extend(f for f in receipt_failures if f != "RECEIPT_SIGNATURE_INVALID")
    status = classify_receipt_key(receipt, keyring, signature_ok, failures)
    if signature_ok and str(manifest.get("receipt_public_key_hex") or "").lower() != str(entry["public_key_hex"]).lower():
        failures.append(
            "RECEIPT_MANIFEST_KEY_MISMATCH: manifest.json declares receipt key %s, but key_id %r in "
            "--receipt-keyring is %s" % (manifest.get("receipt_public_key_hex"), kid, entry["public_key_hex"])
        )
    return status


# Failures about the receipt's signature or the key it was checked
# against. With --checkpoint, and only when the caller supplied no key of
# their own, a trusted ledger hash may stand in for these. Nothing else
# is ever waived.
CHECKPOINT_CAN_STAND_IN_FOR = (
    "RECEIPT_SIGNATURE_INVALID",
    "RECEIPT_SIGNATURE_ALGORITHM_UNKNOWN",
    "ALGORITHM_UNSUPPORTED",
    "INVALID_HYBRID_FORMAT",
    "RECEIPT_SIGNER_PUBKEY_HASH_MISMATCH",
    "RECEIPT_KEY_UNKNOWN",
)
CHECKPOINT_NOT_IN_SLICE = "CHECKPOINT_NOT_IN_SLICE"
CHECKPOINT_BEFORE_RECEIPT_ENTRY = "CHECKPOINT_BEFORE_RECEIPT_ENTRY"
CHECKPOINT_RECEIPT_NOT_COMMITTED = "CHECKPOINT_RECEIPT_NOT_COMMITTED"


def verify_checkpoint(receipt, manifest, events, checkpoint_hash, need_content):
    """The --checkpoint check. `checkpoint_hash` is a ledger event hash
    the caller trusts from outside the packet. Returns a list of
    failures (empty when it holds).

    Always: the hash must name an event in this slice, at or after the
    receipt's own ledger entry. A hash chain commits backwards only, so
    a checkpoint earlier than the entry says nothing about it.

    With `need_content` (the signature could not be relied on): an event
    of the same action, after the receipt's entry and at or before the
    checkpoint, must record this receipt's own hash. Without that the
    chain fixes where the receipt sits but not what it says."""
    hashes = [event.get("event_hash") for event in events]
    if checkpoint_hash not in hashes:
        return ["%s: %s is not an event hash in this packet's ledger slice" % (CHECKPOINT_NOT_IN_SLICE, checkpoint_hash)]
    checkpoint_index = hashes.index(checkpoint_hash)
    entry_hash = receipt.get("ledger_entry_hash")
    if entry_hash not in hashes:
        return []  # reported already as RECEIPT_LEDGER_ENTRY_NOT_IN_SLICE
    entry_index = hashes.index(entry_hash)
    if checkpoint_index < entry_index:
        return [
            "%s: the checkpoint is event %d of this slice, the receipt's ledger entry is event %d -- "
            "a checkpoint earlier than the entry does not cover it"
            % (CHECKPOINT_BEFORE_RECEIPT_ENTRY, checkpoint_index + 1, entry_index + 1)
        ]
    if not need_content:
        return []
    own_hash = _compute_receipt_hash(receipt)
    for event in events[entry_index : checkpoint_index + 1]:
        payload = event.get("payload")
        if (
            isinstance(payload, dict)
            and payload.get("receipt_hash") == own_hash
            and event.get("action_id") == manifest.get("action_id")
        ):
            return []
    return [
        "%s: no event between the receipt's ledger entry and the checkpoint records this receipt's hash (%s), "
        "so the chain does not commit to what this receipt says" % (CHECKPOINT_RECEIPT_NOT_COMMITTED, own_hash)
    ]


def _load_doc(base, name, missing_code, failures):
    path = base / name
    if not path.exists():
        failures.append(missing_code)
        return None
    try:
        return strict_json_loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        failures.append("%s: unreadable %s: %s" % (missing_code, name, exc))
        return None


def _leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).digest()


def _node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _root_from_audit_path(leaf, index, tree_size, path):
    """RFC 9162 section 2.1.3.2 inclusion-proof verification."""
    if index < 0 or index >= tree_size:
        raise ValueError("leaf index outside claimed tree size")
    fn, sn = index, tree_size - 1
    node = leaf
    for sibling in path:
        if sn == 0:
            raise ValueError("audit path longer than the claimed tree allows")
        if fn % 2 == 1 or fn == sn:
            node = _node_hash(sibling, node)
            if fn % 2 == 0:
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
        else:
            node = _node_hash(node, sibling)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ValueError("audit path shorter than the claimed tree requires")
    return node


def _entry_position_is_ambiguous(proof):
    """True when two equal subtrees meet on the audit path: swapping them
    changes entry_id and not the root, so entry_id is not proven."""
    try:
        node = bytes.fromhex(proof["leaf_hash"])
        fn, sn = _entry_index(proof["entry_id"]), _plain_int(proof["sth_tree_size"], "sth_tree_size") - 1
        for sibling in (bytes.fromhex(value) for value in proof["audit_path"]):
            if sibling == node:
                return True
            if fn % 2 == 1 or fn == sn:
                node = _node_hash(sibling, node)
                while fn % 2 == 0 and fn != 0:
                    fn >>= 1
                    sn >>= 1
            else:
                node = _node_hash(node, sibling)
            fn >>= 1
            sn >>= 1
    except (KeyError, TypeError, ValueError):
        return False  # malformed, and reported as such by the inclusion check
    return False


def _largest_pow2_lt(n):
    split = 1
    while split * 2 < n:
        split *= 2
    return split


def _verify_consistency_nodes(m, n, proof):
    """RFC 9162 section 2.1.4.2 consistency-proof verification."""
    if m == n:
        h = proof[0]
        return h, h
    k = _largest_pow2_lt(n)
    if m <= k:
        old_h, new_h_left = _verify_consistency_nodes(m, k, proof[:-1])
        new_h = _node_hash(new_h_left, proof[-1])
    else:
        old_h_right, new_h_right = _verify_consistency_nodes(m - k, n - k, proof[:-1])
        old_h = _node_hash(proof[-1], old_h_right)
        new_h = _node_hash(proof[-1], new_h_right)
    return old_h, new_h


def _sth_signing_bytes(sth):
    return canonical_dumps(
        {
            "log_id": sth.get("log_id"),
            "tree_size": sth.get("tree_size"),
            "root_hash": sth.get("root_hash"),
            "timestamp": sth.get("timestamp"),
        }
    ).encode("utf-8")


def _verify_sth_signature(sth, public_key_hex, crypto):
    """Checks a signed tree head's signature (Ed25519 or ECDSA P-256)."""
    algorithm = sth.get("algorithm") or ALGORITHM_ED25519
    try:
        data = _sth_signing_bytes(sth)
        signature_bytes = bytes.fromhex(sth.get("signature", ""))
        if algorithm == ALGORITHM_ED25519:
            _ed25519_verify(crypto, bytes.fromhex(public_key_hex), signature_bytes, data)
        elif algorithm == ALGORITHM_ECDSA_P256_SHA256:
            ecdsa_public_key = crypto["load_der_public_key"](bytes.fromhex(public_key_hex))
            ecdsa_public_key.verify(signature_bytes, data, crypto["ecdsa_sha256"])
        else:
            return False
    except (
        crypto["invalid_signature_error"],
        crypto["unsupported_algorithm_error"],
        ValueError,
        KeyError,
        TypeError,
    ):
        return False
    return True


def _compute_receipt_hash(receipt):
    """The receipt hash: sha256 over the canonical receipt payload minus
    signature and tsa_anchor (the latter is stapled AFTER signing)."""
    unsigned = dict(receipt)
    unsigned.pop("signature", None)
    unsigned.pop("tsa_anchor", None)
    return hashlib.sha256(canonical_dumps(unsigned).encode("utf-8")).hexdigest()


def verify_continuity_checkpoint(base, receipt, failures, crypto, sth_key_pin=None):
    """Optional, additive check -- silent no-op
    when checkpoint.json is absent, same posture as --anchors. When a
    continuity-export bundle includes checkpoint.json (a signed
    SignedTreeHead) and inclusion_proof.json, confirms: the checkpoint's
    own signature verifies against the public key it ships alongside;
    this receipt's hash is included under that checkpoint's root (RFC
    6962 audit-path math); and the inclusion proof's claimed
    root/tree_size actually match the signed checkpoint, not some other
    one. When consistency_proof.json is also present (bridging to an
    older trusted checkpoint), its own math is checked too.

    The key in checkpoint.json ships with the packet, so anyone can build
    their own tree and sign it: only sth_key_pin (--sth-public-key, the
    log's key obtained out of band) ties the checkpoint to a real log.
    Returns notes for the VERIFIED output."""
    notes = []
    checkpoint_path = base / "checkpoint.json"
    if not checkpoint_path.exists():
        if sth_key_pin:
            failures.append(
                "%s: --sth-public-key was given but this packet has no checkpoint.json to check it against"
                % CHECKPOINT_MISSING
            )
        return notes
    checkpoint = _load_doc(base, "checkpoint.json", "CHECKPOINT_DOC_MISSING", failures)
    if checkpoint is None:
        return notes
    sth = checkpoint.get("sth")
    sth_public_key_hex = checkpoint.get("sth_public_key_hex")
    if not isinstance(sth, dict) or not isinstance(sth_public_key_hex, str) or not sth_public_key_hex:
        failures.append("CHECKPOINT_DOC_MALFORMED: checkpoint.json is missing sth or sth_public_key_hex")
        return notes
    if sth_key_pin:
        if sth_key_pin.strip().lower() != sth_public_key_hex.strip().lower():
            failures.append(
                "%s: checkpoint.json carries key %s, not the --sth-public-key you supplied (%s)"
                % (CHECKPOINT_KEY_MISMATCH, sth_public_key_hex, sth_key_pin)
            )
            return notes
        notes.append("continuity checkpoint signature checked against the key you supplied (--sth-public-key)")
    else:
        notes.append(
            "%s: continuity checkpoint signature was checked only against the key checkpoint.json itself "
            "carries: %s. A checkpoint built and signed by anyone is internally consistent; compare this key "
            "with the log's published key out of band, or pass --sth-public-key."
            % (CHECKPOINT_KEY_NOT_PINNED, sth_public_key_hex)
        )
    if not _verify_sth_signature(sth, sth_public_key_hex, crypto):
        failures.append(
            "%s:checkpoint.json's signed tree head does not verify against its own public key" % STH_SIGNATURE_INVALID
        )

    proof = _load_doc(base, "inclusion_proof.json", "INCLUSION_PROOF_MISSING", failures)
    if proof is None:
        return notes

    receipt_hash_value = _compute_receipt_hash(receipt)
    expected_leaf = _leaf_hash(receipt_hash_value.encode("utf-8")).hex()
    if proof.get("leaf_hash") != expected_leaf:
        failures.append(
            "%s:inclusion_proof.leaf_hash does not commit to this receipt's hash" % ANCHOR_INCLUSION_PROOF_INVALID
        )
    else:
        try:
            computed = _root_from_audit_path(
                bytes.fromhex(proof["leaf_hash"]),
                _entry_index(proof["entry_id"]),
                _plain_int(proof["sth_tree_size"], "sth_tree_size"),
                [bytes.fromhex(node) for node in proof["audit_path"]],
            )
            if computed.hex() != proof.get("sth_root"):
                failures.append(
                    "%s:inclusion_proof audit path does not reproduce sth_root" % ANCHOR_INCLUSION_PROOF_INVALID
                )
        except (ValueError, TypeError, KeyError) as exc:
            failures.append("%s:inclusion_proof is malformed: %s" % (ANCHOR_INCLUSION_PROOF_INVALID, exc))

    if proof.get("sth_root") != sth.get("root_hash") or proof.get("sth_tree_size") != sth.get("tree_size"):
        failures.append(
            "%s:inclusion_proof's checkpoint (root=%r, tree_size=%r) does not match "
            "checkpoint.json's signed tree head (root=%r, tree_size=%r)"
            % (
                ANCHOR_CHECKPOINT_MISMATCH,
                proof.get("sth_root"),
                proof.get("sth_tree_size"),
                sth.get("root_hash"),
                sth.get("tree_size"),
            )
        )

    if proof.get("log_id") != sth.get("log_id"):
        failures.append(
            "%s:inclusion_proof names log %r, the signed tree head is from log %r"
            % (ANCHOR_CHECKPOINT_MISMATCH, proof.get("log_id"), sth.get("log_id"))
        )
    if _entry_position_is_ambiguous(proof):
        notes.append(
            "%s: the log holds identical entries next to each other, so the proof shows that this receipt "
            "is in the log but not at which of those positions" % ENTRY_POSITION_AMBIGUOUS
        )

    consistency_path = base / "consistency_proof.json"
    if not consistency_path.exists():
        return notes
    cproof = _load_doc(base, "consistency_proof.json", "CONSISTENCY_PROOF_MISSING", failures)
    if cproof is None:
        return notes
    m, n = cproof.get("old_tree_size"), cproof.get("new_tree_size")
    try:
        m, n = _plain_int(m, "old_tree_size"), _plain_int(n, "new_tree_size")
    except (TypeError, ValueError):
        failures.append("%s:consistency_proof has non-integer tree sizes" % ANCHOR_CONSISTENCY_PROOF_INVALID)
        return notes
    # A proof that does not end at the signed head bridges nothing the
    # packet signs: any self-consistent pair of made-up roots passes the math.
    if n != sth.get("tree_size") or cproof.get("new_root") != sth.get("root_hash"):
        failures.append(
            "%s: consistency_proof ends at (tree_size=%r, root=%r), not at checkpoint.json's signed tree head "
            "(tree_size=%r, root=%r)"
            % (CONSISTENCY_PROOF_NOT_AT_SIGNED_HEAD, n, cproof.get("new_root"), sth.get("tree_size"), sth.get("root_hash"))
        )
        return notes
    notes.append(
        "%s: consistency_proof bridges from old_tree_size=%d, old_root=%s. Nothing in this packet signs that "
        "old root; compare it with a checkpoint you already trust."
        % (CONSISTENCY_OLD_ROOT_NOT_CHECKED, m, cproof.get("old_root"))
    )
    if m < 0 or n < 0 or m > n:
        failures.append("%s:consistency_proof has an invalid tree-size relationship" % ANCHOR_CONSISTENCY_PROOF_INVALID)
        return notes
    if m == 0:
        if cproof.get("proof"):
            failures.append(
                "%s:consistency_proof with old_tree_size=0 must carry no proof nodes"
                % ANCHOR_CONSISTENCY_PROOF_INVALID
            )
        return notes
    if m == n:
        if cproof.get("proof") or cproof.get("old_root") != cproof.get("new_root"):
            failures.append(
                "%s:consistency_proof for equal tree sizes must have no proof nodes and matching roots"
                % ANCHOR_CONSISTENCY_PROOF_INVALID
            )
        return notes
    if not cproof.get("proof"):
        failures.append("%s:consistency_proof is missing required proof nodes" % ANCHOR_CONSISTENCY_PROOF_INVALID)
        return notes
    try:
        nodes = [bytes.fromhex(node) for node in cproof["proof"]]
        old_hash, new_hash = _verify_consistency_nodes(m, n, nodes)
    except (ValueError, TypeError, IndexError, KeyError):
        failures.append("%s:consistency_proof is malformed" % ANCHOR_CONSISTENCY_PROOF_INVALID)
        return notes
    if old_hash.hex() != cproof.get("old_root"):
        failures.append("%s:consistency_proof does not reproduce old_root" % ANCHOR_CONSISTENCY_PROOF_INVALID)
    if new_hash.hex() != cproof.get("new_root"):
        failures.append("%s:consistency_proof does not reproduce new_root" % ANCHOR_CONSISTENCY_PROOF_INVALID)
    return notes


def verify_ledger_root_version(base, failures):
    """Reads acquisition.json's ledger_root_version.
    Returns the effective version string ("v1"/"v2") for
    callers that need it (e.g. verify_ledger_head_anchor), or None if
    this packet declares an unrecognized version -- in which case a
    LEDGER_ROOT_VERSION_UNKNOWN failure is appended and the caller must
    not proceed as if a known version were in effect.

    Missing entirely (no acquisition.json, or acquisition.json without
    the key) means v1: this field did not exist before the v2 root, so every
    packet built before it defaults to the version they always were --
    never a silent behavior change for old packets."""
    acquisition = _load_doc(base, "acquisition.json", "ACQUISITION_REPORT_MISSING", [])
    if acquisition is None:
        return LEDGER_ROOT_VERSION_V1
    version = acquisition.get("ledger_root_version")
    if version is None:
        return LEDGER_ROOT_VERSION_V1
    if version not in VERIFIER_SUPPORTS_ROOT_VERSIONS:
        failures.append("%s: %r" % (LEDGER_ROOT_VERSION_UNKNOWN, version))
        return None
    return version


VERIFIER_DIGEST_MISMATCH = "VERIFIER_DIGEST_MISMATCH"
VERIFIER_DIGEST_MALFORMED = "VERIFIER_DIGEST_MALFORMED"


def verifier_body_sha256(source_bytes):
    """The verifier's own logic, hashed independent of any leading
    '#'-prefixed lines (a shebang, or a whole provenance comment banner
    prepended ahead of it in a single-file bundled distribution).
    A '#' line is a no-op to the Python parser, so two files that agree
    on everything else are the same verifier even if one carries extra
    header comments the other doesn't; the digest pin is defined
    over that shared body so the single-file bundled distribution
    (byte-different from the canonical file ONLY in its banner, per its
    own module docstring) still satisfies a manifest pinned against the
    canonical file, and vice versa."""
    lines = source_bytes.decode("utf-8").splitlines()
    index = 0
    while index < len(lines) and lines[index].startswith("#"):
        index += 1
    body = "\n".join(lines[index:])
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def verify_offline_verifier_digest(manifest, failures):
    """Pin the shipped verifier: manifest.json's "verifier_sha256"
    is verifier_body_sha256() of the exact bytes the producer wrote into
    the packet as verify.py -- i.e. of THIS file's own bytes (banner
    lines aside), since this script only ever runs as that copy, the
    source template it was copied from, or the single-file bundled
    distribution, all of which share the same body. Recomputing it here
    means a tampered verify.py -- swapped for one that always prints
    VERIFIED -- is caught before its own checks are trusted.

    Missing field entirely: this packet predates the pin and never
    declared a digest -- treated as pre-pin, not invalid, same posture
    as verify_ledger_root_version's missing-field case. Present but not
    a well-formed sha256 hex digest: fails loudly
    (VERIFIER_DIGEST_MALFORMED), never silently skipped. Present and
    well-formed but mismatched: VERIFIER_DIGEST_MISMATCH, fail closed,
    never a warning."""
    declared = manifest.get("verifier_sha256")
    if declared is None:
        return
    if not isinstance(declared, str) or len(declared) != 64 or any(c not in "0123456789abcdef" for c in declared.lower()):
        failures.append("%s: %r is not a 64-character hex sha256 digest" % (VERIFIER_DIGEST_MALFORMED, declared))
        return
    actual = verifier_body_sha256(Path(__file__).resolve().read_bytes())
    if actual != declared.lower():
        failures.append(
            "%s: manifest declares %s, this file's own body hashes to %s"
            % (VERIFIER_DIGEST_MISMATCH, declared, actual)
        )


def verify_authentication_docs(receipt, events, base, failures):
    """FRE 901(b)(9) / 902(13)-(14) posture: the acquisition report,
    chain-of-custody doc, and authentication statement must be present
    and internally consistent with the ledger slice and receipt."""
    acquisition = _load_doc(base, "acquisition.json", "ACQUISITION_REPORT_MISSING", failures)
    custody = _load_doc(base, "custody.json", "CUSTODY_DOC_MISSING", failures)
    authentication = _load_doc(
        base, "authentication.json", "AUTHENTICATION_STATEMENT_MISSING", failures
    )
    slice_hashes = set(event.get("event_hash") for event in events)

    if acquisition is not None:
        tool = acquisition.get("tool") or {}
        if not tool.get("name") or not tool.get("version"):
            failures.append("ACQUISITION_TOOL_UNDECLARED: acquisition.json lacks tool name+version")
        if not acquisition.get("clock_source"):
            failures.append("ACQUISITION_CLOCK_SOURCE_UNDECLARED: acquisition.json")
        if not acquisition.get("acquired_at"):
            failures.append("ACQUISITION_TIME_UNDECLARED: acquisition.json")

    if custody is not None:
        custody_events = custody.get("custody_events") or []
        if not custody_events:
            failures.append("CUSTODY_EMPTY: custody.json records no custody events")
        timestamps = [str(event.get("at") or "") for event in custody_events]
        if timestamps != sorted(timestamps):
            failures.append("CUSTODY_ORDER_INVALID: custody.json events are not time-ordered")
        for index, event in enumerate(custody_events):
            if event.get("ledger_event_hash") not in slice_hashes:
                failures.append(
                    "CUSTODY_EVENT_UNBOUND: custody.json event %d is not bound to a "
                    "ledger event hash in the slice" % index
                )

    if authentication is not None:
        if authentication.get("hash_algorithm") != "sha256":
            failures.append("AUTHENTICATION_HASH_ALGO_MISMATCH: authentication.json")
        for doc_field, receipt_field in (
            ("signer_key_id", "key_id"),
            ("signer_pubkey_hash", "signer_pubkey_hash"),
            ("mandate_hash", "mandate_hash"),
        ):
            if authentication.get(doc_field) != receipt.get(receipt_field):
                failures.append(
                    "AUTHENTICATION_%s_MISMATCH: authentication.json diverges from receipt"
                    % doc_field.upper()
                )
        if acquisition is not None:
            anchor = acquisition.get("external_anchor") or {}
            if authentication.get("external_anchor_log_id") != anchor.get("log_id"):
                failures.append(
                    "AUTHENTICATION_ANCHOR_LOG_MISMATCH: authentication.json vs acquisition.json"
                )


def _scope_headline(scope_conformance):
    # the one-line scope headline a producer writes into manifest.json
    if scope_conformance is None:
        return "not_evaluated"
    if scope_conformance.get("verdict") == "IN_SCOPE":
        return "in_scope"
    dims = ",".join(
        str(breach.get("dimension")) for breach in (scope_conformance.get("breaches") or [])
    )
    return "BREACH:%s" % dims


# An intent mandate's members. null means the mandate set no limit there.
# member -> (executed_action member, breach dimension)
MANDATE_LIMITS = {
    "amount_max_minor": ("amount_minor", "amount"),
    "currency": ("currency", "currency"),
    "allowed_merchant_refs": ("merchant_ref", "merchant_ref"),
    "allowed_categories": ("category", "category"),
    "allowed_rails": ("rail", "rail"),
    "not_before": ("settled_at", "validity_window"),
    "not_after": ("settled_at", "validity_window"),
    "max_count": ("sequence_index", "count"),
}


def _whole_number(value):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("not a whole number: %r" % (value,))
    return value


def _instant(value):
    # fromisoformat reads a trailing Z only from Python 3.11 on
    text = str(value)
    parsed = datetime.datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    if parsed.utcoffset() is None:
        raise ValueError("no timezone: %r" % (value,))
    return parsed


def _within_mandate_limit(key, limit, observed):
    if key == "amount_max_minor":
        return _whole_number(observed) <= _whole_number(limit)
    if key == "max_count":
        # sequence_index counts from 0
        return _whole_number(observed) < _whole_number(limit)
    if key == "not_before":
        return _instant(observed) >= _instant(limit)
    if key == "not_after":
        return _instant(observed) <= _instant(limit)
    if key == "currency":
        return observed == limit
    if not isinstance(limit, list):
        raise ValueError("not a list: %r" % (limit,))
    return observed in limit


def _rederive_scope_breaches(intent_scope, executed_action, event):
    # draft-xg-payment-dispute-profile-02 s8.2/s9: the verdict MUST be
    # re-derived from the recorded inputs, never taken from the record.
    # Returns (breached_dimensions, underivable_reasons).
    if not isinstance(intent_scope, dict) or not isinstance(executed_action, dict):
        return [], ["intent_scope or executed_action is not an object"]
    breaches, underivable = [], []
    for key in sorted(intent_scope):
        limit = intent_scope[key]
        try:
            if key == "action_types":
                action_type = executed_action.get("action_type", event.get("action_type"))
                if not isinstance(limit, list) or action_type is None:
                    underivable.append(key)
                elif action_type not in limit:
                    breaches.append("action_type")
            elif key == "max_amount":
                if "amount" not in executed_action:
                    underivable.append(key)
                elif decimal.Decimal(str(executed_action["amount"])) > decimal.Decimal(str(limit)):
                    breaches.append("amount")
            elif key == "max_amount_minor":
                amount = executed_action.get("amount_minor")
                if isinstance(amount, bool) or isinstance(limit, bool) or amount is None:
                    underivable.append(key)
                elif int(amount) > int(limit):
                    breaches.append("amount")
            elif key in MANDATE_LIMITS:
                member, dimension = MANDATE_LIMITS[key]
                if limit is None or dimension in breaches:
                    continue
                observed = executed_action.get(member) if key == "currency" else executed_action[member]
                # a limit with nothing observed against it is a breach, as the producer records it
                if observed is None or not _within_mandate_limit(key, limit, observed):
                    breaches.append(dimension)
            elif key == "extra_constraints":
                for name in sorted(limit or {}):
                    if executed_action["extra_observed"].get(name) != limit[name]:
                        breaches.append("constraint:%s" % name)
            elif key == "tenant_id":
                if event.get("tenant_id") != limit:
                    breaches.append("tenant_id")
            else:
                underivable.append(key)
        except (AttributeError, KeyError, decimal.InvalidOperation, TypeError, ValueError):
            underivable.append(key)
    return breaches, underivable


def verify_scope_conformance(manifest, receipt, events, failures):
    """The headline scope verdict must be present and consistent all the
    way down: manifest headline == receipt scope_conformance == the
    ScopeEvaluated ledger event (verdict, breach dimensions, and the
    recorded scope/action hashes recomputed from the recorded inputs)."""
    if "scope_conformance_headline" not in manifest:
        failures.append("SCOPE_HEADLINE_MISSING: manifest.json")
    else:
        expected = _scope_headline(receipt.get("scope_conformance"))
        if manifest["scope_conformance_headline"] != expected:
            failures.append(
                "SCOPE_HEADLINE_MISMATCH: manifest.json says %r, receipt derives %r"
                % (manifest["scope_conformance_headline"], expected)
            )

    # ledger_slice.ndjson is the CONTIGUOUS span between this action's
    # first and last event -- by design, that span can include OTHER
    # actions' events interleaved in between (e.g. a BREACH acknowledged
    # after a different action scope-evaluated in between). Scoping by
    # action_id here is required so a foreign ScopeEvaluated event never
    # gets compared against this receipt's own scope_conformance.
    action_id = manifest.get("action_id")
    scope_events = [
        event
        for event in events
        if event.get("event_type") == "ScopeEvaluated" and event.get("action_id") == action_id
    ]
    result = receipt.get("scope_conformance")
    if result is not None and not scope_events:
        failures.append(
            "SCOPE_EVENT_MISSING: receipt.json claims a scope conformance the "
            "ledger_slice.ndjson never witnessed (no ScopeEvaluated event)"
        )
    if result is None and scope_events:
        failures.append(
            "SCOPE_RESULT_MISSING: receipt.json carries no scope_conformance but "
            "ledger_slice.ndjson records a ScopeEvaluated event"
        )
    if result is not None and scope_events:
        scope_event = scope_events[-1]
        payload = scope_event.get("payload", {})
        if payload.get("verdict") != result.get("verdict"):
            failures.append("SCOPE_VERDICT_MISMATCH: receipt.json vs ledger_slice.ndjson")
        derived, underivable = _rederive_scope_breaches(
            payload.get("intent_scope"), payload.get("executed_action"), scope_event
        )
        if underivable:
            failures.append(
                "SCOPE_UNDERIVABLE: cannot re-derive the scope verdict from the recorded "
                "intent_scope/executed_action (%s)" % ", ".join(underivable)
            )
        else:
            recorded_in_scope = result.get("verdict") == "IN_SCOPE"
            if recorded_in_scope != (not derived):
                failures.append(
                    "SCOPE_REDERIVATION_MISMATCH: recorded verdict %r, re-derived from "
                    "intent_scope vs executed_action: %s"
                    % (result.get("verdict"), "BREACH:" + ",".join(derived) if derived else "IN_SCOPE")
                )
        event_dims = [str(dim) for dim in (payload.get("breach_dimensions") or [])]
        receipt_dims = [
            str(breach.get("dimension")) for breach in (result.get("breaches") or [])
        ]
        if event_dims != receipt_dims:
            failures.append(
                "SCOPE_DIMENSIONS_MISMATCH: receipt.json breaches %r vs ledger %r"
                % (receipt_dims, event_dims)
            )
        for hash_field, source_field in (("scope_hash", "intent_scope"), ("action_hash", "executed_action")):
            source = payload.get(source_field)
            if source is None or payload.get(hash_field) != canonical_hash(source):
                failures.append(
                    "SCOPE_HASH_MISMATCH: ScopeEvaluated %s does not recompute from its recorded %s"
                    % (hash_field, source_field)
                )
            elif result.get(hash_field) != payload.get(hash_field):
                failures.append(
                    "SCOPE_HASH_MISMATCH: receipt.json %s diverges from ledger" % hash_field
                )


def verify_approver_snapshot(manifest, receipt, events, failures):
    """When present, the receipt's approver_snapshot_hash must recompute
    from an ApproverSnapshotCaptured ledger event for this action --
    additive: a receipt that predates this field (approver_snapshot_hash
    is None) is not checked at all, and stays valid either way. This is
    the frozen record of exactly what the human approver saw (scope-vs-
    action comparison, TTL remaining, request state) at decision time."""
    snapshot_hash = receipt.get("approver_snapshot_hash")
    if snapshot_hash is None:
        return

    action_id = manifest.get("action_id")
    snapshot_events = [
        event
        for event in events
        if event.get("event_type") == "ApproverSnapshotCaptured" and event.get("action_id") == action_id
    ]
    if not snapshot_events:
        failures.append(
            "APPROVER_SNAPSHOT_EVENT_MISSING: receipt.json claims an approver_snapshot_hash "
            "the ledger_slice.ndjson never witnessed (no ApproverSnapshotCaptured event)"
        )
        return
    payload = snapshot_events[-1].get("payload", {})
    if canonical_hash(payload) != snapshot_hash:
        failures.append(
            "APPROVER_SNAPSHOT_HASH_MISMATCH: ApproverSnapshotCaptured payload does not "
            "recompute to receipt.json's approver_snapshot_hash"
        )


def verify_approval_manifestation(receipt, events, failures):
    """21 CFR 11.50: when this receipt's approval_event_hash
    names an ApprovalGranted/ApprovalDenied event whose payload declares
    payload_version "v2", the three 11.50(a) manifestation
    fields on that event -- signature_meaning, signer_printed_name,
    payload_version itself -- must all be present, signature_meaning
    must be one of the closed set the regulation's own parenthetical
    lists (review/approval/responsibility/authorship), and the event's
    action_hash must match this receipt's own action_hash (the same
    binding gateway.runtime.resolve_approval enforces live, re-checked
    here from the packet's own content rather than trusted).

    No approval_event_hash at all (an auto-approved / no-approval-
    required action): not applicable, no failure -- same posture as
    verify_approver_snapshot's missing-field case. An event whose
    payload_version is "v1" or absent entirely: pre-11.50, not invalid,
    never checked -- every pre-existing approver client keeps verifying
    exactly as it always did. A payload_version outside
    VERIFIER_SUPPORTS_APPROVAL_PAYLOAD_VERSIONS fails loudly
    (APPROVAL_PAYLOAD_VERSION_UNKNOWN) rather than silently skipping the
    check or treating it as v1."""
    approval_event_hash = receipt.get("approval_event_hash")
    if approval_event_hash is None:
        return

    approval_events = [event for event in events if event.get("event_hash") == approval_event_hash]
    if not approval_events:
        # Every OTHER check in this verifier that binds a receipt field
        # to a ledger event (verify_receipt's ledger_entry_hash binding,
        # verify_approver_snapshot) already fails this case by a
        # different name; this function does not duplicate that failure.
        return
    payload = approval_events[-1].get("payload") or {}
    payload_version = payload.get("payload_version")
    if payload_version is None or payload_version == "v1":
        return
    if payload_version not in VERIFIER_SUPPORTS_APPROVAL_PAYLOAD_VERSIONS:
        failures.append("%s: %r" % (APPROVAL_PAYLOAD_VERSION_UNKNOWN, payload_version))
        return

    missing = [
        field_name
        for field_name in ("signature_meaning", "signer_printed_name", "payload_version")
        if not payload.get(field_name)
    ]
    if missing:
        failures.append("%s: %s" % (APPROVAL_MANIFESTATION_FIELD_MISSING, ", ".join(sorted(missing))))
        return

    if payload["signature_meaning"] not in APPROVAL_SIGNATURE_MEANINGS:
        failures.append("%s: %r" % (APPROVAL_SIGNATURE_MEANING_INVALID, payload["signature_meaning"]))

    if payload.get("action_hash") != receipt.get("action_hash"):
        failures.append(
            "%s: ApprovalGranted/Denied event action_hash %r does not match receipt.json's action_hash %r"
            % (APPROVAL_MANIFESTATION_INCONSISTENT, payload.get("action_hash"), receipt.get("action_hash"))
        )


def verify_ledger_head_anchor(base, failures, anchors_path):
    """Given an external anchor log (a jsonl file of {root_hash,
    anchored_at, status, ...} records),
    confirms this packet's ledger_root_hash (acquisition.json) was
    witnessed by some successful anchor entry. Optional: only runs when
    --anchors PATH is passed on the command line -- a packet does not
    ship its own anchor log, since anchoring is a separate, periodic
    operator workflow, not part of packet capture. Silent no-op when
    --anchors is not given, same posture as every other optional check
    in this verifier."""
    if anchors_path is None:
        return
    acquisition = _load_doc(base, "acquisition.json", "ACQUISITION_REPORT_MISSING", [])
    root_hash = acquisition.get("ledger_root_hash") if acquisition else None
    # Dual-version aware: an anchor entry written for a v2 root must
    # not be matched against a v1 root_hash that happens to differ
    # only because it's a different algorithm's value, and vice versa.
    # Absent on either side defaults to v1, same convention as
    # verify_ledger_root_version above and AnchorRecord.root_version's
    # own default on the producer's side.
    root_version = (acquisition.get("ledger_root_version") if acquisition else None) or LEDGER_ROOT_VERSION_V1
    if not root_hash:
        failures.append(
            "ANCHOR_CHECK_NO_LEDGER_ROOT_HASH: acquisition.json carries no ledger_root_hash to check "
            "against the supplied anchor log"
        )
        return
    try:
        lines = Path(anchors_path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        failures.append("ANCHOR_LOG_UNREADABLE: %s" % exc)
        return
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            entry = strict_json_loads(line)
        except ValueError:
            continue
        entry_root_version = entry.get("root_version") or LEDGER_ROOT_VERSION_V1
        if (
            entry.get("root_hash") == root_hash
            and entry_root_version == root_version
            and entry.get("status") == "OK"
        ):
            return
    failures.append(
        "ANCHOR_ENTRY_NOT_FOUND: no successful anchor entry in %s witnesses this packet's "
        "ledger_root_hash %r (root_version %r)" % (anchors_path, root_hash, root_version)
    )


SETTLEMENT_SIGNED_DOCS_NOTE = (
    "NOT_COVERED_BY_SIGNATURE: acquisition.json, custody.json and authentication.json are not "
    "signed. Only their fields cross-checked against the receipt and ledger slice are verified; "
    "any other field (times, actors, clock source, ledger_root_hash, statements) can be edited "
    "and the packet still verifies."
)


def verify_settlement_anchor(manifest, receipt, failures, crypto, settlement_key_pin=None):
    """The settlement anchor block must be present -- absence of a
    settlement is itself stated as SETTLEMENT_UNANCHORED, never silent --
    and an anchored block's anchor_hash must recompute from its content.

    The receipt is signed before the money settles, so it cannot cover
    the anchor. An anchored block must name the receipt's mandate_hash,
    and may carry anchor_signature: {"algorithm": "ed25519",
    "public_key_hex", "signature_hex"}, a signature over the canonical
    bytes of the anchor by the party that saw settlement. Without one,
    the anchor can be edited and the packet still verifies; that is
    reported, never passed off as checked. Nothing in a packet can show
    that an anchored packet was relabelled SETTLEMENT_UNANCHORED.
    Returns notes for the VERIFIED output."""
    block = manifest.get("settlement_anchor")
    if block is None:
        failures.append(
            "SETTLEMENT_FIELD_MISSING: manifest.json carries no settlement_anchor "
            "block (even an unanchored packet must state SETTLEMENT_UNANCHORED)"
        )
        return []
    status = block.get("status")
    if status == "SETTLEMENT_UNANCHORED":
        if set(block) != {"status"}:
            failures.append(
                "SETTLEMENT_ANCHOR_INVALID: unanchored block carries extra fields %r"
                % sorted(set(block) - {"status"})
            )
        if settlement_key_pin:
            failures.append(
                "SETTLEMENT_ANCHOR_UNSIGNED: --settlement-public-key was given but this packet "
                "states SETTLEMENT_UNANCHORED"
            )
        return [
            "SETTLEMENT_STATUS_UNSIGNED: the statement that nothing settled is not covered by any "
            "signature; a packet whose settlement was removed this way still verifies. To rule that "
            "out, look for a registered settlement statement for this action."
        ]
    if status != "anchored":
        failures.append("SETTLEMENT_ANCHOR_INVALID: unknown status %r" % status)
        return []
    anchor = block.get("anchor")
    if not isinstance(anchor, dict):
        failures.append("SETTLEMENT_ANCHOR_INVALID: anchored block has no anchor content")
        return []
    extra = sorted(set(block) - {"status", "anchor", "anchor_hash", "anchor_signature"})
    if extra:
        failures.append("SETTLEMENT_ANCHOR_INVALID: settlement_anchor carries %r, which no hash covers" % extra)
    if block.get("anchor_hash") != canonical_hash(anchor):
        failures.append(
            "SETTLEMENT_ANCHOR_HASH_MISMATCH: anchor_hash does not recompute from "
            "the anchor content in manifest.json"
        )
    if anchor.get("mandate_hash") != receipt.get("mandate_hash"):
        failures.append(
            "SETTLEMENT_ANCHOR_UNLINKED: the anchor's mandate_hash does not equal the receipt's"
        )
    signature = block.get("anchor_signature")
    if signature is None:
        if settlement_key_pin:
            failures.append(
                "SETTLEMENT_ANCHOR_UNSIGNED: --settlement-public-key was given but the anchor "
                "carries no anchor_signature"
            )
            return []
        return [
            "SETTLEMENT_ANCHOR_UNSIGNED: the settlement anchor carries no anchor_signature, so "
            "no signature covers it; its content can be edited and the packet still verifies."
        ]
    if not isinstance(signature, dict) or signature.get("algorithm") != "ed25519":
        failures.append("SETTLEMENT_ANCHOR_SIGNATURE_INVALID: anchor_signature is not an ed25519 signature")
        return []
    extra = sorted(set(signature) - {"algorithm", "public_key_hex", "signature_hex"})
    if extra:
        failures.append("SETTLEMENT_ANCHOR_INVALID: anchor_signature carries %r, which no signature covers" % extra)
    public_key_hex = str(signature.get("public_key_hex") or "")
    try:
        _ed25519_verify(
            crypto,
            bytes.fromhex(public_key_hex),
            bytes.fromhex(str(signature.get("signature_hex") or "")),
            canonical_dumps(anchor).encode("utf-8"),
        )
    except (crypto["invalid_signature_error"], ValueError, TypeError):
        failures.append(
            "SETTLEMENT_ANCHOR_SIGNATURE_INVALID: anchor_signature does not verify over the anchor"
        )
        return []
    if settlement_key_pin:
        if public_key_hex.lower() != settlement_key_pin.lower():
            failures.append(
                "SETTLEMENT_ANCHOR_KEY_MISMATCH: the anchor is signed with %s, not the "
                "--settlement-public-key you supplied" % public_key_hex
            )
        return []
    return [
        "settlement anchor signature valid, but checked only against the key the packet declares "
        "(%s); compare it with the settling party's published key out of band "
        "(--settlement-public-key)." % public_key_hex
    ]


MANIFEST_FIELDS = frozenset((
    "schema_version", "action_id", "receipt_public_key_hex", "event_count", "chain_start_previous_event_hash",
    "scope_conformance_headline", "settlement_anchor", "verifier_sha256",
))
PACKET_FILES = frozenset((
    "manifest.json", "receipt.json", "ledger_slice.ndjson", "acquisition.json", "custody.json", "authentication.json",
))
CHECKPOINT_FILES = {
    "checkpoint.json": frozenset(("sth", "sth_public_key_hex")),
    "inclusion_proof.json": frozenset(("log_id", "entry_id", "leaf_hash", "audit_path", "sth_root", "sth_tree_size")),
    "consistency_proof.json": frozenset(("old_tree_size", "new_tree_size", "old_root", "new_root", "proof")),
}
STH_FIELDS = frozenset(("log_id", "tree_size", "root_hash", "timestamp", "algorithm", "signature"))
MAX_NAMES_LISTED = 20


def _named(names):
    names = sorted(names)
    more = len(names) - MAX_NAMES_LISTED
    return ", ".join(repr(name) for name in names[:MAX_NAMES_LISTED]) + (" and %d more" % more if more > 0 else "")


def _files_in(base):
    return {
        (Path(folder) / name).relative_to(base).as_posix() for folder, _, names in os.walk(base) for name in names
    }


def describe_unchecked_content(base, manifest, receipt):
    """Everything in the packet that a reader could take as verified and
    that no check here looked at, named so that it cannot pass in silence.
    Not failures: a producer may add a field or a file of its own."""
    notes = []
    unknown = set(manifest) - MANIFEST_FIELDS
    if unknown:
        notes.append(
            "UNCHECKED_FIELD: manifest.json carries %s. Nothing in this packet signs or checks that; "
            "do not read it as verified." % _named(unknown)
        )
    if "tsa_anchor" in receipt:
        notes.append(
            "UNCHECKED_FIELD: receipt.json carries 'tsa_anchor', which is added after signing. The receipt "
            "signature does not cover it and no timestamp was checked here."
        )
    files = _files_in(base)
    checked = set(PACKET_FILES)
    if "checkpoint.json" in files:
        for name, fields in CHECKPOINT_FILES.items():
            checked.add(name)
            document = _load_doc(base, name, name, [])
            if not isinstance(document, dict):
                continue
            unknown = set(document) - fields
            if name == "checkpoint.json" and isinstance(document.get("sth"), dict):
                unknown |= set("sth." + key for key in set(document["sth"]) - STH_FIELDS)
            if unknown:
                notes.append("UNCHECKED_FIELD: %s carries %s, which was not checked." % (name, _named(unknown)))
    if "verify.py" in files:
        checked.add("verify.py")
        try:
            same = verifier_body_sha256((base / "verify.py").read_bytes()) == verifier_body_sha256(
                Path(__file__).resolve().read_bytes()
            )
        except (OSError, ValueError):
            same = False
        if not same:
            notes.append(
                "PACKET_VERIFIER_DIFFERS: the verify.py inside this packet is not the verifier you are running "
                "(another release, or an edited copy). Do not rely on its output."
            )
    unchecked = files - checked
    if unchecked:
        notes.append(
            "UNCHECKED_FILE: this packet also holds %s. Nothing here checked it; do not read it as verified."
            % _named(unchecked)
        )
    return notes


def verify_rfc3161_token(token_der_hex, hash_hex, ca_cert_paths):
    """Offline-verify an RFC 3161 (+ RFC 5816
    structure) TimeStampToken against a HASH the caller supplies (never
    trusted from inside the token) and a CONFIGURABLE, multi-member root
    bundle -- a buyer's own qualified TSA, freetsa.org's, or several at
    once. Succeeds if the token validates against ANY certificate in
    `ca_cert_paths` (tried in order); this is the "multi-TSA root
    bundle" the task asks for -- not full PKIX path validation (see the
    limitations list below, faithfully carried over unchanged).

    The checks: messageImprint match, CMS SignedData signature over
    signedAttrs, signedAttrs messageDigest binding to TSTInfo, signer
    cert chains to a pinned CA. Self-contained, like the rest of this
    file, so any third party can run it standalone.

    Requires 'asn1crypto' in addition to 'cryptography' -- a real, new
    dependency for THIS specific optional check (CMS/ASN.1 parsing is
    unavoidable for RFC 3161 token verification), not for the base
    dispute-packet verification flow, which still requires nothing
    beyond the stdlib + 'cryptography'. Documented here rather than
    silently added: if asn1crypto is unavailable, this function raises
    ImportError with a clear message, same "can't run, say so" posture
    as main()'s own missing-cryptography check.

    Returns (ok, failures)."""
    try:
        from asn1crypto import cms, tsp  # noqa: F401 -- importing tsp registers the TSTInfo content-type OID
    except ImportError as exc:
        raise ImportError(
            "verify_rfc3161_token requires the 'asn1crypto' package (pip install asn1crypto) "
            "for RFC 3161 CMS/ASN.1 parsing"
        ) from exc
    from cryptography import x509 as cx509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

    failures = []
    hash_bytes = bytes.fromhex(hash_hex)
    try:
        token_der = bytes.fromhex(token_der_hex)
        ci = cms.ContentInfo.load(token_der)
        sd = ci["content"]
        tst_info = sd["encap_content_info"]["content"].parsed
        message_imprint = tst_info["message_imprint"]["hashed_message"].native
        if message_imprint != hash_bytes:
            failures.append(TSA_TOKEN_HASH_MISMATCH)
            return False, failures

        signer_infos = sd["signer_infos"]
        if len(signer_infos) != 1:
            failures.append("%s: unexpected signer count" % TSA_TOKEN_INVALID)
            return False, failures
        signer_info = signer_infos[0]

        certs = sd["certificates"]
        if len(certs) < 1:
            failures.append("%s: no signer certificate in token" % TSA_TOKEN_INVALID)
            return False, failures
        signer_cert_der = certs[0].chosen.dump()
        signer_cert = cx509.load_der_x509_certificate(signer_cert_der, default_backend())

        signed_attrs = signer_info["signed_attrs"]
        # RFC 5652: the signature covers the SET OF encoding (tag 0x31)
        # of signed_attrs, not its context-specific [0] IMPLICIT encoding.
        signed_attrs_der = b"\x31" + signed_attrs.dump()[1:]
        signature = signer_info["signature"].native
        digest_algo = signer_info["digest_algorithm"]["algorithm"].native
        hash_map = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}
        hash_cls = hash_map.get(digest_algo)
        if hash_cls is None:
            failures.append("%s: unsupported digest algorithm %r" % (TSA_TOKEN_INVALID, digest_algo))
            return False, failures

        signer_public_key = signer_cert.public_key()
        try:
            if isinstance(signer_public_key, rsa.RSAPublicKey):
                signer_public_key.verify(signature, signed_attrs_der, padding.PKCS1v15(), hash_cls())
            else:
                signer_public_key.verify(signature, signed_attrs_der, ec.ECDSA(hash_cls()))
        except InvalidSignature:
            failures.append("%s: signature over signed attributes does not verify" % TSA_TOKEN_INVALID)

        message_digest_attr = None
        for attr in signed_attrs:
            if attr["type"].native == "message_digest":
                message_digest_attr = attr["values"][0].native
        content_bytes = bytes(sd["encap_content_info"]["content"])
        digest_ctor = {"sha256": hashlib.sha256, "sha384": hashlib.sha384, "sha512": hashlib.sha512}[digest_algo]
        actual_digest = digest_ctor(content_bytes).digest()
        if message_digest_attr != actual_digest:
            failures.append("%s: signedAttrs messageDigest does not match TSTInfo content" % TSA_TOKEN_INVALID)
        if failures:
            return False, failures

        # Multi-TSA root bundle: succeed against ANY configured CA.
        chain_failures = []
        for ca_cert_path in ca_cert_paths:
            ca_path = Path(ca_cert_path)
            if not ca_path.is_file():
                chain_failures.append("%s: CA cert unavailable" % ca_cert_path)
                continue
            try:
                ca_cert = cx509.load_pem_x509_certificate(ca_path.read_bytes(), default_backend())
                ca_public_key = ca_cert.public_key()
                if isinstance(ca_public_key, rsa.RSAPublicKey):
                    ca_public_key.verify(
                        signer_cert.signature, signer_cert.tbs_certificate_bytes,
                        padding.PKCS1v15(), signer_cert.signature_hash_algorithm,
                    )
                else:
                    ca_public_key.verify(
                        signer_cert.signature, signer_cert.tbs_certificate_bytes,
                        ec.ECDSA(signer_cert.signature_hash_algorithm),
                    )
                return True, []  # matched this root -- done, do not evaluate the rest of the bundle
            except InvalidSignature:
                chain_failures.append("%s: does not chain to this root" % ca_cert_path)
                continue
        failures.append(
            "%s: signer certificate did not chain to any of %d configured root(s): %s"
            % (TSA_TOKEN_NO_TRUSTED_ROOT, len(ca_cert_paths), "; ".join(chain_failures))
        )
    except Exception as exc:  # noqa: BLE001 -- any parse failure is a verify failure, not a crash
        failures.append("%s: malformed token: %s: %s" % (TSA_TOKEN_INVALID, type(exc).__name__, exc))
        return False, failures
    return (not failures), failures


def verify_scitt_receipt(subject_hash_hex, receipt, sth_public_key_hex, crypto):
    """Offline-verify a SCITT (RFC 9943) Receipt
    -- {registration_id, inclusion_proof, signed_tree_head, ...}
    -- against PUBLISHED ledger state (the caller fetches the current
    SignedTreeHead + public key from the operator's published
    transparency endpoint, or trusts the sth embedded in the receipt itself and only
    checks its signature -- both are supported: this function takes
    whichever SignedTreeHead the caller wants checked against).

    Reuses this file's own _leaf_hash/_root_from_audit_path/
    _verify_sth_signature (the SAME functions verify_continuity_
    checkpoint above already uses for the dispute-packet's own inclusion
    proof) -- no second Merkle or signature implementation. `receipt`
    is a dict with `inclusion_proof` (log_id, entry_id, leaf_hash,
    audit_path, sth_root, sth_tree_size) and `signed_tree_head` (log_id,
    tree_size, root_hash, timestamp, key_id, algorithm, signature) sub-
    dicts.

    Shows that the entry is in the log. When the log holds the same entry
    twice, a proof cannot always say which of the two is meant
    (_entry_position_is_ambiguous).

    Returns (ok, failures)."""
    failures = []
    proof = receipt.get("inclusion_proof") or {}
    sth = receipt.get("signed_tree_head") or {}

    if not _verify_sth_signature(sth, sth_public_key_hex, crypto):
        failures.append("%s: signed_tree_head does not verify against the given public key" % STH_SIGNATURE_INVALID)

    expected_leaf = _leaf_hash(subject_hash_hex.encode("utf-8")).hex()
    if proof.get("leaf_hash") != expected_leaf:
        failures.append(
            "%s:inclusion_proof.leaf_hash does not commit to this subject hash" % ANCHOR_INCLUSION_PROOF_INVALID
        )
    else:
        try:
            computed = _root_from_audit_path(
                bytes.fromhex(proof["leaf_hash"]),
                _entry_index(proof["entry_id"]),
                _plain_int(proof["sth_tree_size"], "sth_tree_size"),
                [bytes.fromhex(node) for node in proof["audit_path"]],
            )
            if computed.hex() != proof.get("sth_root"):
                failures.append(
                    "%s:inclusion_proof audit path does not reproduce sth_root" % ANCHOR_INCLUSION_PROOF_INVALID
                )
        except (ValueError, TypeError, KeyError) as exc:
            failures.append("%s:inclusion_proof is malformed: %s" % (ANCHOR_INCLUSION_PROOF_INVALID, exc))

    if proof.get("sth_root") != sth.get("root_hash") or proof.get("sth_tree_size") != sth.get("tree_size"):
        failures.append(
            "%s:inclusion_proof's checkpoint (root=%r, tree_size=%r) does not match the given "
            "signed tree head (root=%r, tree_size=%r)"
            % (
                ANCHOR_CHECKPOINT_MISMATCH, proof.get("sth_root"), proof.get("sth_tree_size"),
                sth.get("root_hash"), sth.get("tree_size"),
            )
        )
    if proof.get("log_id") != sth.get("log_id"):
        failures.append(
            "%s:inclusion_proof names log %r, the signed tree head is from log %r"
            % (ANCHOR_CHECKPOINT_MISMATCH, proof.get("log_id"), sth.get("log_id"))
        )
    return (not failures), failures


# Verifies an AS 1215 archive engagement export (an "inspection pack"
# zip is exactly this export; there is no separate export format)
# standalone, with no ActaSeal
# import, no network, and the server stopped. That export already
# contains everything a seven-year retention holder needs: the
# engagement's own ledger_slice.ndjson (records), archive_attestation.
# json (the RFC 3161 token AND the SCITT transparency receipt, both
# embedded inside its two evidence-record chains), and
# workpaper_index.json (the hash manifest).
ARCHIVE_EXPORT_SCHEMA_VERSION = "inspection_pack.v1"

ARCHIVE_EXPORT_MANIFEST_SCHEMA_MISMATCH = "ARCHIVE_EXPORT_MANIFEST_SCHEMA_MISMATCH"
ARCHIVE_EXPORT_EVENT_COUNT_MISMATCH = "ARCHIVE_EXPORT_EVENT_COUNT_MISMATCH"
ARCHIVE_EXPORT_EMPTY_LEDGER_SLICE = "ARCHIVE_EXPORT_EMPTY_LEDGER_SLICE"
ARCHIVE_EXPORT_CHAIN_START_MISMATCH = "ARCHIVE_EXPORT_CHAIN_START_MISMATCH"
ARCHIVE_EXPORT_CHAIN_BROKEN = "ARCHIVE_EXPORT_CHAIN_BROKEN"
ARCHIVE_EXPORT_MALFORMED_EVENT = "ARCHIVE_EXPORT_MALFORMED_EVENT"
ARCHIVE_EXPORT_WORKPAPER_SET_TAMPERED = "ARCHIVE_EXPORT_WORKPAPER_SET_TAMPERED"


def detect_archive_export(base):
    """True if `base`'s own manifest.json declares itself an AS 1215
    archive-inspection-pack export rather than a dispute packet -- lets
    main() pick the right verification path without the caller having to
    know or pass --archive-export. Never raises: a missing or malformed
    manifest.json just returns False, so the caller falls through to the
    existing dispute-packet path (and its own, already-correct,
    UNREADABLE_PACKET/schema-mismatch handling) exactly as before."""
    try:
        manifest = strict_json_loads((Path(base) / "manifest.json").read_text(encoding="utf-8"))
    except Exception:
        return False
    return isinstance(manifest, dict) and manifest.get("schema_version") == ARCHIVE_EXPORT_SCHEMA_VERSION


def load_archive_export(base):
    """`base` is a directory holding the four files an inspection pack
    zip contains once extracted (manifest.json, workpaper_index.json,
    archive_attestation.json, ledger_slice.ndjson) -- extract the zip
    first (this function does not open zips itself, matching
    load_packet's own directory-only contract above)."""
    manifest = strict_json_loads((base / "manifest.json").read_text(encoding="utf-8"))
    workpaper_index = strict_json_loads((base / "workpaper_index.json").read_text(encoding="utf-8"))
    attestation = strict_json_loads((base / "archive_attestation.json").read_text(encoding="utf-8"))
    return manifest, workpaper_index, attestation, _load_ledger_slice(base)


def verify_archive_export_ledger_slice(manifest, events, failures):
    """Same per-event recomputation as verify_events above (payload_hash/
    event_id/event_hash/chain contiguity, via the same canonical_hash/
    EVENT_MATERIAL_FIELDS/EVENT_ID_BASIS) -- a separate function, not a
    call into verify_events, because an inspection-pack manifest has no
    action_id to bind a single receipt to (an engagement's slice
    legitimately spans several action_ids -- its own, plus one per
    workpaper) and a different schema_version."""
    if manifest.get("schema_version") != ARCHIVE_EXPORT_SCHEMA_VERSION:
        failures.append(ARCHIVE_EXPORT_MANIFEST_SCHEMA_MISMATCH)
    if type(manifest.get("event_count")) is not int or manifest["event_count"] != len(events):
        failures.append(
            "%s: manifest=%r slice=%d" % (ARCHIVE_EXPORT_EVENT_COUNT_MISMATCH, manifest.get("event_count"), len(events))
        )
    if not events:
        failures.append(ARCHIVE_EXPORT_EMPTY_LEDGER_SLICE)
        return
    if (
        "chain_start_previous_event_hash" not in manifest
        or events[0].get("previous_event_hash") != manifest["chain_start_previous_event_hash"]
    ):
        failures.append(ARCHIVE_EXPORT_CHAIN_START_MISMATCH)
    previous_hash = None
    for index, event in enumerate(events):
        try:
            material = {field: event[field] for field in EVENT_MATERIAL_FIELDS}
            unbound = sorted(set(event) - EVENT_FIELDS)
            if unbound:
                failures.append("UNBOUND_EVENT_FIELD: event %d carries %r, which no hash covers" % (index, unbound))
            if canonical_hash(event["payload"]) != event["payload_hash"]:
                failures.append("PAYLOAD_HASH_MISMATCH: event %d" % index)
            expected_id = canonical_hash(dict(material, event_id_basis=EVENT_ID_BASIS))
            if expected_id != event["event_id"]:
                failures.append("EVENT_ID_MISMATCH: event %d" % index)
            expected_hash = canonical_hash(dict(material, event_id=event["event_id"]))
            if expected_hash != event["event_hash"]:
                failures.append("EVENT_HASH_MISMATCH: event %d" % index)
            if index > 0 and event["previous_event_hash"] != previous_hash:
                failures.append("%s: event %d" % (ARCHIVE_EXPORT_CHAIN_BROKEN, index))
            previous_hash = event["event_hash"]
        except Exception as exc:
            failures.append("%s: event %d: %s" % (ARCHIVE_EXPORT_MALFORMED_EVENT, index, exc))
            return


def _merkle_root_from_leaves(leaves):
    """The Merkle Tree Hash per RFC 9162 section 2 (domain-separated leaf/node
    hashing -- _leaf_hash/_node_hash above are already that same
    construction, reused unchanged)."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    if len(leaves) == 1:
        return leaves[0]
    split = 1
    while split * 2 < len(leaves):
        split *= 2
    return _node_hash(_merkle_root_from_leaves(leaves[:split]), _merkle_root_from_leaves(leaves[split:]))


def _compute_workpaper_set_hashes(workpaper_hashes):
    """The subject an ArchiveAttestation's
    two evidence-record chains actually commit to: a Merkle root over
    the engagement's SORTED workpaper content hashes, itself hashed
    under sha256 (the root value itself) and sha3-256 (of the root's
    raw bytes)."""
    leaves = [_leaf_hash(bytes.fromhex(h)) for h in sorted(workpaper_hashes)]
    root_hex = _merkle_root_from_leaves(leaves).hex()
    return {"sha256": root_hex, "sha3-256": hashlib.sha3_256(bytes.fromhex(root_hex)).hexdigest()}


def verify_archive_export(base, *, tsa_ca_cert_paths=None, sth_public_key_hex=None, crypto=None):
    """Full, standalone verification of an extracted inspection-pack
    export directory -- everything a third party needs, with no
    ActaSeal import, no network, and (if the caller omits
    tsa_ca_cert_paths/sth_public_key_hex) no external trust root
    required for the parts that don't need one. Returns (ok, failures).

    `tsa_ca_cert_paths`, if given, additionally verifies the embedded
    RFC 3161 token against that root bundle (requires asn1crypto -- see
    verify_rfc3161_token). `sth_public_key_hex`, if given, additionally
    verifies the embedded SCITT receipt's signed checkpoint against that
    public key (see verify_scitt_receipt) -- both optional because a
    reader may only have one of the two trust roots in hand, and the
    hash-chain + workpaper-set checks below are unconditional and need
    neither."""
    failures = []
    try:
        manifest, workpaper_index, attestation, events = load_archive_export(base)
    except Exception as exc:
        return False, ["UNREADABLE_ARCHIVE_EXPORT: %s" % exc]

    verify_archive_export_ledger_slice(manifest, events, failures)

    workpapers = workpaper_index.get("workpapers") or []
    current_hashes = [w["content_hash"] for w in workpapers if w.get("content_hash")]
    chains = (attestation.get("evidence_record") or {}).get("chains") or []
    subject_hashes = (attestation.get("evidence_record") or {}).get("subject_hashes") or {}
    current_subject_hashes = _compute_workpaper_set_hashes(current_hashes) if current_hashes else {}
    if current_subject_hashes != subject_hashes:
        failures.append(ARCHIVE_EXPORT_WORKPAPER_SET_TAMPERED)

    if tsa_ca_cert_paths:
        tsa_chain = next((c for c in chains if c.get("anchor_type") == "rfc3161_tsa"), None)
        if tsa_chain is None:
            failures.append("ARCHIVE_EXPORT_NO_TSA_CHAIN: archive_attestation.json carries no rfc3161_tsa chain")
        else:
            ok, tsa_failures = verify_rfc3161_token(
                tsa_chain["anchor"]["token_der_hex"], subject_hashes.get("sha256", ""), tsa_ca_cert_paths,
            )
            if not ok:
                failures.extend("ARCHIVE_EXPORT_TSA_CHAIN: %s" % f for f in tsa_failures)

    if sth_public_key_hex:
        scitt_chain = next((c for c in chains if c.get("anchor_type") == "sth_inclusion"), None)
        if scitt_chain is None:
            failures.append("ARCHIVE_EXPORT_NO_SCITT_CHAIN: archive_attestation.json carries no sth_inclusion chain")
        else:
            receipt_shape = {
                "inclusion_proof": scitt_chain["anchor"]["inclusion_proof"],
                "signed_tree_head": scitt_chain["anchor"]["sth"],
            }
            ok, scitt_failures = verify_scitt_receipt(
                subject_hashes.get("sha3-256", ""), receipt_shape, sth_public_key_hex, crypto or {},
            )
            if not ok:
                failures.extend("ARCHIVE_EXPORT_SCITT_CHAIN: %s" % f for f in scitt_failures)

    return (not failures), failures


ARCHIVE_EXPORT_FILES = frozenset((
    "manifest.json", "workpaper_index.json", "archive_attestation.json", "ledger_slice.ndjson",
))


def describe_events_after_receipt(events, receipt, checkpoint_hash):
    """The receipt's signature covers its ledger_entry_hash, and through the
    chain every event up to that one. Later events link back to it, but
    anyone can write such a link; only a checkpoint at or after them, from
    outside the packet, covers them."""
    hashes = [event["event_hash"] for event in events]
    covered = hashes.index(receipt["ledger_entry_hash"])
    if checkpoint_hash is not None:
        covered = max(covered, hashes.index(checkpoint_hash))
    later = events[covered + 1:]
    if not later:
        return []
    return [
        "EVENTS_AFTER_RECEIPT_UNSIGNED: events %d to %d of %d (%s) come after the last event that %s covers. "
        "Such events can be added, changed or removed and the packet still verifies. To cover them, pass "
        "--checkpoint with the hash of the last event, obtained out of band."
        % (
            covered + 2, len(events), len(events), _named(set(str(event["event_type"]) for event in later)),
            "the receipt signature" if checkpoint_hash is None else "the receipt or your checkpoint",
        )
    ]


def describe_unchecked_archive_content(base):
    _, workpaper_index, _, _ = load_archive_export(base)
    workpapers = workpaper_index.get("workpapers") or []
    without_hash = sum(1 for workpaper in workpapers if not workpaper.get("content_hash"))
    notes = [
        "NOT_COVERED_BY_HASH: of workpaper_index.json only each content_hash is checked. Titles, names, dates "
        "and any other field there, and manifest.json, can be edited and the export still verifies.",
        "NOT_COVERED_BY_SIGNATURE: the ledger slice is a consistent hash chain, but nothing in this export "
        "signs it or ties it to the attestation, so a chain rebuilt from other events also verifies.",
    ]
    if without_hash:
        notes.append(
            "WORKPAPER_WITHOUT_HASH: %d of %d workpaper entries carry no content_hash and were not checked"
            % (without_hash, len(workpapers))
        )
    unchecked = _files_in(base) - ARCHIVE_EXPORT_FILES
    if unchecked:
        notes.append(
            "UNCHECKED_FILE: this export also holds %s. Nothing here checked it; do not read it as verified."
            % _named(unchecked)
        )
    return notes


def _say(line):
    """Print one line. Values from the input are shown inside it, and must
    not be able to start a line of their own or steer a terminal."""
    text = "".join(c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in line)
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"  # a Windows console may not have every letter
    print(text.encode(encoding, "backslashreplace").decode(encoding))


def main(argv):
    extracted = []
    try:
        return _run(argv, extracted)
    except (AttributeError, IndexError, KeyError, RecursionError, TypeError, ValueError) as exc:
        # A value of an unexpected type somewhere a check did not foresee.
        # No verdict is printed before every check has run.
        _say("VERIFICATION FAILED")
        _say("  MALFORMED_PACKET: %s: %s" % (type(exc).__name__, exc))
        return 1
    finally:
        for directory in extracted:
            shutil.rmtree(directory, ignore_errors=True)


def _run(argv, extracted):
    if any(a in ("-h", "--help") for a in argv[1:]):
        print((globals().get("__doc__") or "").strip())
        return 0
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_der_public_key
    except ImportError:
        _say("UNABLE_TO_RUN: the 'cryptography' package is required (pip install cryptography)")
        return 2
    crypto = {
        "ed25519_public_key_cls": Ed25519PublicKey,
        "invalid_signature_error": InvalidSignature,
        "unsupported_algorithm_error": UnsupportedAlgorithm,
        "load_der_public_key": load_der_public_key,
        "ecdsa_sha256": ec.ECDSA(hashes.SHA256()),
    }

    # --anchors PATH, --archive-export, --tsa-ca-cert PATH (repeatable),
    # --sth-public-key HEX are optional flags, stripped out before the
    # positional packet_dir argument is resolved -- any can appear
    # anywhere in argv.
    positional = []
    anchors_path = None
    archive_export_mode = False
    tsa_ca_cert_paths = []
    sth_public_key_hex = None
    receipt_public_key_pin = None
    settlement_key_pin = None
    receipt_keyring_path = None
    checkpoint_hash = None
    args = list(argv[1:])
    while args:
        arg = args.pop(0)
        if arg == "--anchors":
            if not args:
                _say("UNABLE_TO_RUN: --anchors requires a path argument")
                return 2
            anchors_path = args.pop(0)
        elif arg == "--archive-export":
            archive_export_mode = True
        elif arg == "--tsa-ca-cert":
            if not args:
                _say("UNABLE_TO_RUN: --tsa-ca-cert requires a path argument")
                return 2
            tsa_ca_cert_paths.append(args.pop(0))
        elif arg == "--sth-public-key":
            if not args:
                _say("UNABLE_TO_RUN: --sth-public-key requires a hex-encoded public key argument")
                return 2
            sth_public_key_hex = args.pop(0)
        elif arg == "--settlement-public-key":
            if not args:
                _say("UNABLE_TO_RUN: --settlement-public-key requires a hex-encoded public key argument")
                return 2
            settlement_key_pin = args.pop(0)
        elif arg == "--receipt-public-key":
            if not args:
                _say("UNABLE_TO_RUN: --receipt-public-key requires a hex-encoded public key argument")
                return 2
            receipt_public_key_pin = args.pop(0)
        elif arg == "--receipt-keyring":
            if not args:
                _say("UNABLE_TO_RUN: --receipt-keyring requires a path argument")
                return 2
            receipt_keyring_path = args.pop(0)
        elif arg == "--checkpoint":
            value = args.pop(0).strip().lower() if args else ""
            if len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
                _say("UNABLE_TO_RUN: --checkpoint requires a 64-character hex ledger event hash")
                return 2
            checkpoint_hash = value
        else:
            positional.append(arg)

    receipt_keyring = None
    if receipt_keyring_path is not None:
        if receipt_public_key_pin:
            _say("UNABLE_TO_RUN: pass either --receipt-keyring or --receipt-public-key, not both")
            return 2
        try:
            receipt_keyring = load_receipt_keyring(receipt_keyring_path)
        except (OSError, ValueError) as exc:
            _say("UNABLE_TO_RUN: unreadable --receipt-keyring %s: %s" % (receipt_keyring_path, exc))
            return 2

    if positional:
        try:
            base = resolve_packet_base(positional[0], extracted)
        except UnsafeZipError as exc:
            _say("VERIFICATION FAILED")
            _say("  %s: %s" % (exc.code, exc))
            return 1
        except ValueError as exc:
            # Same "VERIFICATION FAILED" + exit 1 shape as an unreadable
            # packet below (a bad path IS an unreadable packet) -- never
            # exit 2, which this file reserves for a missing 'cryptography'
            # dependency, an environment problem unrelated to the packet.
            _say("VERIFICATION FAILED")
            _say("  UNREADABLE_PACKET: %s" % exc)
            return 1
    else:
        base = Path(__file__).resolve().parent

    # Auto-detected from the packet's own manifest.json unless the caller
    # already forced the mode with --archive-export -- an inspector who
    # never heard of that flag still gets the right checks.
    if not archive_export_mode and detect_archive_export(base):
        archive_export_mode = True

    if archive_export_mode and checkpoint_hash is not None:
        _say("UNABLE_TO_RUN: --checkpoint applies to a dispute evidence packet, not an archive export")
        return 2

    if archive_export_mode:
        # A different artifact type (an AS 1215 archive engagement
        # export), not a money-action dispute
        # packet: a separate verification path, not folded into the
        # flow below, since the two share no manifest shape.
        ok, export_failures = verify_archive_export(
            base, tsa_ca_cert_paths=tsa_ca_cert_paths or None, sth_public_key_hex=sth_public_key_hex, crypto=crypto,
        )
        if not ok:
            _say("VERIFICATION FAILED")
            for failure in export_failures:
                _say("  " + failure)
            return 1
        archive_notes = describe_unchecked_archive_content(base)
        _say("VERIFIED (archive export): ledger chain intact, workpaper set matches attestation")
        # Named either way -- a check this mode CAN run but didn't (no
        # trust root supplied) must say so by name, not just omit the
        # positive line. Silence here reads as "nothing more to check,"
        # which is false: these are independent-witness checks this
        # export cannot self-certify (a fabricated pack can always ship
        # a public key that matches its own embedded receipt), so their
        # absence is a real, relevant gap for the reader to close by
        # obtaining the real trust root out of band -- never something
        # this tool can silently paper over.
        if tsa_ca_cert_paths:
            _say("  RFC 3161 timestamp verified against the supplied CA bundle")
        else:
            _say("  RFC 3161 timestamp NOT verified -- no --tsa-ca-cert given (get the TSA's CA cert out of band)")
        if sth_public_key_hex:
            _say("  SCITT transparency receipt verified against the supplied public key")
        else:
            _say(
                "  SCITT transparency receipt NOT verified -- no --sth-public-key given "
                "(get the deployment's public key out of band, e.g. its /.well-known/actaseal-keys.json "
                "while it is live -- never trust a copy embedded in this pack itself)"
            )
        for note in archive_notes:
            _say("  " + note)
        return 0
    failures = []
    try:
        manifest, receipt, events = load_packet(base)
    except Exception as exc:
        _say("VERIFICATION FAILED")
        _say("  UNREADABLE_PACKET: %s" % exc)
        return 1

    verify_offline_verifier_digest(manifest, failures)
    verify_ledger_root_version(base, failures)
    verify_events(manifest, events, failures)
    receipt_key_status = None
    keyless = False
    if checkpoint_hash is None:
        if receipt_keyring is not None:
            receipt_key_status = verify_receipt_with_keyring(manifest, receipt, events, failures, crypto, receipt_keyring)
        else:
            verify_receipt(manifest, receipt, events, failures, crypto)
        verify_receipt_key_binding(manifest, receipt, failures, receipt_public_key_pin)
    else:
        # Same checks, with the ones about the signature and its key
        # set to one side: a checkpoint may stand in for those, and for
        # nothing else.
        receipt_failures = []
        if receipt_keyring is not None:
            receipt_key_status = verify_receipt_with_keyring(
                manifest, receipt, events, receipt_failures, crypto, receipt_keyring
            )
        else:
            verify_receipt(manifest, receipt, events, receipt_failures, crypto)
        verify_receipt_key_binding(manifest, receipt, receipt_failures, receipt_public_key_pin)
        key_failures = [f for f in receipt_failures if f.split(":", 1)[0] in CHECKPOINT_CAN_STAND_IN_FOR]
        failures.extend(f for f in receipt_failures if f not in key_failures)
        caller_supplied_key = bool(receipt_public_key_pin) or receipt_keyring is not None
        checkpoint_failures = verify_checkpoint(receipt, manifest, events, checkpoint_hash, need_content=bool(key_failures))
        if key_failures and (caller_supplied_key or checkpoint_failures):
            # The caller's own key says no, or the chain cannot carry
            # it: the signature failure stands.
            failures.extend(key_failures)
        elif key_failures:
            keyless = True
        failures.extend(checkpoint_failures)
    checkpoint_notes = verify_continuity_checkpoint(base, receipt, failures, crypto, sth_public_key_hex)
    verify_authentication_docs(receipt, events, base, failures)
    verify_scope_conformance(manifest, receipt, events, failures)
    verify_approver_snapshot(manifest, receipt, events, failures)
    verify_approval_manifestation(receipt, events, failures)
    verify_ledger_head_anchor(base, failures, anchors_path)
    notes = verify_settlement_anchor(manifest, receipt, failures, crypto, settlement_key_pin)
    notes.append(SETTLEMENT_SIGNED_DOCS_NOTE)
    notes = checkpoint_notes + notes + describe_unchecked_content(base, manifest, receipt)
    if not failures:
        notes = describe_events_after_receipt(events, receipt, checkpoint_hash) + notes

    if failures:
        _say("VERIFICATION FAILED")
        for failure in failures:
            _say("  " + failure)
        return 1
    if keyless:
        _say("VERIFIED (chain only): %d ledger events, chain intact, receipt recorded under the checkpoint" % len(events))
        _say("  action_id: %s" % manifest.get("action_id"))
        _say("  decision: %s (%s)" % (receipt.get("decision"), receipt.get("reason_code")))
        _say(
            "  CHAIN_VERIFIED_KEY_UNKNOWN: the receipt signature was NOT verified (%s). This result rests on "
            "the checkpoint you supplied, %s: it is in this packet's unbroken chain at or after the receipt's "
            "ledger entry, and an event under it records this receipt's hash."
            % ("; ".join(f.split(":", 1)[0] for f in key_failures), checkpoint_hash)
        )
        for note in notes:
            _say("  " + note)
        return 0
    _say("VERIFIED: %d ledger events, receipt signature valid, chain intact" % len(events))
    _say("  action_id: %s" % manifest.get("action_id"))
    _say("  decision: %s (%s)" % (receipt.get("decision"), receipt.get("reason_code")))
    if checkpoint_hash is not None:
        _say("  checkpoint %s is in the chain at or after this receipt's ledger entry" % checkpoint_hash)
    if receipt_key_status is not None:
        _say(
            "  %s: receipt signed under key_id %r, checked against --receipt-keyring"
            % (receipt_key_status, receipt.get("key_id"))
        )
    elif receipt_public_key_pin:
        _say("  receipt key matches --receipt-public-key (checked against the key you supplied)")
    else:
        _say(
            "  receipt key NOT checked against an independent key -- no --receipt-public-key given. "
            "The signature was checked against the key this packet itself declares: %s. "
            "Compare it with the operator's published key out of band; a packet re-signed "
            "end to end with another key is internally consistent." % manifest.get("receipt_public_key_hex")
        )
    for note in notes:
        _say("  " + note)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
