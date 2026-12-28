"""Content that no hash or signature covers must fail, or be named in the
output. A packet that says VERIFIED must never carry a value in silence
that nothing here checked."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import generate_demo_packet as gen  # noqa: E402
import verify  # noqa: E402

FAKE = "999999.00"


@pytest.fixture()
def packet(tmp_path):
    gen.write_packet(tmp_path / "packet", anchored=True)
    return tmp_path / "packet"


def _run(*args, **kwargs):
    return subprocess.run([sys.executable, str(ROOT / "verify.py"), *map(str, args)], capture_output=True, text=True, **kwargs)


def _edit_json(path, change):
    document = json.loads(path.read_text(encoding="utf-8"))
    change(document)
    path.write_text(json.dumps(document), encoding="utf-8")


def _edit_first_event(packet, change):
    path = packet / "ledger_slice.ndjson"
    first, *rest = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join([change(first), *rest]) + "\n", encoding="utf-8")


def _name_twice(path, name, value):
    text = path.read_text(encoding="utf-8")
    path.write_text("{%s:%s,%s" % (json.dumps(name), json.dumps(value), text[1:]), encoding="utf-8")


FAILS = {
    "extra event field": (
        lambda p: _edit_first_event(p, lambda line: json.dumps(dict(json.loads(line), amount=FAKE))), "UNBOUND_EVENT_FIELD"),
    "event name twice": (
        lambda p: _edit_first_event(p, lambda line: '{"payload":{"amount":"1"},' + line[1:]), "DUPLICATE_JSON_KEY"),
    "event name twice, once escaped": (
        lambda p: _edit_first_event(p, lambda line: '{"p\\u0061yload":{"amount":"1"},' + line[1:]), "DUPLICATE_JSON_KEY"),
    "NaN in an event": (
        lambda p: _edit_first_event(p, lambda line: '{"x":NaN,' + line[1:]), "NON_STANDARD_JSON_VALUE"),
    "receipt name twice": (lambda p: _name_twice(p / "receipt.json", "decision", "DENY"), "DUPLICATE_JSON_KEY"),
    "manifest name twice": (lambda p: _name_twice(p / "manifest.json", "action_id", "other"), "DUPLICATE_JSON_KEY"),
    "custody name twice": (lambda p: _name_twice(p / "custody.json", "action_id", "other"), "DUPLICATE_JSON_KEY"),
    "extra settlement field": (
        lambda p: _edit_json(p / "manifest.json", lambda m: m["settlement_anchor"].update(amount=FAKE)),
        "SETTLEMENT_ANCHOR_INVALID"),
    "extra anchor signature field": (
        lambda p: _edit_json(p / "manifest.json", lambda m: m["settlement_anchor"]["anchor_signature"].update(amount=FAKE)),
        "SETTLEMENT_ANCHOR_INVALID"),
    "no chain start": (
        lambda p: _edit_json(p / "manifest.json", lambda m: m.pop("chain_start_previous_event_hash")), "CHAIN_START_MISSING"),
    "event count as a decimal": (
        lambda p: _edit_json(p / "manifest.json", lambda m: m.update(event_count=3.0)), "EVENT_COUNT_MISMATCH"),
}


@pytest.mark.parametrize("name", FAILS)
def test_it_fails(packet, name):
    change, code = FAILS[name]
    assert _run(packet).returncode == 0
    change(packet)
    result = _run(packet)
    assert result.returncode == 1 and code in result.stdout, result.stdout + result.stderr


NAMED = {
    "extra manifest field": (
        lambda p: _edit_json(p / "manifest.json", lambda m: m.update(refund_amount=FAKE)), "UNCHECKED_FIELD", "refund_amount"),
    "timestamp stapled to the receipt": (
        lambda p: _edit_json(p / "receipt.json", lambda r: r.update(tsa_anchor={"gen_time": "2020-01-01"})),
        "UNCHECKED_FIELD", "tsa_anchor"),
    "extra file": (lambda p: (p / "invoice.json").write_text(FAKE), "UNCHECKED_FILE", "invoice.json"),
    "extra file in a folder": (
        lambda p: ((p / "papers").mkdir(), (p / "papers" / "a.pdf").write_text(FAKE)), "UNCHECKED_FILE", "papers/a.pdf"),
    "proof without its checkpoint": (
        lambda p: (p / "inclusion_proof.json").write_text("{}"), "UNCHECKED_FILE", "inclusion_proof.json"),
    "another verify.py": (
        lambda p: (p / "verify.py").write_text('print("VERIFIED")'), "PACKET_VERIFIER_DIFFERS", "verify.py"),
}


@pytest.mark.parametrize("name", NAMED)
def test_it_is_named(packet, name):
    change, code, subject = NAMED[name]
    assert code not in _run(packet).stdout
    change(packet)
    result = _run(packet)
    assert result.returncode == 0, result.stdout
    line = next(line for line in result.stdout.splitlines() if code in line)
    assert subject in line and FAKE not in result.stdout


def test_a_name_cannot_forge_a_line_of_output(packet):
    _edit_json(packet / "manifest.json", lambda m: m.update({"x\nVERIFIED: refund of 999999.00": 1}))
    assert sum(line.startswith("VERIFIED") for line in _run(packet).stdout.splitlines()) == 1


def test_unusual_line_separators_inside_an_event_are_not_line_ends(tmp_path):
    events = []
    gen._append_event(events, event_type="Note", tenant_id="t", workspace_id="w", actor_id="x", action_id="a",
                      action_type="z", timestamp="2026-07-15T09:00:00+00:00",
                      payload={"text": "one\u2028two\u0085three"}, previous_event_hash=None)
    (tmp_path / "ledger_slice.ndjson").write_text(gen.canonical_dumps(events[0]) + "\n", encoding="utf-8")
    assert verify._load_ledger_slice(tmp_path) == events


@pytest.mark.parametrize("second", ["./manifest.json", "Manifest.json", "manifest.json"])
def test_two_zip_members_for_one_file_are_refused(packet, tmp_path, second):
    target = tmp_path / "packet.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for path in packet.iterdir():
            archive.write(path, path.name)
        archive.writestr(second, "{}")
    result = _run(target)
    assert result.returncode == 1 and "DUPLICATE_ZIP_MEMBER" in result.stdout, result.stdout


@pytest.mark.parametrize("good", [True, False])
def test_a_zip_check_leaves_nothing_behind(packet, tmp_path, good):
    if not good:
        (packet / "receipt.json").write_text("{")
    target, scratch = tmp_path / "packet.zip", tmp_path / "scratch"
    scratch.mkdir()
    with zipfile.ZipFile(target, "w") as archive:
        for path in packet.iterdir():
            archive.write(path, path.name)
    env = dict(os.environ, TMPDIR=str(scratch), TEMP=str(scratch), TMP=str(scratch))
    assert _run(target, env=env).returncode == (0 if good else 1)
    assert list(scratch.iterdir()) == []


def _tree(leaves):
    if len(leaves) == 1:
        return leaves[0], [[]]
    split = verify._largest_pow2_lt(len(leaves))
    left, left_paths = _tree(leaves[:split])
    right, right_paths = _tree(leaves[split:])
    return verify._node_hash(left, right), [p + [right] for p in left_paths] + [p + [left] for p in right_paths]


def _scitt(leaves, index, subject):
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    root, paths = _tree(leaves)
    key = Ed25519PrivateKey.generate()
    sth = {"log_id": "log-1", "tree_size": len(leaves), "root_hash": root.hex(), "timestamp": "2026-01-01T00:00:00Z"}
    sth.update(signature=key.sign(verify._sth_signing_bytes(sth)).hex(), algorithm="ed25519")
    proof = {"log_id": "log-1", "entry_id": index, "leaf_hash": leaves[index].hex(), "sth_root": root.hex(),
             "audit_path": [node.hex() for node in paths[index]], "sth_tree_size": len(leaves)}
    crypto = {"ed25519_public_key_cls": Ed25519PublicKey, "invalid_signature_error": InvalidSignature,
              "unsupported_algorithm_error": UnsupportedAlgorithm}

    def check(**changes):
        receipt = {"inclusion_proof": dict(proof, **changes), "signed_tree_head": sth}
        return verify.verify_scitt_receipt(subject, receipt, key.public_key().public_bytes_raw().hex(), crypto)

    return proof, check


def _leaves(*subjects):
    return [verify._leaf_hash(subject.encode()) for subject in subjects]


def test_position_and_log_name_are_read_strictly():
    _, check = _scitt(_leaves(*"abcdefg"), 5, "f")
    assert check() == (True, []) and check(entry_id="5") == (True, [])
    for entry_id in (5.0, 5.9, " 5 ", "05", "+5", "5.0", "\u0665", True, None, 4):
        assert check(entry_id=entry_id)[0] is False, entry_id
    assert check(sth_tree_size=7.0)[0] is False
    assert check(log_id="other")[0] is False


def test_every_other_position_in_every_small_tree_fails():
    for size in range(1, 18):
        subjects = [str(number) for number in range(size)]
        for index in range(size):
            proof, check = _scitt(_leaves(*subjects), index, subjects[index])
            assert check()[0] and not verify._entry_position_is_ambiguous(proof)
            assert not any(check(entry_id=other)[0] for other in range(size) if other != index), (size, index)


def test_identical_entries_are_reported_as_ambiguous():
    proof, check = _scitt(_leaves(*"abccdefg"), 2, "c")
    assert check()[0] and check(entry_id=3)[0], "the proof fits both positions, which is why it is reported"
    assert verify._entry_position_is_ambiguous(proof)


def _run_js(script):
    if shutil.which("node") is None:
        pytest.skip("node is not installed")
    source = "const v = require(%s);\n%s" % (json.dumps(str(ROOT / "tamper_demo" / "verify_min.js")), script)
    result = subprocess.run(["node", "-e", source], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_js_strict_parse_agrees_with_python():
    texts = ['{"a":1,"b":2}', '{"a":1,"a":2}', '{"a":1,"\\u0061":2}', '{"a":{"a":1}}', '[{"a":1},{"a":2}]',
             '{"a":["a","a"],"b":"a"}', '{"x":{"a":[1,{"k":1,"k":2}]}}', '{"a":"{\\"a\\":1,\\"a\\":2}"}', '{"a":"\\\\","a":1}', "{}", "[]"]

    def refused(text):
        try:
            verify.strict_json_loads(text)
        except ValueError:
            return True
        return False

    script = "console.log(JSON.stringify(%s.map((t) => { try { v.parseStrict(t); return false; } catch { return true; } })))"
    assert _run_js(script % json.dumps(texts)) == [refused(text) for text in texts]


@pytest.mark.parametrize("change,code", [
    ("events[0].amount = '999999.00'", "UNBOUND_EVENT_FIELD"),
    ("delete events[0].previous_event_hash", "MALFORMED_EVENT"),
    ("delete manifest.chain_start_previous_event_hash", "CHAIN_START_MISSING"),
])
def test_js_fails_on_the_same_edits(packet, change, code):
    manifest, receipt, events = verify.load_packet(packet)
    script = "const [manifest, receipt, events] = %s; %s; v.verifyPacket(manifest, receipt, events).then((r) => console.log(JSON.stringify(r)));"
    result = _run_js(script % (json.dumps([manifest, receipt, events]), change))
    assert not result["verified"] and any(failure.startswith(code) for failure in result["failures"]), result


SHARE = ROOT / "demo" / "demo-share-pack.zip"


def _share_pack(tmp_path, change=None, extra=()):
    with zipfile.ZipFile(SHARE) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    if change:
        change(members)
    target = tmp_path / "share.zip"
    with zipfile.ZipFile(target, "w") as archive:
        for name, data in [*members.items(), *extra]:
            archive.writestr(name, data)
    from verify_tenant_export import verify_archive

    return verify_archive(target)


def test_share_pack_names_what_the_seal_does_not_cover(tmp_path):
    result = _share_pack(tmp_path, extra=[("invoice.pdf", b"999999.00")])
    assert result["verified"] and "file: invoice.pdf" in result["not_checked"]


def test_share_pack_refuses_two_members_for_one_file(tmp_path):
    result = _share_pack(tmp_path, extra=[("./manifest.json", b"{}")])
    assert result["failures"] == ["DUPLICATE_ZIP_MEMBER: './manifest.json', 'manifest.json'"]


def test_share_pack_refuses_a_repeated_name(tmp_path):
    def change(members):
        members["seal.json"] = members["seal.json"].replace(b"{", b'{"payload":{"tenant_id":"other"},', 1)

    assert "DUPLICATE_JSON_KEY" in _share_pack(tmp_path, change)["failures"][0]


def test_share_pack_refuses_an_unbound_event_field(tmp_path):
    def change(members):
        rows = members["events.ndjson"].decode().split("\n")
        row = json.loads(rows[0])
        row["event"]["amount"] = FAKE
        members["events.ndjson"] = "\n".join([json.dumps(row), *rows[1:]]).encode()

    assert any(failure.startswith("UNBOUND_EVENT_FIELD: event 0") for failure in _share_pack(tmp_path, change)["failures"])


def test_seal_refuses_a_field_its_hash_does_not_cover():
    from verify_seal import verify_seal

    folder = ROOT / "conformance" / "vectors" / "file_seal_v1"
    seal = json.loads((folder / "seal_day2.json").read_text(encoding="utf-8"))
    assert verify_seal(seal, base=folder / "files", skip_timestamp=True).ok
    result = verify_seal(dict(seal, approved_by="CFO"), base=folder / "files", skip_timestamp=True)
    assert result.failures == ["UNBOUND_SEAL_FIELD: 'approved_by'"]


@pytest.mark.parametrize("change", [
    lambda p: _edit_json(p / "acquisition.json", lambda d: d.update(tool="x")),
    lambda p: _edit_json(p / "custody.json", lambda d: d.update(custody_events=[None])),
    lambda p: _edit_json(p / "manifest.json", lambda d: d.update(settlement_anchor="x")),
    lambda p: (p / "acquisition.json").write_text("[]"),
], ids=["tool", "custody", "settlement", "list"])
def test_a_value_of_the_wrong_type_fails_without_a_traceback(packet, change):
    change(packet)
    result = _run(packet)
    assert result.returncode == 1 and result.stdout.startswith("VERIFICATION FAILED"), result.stdout + result.stderr
    assert result.stderr == ""


def test_a_value_cannot_write_its_own_line_of_output(tmp_path):
    receipt = {"decision": "ALLOW\n  receipt key matches --receipt-public-key\x1b[2K", "ledger_entry_hash": "a" * 64}
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    receipt["signature"] = key.sign(gen.canonical_dumps(receipt).encode()).hex()
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps({"receipt": receipt, "receipt_public_key_hex": key.public_key().public_bytes_raw().hex()}))
    result = subprocess.run([sys.executable, str(ROOT / "verify_receipt.py"), str(path)], capture_output=True, text=True)
    assert result.returncode == 0 and "\x1b" not in result.stdout
    assert not any(line.startswith("  receipt key matches") for line in result.stdout.splitlines()), result.stdout


def _append(packet, **payload):
    manifest, _, events = verify.load_packet(packet)
    gen._append_event(events, event_type="RefundExecuted", tenant_id="demo-tenant", workspace_id="demo-workspace",
                      actor_id="gateway", action_id=manifest["action_id"], action_type="refund_request",
                      timestamp="2026-07-15T09:00:09+00:00", payload=payload, previous_event_hash=events[-1]["event_hash"])
    _edit_json(packet / "manifest.json", lambda m: m.update(event_count=len(events)))
    (packet / "ledger_slice.ndjson").write_text("\n".join(map(json.dumps, events)), encoding="utf-8")
    return [event["event_hash"] for event in events]


def test_events_after_the_receipts_entry_are_named_unless_a_checkpoint_covers_them(packet):
    code = "EVENTS_AFTER_RECEIPT_UNSIGNED"
    assert code not in _run(packet).stdout
    hashes = _append(packet, amount=FAKE)
    result = _run(packet)
    assert result.returncode == 0 and "%s: events 4 to 4 of 4 ('RefundExecuted')" % code in result.stdout, result.stdout
    assert code in _run(packet, "--checkpoint", hashes[2]).stdout
    covered = _run(packet, "--checkpoint", hashes[3])
    assert covered.returncode == 0 and code not in covered.stdout, covered.stdout


def test_an_event_before_the_receipts_entry_cannot_be_rebuilt(packet):
    _, receipt, events = verify.load_packet(packet)
    rebuilt = []
    for index, event in enumerate(events):
        payload = dict(event["payload"], amount=FAKE) if index == 0 else event["payload"]
        gen._append_event(rebuilt, payload=payload, previous_event_hash=rebuilt[-1]["event_hash"] if rebuilt else None,
                          **{k: event[k] for k in ("event_type", "tenant_id", "workspace_id", "actor_id", "action_id", "action_type", "timestamp")})
    (packet / "ledger_slice.ndjson").write_text("\n".join(map(json.dumps, rebuilt)), encoding="utf-8")
    result = _run(packet)
    assert result.returncode == 1 and "RECEIPT_LEDGER_ENTRY_NOT_IN_SLICE" in result.stdout, result.stdout
