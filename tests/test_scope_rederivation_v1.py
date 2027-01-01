import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("verify_mod", ROOT / "verify.py")
verify = importlib.util.module_from_spec(spec)
spec.loader.exec_module(verify)

ACTION_ID = "urn:example:action:payment-1"


def _run(intent_scope, executed_action, verdict="IN_SCOPE", breach_dims=(), action_type="payment"):
    scope_hash = verify.canonical_hash(intent_scope)
    action_hash = verify.canonical_hash(executed_action)
    event = {
        "event_type": "ScopeEvaluated",
        "action_id": ACTION_ID,
        "action_type": action_type,
        "tenant_id": "t1",
        "payload": {
            "verdict": verdict,
            "breach_dimensions": list(breach_dims),
            "intent_scope": intent_scope,
            "executed_action": executed_action,
            "scope_hash": scope_hash,
            "action_hash": action_hash,
        },
    }
    result = {
        "verdict": verdict,
        "breaches": [{"dimension": d} for d in breach_dims],
        "scope_hash": scope_hash,
        "action_hash": action_hash,
    }
    headline = "in_scope" if verdict == "IN_SCOPE" else "BREACH:" + ",".join(breach_dims)
    manifest = {"action_id": ACTION_ID, "scope_conformance_headline": headline}
    failures = []
    verify.verify_scope_conformance(manifest, {"scope_conformance": result}, [event], failures)
    return failures


SCOPE = {"action_types": ["payment"], "currency": "EUR", "max_amount_minor": 15000}


def test_honest_in_scope_passes():
    assert _run(SCOPE, {"amount_minor": 12000, "currency": "EUR"}) == []


def test_over_limit_recorded_in_scope_fails():
    # Reported by Darren Wright (Sencor): 200.00 EUR executed against a
    # 150.00 EUR scope, still recording IN_SCOPE, used to verify.
    failures = _run(SCOPE, {"amount_minor": 20000, "currency": "EUR"})
    assert any(f.startswith("SCOPE_REDERIVATION_MISMATCH") and "amount" in f for f in failures)


def test_wrong_currency_recorded_in_scope_fails():
    failures = _run(SCOPE, {"amount_minor": 100, "currency": "USD"})
    assert any(f.startswith("SCOPE_REDERIVATION_MISMATCH") and "currency" in f for f in failures)


def test_wrong_action_type_recorded_in_scope_fails():
    failures = _run(SCOPE, {"amount_minor": 100, "currency": "EUR"}, action_type="refund")
    assert any(f.startswith("SCOPE_REDERIVATION_MISMATCH") and "action_type" in f for f in failures)


def test_breach_recorded_but_inputs_in_scope_fails():
    failures = _run(SCOPE, {"amount_minor": 100, "currency": "EUR"}, verdict="BREACH", breach_dims=["amount"])
    assert any(f.startswith("SCOPE_REDERIVATION_MISMATCH") for f in failures)


def test_honest_breach_passes():
    assert _run(SCOPE, {"amount_minor": 20000, "currency": "EUR"}, verdict="BREACH", breach_dims=["amount"]) == []


def test_decimal_amount_shape():
    scope = {"action_types": ["refund_request"], "max_amount": "5000.00", "tenant_id": "t1"}
    assert _run(scope, {"action_type": "refund_request", "amount": "1200.00"}, action_type="refund_request") == []
    failures = _run(scope, {"action_type": "refund_request", "amount": "5000.01"}, action_type="refund_request")
    assert any(f.startswith("SCOPE_REDERIVATION_MISMATCH") for f in failures)


def test_unknown_scope_key_fails_closed():
    scope = dict(SCOPE, merchant_allowlist=["m1"])
    failures = _run(scope, {"amount_minor": 100, "currency": "EUR"})
    assert any(f.startswith("SCOPE_UNDERIVABLE") and "merchant_allowlist" in f for f in failures)


def test_missing_executed_amount_fails_closed():
    failures = _run(SCOPE, {"currency": "EUR"})
    assert any(f.startswith("SCOPE_UNDERIVABLE") for f in failures)


NO_LIMITS = {
    "amount_max_minor": None, "currency": None, "allowed_merchant_refs": None, "allowed_categories": None,
    "allowed_rails": None, "not_before": None, "not_after": None, "max_count": None, "extra_constraints": None,
}
EXECUTED = {
    "amount_minor": 12000, "currency": "EUR", "merchant_ref": "m1", "category": "travel", "rail": "ap2",
    "settled_at": "2026-12-20T10:00:00+00:00", "sequence_index": 0, "extra_observed": {"card": "c1"},
}
LIMITS = {
    "amount_max_minor": 15000, "currency": "EUR", "allowed_merchant_refs": ["m1", "m2"],
    "allowed_categories": ["travel"], "allowed_rails": ["ap2"], "not_before": "2026-12-01T00:00:00Z",
    "not_after": "2026-12-31T00:00:00+05:30", "max_count": 1, "extra_constraints": {"card": "c1"},
}


def test_every_mandate_member_in_scope_passes():
    assert _run(LIMITS, EXECUTED) == []


def test_a_null_member_is_no_limit():
    assert _run(NO_LIMITS, EXECUTED) == []
    assert _run(dict(NO_LIMITS, amount_max_minor=15000), EXECUTED) == []


@pytest.mark.parametrize("member, value, dimension", [
    ("amount_minor", 15001, "amount"),
    ("currency", "USD", "currency"),
    ("merchant_ref", "m3", "merchant_ref"),
    ("category", "food", "category"),
    ("rail", "card", "rail"),
    ("settled_at", "2026-11-30T23:59:59+00:00", "validity_window"),
    ("settled_at", "2026-12-30T18:30:01+00:00", "validity_window"),
    ("sequence_index", 1, "count"),
    ("extra_observed", {"card": "c2"}, "constraint:card"),
    ("extra_observed", {}, "constraint:card"),
    ("merchant_ref", None, "merchant_ref"),
    ("settled_at", None, "validity_window"),
])
def test_each_member_outside_its_limit_is_a_breach(member, value, dimension):
    executed = dict(EXECUTED, **{member: value})
    failures = _run(LIMITS, executed)
    assert any(f.startswith("SCOPE_REDERIVATION_MISMATCH") and dimension in f for f in failures), failures
    assert _run(LIMITS, executed, verdict="BREACH", breach_dims=[dimension]) == []


@pytest.mark.parametrize("scope, executed", [
    (dict(LIMITS, not_after="2026-12-31T00:00:00"), EXECUTED),
    (dict(LIMITS, allowed_rails="ap2"), EXECUTED),
    (dict(LIMITS, max_count=True), EXECUTED),
    (dict(LIMITS, amount_max_minor=150.5), EXECUTED),
    (dict(LIMITS, extra_constraints=["card"]), EXECUTED),
    (LIMITS, dict(EXECUTED, settled_at="yesterday")),
    (LIMITS, dict(EXECUTED, amount_minor=True)),
    (LIMITS, {k: v for k, v in EXECUTED.items() if k != "merchant_ref"}),
    (dict(NO_LIMITS, some_new_limit=None), EXECUTED),
])
def test_what_cannot_be_read_is_underivable_never_a_pass(scope, executed):
    assert any(f.startswith("SCOPE_UNDERIVABLE") for f in _run(scope, executed))
