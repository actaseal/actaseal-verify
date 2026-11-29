import importlib.util
from pathlib import Path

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
