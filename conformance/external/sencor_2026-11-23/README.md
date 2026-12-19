# External vectors: Sencor run of 23 November 2026

Four dispute packets built to draft-xg-payment-dispute-profile-02 by
Darren Wright, Sencor (https://www.sencor.ai), and contributed for use as
end-to-end vectors. Thank you to Sencor. Every value is synthetic: keys from
fixed test seeds, fixed times, no real payment.

The packets are kept byte-for-byte as received (zip sha256 values below).
They live outside `conformance/vectors/` because they are not produced by
`generate_vectors.py`.

| Directory | Case | Zip received (sha256) | Result with this verifier |
|---|---|---|---|
| `scope150_honest` | 120.00 EUR against a scope of at most 150.00 EUR; records IN_SCOPE (true) | `bcb7443e422a7a46d0449e07e5d2005588689a35d9a3aa51b6c806f8399a5d18` | VERIFIED, exit 0 |
| `scope100_over_limit` | 120.00 EUR against at most 100.00 EUR; records IN_SCOPE (false) | `bca1e2168e49122c52cb8779e59fdd6bcc9cbf309c66ac09440e386da898ac86` | `SCOPE_REDERIVATION_MISMATCH ... BREACH:amount`, exit 1 |
| `merchant_honest` | 120.00 EUR against at most 150.00 EUR with a `merchant` scope member; records IN_SCOPE (true) | `bab4dc915086e63cf983d0b7216384ffd8228fb17da866484a618f095cb5a045` | `SCOPE_UNDERIVABLE (merchant)`, exit 1 (fail closed) |
| `merchant_over_limit` | 200.00 EUR against the same scope; records IN_SCOPE (false) | `f955d756d02d17fca93ae2ad03b525b809ee325298479ea704e62602853ee895` | `SCOPE_UNDERIVABLE (merchant)`, exit 1 (fail closed) |

The first pair tests -02 Section 8.2 (the scope verdict is re-derived by the
verifier). The merchant pair records today's fail-closed result: -02 does not
name the scope members, so the verifier refuses a scope member it does not
know, the honest packet included. When a later draft names the members and
the verifier learns `merchant`, the expected result for the merchant pair
changes to VERIFIED for the honest packet and a scope breach on the amount
for the over-limit packet.

Run:

```
python verify.py conformance/external/sencor_2026-11-23/scope150_honest \
  --receipt-public-key 8b7e6e451cf44b757ede21fc85c1f2a388c79e16c27060e2c7e68833bc680032 \
  --settlement-public-key c3e01532961be1be965bf95c1d3ac1e9b43a473bc2a1209926adddf22cef629c
```

Per-file sha256 values are pinned in `files.sha256` and checked by
`tests/test_sencor_external_vectors_v1.py`.
