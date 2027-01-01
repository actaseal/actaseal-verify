# Changelog

The version history as it is, including where the numbering does not
line up. Nothing here has been renumbered or retagged.

## How the numbers came to be

- The package was first uploaded to PyPI as version `1.0.0` on
  2026-07-20, before this repository had any tag. In git there is
  no `v1.0.0` tag.
- Git tags then started lower, at `v0.1.0`, and counted up to `v0.2.2`.
  Throughout that time the package metadata in the repository still said
  `1.0.0`.
- On 2026-10-12 the repository's package metadata was brought in line
  with what PyPI already had: the next version after PyPI's `1.0.0` is
  `1.0.1`, and from there the tag and the package version are the same
  number.

So `v0.2.2` and `v1.0.1` are consecutive, made the same day, and
`1.0.x` is later than every `0.x` tag.

## 1.1.1

Not yet tagged. See
[docs/release-notes/1.1.1.md](docs/release-notes/1.1.1.md).

- `verify.py` has rules for the members of an intent mandate
  (`amount_max_minor`, `allowed_merchant_refs`, `allowed_categories`,
  `allowed_rails`, `not_before`, `not_after`, `max_count`,
  `extra_constraints`). Versions 1.0.3 and 1.1.0 failed a genuine packet
  with such a scope as `SCOPE_UNDERIVABLE`. `null` means no limit.

## 1.1.0

Tagged `v1.1.0` on 2026-12-28. The GitHub release and the PyPI upload follow by hand. See
[docs/release-notes/1.1.0.md](docs/release-notes/1.1.0.md).

- New `verify_outcome.py`: checks outcome records (`actaseal.outcome-record.v1`),
  the statement signed by the party that settled, refused or reversed an action.
  Pinned key required, approval and receipt bound by file digest, amount checked
  against the approval limit and the receipt, `supersedes` chains with fork and
  gap detection. Vectors in `conformance/vectors/outcome_record_v1/`.
  An earlier chain record in another currency fails
  `OUTCOME_CURRENCY_MISMATCH`.
- A refusal is kept apart from a missing outcome: an empty execution receipt
  fails `OUTCOME_RECEIPT_MISSING`, a refused record may only be the first in a
  chain (`OUTCOME_CHAIN_ORDER`), and a refused record's currency must match the
  approval (`OUTCOME_CURRENCY_MISMATCH`). Vectors add a refused-at-settlement
  case and a declined-before-submission case.
- `verify_receipt.py --checkpoint` recomputes the ledger events and requires one
  of them to record the receipt's own hash. Earlier versions did neither.
- `verify.py` refuses content no hash covers (`UNBOUND_EVENT_FIELD`,
  `DUPLICATE_JSON_KEY`, `CHAIN_START_MISSING`) and names content it did not
  check. Its body changed, so `verifier_sha256` changed.
- Stricter input checks in every verifier. See "Stricter checks" in
  [docs/release-notes/1.1.0.md](docs/release-notes/1.1.0.md).
- Added `conformance/external/sencor_2026-11-23/`: four packets built to
  -02 by Darren Wright (Sencor), kept byte-for-byte as received, with
  pinned file hashes and expected results (`tests/test_sencor_external_vectors_v1.py`).
  The 150 EUR scope pair verifies (honest) and fails with
  `SCOPE_REDERIVATION_MISMATCH` (over limit); the merchant pair fails
  closed with `SCOPE_UNDERIVABLE (merchant)` for both packets until a draft
  names the scope members.

## 1.0.3

Tagged `v1.0.3` and published to PyPI on 2026-11-29. See
[docs/release-notes/1.0.3.md](docs/release-notes/1.0.3.md).

- `verify.py` re-derives the scope verdict from the recorded
  `intent_scope` and `executed_action`, as
  draft-xg-payment-dispute-profile-02 s8.2 requires, instead of only
  comparing recorded values (`SCOPE_REDERIVATION_MISMATCH`,
  `SCOPE_UNDERIVABLE`). Reported by Darren Wright (Sencor).
- Conformance: the pinned-digest vector regenerated; JS parity manifest
  regenerated.

## 1.0.2

Tagged `v1.0.2` on 2026-11-22. See
[docs/release-notes/1.0.2.md](docs/release-notes/1.0.2.md).

- `verify.py --checkpoint HEX`: a keyless check for full packets.
- The settlement anchor is bound: its `mandate_hash` must equal the receipt's, an `anchor_signature` is checked, `--settlement-public-key` pins its key, and what a packet alone cannot show is printed with every `VERIFIED` result.
- A continuity checkpoint's key is pinned with `--sth-public-key` in dispute packets too; without a pin, `VERIFIED` names the self-asserted key (`CHECKPOINT_KEY_NOT_PINNED`); a consistency proof must end at the signed tree head.
- `verify.py` refuses small-order, mixed-order and non-canonical Ed25519 public keys and signature R values by itself, before the cryptography library is asked.
- Source comments and help text describe each check in this
  repository's own terms.
- Conformance: new `packet_checkpoint` vectors; the pinned-digest vector
  regenerated.
- `CITATION.cff`; the README installs from PyPI and cites the concept
  DOI.

## Tags and where each was published

| Git tag | Date | GitHub release | PyPI `actaseal-verify` | Zenodo |
|---|---|---|---|---|
| (none) | 2026-07-20 | no | `1.0.0` | no |
| `v0.1.0` | 2026-09-21 | yes | no | no |
| `v0.2.0` | 2026-10-05 | no | no | no |
| `v0.2.1` | 2026-10-05 | no | no | no |
| `v0.2.2` | 2026-10-12 | yes | no | 10.5281/zenodo.23309308 |
| `v1.0.1` | 2026-10-12 | yes | `1.0.1` | 10.5281/zenodo.23309816 |
| `v1.0.2` | 2026-11-22 | not recorded here | `1.0.2` (as reported by a third-party run against PyPI 1.0.2) | not recorded here |
| `v1.0.3` | 2026-11-29 | yes | `1.0.3` | 10.5281/zenodo.24655212 |
| `v1.1.0` | 2026-12-28 | to follow | to follow | not recorded here |

All archived versions: concept DOI 10.5281/zenodo.23309307.

## What each tag was

Taken from the commits between tags.

- `v1.0.1`: package metadata renamed to `actaseal-verify` and numbered
  to follow PyPI; README citation. No verifier change from `v0.2.2`.
- `v0.2.2`: receipt key binding and `--receipt-public-key`;
  `--receipt-keyring` (a receipt signed under a rotated-out key told
  apart from a forged one); `-h`/`--help`; browser verifier key
  pinning; Zenodo metadata. The first archived version.
- `v0.2.1`: the structured result of `verify_receipt.py` gained
  `outcome`, `exit_code` and `failed_checks`.
- `v0.2.0`: browser verifier; a `.zip` packet accepted directly;
  archive-export mode detected automatically; `verify_seal.py`;
  structured result for `verify_receipt.py` (`--emit-result`);
  deterministic conformance vectors.
- `v0.1.0`: first tagged offline verifier, with demo packets,
  conformance vectors and the keyless mode of `verify_receipt.py`.
