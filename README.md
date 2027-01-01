# ERC-XXXX — Verifiable Abstention and Evidence Binding

Draft ERC **Verifiable Abstention and Evidence Binding** — a minimal verdict-receipt
extension that makes non-action (abstention, hold) and evidence-bound verdicts verifiable
for agent commerce.

- Discussion: [Draft ERC-XXXX — feedback and co-authors welcome](https://ethereum-magicians.org/t/draft-erc-xxxx-verifiable-abstention-and-evidence-binding-feedback-and-co-authors-welcome/30939) (Ethereum Magicians topic #30939)
- Author: Minik Kim (@minikwave)
- Status: Draft
- License: CC0-1.0

## v3.1.0-draft package — 2027-01-01

The package is in [`package/`](package/) and attached to the
[`v3.1.0-draft` release](https://github.com/minikwave/erc-xxxx/releases/tag/v3.1.0-draft):

- 19-field `VerdictReceipt`; **51 vectors (V01–V51)** — V39–V51 fold in the thirteen
  extra inputs X01–X13 of the Baby Blue Viper conformance checker (commit `83d4972`).
- Receipt and attestation signatures: the Python verifier now recovers the signer and
  enforces low-s; new `REJECT` reason `InvalidSignature` and the fixed nine-label
  `attestationCheck.reason` table.
- Foundry: 20 tests passed (X04 wrong signer, X05 high-s → `InvalidSignature`).
- Verify:

```sh
sha256sum -c MANIFEST.sha256     # 22 OK
python3 -I -S -B test-vectors/verify-vectors-v3.1.py
# expected: vectors: 51
# OK: all 51 digests and receipt signatures (low-s ECDSA recovery), structural rules, policy field, attestation checks (signature included), evidence rule/finality, effective verdicts and coverage match
```

See [`package/README.md`](package/README.md) and
[`package/CHANGELOG-v3-to-v3.1.md`](package/CHANGELOG-v3-to-v3.1.md).

## Previous: v3.0.0-draft package — 2027-01-01

The v3.0.0-draft package (19-field receipt, 38 vectors V01–V38) remains at tag
[`v3.0.0-draft`](https://github.com/minikwave/erc-xxxx/tree/v3.0.0-draft/package) and in its
[release](https://github.com/minikwave/erc-xxxx/releases/tag/v3.0.0-draft).

## Previous: v2 draft package — 2026-12-25

The v2 package (17-field receipt, 18 vectors) remains at tag
[`v2-draft`](https://github.com/minikwave/erc-xxxx/tree/v2-draft/package) and in its
[release](https://github.com/minikwave/erc-xxxx/releases/tag/v2-draft).
Every v2 digest is void in v3.

## License

CC0-1.0 — see [LICENSE](LICENSE).
