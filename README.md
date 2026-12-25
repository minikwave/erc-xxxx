# ERC-XXXX — Verifiable Abstention and Evidence Binding

Draft ERC **Verifiable Abstention and Evidence Binding** — a minimal verdict-receipt
extension that makes non-action (abstention, hold) and evidence-bound verdicts verifiable
for agent commerce.

- Discussion: [Draft ERC-XXXX — feedback and co-authors welcome](https://ethereum-magicians.org/t/draft-erc-xxxx-verifiable-abstention-and-evidence-binding-feedback-and-co-authors-welcome/30939) (Ethereum Magicians topic #30939)
- Author: Minik Kim (@minikwave)
- Status: Draft
- License: CC0-1.0

## v2 draft package — 2026-12-25

The package is in [`package/`](package/) and attached to the
[`v2-draft` release](https://github.com/minikwave/erc-xxxx/releases/tag/v2-draft):

- Asset: `ERC-XXXX-v2-package-2026-12-25.zip` — 45,965 bytes
- SHA-256: `a3e4debb474930d3b352347c921a5a975ce3eeaebf64c770ae604f441908298f`
- 8 files under `ERC-XXXX-package-2026-12-25/`; `MANIFEST.sha256` covers every file
  except itself.

Verify:

```sh
unzip ERC-XXXX-v2-package-2026-12-25.zip
cd ERC-XXXX-package-2026-12-25
sha256sum -c MANIFEST.sha256
python3 test-vectors/verify-vectors.py
# expected: vectors: 18
# OK: all digests, structural rules, criteriaHash binding, effective verdicts and coverage match
```

### What changed from the 2026-12-24 v1 package

- `VerdictReceipt` 16 → 17 fields: `bytes32 criteriaHash` after `deliverableHash`.
  EIP-712 type hash `0xb63ce326116ae2433be180da4359ed10402eb1df680d332553f96e63c816ea86`;
  the domain separator is unchanged. Every digest, digest-table row and vector was
  regenerated.
- Test vectors: 18 (V01–V10 regenerated; V11–V18 new — criteria binding, narrowed
  independence, first-seen negative tests).
- V09/V10 fixes, the `getVerdict` comment, scope wording, addendum qualification.
- Related work: `invinoveritas` `examples/erc8183-evaluator-demo`, `argentum-core`
  restraint-receipt-v1 (`d077c5ce59`), Altrudev `revocation-evidence` case R10 (`52333fb`).

See [`package/README.md`](package/README.md) for the full change list and the
test-vector table, and [`package/erc-xxxx.md`](package/erc-xxxx.md) for the specification
text.

## License

CC0-1.0 — see [LICENSE](LICENSE).
