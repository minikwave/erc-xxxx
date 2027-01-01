# ERC-XXXX — Verifiable Abstention and Evidence Binding

Draft ERC **Verifiable Abstention and Evidence Binding** — a minimal verdict-receipt
extension that makes non-action (abstention, hold) and evidence-bound verdicts verifiable
for agent commerce.

- Discussion: [Draft ERC-XXXX — feedback and co-authors welcome](https://ethereum-magicians.org/t/draft-erc-xxxx-verifiable-abstention-and-evidence-binding-feedback-and-co-authors-welcome/30939) (Ethereum Magicians topic #30939)
- Author: Minik Kim (@minikwave)
- Status: Draft
- License: CC0-1.0

## v3 draft package — 2027-01-01

The package is in [`package/`](package/) and attached to the
[`v3.0.0-draft` release](https://github.com/minikwave/erc-xxxx/releases/tag/v3.0.0-draft):

- 19-field `VerdictReceipt` (`evidenceRuleHash`, `observationFinality` added); 38 vectors (V01–V38).
- `policy.independenceRequirement`, `IndependenceAttestation`, reason code 16 `OBSERVATION_NOT_FINAL`.
- Verify:

```sh
sha256sum -c MANIFEST.sha256     # 20 OK
python3 -I -S -B test-vectors/verify-vectors-v3.py
# expected: vectors: 38
# OK: all digests, structural rules, policy field, attestation checks, evidence rule/finality, effective verdicts and coverage match
```

See [`package/README.md`](package/README.md) and [`package/CHANGELOG-v2-to-v3.md`](package/CHANGELOG-v2-to-v3.md).

## Previous: v2 draft package — 2026-12-25

The v2 package (17-field receipt, 18 vectors) remains at tag
[`v2-draft`](https://github.com/minikwave/erc-xxxx/tree/v2-draft/package) and in its
[release](https://github.com/minikwave/erc-xxxx/releases/tag/v2-draft).
Every v2 digest is void in v3.

## License

CC0-1.0 — see [LICENSE](LICENSE).
