# ERC-XXXX — Verifiable Abstention and Evidence Binding · v2 draft patch (local, unpublished)

**Status:** v2 draft patch of the 2026-12-24 package — **not published, not sent anywhere** · 2026-12-25
**Author:** Minik Kim (@minikwave) · companion consumer profile co-author: ThoughtProof (@ThoughtProof)
**Discussion thread:** https://ethereum-magicians.org/t/draft-erc-xxxx-verifiable-abstention-and-evidence-binding-feedback-and-co-authors-welcome/30939
**License:** CC0-1.0 (ERC text, Solidity interface, reference implementation and test vectors)

v2 applies the 2026-12-24 ThoughtProof review (V09/V10/getVerdict/schema-hash notes, the
scope wording and the addendum qualification) and the 2026-12-25 `#30939` posts 5–12
(`bytes32 criteriaHash`, narrowed independence, the negative vector, the observation-time
answer and the first-seen negative tests V17/V18). Because
`criteriaHash` is a new signed field, the EIP-712 type hash and **every** digest changed:
this is a regeneration, not an edit of the v1 fixtures. The v1 package
(2026-12-24, 32,778 bytes, SHA-256 `b57ba327…32aa9db4`, type hash `0xebde…570d`) stays the
v1 reproduction reference.

## What changed from v1

- **`VerdictReceipt` 16 → 17 fields:** `bytes32 criteriaHash` after `deliverableHash`.
  Type string / type hash `0xb63ce326116ae2433be180da4359ed10402eb1df680d332553f96e63c816ea86`
  (domain separator unchanged: same name/version/chainId/verifyingContract).
- **`criteriaHash`** commits the criteria the verdict was rendered against:
  `keccak256(UTF-8 bytes of the criteria preimage)` (exact bytes, no normalization).
  Required (non-zero) for `PASS`, `FAIL` and `ABSTAIN`; may be 0 for `UNKNOWN`, `STALE`, `HOLD`.
  A binding field: a consumer comparing it to its expected criteria rejects a mismatch (V12).
  Worked values and the SHA-256 cross-check live in `criteriaHashEncoding.workedExamples`.
- **Independence narrowed:** the address predicate is derived by the reader; a receipt
  cannot claim `INDEPENDENT` when the addresses say otherwise (negative vector V14);
  with distinct addresses `INDEPENDENT` is a signed disclosure of no self-reported
  conflict, not proof — a policy needing independence takes a separate attestation
  (V15: distinct addresses + `SELF_REPORTED` is valid and not counted as independent).
- **V09 fixed:** pre-consumption counterpart added (V13); every consume call states its
  input digest; the exact retry of the consumed digest returns `false`; a different
  digest under the same attempt reverts `DigestMismatch`; `AlreadyConsumed` is a
  consumer-level disposition label, not a registry error.
- **V10 fixed:** a binding failure is `REJECT` with **no effective verdict** (null), not
  `UNKNOWN`; the prose table's columns are corrected.
- **`getVerdict` comment fixed:** "True only if this attempt supplied the receipt
  consumed for the request. False does not establish that the request is still available."
- **Scope wording (line 59) and abstract (line 18):** "proof of non-action" removed; a
  receipt is not proof of execution or non-execution; `observedAt` is the evaluator's
  report and does not independently establish signing/acceptance/execution time.
- **Addendum qualification:** "an unchanged balance alone is insufficient", "a consume
  event alone records consumption", "an execution claim also requires evidence that the
  intended effect occurred".
- **Schema-hash clarification:** the EIP-712 type hash is the only schema commitment.
- **Observation time is the evaluator's claim (post 5, giskard09):** a Security
  Considerations bullet and the Freshness rule: a consumer's first-seen time bounds when
  the signature existed, not when the observation happened; a receipt whose `observedAt`
  is later than the consumer's first-seen time is `UNKNOWN` (`NOT_YET_OBSERVED`), and a
  receipt signed after the fact with an earlier `observedAt` does not establish the time
  of the decision (negative tests V17, V18).
- **Related work citations:** the Baby Blue Viper `invinoveritas` evaluator demo (post 12
  permission), `argentum-core` restraint-receipt-v1 (`d077c5ce59`) and the Altrudev
  revocation case R10 (`52333fb`) (giskard09, post 5).
- **Test Cases:** 10 → 18 vectors (V01–V10 regenerated, V11–V18 new).

## Contents

| Path | What it is |
| --- | --- |
| `erc-xxxx.md` | ERC text v2 (17-field receipt, criteria commitment, narrowed independence, rewritten Test Cases). |
| `contracts/IVerifiableAbstention.sol` | Interface v2: `criteriaHash` in `VerdictReceipt` and `VERDICT_RECEIPT_TYPEHASH`, corrected `getVerdict` / independence / criteria comments. |
| `contracts/ReferenceVerdictRegistry.sol` | Reference registry v2: `_encodeA/B/C` updated for 17 fields; `PASS`/`FAIL`/`ABSTAIN` require non-zero `criteriaHash` (else `InvalidBinding`); `requireIndependentForAction` documented as an address/self-report gate. |
| `test-vectors/verdict-vectors.json` | 18 vectors (V01–V18) with criteria worked values, corrected V09/V10, new V11–V16 and first-seen negative tests V17–V18. |
| `test-vectors/verify-vectors.py` | Self-contained verifier v2 (standard library only, keccak-256 included). |
| `draft-proposed-addendum-scope.md` | Proposed addendum wording, v2 with the review qualification. |
| `MANIFEST.sha256` | SHA-256 of every file in this package (the manifest itself excluded). |

## Test vectors (v2)

| ID | Receipt | Expected |
| --- | --- | --- |
| V01 | `PASS`, `INDEPENDENT`, fresh, criteria A | `PASS` → `EXECUTE`, consume once |
| V02 | `PASS`, `SELF_REPORTED` (evaluator = client), criteria A | `PASS` → `EXECUTE` without independent signal / `HOLD` under strict policy |
| V03 | `FAIL`, `MISMATCH`, criteria A | `FAIL` → `BLOCK` |
| V04 | `UNKNOWN`, `EVIDENCE_MISSING`, `criteriaHash` 0 | `UNKNOWN` → `HOLD` → reviewer |
| V05 | `STALE`, `EXPIRED`, criteria A | `STALE` → `HOLD` (re-observe) |
| V06 | `ABSTAIN`, `CONFLICT_OF_INTEREST`, criteria A | `ABSTAIN` → `HOLD` → reviewer |
| V07 | `HOLD`, `AWAITING_REVIEW`, `criteriaHash` 0 | `HOLD`; deadline never becomes `PASS` |
| V08 | V01 receipt retried with same `requestId` + `attemptId` | cached `ALREADY_CONSUMED`, consume returns `false`, no second execution |
| V09 | `FAIL` for the consumed attempt, after consumption | `REJECT`: `AttemptConflict`, stored digest stands; exact retry `false`, other digest `DigestMismatch` |
| V10 | V01 receipt replayed for another subject / deliverable / target / chain | `REJECT` (`BindingMismatch` / `DomainChainMismatch`), no effective verdict |
| V11 | `PASS` bound to criteria A and `FAIL` bound to criteria B, same deliverable and evidence | both bind: `EXECUTE` (paired) / `BLOCK` |
| V12 | criteria A receipt where the consumer expects criteria B | `REJECT` (`BindingMismatch`), no effective verdict |
| V13 | `FAIL` for a stored, unconsumed `PASS` under the same attempt | `REJECT`: `AttemptConflict`; stored `PASS` stays actionable; conflict recognition is consumer policy |
| V14 | `PASS`, evaluator = client, `INDEPENDENT` | `REJECT` (`InvalidIndependence`), not stored — negative independence vector |
| V15 | `PASS`, distinct addresses, `SELF_REPORTED` | `EXECUTE` not counted as independent / `HOLD` under strict policy |
| V16 | `ABSTAIN`, `criteriaHash` 0 | `REJECT` (`InvalidBinding`) — an abstention must name its question |
| V17 | the V01 `PASS` receipt; consumer records `firstSeenAt` before `observedAt` | `UNKNOWN` (`NOT_YET_OBSERVED`) → `HOLD`, not current — first-seen negative test |
| V18 | `ABSTAIN`, signed after the fact with an earlier `observedAt`; first seen at `now` | `ABSTAIN` → `HOLD`; the decision time is not established — first-seen negative test |

Run the verifier:

```sh
cd test-vectors
python3 verify-vectors.py
# expected: vectors: 18 / OK: all digests, structural rules, criteriaHash binding, effective verdicts and coverage match
```

## What has been checked locally (2026-12-25)

- `solc 0.8.24`, optimizer 200: both Solidity files compile with 0 errors, 0 warnings
  (registry runtime template 8,556 bytes, sha256 `9d06c1fc…894ba`).
- `verify-vectors.py`: 18 vectors — all digests, structural rules, criteriaHash binding,
  effective verdicts, first-seen negative tests and coverage match.
- Independent recomputation with ethers 6.13.5 (Node 24.24.0) reading the 17 struct
  members from `IVerifiableAbstention.sol`: same type hash, same 18 digests, same decisions.
- Foundry 1.5.1 (offline): 15/15 tests pass (the 11 adapted v1 tests + criteriaHash
  validation, negative independence vector, distinct-address SELF_REPORTED, criteriaHash
  signed in the digest).
- Consumer profile model: 20 cases, 67 steps (ThoughtProof's P01–P16 + proposed P17–P19b).

Not done yet: no public posting, no `ethereum/ERCs` PR, no external audit; the v2 archive
has been built locally (ERC-XXXX-v2-package-2026-12-25.zip) but not published or sent.
The reference registry is a minimal reference, not audited, and not a product.
