---
eip: 9999
title: Verifiable Abstention and Evidence Binding
description: A minimal verdict-receipt extension that makes non-action (abstention, hold) and evidence-bound verdicts verifiable for agent commerce.
author: Minik Kim (@minikwave)
discussions-to: https://ethereum-magicians.org/t/draft-erc-xxxx-verifiable-abstention-and-evidence-binding-feedback-and-co-authors-welcome/30939
status: Draft
type: Standards Track
category: ERC
created: 2026-12-23
requires: 712, 1271, 8004, 8183
---

## Abstract

This ERC specifies a small, additive receipt format and decision procedure for verdicts about whether an agent should act: `PASS`, `FAIL`, `UNKNOWN`, `STALE`, `ABSTAIN` and `HOLD`. A verdict is a signed [EIP-712](./eip-712.md) `VerdictReceipt` bound to a chain id, a target contract, a subject (job, order or payment identifier), a deliverable hash, a criteria hash, an observation time, a validity window and an idempotency key.

The receipt makes deliberate non-action — declining to decide (`ABSTAIN`) or deferring (`HOLD`), as well as absent or aged evidence (`UNKNOWN`, `STALE`) — auditable with the same binding and signature as a positive verdict. A receipt is a verifiable decision about authorization, not proof that the action executed, did not execute, or cannot execute. Only a fresh, evidence-bearing `PASS` authorizes an action, and only once per request. The ERC is designed to compose with [ERC-8183](./eip-8183.md) escrows and [ERC-8004](./eip-8004.md) trust registries without changing either.

## Motivation

Agent and payment standards record when something was executed. They do not record, in a form a counterparty or a contract can check, when an agent decided **not** to act and why. That missing record is where the expensive mistakes live:

- An evaluator that receives no evidence has to choose between a forced `reject` and a silent expiry. In the ERC-8183 thread, participants asked for a way to signal "I cannot assess this job" without forcing a verdict or accepting a slash (topic 27902, post #212), and the thread settled that ERC-8183 stays binary and composition happens at the consumer boundary (posts #214, #220, #362). A receipt layer is the consumer-boundary object that conversation was missing.
- A timing state reads as a quality judgment. "The evidence is old" and "the evidence is wrong" are different facts; "no measurement was taken" and "the measurement failed" are different facts. The thread named the invariant directly: a timing state must never collapse into a validity state, and absence of a measurement must never be read as compliance (posts #324, #328).
- Self-evaluation looks like delivery. Censuses posted in the ERC-8183 thread found 94.85% of completed volume in self-evaluated jobs ($2,093.02 of $2,206.56, #494) and 97.62% client-as-evaluator in the latest 18,299 jobs (#420). A settlement result cannot by itself tell a reader whether the evaluator was independent, and address distinctness alone does not establish independence (#420).
- A verdict needs a fixed preimage. ERC-8183 `reason` is an optional `bytes32` with no defined preimage; post #437 proposed binding a signed verdict to chain ID, escrow, job ID, deliverable hash, schema hash, decision and expiry. Post #496 added that resolved evidence must be bound to its task by chain id, contract and job id, and that a proof can back only an accepting step.
- A verdict needs the question it answers. `evidenceRoot` commits to what was looked at and `deliverableHash` to what was judged; without a commitment to the criteria, two evaluators can sign `PASS` and `FAIL` over the same deliverable and evidence and both be right about different criteria (topic #30939, post 9). A `criteriaHash` fixed before delivery closes that, and an `ABSTAIN` that does not name the question it declined to answer tells a reader very little.
- Settling the same action twice is the default failure of retries. Recent posts examined verdict supersession, conflicts, expiry windows and bounded permits (#498–#504), and practical deployments reported lost responses turning into duplicate or ambiguous outcomes.

This ERC does not add a terminal state to ERC-8183 and does not change ERC-8004. It defines **one signed, evidence-bound verdict object** and **a fail-closed rule for what a consumer may do with it**. Non-action becomes a first-class, signed outcome instead of an absence of records.

## Specification

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in RFC 2119 and RFC 8174.

### Roles

- **Evaluator** — the address that observes evidence and signs a `VerdictReceipt`. It may be an EOA (ECDSA) or a contract ([ERC-1271](./eip-1271.md)), including an ERC-8183 evaluator contract.
- **Client** and **Provider** — the parties to the action the verdict concerns (the payer/requester and the counterparty). Either MAY be `address(0)` if not known.
- **Consumer** — the contract or off-chain system that reads a receipt and decides whether to execute (settle an escrow, issue a refund, release a task, call a tool).
- **Reviewer** — an optional human or system that receives an escalation pointer and may later sign a new receipt with a new `attemptId`.

### Verdict codes

`verdict` is a `uint8` with the following wire values. Values are permanent; new values MAY be added only by a later ERC.

| Value | Name | Meaning | Disposition |
| --- | --- | --- | --- |
| 0 | `NONE` | No verdict (zero value of an absent receipt). MUST be treated as `UNKNOWN`; never `PASS`. | `HOLD` |
| 1 | `PASS` | The required checks are satisfied by fresh, evidence-bound observation. | `EXECUTE`, at most once per `requestId` |
| 2 | `FAIL` | Evidence establishes a mismatch or an invalid claim. | `BLOCK` |
| 3 | `UNKNOWN` | Required evidence is absent, unreadable, or unresolved. Not a failure of the subject. | `HOLD` |
| 4 | `STALE` | Evidence existed but its freshness window (`validUntil`) has elapsed at the time of use. | `HOLD` (re-observe or escalate) |
| 5 | `ABSTAIN` | The evaluator deliberately declines to decide (conflict of interest, out of scope, policy). | `HOLD` (escalate) |
| 6 | `HOLD` | The evaluator defers the decision to an external event, reviewer or challenge window. | `HOLD` (escalate) |

A consumer MUST treat any receipt whose `verdict` is `NONE` or is not one of the values above as `UNKNOWN`.

`UNKNOWN`, `STALE`, `ABSTAIN` and `HOLD` are the **non-action verdicts**. They carry the same binding and signature as a `PASS`, but they are not a proof of non-action. A valid signature authenticates the evaluator's statement about the specified action and evaluation attempt. A recorded `UNKNOWN`, `STALE`, `ABSTAIN` or `HOLD` supplies no authorization through that attempt. A consumer MUST distinguish the recorded verdict from any effective verdict it derives at use time. For example, a recorded `PASS` may become effectively `STALE` without the evaluator signing a new decision.

A receipt alone MUST NOT be presented as proof that the action executed, did not execute, or cannot execute. The field `observedAt` states when the evaluator reports observing the evidence. It does not independently establish the time of signing, acceptance or execution.

### Independence codes

`independence` is a `uint8` signed field. The address test is not taken on the signer's word: any reader derives it from the signed `evaluator`, `client` and `provider` with `isIndependent`, and a receipt cannot claim to be independent while its own addresses say otherwise.

| Value | Name | Meaning |
| --- | --- | --- |
| 0 | `UNSPECIFIED` | Not stated. MUST NOT be treated as independent. A `PASS` MUST NOT be `UNSPECIFIED`. |
| 1 | `SELF_REPORTED` | The evaluator is the client or the provider, or the evaluator discloses a conflict of interest (a shared operator, an affiliate, an evaluator grading its own work). |
| 2 | `INDEPENDENT` | Signed disclosure by the evaluator that it reports no conflict of interest and is distinct from client, provider and the zero address. Not a proof of independence. |

The address predicate is:

```solidity
function isIndependent(address evaluator, address client, address provider) pure returns (bool) {
    return evaluator != address(0) && evaluator != client && evaluator != provider;
}
```

Rules:

1. `isIndependent(evaluator, client, provider)` is derived by the reader. If it is false, the receipt MUST set `independence = SELF_REPORTED`. A registry MUST reject a receipt that sets `INDEPENDENT` or `UNSPECIFIED` in that case (negative vector V14).
2. A receipt MAY set `SELF_REPORTED` even when the addresses are distinct (for example a shared operator, an affiliate, or an evaluator that graded its own work). Such a receipt is valid and is never counted as independent (vector V15).
3. With distinct addresses, `INDEPENDENT` claims only that the evaluator does not self-report a conflict of interest. Address distinctness is necessary but not sufficient for independence, and the signed field is a disclosure, not proof. A consumer policy that requires independent evaluation MUST require a separate attestation bound to the action (for example a signed attestation from a party other than the evaluator); `INDEPENDENT` alone does not satisfy it.
4. `SELF_REPORTED` and `INDEPENDENT` receipts MUST remain distinguishable in storage, events and any downstream reputation feedback. A `SELF_REPORTED` `PASS` MUST NOT be counted as an independent quality signal.

### Reason codes

`reasonCode` is a `uint8`. Values 0–15 are fixed by this ERC; values 16–254 are implementation-defined; 255 is `OTHER`. A reason code never changes the meaning of a verdict.

| Value | Name | Typical verdict |
| --- | --- | --- |
| 0 | `NONE` | any |
| 1 | `OK` | `PASS` |
| 2 | `MISMATCH` | `FAIL` |
| 3 | `INVALID_EVIDENCE` | `FAIL` |
| 4 | `EVIDENCE_MISSING` | `UNKNOWN` |
| 5 | `EVIDENCE_UNREADABLE` | `UNKNOWN` |
| 6 | `NOT_YET_OBSERVED` | `UNKNOWN` |
| 7 | `EXPIRED` | `STALE` |
| 8 | `NEWER_OBSERVATION_REQUIRED` | `STALE` |
| 9 | `CONFLICT_OF_INTEREST` | `ABSTAIN` |
| 10 | `OUT_OF_SCOPE` | `ABSTAIN` |
| 11 | `POLICY_DENIED` | `ABSTAIN` |
| 12 | `AWAITING_REVIEW` | `HOLD` |
| 13 | `CHALLENGE_WINDOW` | `HOLD` |
| 14 | `AWAITING_OBSERVATION` | `HOLD` |
| 15 | `INDEPENDENCE_REQUIRED` | consumer-side denial of a `PASS` |
| 255 | `OTHER` | any |

### The VerdictReceipt struct

```solidity
struct VerdictReceipt {
    bytes32 requestId;         // idempotency key of the logical action request
    bytes32 attemptId;         // idempotency key of this evaluation attempt
    address targetContract;    // contract the verdict applies to (e.g. an ERC-8183 escrow)
    bytes32 subjectId;         // jobId / orderId / payment id encoded as bytes32
    bytes32 deliverableHash;   // commitment to the deliverable or result being judged
    bytes32 criteriaHash;      // commitment to the acceptance criteria or rubric judged against
    uint8   verdict;           // Verdict code (uint8 in the EIP-712 type string)
    uint8   independence;      // Independence code
    uint8   reasonCode;        // Reason code
    uint64  observedAt;        // unix seconds when the evidence was observed
    uint64  validUntil;        // exclusive end of the freshness window (0 = none)
    address evaluator;         // signer: EOA (ECDSA) or contract (ERC-1271)
    address client;
    address provider;
    bytes32 evidenceRoot;      // commitment to evidence references; 0 = none
    string  escalationURI;     // optional review pointer for non-action verdicts
    uint64  reviewDeadline;    // optional unix seconds; 0 = no deadline
}
```

Field requirements:

- `requestId` MUST identify one logical action (for example `keccak256(abi.encode(chainId, targetContract, subjectId, action))`). It MUST NOT be reused for a different action. Retries of the same action MUST reuse it.
- `attemptId` MUST be unique within a `requestId` for each evaluation attempt. An identical retry of the same receipt reuses it; a new observation (new evidence, review outcome, re-read) uses a new `attemptId`.
- `targetContract` MUST be the contract where the verdict will be consumed (or the settlement contract referenced by it). A consumer MUST reject a receipt whose `targetContract` is not its own expected target.
- `subjectId` MUST identify the subject within `targetContract` (for an ERC-8183 job, its `jobId` encoded as `bytes32`). A consumer MUST reject a receipt whose `subjectId` differs from the subject it is settling.
- `deliverableHash` MUST commit to the exact deliverable or result the verdict concerns. A `PASS` MUST have a non-zero `deliverableHash`.
- `criteriaHash` MUST commit to the acceptance criteria or rubric the verdict is rendered against (see *Criteria commitment* below). A `PASS`, `FAIL` or `ABSTAIN` MUST have a non-zero `criteriaHash`. Other verdicts MAY carry zero where no criteria are determinable.
- `evidenceRoot` MUST be a commitment to the evidence references the evaluator used (for example a Merkle root over `{type, uri, hash}` descriptors, or a single content hash). A `PASS` or `FAIL` MUST have a non-zero `evidenceRoot`.
- `observedAt` and `validUntil` are unix timestamps in seconds. For `PASS`, `validUntil` MUST be greater than `observedAt`. For other verdicts `validUntil` MAY be zero (no freshness window). `reviewDeadline`, when non-zero, MUST be greater than `observedAt`.
- `evaluator` MUST NOT be the zero address.
- `escalationURI` MUST be the empty string when no escalation is provided. When present, it SHOULD be an absolute URI; it is not interpreted as a verdict.

### Criteria commitment

`criteriaHash` is a `bytes32` commitment to the criteria the verdict was rendered against. `evidenceRoot` commits to what was looked at and `deliverableHash` to what was judged; `criteriaHash` commits to the question it was judged against.

- **Definition.** `criteriaHash = keccak256(UTF-8 bytes of the criteria preimage)`. The bytes are hashed exactly as written: no Unicode normalization, no trimming, no added newline.
- **ERC-8183.** The preimage is the job description string passed to `createJob`, as UTF-8 bytes. The description is in the `createJob` transaction, so a consumer can read it from the calldata and recompute `criteriaHash` itself; an evaluator cannot move the goalposts after delivery.
- **Off-chain rubric.** The preimage is the rubric document; a consumer compares against the hash its policy fixes and checks when the rubric was committed (see Security Considerations).
- **Other hash functions.** A tool that commits to the same preimage with another hash (for example SHA-256 of the UTF-8 description) MUST re-hash the same preimage bytes with keccak256 for `criteriaHash`. `criteriaHash` is always a keccak256 value; a raw SHA-256 digest is never placed in the field, so a mismatch check compares like with like.
- **Worked value.** The UTF-8 string `accept if the delivered file has a valid CSV header (timestamp,amount) and at least 10 data rows; job #42` (105 bytes) has `criteriaHash = 0x96a042c135c7e30d057211a6a456b1de5c197aa4c6dee476fecbf70d4266ffec`. Its SHA-256 is `ef1e89386d9eaa03fdffe6c85516b382c1d9f1b06a0ab35ef3d581ea800b0d7c`, for cross-checking with tools that commit the same bytes using SHA-256. The second criteria used by V11 (`…at least 20 data rows…`, same length) has `criteriaHash = 0xf2fa10a883ecf5a1935ffcd5a62cf78e2b56c83bfb735020e19fdbcbdb6e26a7`.
- **Binding field, not a verdict.** A consumer MUST compare `criteriaHash` with the criteria it expects and reject a mismatch — the same class as `deliverableHash` (V12). An evaluator never changes a verdict by changing `criteriaHash`.

### Structural validity

A receipt is structurally valid when:

1. Its `verdict` is one of the defined non-`NONE` values.
2. `evaluator != address(0)`, `targetContract != address(0)`.
3. `PASS` and `FAIL` have non-zero `evidenceRoot`; `PASS` has non-zero `deliverableHash` and `validUntil > observedAt`.
4. `PASS`, `FAIL` and `ABSTAIN` have non-zero `criteriaHash`.
5. If `validUntil != 0`, then `validUntil > observedAt`. If `reviewDeadline != 0`, then `reviewDeadline > observedAt`.
6. If `!isIndependent(evaluator, client, provider)`, then `independence == SELF_REPORTED`.
7. A `PASS` is not `UNSPECIFIED`.

A receipt that fails structural validity MUST be rejected and MUST NOT be stored as a verdict.

### Freshness

A `PASS` is **fresh** at time `now` if and only if `observedAt <= now < validUntil` (half-open interval). Freshness is evaluated at the time of use (the settlement transaction's timestamp, or the consumer's clock), not at signing time.

- If `now < observedAt`, the effective verdict is `UNKNOWN` with `NOT_YET_OBSERVED`.
- If `now >= validUntil`, the effective verdict is `STALE` with `EXPIRED`. This applies even when the recorded verdict was `PASS`.
- `observedAt` is the evaluator's claim (see Security Considerations). A consumer that records the time it first received the signed receipt (`firstSeenAt`, in a store the evaluator does not control) treats a receipt whose `observedAt` is later than `firstSeenAt` as not yet observed: it is not fresh, the effective verdict is `UNKNOWN` with `NOT_YET_OBSERVED`, and it MUST NOT be treated as current (V17). Conversely, a receipt signed after the fact with an earlier `observedAt` does not establish the time of the decision; the first-seen time is only an upper bound on when the signature existed (V18).

A consumer MUST NOT execute on a receipt outside `[observedAt, validUntil)`. `STALE` is not `FAIL`: it says the observation is old, not that the claim is false, and it MUST NOT be reported as a failure of the subject.

### EIP-712 binding

The receipt is signed with [EIP-712](./eip-712.md) using the domain:

```text
name              = "VerifiableAbstention"
version           = "1"
chainId           = the chain where the verdict is consumed
verifyingContract = the registry (or verifying contract) that accepts the receipt
```

Type string:

```text
VerdictReceipt(bytes32 requestId,bytes32 attemptId,address targetContract,bytes32 subjectId,bytes32 deliverableHash,bytes32 criteriaHash,uint8 verdict,uint8 independence,uint8 reasonCode,uint64 observedAt,uint64 validUntil,address evaluator,address client,address provider,bytes32 evidenceRoot,string escalationURI,uint64 reviewDeadline)
```

Type hash:

```text
0xb63ce326116ae2433be180da4359ed10402eb1df680d332553f96e63c816ea86
```

Domain type hash (`EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)`):

```text
0x8b73c3c69bb8fe3d512ecc4cf759cc79239f7b179b0ffacaa9a75d522b39400f
```

The digest is:

```text
keccak256(0x1901 || domainSeparator || structHash(receipt))
```

where `structHash(receipt) = keccak256(abi.encode(VERDICT_RECEIPT_TYPEHASH, requestId, attemptId, targetContract, subjectId, deliverableHash, criteriaHash, uint8(verdict), uint8(independence), reasonCode, observedAt, validUntil, evaluator, client, provider, evidenceRoot, keccak256(bytes(escalationURI)), reviewDeadline))`.

For a Solidity enum field, EIP-712 encodes the underlying `uint8`. The signature MUST be a valid ECDSA signature (65-byte, low-s) by `evaluator` for an EOA evaluator, or a valid ERC-1271 `isValidSignature(digest, signature)` response returning the magic value `0x1626ba7e` for a contract evaluator.

Because `chainId` and `verifyingContract` are in the EIP-712 domain and `targetContract`, `subjectId`, `deliverableHash`, `criteriaHash`, `verdict` and the times are in the struct, a valid receipt cannot be replayed on another job, deliverable, criteria, target contract or chain.

### Idempotency and the consume-once rule

- `record` of a receipt with the same `(requestId, attemptId)` as a stored receipt is an idempotent no-op returning the stored digest when the digest is identical. It MUST NOT emit a second event or create a second record.
- `record` of a different digest under the same `(requestId, attemptId)` MUST revert (for example `AttemptConflict(requestId, attemptId, existingDigest)`) and the first stored digest MUST remain. This rejects equivocation by the evaluator.
- After a `requestId` has been consumed, a new receipt for that `requestId` MUST NOT change the consumed outcome.
- `consume(requestId, attemptId, digest)` marks the request consumed only when the stored digest equals `digest`, the effective verdict is `PASS`, the receipt is fresh at the current timestamp, and any configured independence policy is met. It MUST emit `VerdictConsumed` once.
- An exact repeat of `consume` with the same `(attemptId, digest)` after consumption MUST return `false` without state change, emitting no second event. It corresponds to a retry whose cached result is returned; no second action runs.
- `consume` with a different `attemptId` or digest after the request has been consumed MUST revert (for example `RequestAlreadyConsumed`).
- The consumer MUST mark the request consumed before performing any external effect (checks-effects-interactions).

### Effective verdict and disposition

A consumer MUST compute the effective verdict and disposition as follows:

1. **Absent or unknown.** If no valid receipt exists, or `verdict` is `NONE` or not defined, the effective verdict is `UNKNOWN` (`EVIDENCE_MISSING`) and the disposition is `HOLD`. It is never `PASS`.
2. **Binding and signature.** Verify the EIP-712 digest, the signature, that the domain `chainId` equals the consumer's chain, that `targetContract` and `subjectId` equal the expected values, that `criteriaHash` equals the criteria the consumer expects (the on-chain job description hash it can read itself, or the rubric hash in its policy), and (when the action depends on a deliverable) that `deliverableHash` equals the expected deliverable hash. On any failure the receipt MUST be rejected: its disposition is `REJECT` (`BindingMismatch` or `DomainChainMismatch`) and the consumer derives no effective verdict from it. A binding failure is not a verdict and not `UNKNOWN`; a consumer MAY wait for a receipt that matches its expected binding.
3. **Structure.** Apply structural validity above.
4. **Freshness.** For `PASS`, compute the effective verdict over the freshness window: `now < observedAt`, or `observedAt > firstSeenAt` where the consumer records its first-seen time, gives `UNKNOWN` (`NOT_YET_OBSERVED`); `now >= validUntil` gives `STALE` (`EXPIRED`).
5. **Independence policy.** If a policy requires an independent evaluator and `independence != INDEPENDENT`, the receipt is not actionable (`HOLD`, `INDEPENDENCE_REQUIRED`). `INDEPENDENT` here is the signed disclosure of Independence codes; a policy that requires independent evaluation MUST also require a separate attestation bound to the action. Under a policy that permits self-reported settlement the disposition may be `EXECUTE`, but the receipt MUST NOT be counted as an independent quality signal.
6. **Disposition.**
   - `PASS` → `EXECUTE` (call `consume` first; at most once per `requestId`).
   - `FAIL` → `BLOCK`.
   - `UNKNOWN`, `STALE`, `ABSTAIN`, `HOLD` → `HOLD`; if the receipt carries an escalation pointer, the consumer SHOULD surface it to the reviewer workflow.
7. **Escalation resolution.** A reviewer resolves a non-action verdict by signing a new receipt for the same `requestId` with a new `attemptId` (for example `PASS` or `FAIL`). The original receipt MUST NOT be modified. A `reviewDeadline` that passes without a new receipt leaves the disposition `HOLD`; it never upgrades to `PASS`.

### Escalation Pointer

For any non-action verdict, the receipt MAY carry:

- `escalationURI` — a URI of the review record (for example a case in an audit or human-review system).
- `reviewDeadline` — the unix time by which a reviewer or external event is expected to resolve the request; `0` means no deadline.

If `escalationURI` is present, the review record SHOULD contain at least `chainId`, `targetContract`, `requestId`, `attemptId`, `digest`, `verdict`, and `reviewDeadline`. The receipt digest commits to both fields, so a reviewer's record is tied to exactly this signed verdict. The escalation pointer is not a verdict and MUST NOT be read as `PASS`.

### Registry interface

A minimal registry interface is `IVerifiableAbstention`:

```solidity
interface IVerifiableAbstention {
    function recordVerdict(VerdictReceipt calldata receipt, bytes calldata signature)
        external returns (bytes32 digest);

    function consumeVerdict(bytes32 requestId, bytes32 attemptId, bytes32 digest)
        external returns (bool firstConsumption);

    function getVerdict(bytes32 requestId, bytes32 attemptId)
        external view returns (VerdictReceipt memory receipt, bytes32 digest, bool consumed);

    function verdictDigest(VerdictReceipt calldata receipt) external view returns (bytes32);
    function domainSeparator() external view returns (bytes32);

    function isActionable(VerdictReceipt calldata receipt)
        external view returns (bool actionable, uint8 effectiveVerdict, uint8 reasonCode);

    function isIndependent(address evaluator, address client, address provider)
        external pure returns (bool);
}
```

Required events:

```solidity
event VerdictRecorded(
    bytes32 indexed requestId, bytes32 indexed attemptId, bytes32 indexed subjectId,
    address evaluator, uint8 verdict, uint8 independence, uint8 reasonCode, bytes32 digest
);

event VerdictConsumed(
    bytes32 indexed requestId, bytes32 indexed attemptId, bytes32 indexed subjectId,
    bytes32 digest, address consumer
);
```

Implementations MAY choose their own errors and storage layout. The interface signals the required failure classes: `InvalidSignature`, `InvalidEvaluator`, `InvalidVerdict`, `InvalidBinding`, `InvalidFreshness`, `InvalidIndependence`, `EvidenceRequired`, `AttemptConflict`, `VerdictNotFound`, `DigestMismatch`, `VerdictNotActionable`, `RequestAlreadyConsumed`.

### Interoperability

#### ERC-8183 (Agentic Commerce)

ERC-8183 remains binary; this ERC adds no terminal state to it and is consumed at the consumer boundary:

- On `complete(jobId, reason)`, the evaluator SHOULD supply as `reason` the `verdictDigest(receipt)` (or a commitment that includes it) of a `PASS` receipt whose `subjectId` encodes `jobId`. On `reject(jobId, reason)`, it SHOULD use a `FAIL` receipt the same way.
- For an ERC-8183 job the criteria commitment SHOULD be the job description set at `createJob`: `criteriaHash = keccak256(UTF-8 bytes of the description)`, which a consumer reads from the `createJob` calldata and recomputes itself. A receipt bound to any other criteria (another description, or a rubric fixed off-chain) is rejected by a consumer that expects the description hash.
- When the effective verdict is non-action (`UNKNOWN`, `STALE`, `ABSTAIN`, `HOLD`), the evaluator does not call `complete` or `reject`; the job stays `Submitted` until a new attempt or the ERC-8183 expiry path. A hook MAY publish the escalation pointer.
- A `Completed` job whose receipt had `independence = SELF_REPORTED` (including `evaluator = client`) MUST be reported as self-reported and MUST NOT be counted as independent delivery or as a positive quality signal in ERC-8004 feedback.

#### ERC-8004 (Trustless Agents)

- A `PASS` receipt with `independence = INDEPENDENT` MAY be mapped to an ERC-8004 Validation Registry response of 100, and a `FAIL` to 0, with the receipt digest in `responseHash` (or referenced by `responseURI`).
- A `SELF_REPORTED` receipt MUST NOT be mapped to the same feedback tag as an independent validation.
- `UNKNOWN`, `STALE`, `ABSTAIN` and `HOLD` have no numeric validation response. They SHOULD NOT be written as a Validation Registry response; their escalation pointer can be published off-chain or in the feedback file.

#### x402 payments

- For an x402 payment or settlement, `requestId` can identify the payment authorization or settlement action and `attemptId` one evaluation attempt; the consume-once rule prevents a retried evaluation from paying twice.
- A partial refund or adjustment is a new logical action and therefore a new `requestId`, so a second partial refund is not mistaken for a retry of the first.
- A payment whose settlement is not yet observed is `UNKNOWN`, not `FAIL`; a previously observed payment whose observation has aged out is `STALE`. A missing receipt MUST NOT default to paid.
- This ERC does not change x402 wire formats; it is an evidence layer a consumer may record alongside them.

### Optional extensions

Implementations MAY add supersession, challenge windows, or multiple evaluator panels on top of the `attemptId` namespace. They remain compatible with this ERC if they keep the receipt format, the binding rules, the effective-verdict rules and the consume-once rule. A supersession mechanism MUST NOT rewrite a stored receipt; it records a new receipt under a new `attemptId`. One interoperable choice for supersession across attempts, conflict recognition before settlement and settlement-time authorization is being written as a companion consumer profile (with ThoughtProof); it is not part of this receipt format.

## Rationale

**Why make non-action a first-class verdict.** The ERC-8183 discussion proposed an `abstain()` terminal state (post #212), and the thread concluded that the protocol should stay binary and that richer evaluation belongs at the consumer boundary (posts #214, #220, #362). Recording non-action as the same signed receipt object preserves that boundary: no ERC-8183 state change is needed, yet "we looked and did not act, for this reason, on this evidence" is auditable and can drive a human review queue. `ABSTAIN` (the evaluator declines to decide) and `HOLD` (the decision is deferred) are distinct from `UNKNOWN` (the evidence could not be established) and `STALE` (the evidence has aged), because the remedies differ: escalate, wait, re-observe, or re-inspect. What the receipt proves is the decision, not the outcome: a non-action verdict is not proof that the action did not or cannot execute (see the scope addendum).

**Why `STALE` is not `FAIL`.** The thread's invariant is that a timing state must never collapse into a validity state (post #324) and that absence of a measurement must never be read as compliance (post #328). A single boolean or a two-value enum cannot express that; a consumer that maps `STALE` to `FAIL` penalises an honest subject for a clock, while a consumer that maps `UNKNOWN` to `PASS` pays without evidence. Freshness is therefore evaluated at the time of use from signed `observedAt` and `validUntil` fields.

**Why an independence field.** The ERC-8183 censuses showed most completed volume was self-evaluated (#494: 94.85% of self-evaluated completed volume; #420: 97.62% of the latest 18,299 jobs), and #420 argued that the independence relation is a separate claim from the settlement result. A receipt that cannot state who evaluated can never be aggregated into a meaningful trust signal. `evaluator`, `client` and `provider` plus an explicit code make `SELF_REPORTED` visible on-chain without pretending that address distinctness proves independence. After topic #30939 posts 9–12 the field is narrowed: the address predicate is derived by the reader from the signed addresses (so a signer cannot contradict it), and `INDEPENDENT` is a signed disclosure that the evaluator reports no conflict of interest — a claim a policy may require a separate attestation for, not a proof.

**Why a criteria hash.** Post 9 of topic #30939 named the missing field: two evaluators can sign `PASS` and `FAIL` over the same deliverable and evidence and both be right about different criteria. `criteriaHash` commits to the question the verdict was rendered against, is required for `PASS`, `FAIL` and `ABSTAIN`, and is a binding field compared by the consumer like `deliverableHash` (V11, V12). The hash function and the exact preimage are fixed (`keccak256` of the UTF-8 criteria bytes) so that an honest receipt is not rejected over a hashing mismatch, and the committed-before-`observedAt` order needs evidence outside the receipt (see Security Considerations).

**Why a fixed EIP-712 preimage.** Post #437 proposed binding a signed verdict to chain ID, escrow address, job ID, deliverable hash, schema hash, decision and expiry, with a negative test that replays a valid verdict against another job or escrow. Post #496 likewise required binding resolved evidence to its task by chain id, contract and job id. Binding all of those fields (plus `attemptId`, `criteriaHash`, `observedAt`, `validUntil`) in one typed digest gives a single digest that can be checked on-chain and cited in ERC-8183 `reason`. The EIP-712 type hash is the only schema commitment; no separate application-level schema hash field is defined.

**Why idempotency keys.** Retries after a lost response are where duplicate settlement happens. Recent ERC-8183 posts examined supersession and conflict rules (#499–#503), including the proposal that an `ALLOW` be a bounded permit consumed once at settlement (#502). The `requestId` / `attemptId` pair and the consume-once registry give the smallest mechanism that makes an exact retry reuse its result and makes a changed retry a detected conflict. The design mirrors the reserve/confirm state machine of the MIT `verification-core` conformance suite (`conformance/order-adjustment-v1`), where only a fresh reservation permits a dispatch and an exact retry reuses a confirmed result.

**Alternatives considered.** A free-form JSON signature does not give an on-chain digest or a fixed preimage. A boolean `success` signature cannot distinguish stale, unknown and declined outcomes. A third ERC-8183 terminal state was discussed and rejected for the core protocol (#214, #220, #362). Editing ERC-8183's `reason` semantics directly would change an existing standard; putting the binding in a companion receipt achieves the same verification goal additively.

## Backwards Compatibility

No backward compatibility issues are found. This ERC is additive:

- ERC-8183 contracts are unchanged; a receipt digest may be placed in the existing optional `reason` field of `complete` or `reject`.
- ERC-8004 registries are unchanged; a receipt can be referenced by the existing feedback and validation fields.
- Existing consumers that ignore receipts are unaffected; consumers that adopt the ERC MUST apply the fail-closed rules above.
- A receipt is versioned by the EIP-712 domain `version` ("1"); future incompatible receipt layouts can use a new version string while keeping the same registry interface.

## Test Cases

Eighteen deterministic decision vectors accompany this ERC (`assets/eip-9999/verdict-vectors.json`). All digests are computed under the domain `name = "VerifiableAbstention"`, `version = "1"`, `chainId = 8453`, `verifyingContract = 0xe7f1725e7734ce288f8367e1bb143e90bb3f0512` with the 17-field type string above (type hash `0xb63ce326…c816ea86`).

A rejected input is not a verdict: where the disposition is `REJECT` the effective verdict column is `—`, because a binding or structural failure produces no effective verdict to which any action could refer. `AlreadyConsumed` is a consumer-level disposition label, not a registry error: the registry returns `false` for the exact retry of the consumed digest, `DigestMismatch` for a different digest under the same attempt, and `RequestAlreadyConsumed` for a different attempt after consumption.

| ID | Receipt | Context | Effective verdict | Disposition |
| --- | --- | --- | --- | --- |
| V01 | `PASS`, `INDEPENDENT`, fresh, evidence present, criteria A | require independent | `PASS` | `EXECUTE`, consume once |
| V02 | `PASS`, `SELF_REPORTED` (evaluator = client), criteria A | permissive / strict policy | `PASS` | `EXECUTE` without independent signal / `HOLD` under strict policy |
| V03 | `FAIL`, `MISMATCH`, evidence present, criteria A | — | `FAIL` | `BLOCK` |
| V04 | `UNKNOWN`, `EVIDENCE_MISSING`, no evidence, `criteriaHash` 0 | — | `UNKNOWN` | `HOLD` → reviewer |
| V05 | `STALE`, `EXPIRED`, `now >= validUntil` (a `PASS` aged out), criteria A | — | `STALE` | `HOLD` (re-observe) |
| V06 | `ABSTAIN`, `CONFLICT_OF_INTEREST`, escalation pointer, criteria A | — | `ABSTAIN` | `HOLD` → reviewer |
| V07 | `HOLD`, `AWAITING_REVIEW`, `reviewDeadline` in future, `criteriaHash` 0 | now and after deadline | `HOLD` | `HOLD`; deadline never becomes `PASS` |
| V08 | V01 receipt retried with same `requestId` + `attemptId` | already consumed | `PASS` | cached `ALREADY_CONSUMED` (consumer label); consume returns `false`, no second execution |
| V09 | `FAIL` receipt for V01's `requestId` + `attemptId`, after consumption | stored digest differs; each consume call states its input digest | — (rejected input) | `REJECT`: `AttemptConflict`, stored digest stands; exact retry returns `false`, a different digest reverts `DigestMismatch` |
| V10 | V01 receipt replayed for another subject, deliverable, target or chain | binding mismatch | — (rejected input: no effective verdict) | `REJECT` (`BindingMismatch` / `DomainChainMismatch`) |
| V11 | `FAIL` bound to criteria B and `PASS` bound to criteria A, same deliverable and evidence | consumer expects criteria B (paired receipt: criteria A) | `FAIL` / paired `PASS` | both bind: `BLOCK` / paired `EXECUTE` |
| V12 | V01 receipt (criteria A) presented where the consumer expects criteria B | `criteriaHash` binding mismatch | — (rejected input: no effective verdict) | `REJECT` (`BindingMismatch`, same class as V10) |
| V13 | `FAIL` receipt for V01's `requestId` + `attemptId`, before consumption | stored `PASS`, not consumed | — (incoming rejected) | `REJECT`: `AttemptConflict`; stored `PASS` stays actionable; conflict recognition is consumer policy |
| V14 | `PASS` with evaluator = client and `independence = INDEPENDENT` | negative independence vector | — (structurally invalid) | `REJECT` (`InvalidIndependence`), not stored |
| V15 | `PASS`, distinct addresses, `SELF_REPORTED`, criteria A | permissive / strict policy | `PASS` | `EXECUTE` not counted as independent / `HOLD` under strict policy |
| V16 | `ABSTAIN` with `criteriaHash = 0` | an abstention must name its question | — (structurally invalid) | `REJECT` (`InvalidBinding`), not stored |
| V17 | the V01 receipt (`PASS`, criteria A); consumer records `firstSeenAt` before `observedAt` | first-seen time (`observedAt > firstSeenAt`) | `UNKNOWN` | `HOLD` (`NOT_YET_OBSERVED`); not treated as current |
| V18 | `ABSTAIN`, criteria A, signed after the fact with an earlier `observedAt`; first seen at `now` | first-seen time (`observedAt < firstSeenAt`) | `ABSTAIN` | `HOLD`; the decision time is not established — `firstSeenAt` is only an upper bound on when the signature existed |

`V17` and `V18` are the first-seen negative tests. `observedAt` is the evaluator's claim: a receipt whose `observedAt` is later than the consumer's first-seen time is not yet observed (`UNKNOWN`, `NOT_YET_OBSERVED`), and a receipt signed after the fact with an earlier `observedAt` does not establish the time of the decision (see Security Considerations).

Vector digests (first 8 bytes for identification):

| ID | Digest prefix |
| --- | --- |
| V01, V08, V10, V12, V17 | `0x3f66192ecf34ec30` |
| V02 | `0x24edf909c5f9558d` |
| V03 | `0x083a5e7c13d808d7` |
| V04 | `0xa438540a2f86acf0` |
| V05 | `0xd99ca910eda97139` |
| V06 | `0x1efe532a66cf6b1b` |
| V07 | `0x76e3d7e92b284b01` |
| V09, V13 | `0x8fe5bb82cbd21557` |
| V11 | `0xe3f5dc5b8222450b` (paired PASS: `0x3f66192ecf34ec30`) |
| V14 | `0x7d57a6e5c9d6f311` |
| V15 | `0xf5a8fe063baad557` |
| V16 | `0x28d0852eaf400c72` |
| V18 | `0xa5629ab5c8c08bd6` |

The two criteria used by the vectors are worked values in the JSON (`criteriaHashEncoding.workedExamples`): criteria A is the UTF-8 preimage `accept if the delivered file has a valid CSV header (timestamp,amount) and at least 10 data rows; job #42` with `criteriaHash = 0x96a042c135c7e30d057211a6a456b1de5c197aa4c6dee476fecbf70d4266ffec`; criteria B is the same string with `at least 20 data rows`, `criteriaHash = 0xf2fa10a883ecf5a1935ffcd5a62cf78e2b56c83bfb735020e19fdbcbdb6e26a7`.

Each vector includes the full receipt, policy context, expected effective verdict (or `null` where the input is rejected), disposition and digest; see the JSON file for the complete inputs and expected outputs.

## Reference Implementation

The accompanying package contains:

- `../assets/eip-9999/IVerifiableAbstention.sol` — the interface, enums, `VerdictReceipt`, events, errors, the EIP-712 type hashes and the fixed reason codes.
- `../assets/eip-9999/ReferenceVerdictRegistry.sol` — a minimal, unaudited implementation of `recordVerdict`, `consumeVerdict`, `getVerdict`, `verdictDigest`, `isActionable` and `isIndependent` with ECDSA and ERC-1271 signature checks.

The digest helper, split to stay within the EVM stack limit (concatenated `abi.encode` chunks equal a single `abi.encode` for static words):

```solidity
function _structHash(VerdictReceipt calldata r) internal pure returns (bytes32) {
    return keccak256(bytes.concat(_encodeA(r), _encodeB(r), _encodeC(r)));
}
```

The actionability rule in the reference implementation:

```solidity
if (r.verdict == Verdict.PASS) {
    if (r.evidenceRoot == bytes32(0)) return (false, uint8(Verdict.UNKNOWN), EVIDENCE_MISSING);
    if (block.timestamp < r.observedAt) return (false, uint8(Verdict.UNKNOWN), NOT_YET_OBSERVED);
    if (block.timestamp >= r.validUntil) return (false, uint8(Verdict.STALE), EXPIRED);
    if (requireIndependentForAction && r.independence != Independence.INDEPENDENT)
        return (false, uint8(r.verdict), INDEPENDENCE_REQUIRED);
    return (true, uint8(Verdict.PASS), OK);
}
```

The reference implementation does not move funds, does not verify external evidence content, and is not audited. `requireIndependentForAction` gates on the signed `independence` disclosure (`INDEPENDENT`: distinct addresses and no self-reported conflict); it is an address/self-report gate, not proof of independent evaluation, and a policy that requires independence needs a separate attestation.

## Security Considerations

- **Equivocation.** An evaluator could sign two different receipts under the same `(requestId, attemptId)`. The registry MUST keep the first stored digest and reject a different digest under the same attempt. A genuine change of mind requires a new `attemptId`, which the consumer's policy may accept or refuse. The revert persists nothing: recognizing that a conflict has occurred is consumer-policy work.
- **Criteria commitment ordering.** `criteriaHash` proves which criteria the verdict was rendered against only if those criteria were fixed before the evaluator observed the evidence. For an ERC-8183 job the `createJob` transaction gives that order. For an off-chain rubric, `observedAt` is set by the same evaluator that chose the rubric, so the receipt alone cannot show the order: a consumer SHOULD require an evaluator-independent timestamp over the rubric hash (for example an RFC 3161 timestamp token or an OpenTimestamps proof) and otherwise treat the order as unproven.
- **Replay and cross-binding.** Signatures bind the chain id and verifying contract through the EIP-712 domain and bind `targetContract`, `subjectId`, `deliverableHash`, `criteriaHash`, `verdict`, the observation window and both idempotency keys in the struct. A consumer MUST also compare `targetContract`, `subjectId`, `criteriaHash` and (where relevant) `deliverableHash` with its own expected values; a signature alone does not prove the receipt is about this job or these criteria.
- **Independence is not proven by addresses.** Two distinct addresses may share an operator; a client can fund a third-party evaluator. The address predicate is derived by the reader; `INDEPENDENT` adds only the evaluator's signed disclosure that it reports no conflict of interest. A policy that requires independent evaluation needs a separate attestation bound to the action. Self-reported receipts must never be aggregated as independent validation.
- **Clock and observation time.** `block.timestamp` is miner-influenced within bounds, and off-chain clocks may disagree. Consumers must evaluate freshness at use time, reject or treat future `observedAt` as `UNKNOWN`, and keep `validUntil` windows reasonably short. Reorgs can change what was observable at `observedAt`. `observedAt` is the evaluator's report of when it observed the evidence; it does not independently establish the time of signing, acceptance or execution. Without an external anchor (the transaction that recorded the observation, or a timestamp the evaluator cannot control) the order of events is unproven.
- **Observation time is the evaluator's claim; first-seen time.** The only timestamps in a receipt (`observedAt`, `validUntil`, `reviewDeadline`) are signed by the evaluator. `observedAt` is the evaluator's claim; this ERC does not attest when the evidence was observed or the receipt signed. A consumer that needs an upper bound on signing time MUST record the signed receipt digest (signature included) in a store the evaluator does not control (a log, a transparency service, or its own intake record) at first receipt. That first-seen time bounds when the signature was made, not that the observation happened at `observedAt`. A receipt signed after the fact with an earlier `observedAt` does not establish the time of the decision (V18). A receipt whose `observedAt` is later than the consumer's first-seen time is not yet observed: the effective verdict is `UNKNOWN` with `NOT_YET_OBSERVED` and it MUST NOT be treated as current (V17).
- **Do not collapse states to fit legacy booleans.** Implementations must not map `STALE`, `UNKNOWN` or `ABSTAIN` to `FAIL` or to `PASS`. A missing receipt defaults to `UNKNOWN` and blocks execution.
- **Escalation pointer is not trust.** An `escalationURI` can point to a hostile page or an unreviewed record. A reviewer resolves only by signing a new receipt under the same `requestId`; a deadline passing must never become `PASS`. Reviewer authority is outside this ERC's scope and must be established by the consumer's policy.
- **Privacy.** `escalationURI` and `evidenceRoot` reveal linkage; use hashes or off-chain records and avoid personal data on-chain.
- **Signature handling.** Enforce low-s ECDSA for EOAs; for ERC-1271 contract evaluators, accept only the magic value from a trusted evaluator address and make no state-changing call to it. Reject zero evaluator and malformed signature lengths.
- **Consume-once and reentrancy.** Set the consumed state before any external call. A consumer that re-enters `consumeVerdict` must observe `RequestAlreadyConsumed` (or the idempotent `false` for the exact same attempt and digest).
- **Storage and griefing.** Any address can submit a signed receipt; only signatures by `receipt.evaluator` are accepted. Implementations should bound receipt sizes (notably `escalationURI`) and may limit attempts per request. Stored receipts are not proof that external evidence exists; a reader that needs the content must resolve `evidenceRoot` against an evidence source it trusts.

## Acknowledgements

This proposal was shaped by the Ethereum Magicians ERC-8183 "Agentic Commerce" discussion (topic 27902), whose participants and posts are credited below. Names and handles are as they appear on the forum; no affiliation is implied.

- **ERC-8183** authors: Davide Crapis (@dcrapis), Bryan Lim (@ai-virtual-b), Tay Weixiong (@twx-virtuals), Chooi Zuhwa (@Zuhwa).
- **Post #437 — Ted (@ted0x)**: proposed binding a signed verdict to chain ID, escrow address, job ID, deliverable hash, agreed schema hash, decision and expiry, recording the verdict hash in `reason`, and a negative test that replays a valid verdict against another job or escrow deployment.
- **Post #420 — Pavlo Tvardovskyi (@pipavlo82)**: the longitudinal census (27.48% client-as-evaluator in jobs 1–62,953 vs 97.62% in the next 18,299 jobs) and the statement that the independence relation is a separate claim from the settlement result and that a third-party address should not silently be interpreted as independent authority.
- **Post #494 — freeday**: the independent review and 83,131-job census reporting self-evaluated completed volume of $2,093.02 of $2,206.56 (94.85%).
- **Posts #498, #501 — Thought Proof (@ThoughtProof)**: the verification / judgment / execution distinction and the "latest accepted, unexpired, unconflicted ALLOW" framing for settlement.
- **Post #499 — Vijay (@vijaygopalbalasa)**: supersession with a per-job floor, `SupersededVerdict`, and the one-day signature age limit.
- **Posts #500, #503 — Baby Blue Viper (@babyblueviper1)**: one claim per request slot, conflicting claims recorded as evidence, a genuine change of mind requiring a new request id, and the release-time check / challenge-window design.
- **Posts 9, 12 of topic #30939 — Baby Blue Viper (@babyblueviper1)**: the missing acceptance-criteria field (`criteriaHash`), fixing the hash function and the exact preimage with a worked value, an evaluator-independent timestamp for a rubric committed before `observedAt`, and deriving the independence address test in the reader with a negative vector.
- **Post 5 of topic #30939 — giskard09**: the observation-time question — the only timestamps in a receipt are the signer's statement, which the draft did not say explicitly enough — together with the prior art below (`argentum-core` restraint-receipt-v1 and the Altrudev revocation case R10) and the negative case of a revocation signed after the action with an earlier date (V18).
- **Post #502 — Arshad Khalil Redd (@locopolk)**: `ALLOW` as a bounded permit consumed once at settlement; later `DENY` is evidence, not clawback.
- **Post #504 — PokoBlue**: the dispute gap when a conflict stops payment after an honest provider has delivered.
- **Posts #212, #362 — Bakugo32**: raising the missing "I cannot assess this job" signal and confirming that ERC-8183 stays binary with composition at the consumer boundary and `reason` as the settlement evidence anchor.
- **Post #214 — pablo_c (@pablocactus)**: the five arguments against a protocol-level `abstain()` terminal state.
- **Post #220 — Thought Proof (@ThoughtProof)**: agreeing that richer semantics belong in evaluator middleware rather than a third ERC-8183 terminal state.
- **Posts #324, #328 — Abdelaziz Moussaoui (@aziz)**: "a timing state must never collapse into a validity state" and "absence of a measurement must never be read as compliance".
- **Post #496 — achemperety**: binding resolved evidence to its task by chain id, contract and job id, and "a proof can back only an accepting step; a proof that does not verify says nothing about the work".
- **Post #497 — Nissan Dookeran (nissan)**: reviewer silence, self-grading and verdict-to-job binding from a live marketplace deployment.

Related work and discussions outside the ERC-8183 thread:

- **ERC-8004 (Trustless Agents)** by Marco De Rossi (@MarcoMetaMask), Davide Crapis (@dcrapis), Jordan Ellis and Erik Reppel — for the Reputation and Validation registries this receipt composes with.
- **x402** (x402 Foundation) — for the payment receipt and settlement model; related discussion: `google-agentic-commerce/a2a-x402` issue #246 by mrpkk, and `stripe/ai` issue #612 by JacobTRND.
- **Linux Foundation Agentic AI Foundation, Agentic Commerce Working Group** — `aaif/wg-agentic-commerce` issue #15 by Anaciber, with a comment by saschawitaseck, on exclusive holds and the missing "response lost → unknown" state.
- **Model Context Protocol `ext-tasks`** — issue #43 by uzay-eth on a lost `tasks/get` being reported as `failed` while the task is still running.
- **`invinoveritas` `examples/erc8183-evaluator-demo`** by Baby Blue Viper (@babyblueviper1) — https://github.com/babyblueviper1/invinoveritas/tree/main/examples/erc8183-evaluator-demo — an ERC-8183 evaluator on Base Sepolia whose verdict binds chain id, contract, job id, the hash of the job description and the deliverable, with the checker reading each one back from the chain; it is the criteria binding this ERC signs as `criteriaHash` (V11, V12).
- **`argentum-core` restraint-receipt-v1** by giskard09 (commit `d077c5ce59`) — https://github.com/giskard09/argentum-core/blob/d077c5ce59/docs/spec/restraint-receipt.md — records a deny or defer verdict as a content reference with a declared timestamp; it defines no signature, so on its own it does not show who decided. The gaps are complementary: restraint-receipt-v1 has the non-action record without a signature, and this ERC signs the decision but leaves the observation time to the evaluator's claim (see Security Considerations).
- **Altrudev `revocation-evidence` case R10** (giskard09, #352; commit `52333fb`) — https://github.com/altrudev/revocation-evidence/commit/52333fb — a synthetic case of a revocation signed after the agent had acted, with the statement and its receipt both dated before; the same failure shape on the time side (V18).
- The MIT **verification-core** project (minikwave) — for the PASS / BLOCK / REVIEW rule that missing evidence never returns PASS, stale evidence is reported separately from a mismatch, and the reserve/confirm idempotency conformance suite.

## Copyright

Copyright and related rights waived via [CC0](../LICENSE.md).
