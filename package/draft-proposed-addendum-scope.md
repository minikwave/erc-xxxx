# Proposed addendum — Scope: decision receipts, not execution proofs

**Status:** proposed wording for discussion (not yet in `erc-xxxx.md`) — v2 draft, 2026-12-25.
Offered to make the boundary between a *verifiable decision to abstain* and
*verifiable non-execution* explicit.
v2 applies the 2026-12-24 review qualifications: a receipt is not a proof of
non-action, an unchanged balance alone is insufficient, a consume event records
consumption only, and an execution claim needs evidence of the intended effect.

## Scope: decision receipts, not execution proofs

A `VerdictReceipt` is a **verifiable decision**. A valid signature authenticates
the evaluator's statement about the specified action and evaluation attempt. A
receipt carrying `ABSTAIN`, `HOLD`, `UNKNOWN` or `STALE` records that a named
`evaluator`, at `observedAt`, with the evidence committed in `evidenceRoot`, the
deliverable in `deliverableHash` and the criteria in `criteriaHash`, declined to
authorize the action — and records why (`reasonCode`, optional `escalationURI`
and `reviewDeadline`). The signature proves who made the decision and over what.
**A receipt alone MUST NOT be presented as proof that the action executed, did
not execute, or cannot execute.** It is not a proof of non-action.

**Verifiable non-execution** is a separate guarantee about the execution path, not
a property that the evaluator's receipt can carry. It is established in one of two
ways, depending on where the authority to act lives:

1. **Enforced gate.** The action cannot proceed without a fresh, unconsumed `PASS`:
   for example an escrow that releases only through
   `consumeVerdict(requestId, attemptId, digest)` in a registry that applies the
   consume-once rule, or a target contract that checks the receipt itself.
   Non-execution is then read from the consumer's state — request not consumed,
   escrow still locked, job not completed — not from the receipt.
2. **State proof.** A claim of non-execution SHOULD identify the action, the
   authority and execution paths covered, and the time interval or finalized
   checkpoint. A state observation supports such a claim only when the specified
   transition necessarily leaves an enduring, observable record on every covered
   path, or when complete transition evidence is available for that scope. **An
   unchanged balance alone is insufficient.** A consume event alone records
   consumption. An execution claim also requires evidence that the intended
   effect occurred.

A simple example is a completed job versus a file already delivered off-chain.
An escrow status may establish a fact about the job settlement without saying
whether the provider sent a file.

Consequences for readers and implementers:

- A receipt MUST NOT be presented as proof of non-execution by itself. It is
  evidence of a decision; enforcement is the consumer's responsibility.
- An evaluator that abstains does not call `complete` or `reject`; under ERC-8183
  the job stays `Submitted` until a new attempt or the expiry path. That is a
  non-settlement, not proof that nothing was executed.
- Only a `PASS` that has been consumed once authorizes execution; a passed
  `reviewDeadline` or an expired freshness window never becomes `PASS`.
- An implementation that claims "no action without a fresh `PASS`" SHOULD make the
  execution path call the registry (enforced gate) rather than rely on the
  evaluator's restraint.
- `observedAt` states when the evaluator reports observing the evidence; it does
  not independently establish the time of signing, acceptance or execution.
