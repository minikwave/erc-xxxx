// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

/// @title Verifiable Abstention and Evidence Binding (ERC-XXXX)
/// @notice Minimal Solidity interface and EIP-712 constants for signed verdict
///         receipts, including first-class non-action verdicts
///         (UNKNOWN, STALE, ABSTAIN, HOLD).
/// @dev The EIP-712 type string uses `uint8` for `Verdict` and `Independence`,
///      as EIP-712 encodes Solidity enums as uint8. Field order in
///      VERDICT_RECEIPT_TYPEHASH is the ABI order of VerdictReceipt.
interface IVerifiableAbstention {
    // ---------------------------------------------------------------------
    // Enums (wire values; never reorder)
    // ---------------------------------------------------------------------

    /// @notice Verdict code of a signed receipt.
    /// @dev NONE is the zero value of an absent receipt and MUST be treated as
    ///      UNKNOWN; it is never PASS.
    enum Verdict {
        NONE,     // 0: absent / unset (treated as UNKNOWN)
        PASS,     // 1: required checks are satisfied with fresh evidence
        FAIL,     // 2: evidence establishes a mismatch or an invalid claim
        UNKNOWN,  // 3: required evidence is absent, unreadable, or unresolved
        STALE,    // 4: evidence existed but its freshness window has elapsed
        ABSTAIN,  // 5: the evaluator declines to decide (conflict, scope, policy)
        HOLD      // 6: the decision is deferred to an external event or review
    }

    /// @notice How the evaluator classifies its independence from the parties.
    /// @dev The address predicate `isIndependent(evaluator, client, provider)` is
    ///      derived by any reader and cannot be contradicted by the signer: when
    ///      it is false the receipt MUST be SELF_REPORTED and a registry MUST
    ///      reject INDEPENDENT. With distinct addresses, INDEPENDENT is a signed
    ///      disclosure that the evaluator reports no conflict of interest; it is
    ///      not proof of independence, and a policy that requires independent
    ///      evaluation needs a separate attestation bound to the action.
    enum Independence {
        UNSPECIFIED,   // 0: not stated; MUST NOT be counted as independent
        SELF_REPORTED, // 1: evaluator == client or provider, or the evaluator discloses a conflict of interest
        INDEPENDENT    // 2: evaluator reports no conflict and is distinct from client, provider and zero
    }

    /// @notice Whether the observation point that the named evidence rule allows is
    ///         final or still reversible (v3, biubrave #30939 post 19).
    /// @dev Signed claim by the evaluator; the text of the evidence rule defines what
    ///      FINAL means for that evidence class. It is not proof of finality, and a
    ///      REVERSIBLE observation is never FAIL. Under a consumer policy with
    ///      requireFinalObservation = true, a PASS with a REVERSIBLE observation is
    ///      HOLD (OBSERVATION_NOT_FINAL).
    enum ObservationFinality {
        UNSPECIFIED, // 0: not stated (MUST NOT be used on PASS or FAIL)
        REVERSIBLE,  // 1: provisional observation point (in-flight claim, unfinalized inclusion)
        FINAL        // 2: final at the observation point the named rule allows
    }

    // ---------------------------------------------------------------------
    // VerdictReceipt (EIP-712 struct)
    // ---------------------------------------------------------------------

    struct VerdictReceipt {
        bytes32 requestId;         // idempotency key of the logical action request
        bytes32 attemptId;         // idempotency key of this evaluation attempt
        address targetContract;    // contract the verdict applies to (e.g. escrow)
        bytes32 subjectId;         // jobId / orderId / payment id encoded as bytes32
        bytes32 deliverableHash;   // hash of the deliverable or result judged
        bytes32 criteriaHash;      // hash of the criteria/rubric judged against (criteriaHash)
        Verdict verdict;           // uint8 in the EIP-712 type string
        Independence independence; // uint8 in the EIP-712 type string
        uint8 reasonCode;          // see VerdictReason (uint8)
        uint64 observedAt;         // unix seconds when the evidence was observed
        uint64 validUntil;         // exclusive end of freshness window (0 = none)
        address evaluator;         // signer: EOA (ECDSA) or contract (ERC-1271)
        address client;            // requester / payer
        address provider;          // counterparty being evaluated
        bytes32 evidenceRoot;      // commitment to evidence refs; 0 = none
        string escalationURI;      // optional review pointer for non-action verdicts
        uint64 reviewDeadline;     // optional unix seconds; 0 = no deadline
        bytes32 evidenceRuleHash;  // keccak256(UTF-8 of the evidence-rule identifier); 0 = not stated (v3)
        ObservationFinality observationFinality; // uint8 in the EIP-712 type string (v3)
    }

    /// @notice Signed independence statement by a party other than the evaluator
    ///         (v3). Verified by the consumer under policy.independenceRequirement =
    ///         attestation-required against policy.trustedAttesters; the verdict
    ///         registry does not store or verify it.
    struct IndependenceAttestation {
        bytes32 requestId;        // logical action request the attestation is about
        address targetContract;   // contract where the verdict is consumed
        bytes32 subjectId;        // job / order / payment id
        address evaluator;        // evaluator whose independence is attested
        address client;
        address provider;
        address attester;         // signer; in policy.trustedAttesters and != evaluator
        uint64  attestedAt;       // unix seconds when the attester signed
        uint64  validUntil;       // exclusive end of validity; MUST be > attestedAt
    }

    // ---------------------------------------------------------------------
    // Events and errors
    // ---------------------------------------------------------------------

    /// @notice Emitted once for each newly stored (requestId, attemptId, digest).
    /// @dev The full VerdictReceipt is readable from getVerdict or the calldata
    ///      of the transaction that emitted this event.
    event VerdictRecorded(
        bytes32 indexed requestId,
        bytes32 indexed attemptId,
        bytes32 indexed subjectId,
        address evaluator,
        uint8 verdict,
        uint8 independence,
        uint8 reasonCode,
        bytes32 digest
    );

    /// @notice Emitted exactly once per requestId when a PASS receipt is consumed.
    event VerdictConsumed(
        bytes32 indexed requestId,
        bytes32 indexed attemptId,
        bytes32 indexed subjectId,
        bytes32 digest,
        address consumer
    );

    error InvalidSignature(address recovered, address expected);
    error InvalidEvaluator();
    error InvalidVerdict(uint8 verdict);
    error InvalidBinding();
    error InvalidFreshness(uint64 observedAt, uint64 validUntil);
    error InvalidIndependence();
    error EvidenceRequired();
    error AttemptConflict(bytes32 requestId, bytes32 attemptId, bytes32 existingDigest);
    error VerdictNotFound(bytes32 requestId, bytes32 attemptId);
    error DigestMismatch(bytes32 supplied, bytes32 stored);
    error VerdictNotActionable(bytes32 requestId, bytes32 attemptId, uint8 verdict, uint8 reasonCode);
    error RequestAlreadyConsumed(bytes32 requestId, bytes32 attemptId);

    // ---------------------------------------------------------------------
    // Interface
    // ---------------------------------------------------------------------

    /// @notice Record a signed verdict receipt.
    /// @dev MUST verify the EIP-712 signature of `receipt.evaluator` (ECDSA, or
    ///      ERC-1271 when the evaluator is a contract), the chain id and
    ///      targetContract binding, structural rules, and that
    ///      `receipt.independence` agrees with the addresses.
    ///      A PASS, FAIL or ABSTAIN receipt MUST have a non-zero criteriaHash. A PASS
    ///      or FAIL receipt MUST have a non-zero evidenceRuleHash and an
    ///      observationFinality other than UNSPECIFIED (v3).
    ///      Re-recording the same (requestId, attemptId) with the same digest is
    ///      an idempotent no-op returning the stored digest; a different digest
    ///      under the same attemptId MUST revert with AttemptConflict.
    ///      After a requestId has been consumed, a new receipt for it MUST NOT
    ///      change the consumed outcome.
    function recordVerdict(
        VerdictReceipt calldata receipt,
        bytes calldata signature
    ) external returns (bytes32 digest);

    /// @notice Consume a PASS receipt so that the action executes at most once
    ///         per requestId.
    /// @dev MUST revert unless the stored digest equals `digest`, the stored
    ///      verdict is PASS, the receipt is fresh at block.timestamp, and any
    ///      configured independence requirement is met (VerdictNotActionable).
    ///      An exact repeat of the same (attemptId, digest) after consumption
    ///      returns false without state change or a second event. A different
    ///      attemptId after consumption reverts with RequestAlreadyConsumed.
    /// @return firstConsumption true when this call marked the request consumed.
    function consumeVerdict(
        bytes32 requestId,
        bytes32 attemptId,
        bytes32 digest
    ) external returns (bool firstConsumption);

    /// @notice Read a stored receipt and whether this attempt is the one that
    ///         was consumed for its requestId.
    /// @return receipt The stored receipt.
    /// @return digest The stored digest.
    /// @return consumed True only if this attempt supplied the receipt consumed
    ///         for the request. False does not establish that the request is
    ///         still available: another attempt may be the consumed one.
    function getVerdict(
        bytes32 requestId,
        bytes32 attemptId
    ) external view returns (VerdictReceipt memory receipt, bytes32 digest, bool consumed);

    /// @notice EIP-712 digest of `receipt` under this contract's domain
    ///         (name "VerifiableAbstention", version "1", chainId, this address).
    function verdictDigest(VerdictReceipt calldata receipt) external view returns (bytes32);

    /// @notice EIP-712 domain separator currently used.
    function domainSeparator() external view returns (bytes32);

    /// @notice Whether `receipt` currently authorizes one execution.
    /// @dev MUST be false when the verdict is not PASS, when the receipt has
    ///      aged out (effectiveVerdict STALE), when independence is required and
    ///      the receipt is not INDEPENDENT, when evidence is missing, or when
    ///      the requestId was already consumed. The returned effectiveVerdict
    ///      is the verdict a consumer MUST use at this timestamp.
    ///      `requireIndependentForAction` gates on the signed independence
    ///      disclosure (distinct addresses, no self-reported conflict); it is
    ///      not proof of independent evaluation. It is the on-chain form of the
    ///      consumer policy value independenceRequirement = signed-disclosure-only;
    ///      attestation-required (IndependenceAttestation) and requireFinalObservation
    ///      are consumer-side policy applied above the registry (v3).
    function isActionable(
        VerdictReceipt calldata receipt
    ) external view returns (bool actionable, uint8 effectiveVerdict, uint8 reasonCode);

    /// @notice Address-level independence predicate: evaluator differs from
    ///         client, provider and the zero address.
    /// @dev Necessary, not sufficient: two addresses can still share an operator.
    function isIndependent(
        address evaluator,
        address client,
        address provider
    ) external pure returns (bool);
}

// -------------------------------------------------------------------------
// EIP-712 constants (file level so importing files can reuse them)
// -------------------------------------------------------------------------

/// @dev EIP-712 type hash of VerdictReceipt (v3: 19 fields, appends evidenceRuleHash
///      and observationFinality after reviewDeadline).
bytes32 constant VERDICT_RECEIPT_TYPEHASH = keccak256(
    "VerdictReceipt(bytes32 requestId,bytes32 attemptId,address targetContract,bytes32 subjectId,bytes32 deliverableHash,bytes32 criteriaHash,uint8 verdict,uint8 independence,uint8 reasonCode,uint64 observedAt,uint64 validUntil,address evaluator,address client,address provider,bytes32 evidenceRoot,string escalationURI,uint64 reviewDeadline,bytes32 evidenceRuleHash,uint8 observationFinality)"
);

/// @dev EIP-712 type hash of IndependenceAttestation (v3). Same domain as
///      VerdictReceipt (name VerifiableAbstention, version 1, chainId, verifyingContract).
bytes32 constant INDEPENDENCE_ATTESTATION_TYPEHASH = keccak256(
    "IndependenceAttestation(bytes32 requestId,address targetContract,bytes32 subjectId,address evaluator,address client,address provider,address attester,uint64 attestedAt,uint64 validUntil)"
);

/// @dev EIP-712 domain type hash.
bytes32 constant EIP712_DOMAIN_TYPEHASH = keccak256(
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
);

/// @dev keccak256("VerifiableAbstention") — EIP-712 domain name.
bytes32 constant VERIFIABLE_ABSTENTION_DOMAIN_NAME_HASH = keccak256("VerifiableAbstention");

/// @dev keccak256("1") — EIP-712 domain version.
bytes32 constant VERIFIABLE_ABSTENTION_DOMAIN_VERSION_HASH = keccak256("1");

// -------------------------------------------------------------------------
// Reason codes (uint8). 0..16 are fixed by this ERC; 17..254 are
// implementation-defined; 255 is OTHER. A reason code never changes the
// meaning of a verdict.
// -------------------------------------------------------------------------

library VerdictReason {
    uint8 internal constant NONE = 0;
    uint8 internal constant OK = 1;
    uint8 internal constant MISMATCH = 2;
    uint8 internal constant INVALID_EVIDENCE = 3;
    uint8 internal constant EVIDENCE_MISSING = 4;
    uint8 internal constant EVIDENCE_UNREADABLE = 5;
    uint8 internal constant NOT_YET_OBSERVED = 6;
    uint8 internal constant EXPIRED = 7;
    uint8 internal constant NEWER_OBSERVATION_REQUIRED = 8;
    uint8 internal constant CONFLICT_OF_INTEREST = 9;
    uint8 internal constant OUT_OF_SCOPE = 10;
    uint8 internal constant POLICY_DENIED = 11;
    uint8 internal constant AWAITING_REVIEW = 12;
    uint8 internal constant CHALLENGE_WINDOW = 13;
    uint8 internal constant AWAITING_OBSERVATION = 14;
    uint8 internal constant INDEPENDENCE_REQUIRED = 15;
    uint8 internal constant OBSERVATION_NOT_FINAL = 16; // consumer-side denial of a REVERSIBLE PASS under requireFinalObservation
    uint8 internal constant OTHER = 255;
}
