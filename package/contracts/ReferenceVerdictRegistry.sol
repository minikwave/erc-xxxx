// SPDX-License-Identifier: CC0-1.0
pragma solidity ^0.8.24;

import {
    IVerifiableAbstention,
    VERDICT_RECEIPT_TYPEHASH,
    EIP712_DOMAIN_TYPEHASH,
    VERIFIABLE_ABSTENTION_DOMAIN_NAME_HASH,
    VERIFIABLE_ABSTENTION_DOMAIN_VERSION_HASH,
    VerdictReason
} from "./IVerifiableAbstention.sol";

/// @title ReferenceVerdictRegistry
/// @notice Minimal reference implementation of IVerifiableAbstention.
///         It stores signed verdict receipts and lets a consumer reserve
///         (consume) a PASS receipt exactly once per requestId. It never moves
///         funds and is not audited; it exists to make the rules testable.
contract ReferenceVerdictRegistry is IVerifiableAbstention {
    struct StoredVerdict {
        VerdictReceipt receipt;
        bytes32 digest;
    }

    /// @notice When true, only a PASS whose signed independence disclosure is
    ///         INDEPENDENT is actionable.
    /// @dev This is an address / self-report gate: a PASS must be from an
    ///      evaluator distinct from client and provider that reports no
    ///      conflict of interest. It is NOT proof of independent evaluation; a
    ///      policy that requires that needs a separate attestation bound to the
    ///      action. The name is kept for ABI compatibility with the v1 draft.
    bool public immutable requireIndependentForAction;

    mapping(bytes32 => mapping(bytes32 => StoredVerdict)) private _verdicts;
    mapping(bytes32 => bool) private _consumed;
    mapping(bytes32 => bytes32) private _consumedAttemptId;
    mapping(bytes32 => bytes32) private _consumedDigest;

    bytes32 private immutable _domainSeparator;

    bytes4 private constant ERC1271_MAGIC = 0x1626ba7e;
    uint256 private constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    constructor(bool requireIndependentForAction_) {
        requireIndependentForAction = requireIndependentForAction_;
        _domainSeparator = keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                VERIFIABLE_ABSTENTION_DOMAIN_NAME_HASH,
                VERIFIABLE_ABSTENTION_DOMAIN_VERSION_HASH,
                block.chainid,
                address(this)
            )
        );
    }

    // ---------------------------------------------------------------------
    // EIP-712
    // ---------------------------------------------------------------------

    function domainSeparator() external view override returns (bytes32) {
        return _domainSeparator;
    }

    function verdictDigest(VerdictReceipt calldata receipt) public view override returns (bytes32) {
        return keccak256(
            abi.encodePacked("\x19\x01", _domainSeparator, _structHash(receipt))
        );
    }

    /// @dev EIP-712 encodeData, split across helpers to stay within the
    ///      EVM stack limit. abi.encode of static words is their 32-byte
    ///      concatenation, so bytes.concat(abi.encode(a), abi.encode(b))
    ///      equals abi.encode(a, b).
    function _structHash(VerdictReceipt calldata r) internal pure returns (bytes32) {
        return keccak256(bytes.concat(_encodeA(r), _encodeB(r), _encodeC(r)));
    }

    function _encodeA(VerdictReceipt calldata r) internal pure returns (bytes memory) {
        return abi.encode(
            VERDICT_RECEIPT_TYPEHASH,
            r.requestId,
            r.attemptId,
            r.targetContract,
            r.subjectId,
            r.deliverableHash,
            r.criteriaHash
        );
    }

    function _encodeB(VerdictReceipt calldata r) internal pure returns (bytes memory) {
        return abi.encode(
            uint8(r.verdict),
            uint8(r.independence),
            r.reasonCode,
            r.observedAt,
            r.validUntil,
            r.evaluator,
            r.client
        );
    }

    function _encodeC(VerdictReceipt calldata r) internal pure returns (bytes memory) {
        return abi.encode(
            r.provider,
            r.evidenceRoot,
            keccak256(bytes(r.escalationURI)),
            r.reviewDeadline,
            r.evidenceRuleHash,
            uint8(r.observationFinality)
        );
    }

    // ---------------------------------------------------------------------
    // Record / read
    // ---------------------------------------------------------------------

    function recordVerdict(
        VerdictReceipt calldata receipt,
        bytes calldata signature
    ) external override returns (bytes32) {
        _validate(receipt);
        bytes32 d = verdictDigest(receipt);
        _checkSignature(receipt.evaluator, d, signature);

        StoredVerdict storage stored = _verdicts[receipt.requestId][receipt.attemptId];
        if (stored.digest != bytes32(0)) {
            if (stored.digest != d) {
                revert AttemptConflict(receipt.requestId, receipt.attemptId, stored.digest);
            }
            return stored.digest;
        }
        if (_consumed[receipt.requestId]) {
            revert RequestAlreadyConsumed(receipt.requestId, receipt.attemptId);
        }

        stored.receipt = receipt;
        stored.digest = d;

        emit VerdictRecorded(
            receipt.requestId,
            receipt.attemptId,
            receipt.subjectId,
            receipt.evaluator,
            uint8(receipt.verdict),
            uint8(receipt.independence),
            receipt.reasonCode,
            d
        );
        return d;
    }

    function getVerdict(
        bytes32 requestId,
        bytes32 attemptId
    ) external view override returns (VerdictReceipt memory receipt, bytes32 d, bool consumed) {
        StoredVerdict storage s = _verdicts[requestId][attemptId];
        if (s.digest == bytes32(0)) revert VerdictNotFound(requestId, attemptId);
        return (
            s.receipt,
            s.digest,
            _consumed[requestId] && _consumedAttemptId[requestId] == attemptId
        );
    }

    // ---------------------------------------------------------------------
    // Consume once
    // ---------------------------------------------------------------------

    function consumeVerdict(
        bytes32 requestId,
        bytes32 attemptId,
        bytes32 d
    ) external override returns (bool firstConsumption) {
        StoredVerdict storage s = _verdicts[requestId][attemptId];
        if (s.digest == bytes32(0)) revert VerdictNotFound(requestId, attemptId);
        if (s.digest != d) revert DigestMismatch(d, s.digest);

        if (_consumed[requestId]) {
            if (_consumedAttemptId[requestId] == attemptId && _consumedDigest[requestId] == d) {
                return false; // exact retry: cached outcome, no second effect
            }
            revert RequestAlreadyConsumed(requestId, attemptId);
        }

        (bool actionable, uint8 effectiveVerdict, uint8 reasonCode) = _actionable(s.receipt);
        if (!actionable) {
            revert VerdictNotActionable(requestId, attemptId, effectiveVerdict, reasonCode);
        }

        _consumed[requestId] = true;
        _consumedAttemptId[requestId] = attemptId;
        _consumedDigest[requestId] = d;

        emit VerdictConsumed(requestId, attemptId, s.receipt.subjectId, d, msg.sender);
        return true;
    }

    // ---------------------------------------------------------------------
    // Actionability
    // ---------------------------------------------------------------------

    function isActionable(
        VerdictReceipt calldata receipt
    ) external view override returns (bool actionable, uint8 effectiveVerdict, uint8 reasonCode) {
        return _actionable(receipt);
    }

    function _actionable(
        VerdictReceipt memory r
    ) internal view returns (bool, uint8, uint8) {
        if (_consumed[r.requestId]) {
            return (false, uint8(r.verdict), r.reasonCode);
        }
        if (r.verdict == Verdict.PASS) {
            if (r.evidenceRoot == bytes32(0)) {
                return (false, uint8(Verdict.UNKNOWN), VerdictReason.EVIDENCE_MISSING);
            }
            if (block.timestamp < r.observedAt) {
                return (false, uint8(Verdict.UNKNOWN), VerdictReason.NOT_YET_OBSERVED);
            }
            if (block.timestamp >= r.validUntil) {
                return (false, uint8(Verdict.STALE), VerdictReason.EXPIRED);
            }
            if (requireIndependentForAction && r.independence != Independence.INDEPENDENT) {
                return (false, uint8(r.verdict), VerdictReason.INDEPENDENCE_REQUIRED);
            }
            return (true, uint8(Verdict.PASS), VerdictReason.OK);
        }
        return (false, uint8(r.verdict), r.reasonCode);
    }

    function isIndependent(
        address evaluator,
        address client,
        address provider
    ) public pure override returns (bool) {
        return evaluator != address(0) && evaluator != client && evaluator != provider;
    }

    // ---------------------------------------------------------------------
    // Validation
    // ---------------------------------------------------------------------

    function _validate(VerdictReceipt calldata r) internal pure {
        if (r.evaluator == address(0)) revert InvalidEvaluator();
        if (r.targetContract == address(0)) revert InvalidBinding();
        if (r.verdict == Verdict.NONE) revert InvalidVerdict(0);
        if (r.verdict == Verdict.PASS && r.deliverableHash == bytes32(0)) revert InvalidBinding();

        // PASS, FAIL and ABSTAIN name the criteria they were rendered against.
        // An abstention that does not name its question cannot be checked later.
        if (
            (r.verdict == Verdict.PASS || r.verdict == Verdict.FAIL || r.verdict == Verdict.ABSTAIN)
            && r.criteriaHash == bytes32(0)
        ) {
            revert InvalidBinding();
        }

        // PASS and FAIL both assert something about evidence; absence is UNKNOWN.
        if (
            (r.verdict == Verdict.PASS || r.verdict == Verdict.FAIL)
            && r.evidenceRoot == bytes32(0)
        ) {
            revert EvidenceRequired();
        }

        // v3: a verdict that asserts an observation names the evidence rule that
        // produced it and whether its observation point is final or reversible.
        // Like criteriaHash, a missing value is a structural binding failure.
        if (
            (r.verdict == Verdict.PASS || r.verdict == Verdict.FAIL)
            && (r.evidenceRuleHash == bytes32(0)
                || r.observationFinality == ObservationFinality.UNSPECIFIED)
        ) {
            revert InvalidBinding();
        }
        if (r.verdict == Verdict.PASS && r.validUntil <= r.observedAt) {
            revert InvalidFreshness(r.observedAt, r.validUntil);
        }
        if (r.validUntil != 0 && r.validUntil <= r.observedAt) {
            revert InvalidFreshness(r.observedAt, r.validUntil);
        }
        if (r.reviewDeadline != 0 && r.reviewDeadline <= r.observedAt) {
            revert InvalidFreshness(r.observedAt, r.reviewDeadline);
        }

        // Address distinctness is necessary, not sufficient. A non-distinct
        // evaluator MUST be recorded SELF_REPORTED and never INDEPENDENT, and a
        // receipt cannot claim INDEPENDENT while its own addresses say otherwise.
        // With distinct addresses, INDEPENDENT is a signed disclosure only; the
        // registry does not and cannot verify independence itself.
        bool distinct = isIndependent(r.evaluator, r.client, r.provider);
        if (!distinct && r.independence != Independence.SELF_REPORTED) {
            revert InvalidIndependence();
        }
        if (r.independence == Independence.UNSPECIFIED && r.verdict == Verdict.PASS) {
            revert InvalidIndependence();
        }
        // INDEPENDENT with distinct addresses is accepted; whether the claim
        // holds beyond the addresses is left to the reader's own evidence.
        if (r.independence == Independence.INDEPENDENT && !distinct) {
            revert InvalidIndependence();
        }
    }

    function _checkSignature(
        address evaluator,
        bytes32 d,
        bytes calldata signature
    ) internal view {
        if (evaluator.code.length > 0) {
            (bool ok, bytes memory result) = evaluator.staticcall(
                abi.encodeWithSelector(ERC1271_MAGIC, d, signature)
            );
            if (!ok || result.length < 32 || bytes32(result) != bytes32(ERC1271_MAGIC)) {
                revert InvalidSignature(address(0), evaluator);
            }
            return;
        }
        address recovered = _recover(d, signature);
        if (recovered != evaluator) revert InvalidSignature(recovered, evaluator);
    }

    function _recover(bytes32 d, bytes calldata signature) internal pure returns (address) {
        if (signature.length != 65) return address(0);
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly ("memory-safe") {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            v := byte(0, calldataload(add(signature.offset, 64)))
        }
        if (uint256(s) > SECP256K1_HALF_N) return address(0);
        if (v < 27) v += 27;
        if (v != 27 && v != 28) return address(0);
        address recovered = ecrecover(d, v, r, s);
        return recovered;
    }
}
