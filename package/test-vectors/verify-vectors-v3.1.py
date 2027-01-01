#!/usr/bin/env python3
"""Self-contained verifier for the v3.1 verdict-vectors-v3.1.json (ERC-XXXX, 19-field VerdictReceipt).

It needs no third-party package: keccak256 and secp256k1 ECDSA recovery are implemented below.
Run:  python3 verify-vectors-v3.1.py [path-to-verdict-vectors-v3.1.json]

v3.1 changes (2027-01-01, v3.1 draft; delta over v3.0.0-draft):
  * 51 vectors: V01-V38 (v3.0.0-draft) plus V39-V51, the thirteen extra inputs X01-X13 of
    the Baby Blue Viper conformance checker (commit 83d4972, extra-vectors.json SHA-256
    83c25b72...03ec2e).
  * Receipt signatures are now VERIFIED, not length-checked: a signature must be 65 bytes,
    low-s (s <= n/2), and recover to `evaluator`. A malformed, high-s or wrong-signer
    signature is rejected in consumer step 2 with the REJECT reason `InvalidSignature`
    (V42 wrong signer, V43 the evaluator's own signature in its high-s form).
  * attestation_check() now VERIFIES the attestation signature (65 bytes, low-s, recover to
    `attester`) and reports the fixed nine attestationCheck.reason labels in check order:
    ATTESTATION_MISSING, ATTESTATION_DIGEST_MISMATCH, ATTESTATION_SIGNATURE_INVALID,
    ATTESTER_NOT_TRUSTED, ATTESTER_IS_EVALUATOR, ATTESTATION_BINDING_MISMATCH,
    ATTESTATION_INVALID_WINDOW, ATTESTATION_NOT_YET_VALID, ATTESTATION_EXPIRED.
    A signature failure is HOLD with INDEPENDENCE_REQUIRED (15) and is never a numeric
    reasonCode (V44 wrong signer, V45 high-s; V51 not-yet-valid).
  * Coverage checks follow the 51-vector set: the four clock vectors still share one signed
    PASS fixture; V39-V43 also carry a receipt signature (V39-V41 valid over structurally
    invalid receipts, V42/V43 the signature negatives); V44-V51 carry an attestation.

v3 changes (2027-01-01, v3 draft):
  * TYPE_STRING / structHash include bytes32 evidenceRuleHash and uint8 observationFinality
    after reviewDeadline (19 fields).
  * Structural rule: PASS and FAIL require a non-zero evidenceRuleHash and
    observationFinality != UNSPECIFIED.
  * Consumer policy is named explicitly: policy.independenceRequirement is one of
    "none", "signed-disclosure-only" or "attestation-required" (plus
    policy.trustedAttesters and policy.requireFinalObservation).
  * attestation-required additionally needs an IndependenceAttestation signed by a
    trusted attester (EIP-712, same domain, its own type hash) bound to the receipt.
  * requireFinalObservation: a PASS whose observationFinality is REVERSIBLE is HOLD
    (OBSERVATION_NOT_FINAL), not FAIL and not PASS.
  * V19-V30 (topic #30939 post 18): V19, V20, V29, V30 are the four clock contexts
    of ONE signed PASS receipt (only context.now changes; UNKNOWN/NOT_YET_OBSERVED,
    STALE/EXPIRED, PASS at observedAt and at validUntil-1); V21-V28 are the eight
    structural witnesses (InvalidEvaluator, InvalidBinding x2, EvidenceRequired,
    InvalidFreshness x3, InvalidIndependence).
  * V31-V38 (attestation A/B, negative controls, finality, evidence-rule binding).
  * The v2 signed PASS (evaluator 0xaa41...) signed a 17-field digest that v3 voids;
    the v3 fixture in signedPassFixture is re-signed with a published synthetic test
    key. This verifier recovers every signer itself; tools/verify-v3.1-signatures.py
    recomputes the same digests and recoveries with eth_utils / eth_keys.
"""
import json
import os
import sys

# --- Keccak-256 (original padding, not SHA3-256) ---------------------------

RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

R = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]

MASK = (1 << 64) - 1


def _rotl(x, n):
    n %= 64
    return ((x << n) | (x >> (64 - n))) & MASK


def _keccak_f(state):
    for rc in RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
             for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]

        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl(state[x + 5 * y], R[x][y])

        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ ((~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y])

        state[0] ^= rc
    return state


def keccak256(data: bytes) -> bytes:
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0)
    padded[-1] ^= 0x80
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f(state)
    out = b"".join(state[i].to_bytes(8, "little") for i in range(4))
    return out


# --- EIP-712 (v3: 19 fields) ------------------------------------------------

DOMAIN_TYPE_STRING = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
TYPE_STRING = (
    "VerdictReceipt(bytes32 requestId,bytes32 attemptId,address targetContract,"
    "bytes32 subjectId,bytes32 deliverableHash,bytes32 criteriaHash,uint8 verdict,"
    "uint8 independence,uint8 reasonCode,uint64 observedAt,uint64 validUntil,"
    "address evaluator,address client,address provider,bytes32 evidenceRoot,"
    "string escalationURI,uint64 reviewDeadline,bytes32 evidenceRuleHash,uint8 observationFinality)"
)
ATTESTATION_TYPE_STRING = (
    "IndependenceAttestation(bytes32 requestId,address targetContract,bytes32 subjectId,"
    "address evaluator,address client,address provider,address attester,"
    "uint64 attestedAt,uint64 validUntil)"
)

VERDICT_NAMES = {0: "NONE", 1: "PASS", 2: "FAIL", 3: "UNKNOWN", 4: "STALE", 5: "ABSTAIN", 6: "HOLD"}
REASON_NAMES = {
    0: "NONE", 1: "OK", 2: "MISMATCH", 3: "INVALID_EVIDENCE", 4: "EVIDENCE_MISSING",
    5: "EVIDENCE_UNREADABLE", 6: "NOT_YET_OBSERVED", 7: "EXPIRED",
    8: "NEWER_OBSERVATION_REQUIRED", 9: "CONFLICT_OF_INTEREST", 10: "OUT_OF_SCOPE",
    11: "POLICY_DENIED", 12: "AWAITING_REVIEW", 13: "CHALLENGE_WINDOW",
    14: "AWAITING_OBSERVATION", 15: "INDEPENDENCE_REQUIRED", 16: "OBSERVATION_NOT_FINAL",
    255: "OTHER",
}
ZERO32 = "0x" + "00" * 32
ZERO20 = "0x" + "00" * 20
POLICY_VALUES = ("none", "signed-disclosure-only", "attestation-required")


def u(v):
    return int(v).to_bytes(32, "big")


def ab(addr):
    return int(addr, 16).to_bytes(32, "big")


def domain_separator(domain):
    return keccak256(
        keccak256(DOMAIN_TYPE_STRING.encode())
        + keccak256(domain["name"].encode())
        + keccak256(domain["version"].encode())
        + u(domain["chainId"])
        + ab(domain["verifyingContract"])
    )


def struct_hash(r):
    return keccak256(
        keccak256(TYPE_STRING.encode())
        + bytes.fromhex(r["requestId"][2:])
        + bytes.fromhex(r["attemptId"][2:])
        + ab(r["targetContract"])
        + bytes.fromhex(r["subjectId"][2:])
        + bytes.fromhex(r["deliverableHash"][2:])
        + bytes.fromhex(r["criteriaHash"][2:])
        + u(r["verdict"])
        + u(r["independence"])
        + u(r["reasonCode"])
        + u(r["observedAt"])
        + u(r["validUntil"])
        + ab(r["evaluator"])
        + ab(r["client"])
        + ab(r["provider"])
        + bytes.fromhex(r["evidenceRoot"][2:])
        + keccak256(r["escalationURI"].encode())
        + u(r["reviewDeadline"])
        + bytes.fromhex(r["evidenceRuleHash"][2:])
        + u(r["observationFinality"])
    )


def digest(r, domain):
    return "0x" + keccak256(b"\x19\x01" + domain_separator(domain) + struct_hash(r)).hex()


def attestation_struct_hash(a):
    return keccak256(
        keccak256(ATTESTATION_TYPE_STRING.encode())
        + bytes.fromhex(a["requestId"][2:])
        + ab(a["targetContract"])
        + bytes.fromhex(a["subjectId"][2:])
        + ab(a["evaluator"])
        + ab(a["client"])
        + ab(a["provider"])
        + ab(a["attester"])
        + u(a["attestedAt"])
        + u(a["validUntil"])
    )


def attestation_digest(a, domain):
    return "0x" + keccak256(b"\x19\x01" + domain_separator(domain) + attestation_struct_hash(a)).hex()


def is_independent(r):
    e = r["evaluator"].lower()
    return e != ZERO20 and e != r["client"].lower() and e != r["provider"].lower()


# --- secp256k1 ECDSA signature recovery (pure Python, standard library only) --

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
_SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
_RECOVER_CACHE = {}


def _ec_add(p, q):
    """Affine point addition on secp256k1 (y^2 = x^3 + 7); None is the point at infinity."""
    if p is None:
        return q
    if q is None:
        return p
    x1, y1 = p
    x2, y2 = q
    if x1 == x2:
        if (y1 + y2) % SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1) * pow(2 * y1, -1, SECP256K1_P) % SECP256K1_P
    else:
        lam = (y2 - y1) * pow((x2 - x1) % SECP256K1_P, -1, SECP256K1_P) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _ec_mul(k, point):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _ec_add(result, addend)
        addend = _ec_add(addend, addend)
        k >>= 1
    return result


def recover_signer(digest_hex, signature_hex):
    """Recover the secp256k1 address that signed `digest_hex` with `signature_hex`.

    Returns (address, None) with the address as lower-case hex without 0x, or (None, reason)
    when the signature is missing or not 65 bytes, not low-s (s > n/2), has a v outside
    {0, 1, 27, 28}, or does not recover to a curve point. Low-s is enforced here because a
    high-s form of a valid signature recovers to the same address (EIP-2); the reference
    registry's _recover returns address(0) for s > n/2 and reverts InvalidSignature.
    """
    key = (digest_hex, signature_hex)
    if key in _RECOVER_CACHE:
        return _RECOVER_CACHE[key]
    out = _recover_signer_uncached(digest_hex, signature_hex)
    _RECOVER_CACHE[key] = out
    return out


def _recover_signer_uncached(digest_hex, signature_hex):
    if not isinstance(signature_hex, str) or not signature_hex.startswith("0x"):
        return None, "signature is missing or not a 0x hex string"
    if len(signature_hex) != 132:
        return None, f"signature is {len(signature_hex) - 2} hex chars, not 65 bytes"
    try:
        sig = bytes.fromhex(signature_hex[2:])
    except ValueError:
        return None, "signature is not hex"
    r = int.from_bytes(sig[0:32], "big")
    s = int.from_bytes(sig[32:64], "big")
    v = sig[64]
    if not 1 <= r < SECP256K1_N:
        return None, "r out of range"
    if not 1 <= s < SECP256K1_N:
        return None, "s out of range"
    if s > SECP256K1_HALF_N:
        return None, "high-s signature (s > n/2)"
    if v >= 27:
        v -= 27
    if v not in (0, 1):
        return None, f"unsupported recovery id (v byte {sig[64]})"
    x = r
    y2 = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y2, (SECP256K1_P + 1) // 4, SECP256K1_P)  # p % 4 == 3
    if y * y % SECP256K1_P != y2:
        return None, "r is not the x coordinate of a curve point"
    if y & 1 != v:
        y = SECP256K1_P - y
    # Q = r^-1 (s*R - z*G)
    z = int(digest_hex, 16) % SECP256K1_N
    s_r = _ec_mul(s, (x, y))
    z_g = _ec_mul(z, _SECP256K1_G)
    neg_z_g = None if z_g is None else (z_g[0], (-z_g[1]) % SECP256K1_P)
    q = _ec_mul(pow(r, -1, SECP256K1_N), _ec_add(s_r, neg_z_g))
    if q is None:
        return None, "recovered the point at infinity"
    public_key = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
    return keccak256(public_key)[12:].hex(), None


def signature_error(digest_hex, signature_hex, expected_signer):
    """None when `signature_hex` is a valid low-s ECDSA signature by `expected_signer`
    over `digest_hex`; otherwise the reason string behind `InvalidSignature`.

    The same rule applies to a receipt signature (consumer step 2: REJECT, InvalidSignature)
    and to an attestation signature (attestation_check: ATTESTATION_SIGNATURE_INVALID).
    ERC-1271 contract signers are out of scope of this off-chain check.
    """
    recovered, why = recover_signer(digest_hex, signature_hex)
    if recovered is None:
        return f"InvalidSignature: {why}"
    if recovered != expected_signer.lower().replace("0x", ""):
        return f"InvalidSignature: recovered {recovered} != signer {expected_signer}"
    return None


def _is_high_s_form(low_s_hex, high_s_hex):
    """True when `high_s_hex` is the high-s form (s' = n - s, same r, v flipped) of `low_s_hex`."""
    lo = bytes.fromhex(low_s_hex[2:])
    hi = bytes.fromhex(high_s_hex[2:])
    if len(lo) != 65 or len(hi) != 65:
        return False
    s_lo = int.from_bytes(lo[32:64], "big")
    s_hi = int.from_bytes(hi[32:64], "big")
    if lo[0:32] != hi[0:32] or not 0 < s_lo <= SECP256K1_HALF_N or s_hi <= SECP256K1_HALF_N:
        return False
    if s_hi != SECP256K1_N - s_lo:
        return False
    v_lo = lo[64] - 27 if lo[64] >= 27 else lo[64]
    v_hi = hi[64] - 27 if hi[64] >= 27 else hi[64]
    return v_hi == (v_lo ^ 1)


def structural_error(r):
    """Mirror ReferenceVerdictRegistry._validate order; None when valid."""
    if r["evaluator"].lower() == ZERO20:
        return "InvalidEvaluator"
    if r["targetContract"].lower() == ZERO20:
        return "InvalidBinding"
    if r["verdict"] not in (1, 2, 3, 4, 5, 6):
        return "InvalidVerdict"
    if r["verdict"] == 1 and r["deliverableHash"].lower() == ZERO32:
        return "InvalidBinding"
    if r["verdict"] in (1, 2, 5) and r["criteriaHash"].lower() == ZERO32:
        return "InvalidBinding"
    if r["verdict"] in (1, 2) and r["evidenceRoot"].lower() == ZERO32:
        return "EvidenceRequired"
    # v3: a verdict that asserts an observation names its evidence rule and the
    # finality of the observation point (PASS and FAIL).
    if r["verdict"] in (1, 2) and r["evidenceRuleHash"].lower() == ZERO32:
        return "InvalidBinding"
    if r["observationFinality"] not in (0, 1, 2):
        return "InvalidBinding"
    if r["verdict"] in (1, 2) and r["observationFinality"] == 0:
        return "InvalidBinding"
    if r["verdict"] == 1 and r["validUntil"] <= r["observedAt"]:
        return "InvalidFreshness"
    if r["validUntil"] != 0 and r["validUntil"] <= r["observedAt"]:
        return "InvalidFreshness"
    if r["reviewDeadline"] != 0 and r["reviewDeadline"] <= r["observedAt"]:
        return "InvalidFreshness"
    distinct = is_independent(r)
    if not distinct and r["independence"] != 1:
        return "InvalidIndependence"
    if r["independence"] == 0 and r["verdict"] == 1:
        return "InvalidIndependence"
    if r["independence"] == 2 and not distinct:
        return "InvalidIndependence"
    return None


def effective_verdict(r, now, first_seen=None):
    """Freshness is applied only to PASS, per the decision procedure.

    A consumer that recorded firstSeenAt (when it first saw the signed receipt)
    treats a receipt whose observedAt is later than firstSeenAt as not yet observed.
    """
    if r["verdict"] == 1:  # PASS
        if now < r["observedAt"] or (first_seen is not None and first_seen < r["observedAt"]):
            return 3, "NOT_YET_OBSERVED"   # UNKNOWN
        if now >= r["validUntil"]:
            return 4, "EXPIRED"           # STALE
    return r["verdict"], None


def binding_error(r, ctx, domain):
    if domain["chainId"] != ctx["expectedChainId"]:
        return "DomainChainMismatch"
    if r["targetContract"].lower() != ctx["expectedTargetContract"].lower():
        return "BindingMismatch"
    if r["subjectId"].lower() != ctx["expectedSubjectId"].lower():
        return "BindingMismatch"
    if r["deliverableHash"].lower() != ctx["expectedDeliverableHash"].lower():
        return "BindingMismatch"
    if r["criteriaHash"].lower() != ctx["expectedCriteriaHash"].lower():
        return "BindingMismatch"
    # v3: when the policy fixes the evidence rule it accepts, the rule hash is a
    # binding field (same class as criteriaHash).
    expected_rule = ctx.get("expectedEvidenceRuleHash")
    if expected_rule is not None and r["evidenceRuleHash"].lower() != expected_rule.lower():
        return "BindingMismatch"
    return None


# Fixed attestationCheck.reason labels, in check order (ERC-XXXX v3.1, attestation section).
ATTESTATION_REASONS = (
    "ATTESTATION_MISSING",
    "ATTESTATION_DIGEST_MISMATCH",
    "ATTESTATION_SIGNATURE_INVALID",
    "ATTESTER_NOT_TRUSTED",
    "ATTESTER_IS_EVALUATOR",
    "ATTESTATION_BINDING_MISMATCH",
    "ATTESTATION_INVALID_WINDOW",
    "ATTESTATION_NOT_YET_VALID",
    "ATTESTATION_EXPIRED",
)


def attestation_check(att, policy, r, ctx, domain):
    """Verify an IndependenceAttestation presented under policy.attestation-required.

    The checks run in the order of ATTESTATION_REASONS; the first failure names the reason.
    A valid EIP-712 signature by `attester` is required: 65 bytes, low-s (s <= n/2), and
    recovery yields `attester` (ATTESTATION_SIGNATURE_INVALID otherwise). Any failure is a
    consumer-side denial of a PASS: HOLD with INDEPENDENCE_REQUIRED (15), never a verdict.
    """
    if att is None:
        return {"present": False, "valid": False, "reason": "ATTESTATION_MISSING"}
    a = att["signed"]
    attester = a["attester"].lower()
    trusted = [x.lower() for x in policy.get("trustedAttesters", [])]
    recomputed = attestation_digest(a, domain)
    if att.get("digest") is not None and att["digest"].lower() != recomputed.lower():
        return {"present": True, "valid": False, "reason": "ATTESTATION_DIGEST_MISMATCH"}
    if signature_error(recomputed, att.get("signature"), a["attester"]) is not None:
        return {"present": True, "valid": False, "reason": "ATTESTATION_SIGNATURE_INVALID"}
    if attester == ZERO20 or attester not in trusted:
        return {"present": True, "valid": False, "reason": "ATTESTER_NOT_TRUSTED"}
    if attester == r["evaluator"].lower():
        return {"present": True, "valid": False, "reason": "ATTESTER_IS_EVALUATOR"}
    for k in ("requestId", "targetContract", "subjectId", "evaluator", "client", "provider"):
        if a[k].lower() != r[k].lower():
            return {"present": True, "valid": False, "reason": "ATTESTATION_BINDING_MISMATCH"}
    if a["validUntil"] <= a["attestedAt"]:
        return {"present": True, "valid": False, "reason": "ATTESTATION_INVALID_WINDOW"}
    now = ctx["now"]
    if now < a["attestedAt"]:
        return {"present": True, "valid": False, "reason": "ATTESTATION_NOT_YET_VALID"}
    if now >= a["validUntil"]:
        return {"present": True, "valid": False, "reason": "ATTESTATION_EXPIRED"}
    return {"present": True, "valid": True, "reason": None}


def decision(r, ctx, domain):
    """The v3 effective-verdict and disposition procedure for a structurally valid,
    bound receipt."""
    pol = ctx["policy"]
    req = pol.get("independenceRequirement")
    if req not in POLICY_VALUES:
        raise ValueError(f"unknown independenceRequirement {req!r}")
    now = ctx["now"]
    ev, fresh_reason = effective_verdict(r, now, ctx.get("firstSeenAt"))
    att_check = None
    if ev == 1:  # PASS
        if req == "none":
            gate_ok = True
        elif req == "signed-disclosure-only":
            gate_ok = (r["independence"] == 2)
        else:  # attestation-required
            att_check = attestation_check(ctx.get("attestation"), pol, r, ctx, domain)
            gate_ok = (r["independence"] == 2) and att_check["valid"]
        if not gate_ok:
            out = {"effectiveVerdict": "PASS", "reasonCode": "INDEPENDENCE_REQUIRED",
                   "disposition": "HOLD", "actionAllowed": False,
                   "countsAsIndependentQualitySignal": False, "attestationCheck": att_check}
        elif pol.get("requireFinalObservation") and r["observationFinality"] != 2:
            # a reversible observation is not FAIL; under a policy that requires a
            # final observation it is HOLD (OBSERVATION_NOT_FINAL)
            out = {"effectiveVerdict": "PASS", "reasonCode": "OBSERVATION_NOT_FINAL",
                   "disposition": "HOLD", "actionAllowed": False,
                   "countsAsIndependentQualitySignal": False, "attestationCheck": att_check}
        else:
            out = {"effectiveVerdict": "PASS", "reasonCode": "OK", "disposition": "EXECUTE",
                   "actionAllowed": True,
                   "countsAsIndependentQualitySignal": (req == "attestation-required"),
                   "attestationCheck": att_check}
        # an exact repeat after consumption: cached outcome, no second effect (V08)
        st = ctx.get("state", {})
        if (st.get("consumed") and st.get("consumedAttemptId", "").lower() == r["attemptId"].lower()
                and st.get("consumedDigest", "").lower() == digest(r, domain).lower()):
            out = {"effectiveVerdict": "PASS", "reasonCode": "OK", "disposition": "ALREADY_CONSUMED",
                   "actionAllowed": False, "countsAsIndependentQualitySignal": False,
                   "attestationCheck": att_check}
        return out
    # non-PASS recorded verdict (freshness is not applied to these)
    name = VERDICT_NAMES[ev]
    reason = fresh_reason if fresh_reason else REASON_NAMES[r["reasonCode"]]
    if ev == 2:
        return {"effectiveVerdict": name, "reasonCode": reason, "disposition": "BLOCK",
                "actionAllowed": False, "countsAsIndependentQualitySignal": False,
                "attestationCheck": None}
    return {"effectiveVerdict": name, "reasonCode": reason, "disposition": "HOLD",
            "actionAllowed": False, "countsAsIndependentQualitySignal": False,
            "attestationCheck": None}


def main(path):
    with open(path, encoding="utf-8") as f:
        doc = json.load(f)

    errors = []
    domain = doc["domain"]
    meta = doc["eip712"]

    if "0x" + keccak256(TYPE_STRING.encode()).hex() != meta["typeHash"]:
        errors.append("typeHash mismatch")
    if "0x" + keccak256(DOMAIN_TYPE_STRING.encode()).hex() != meta["domainTypeHash"]:
        errors.append("domainTypeHash mismatch")
    if "0x" + domain_separator(domain).hex() != meta["domainSeparator"]:
        errors.append("domainSeparator mismatch")
    if meta["typeString"] != TYPE_STRING:
        errors.append("typeString mismatch")
    if TYPE_STRING.count(",") != 18 or TYPE_STRING.count("(") != 1:
        errors.append("typeString must describe 19 fields")
    att_meta = doc.get("independenceAttestation", {})
    if "0x" + keccak256(ATTESTATION_TYPE_STRING.encode()).hex() != att_meta.get("typeHash"):
        errors.append("attestation typeHash mismatch")
    if att_meta.get("typeString") != ATTESTATION_TYPE_STRING:
        errors.append("attestation typeString mismatch")

    # worked criteriaHash examples
    for key, ex in doc.get("criteriaHashEncoding", {}).get("workedExamples", {}).items():
        b = ex["preimage"].encode("utf-8")
        if len(b) != ex["preimageByteLength"]:
            errors.append(f"criteria {key}: byte length")
        if "0x" + keccak256(b).hex() != ex["criteriaHash"]:
            errors.append(f"criteria {key}: criteriaHash != keccak256(UTF-8 preimage)")
    # worked evidenceRuleHash examples
    for key, ex in doc.get("evidenceRuleHashEncoding", {}).get("workedExamples", {}).items():
        b = ex["identifier"].encode("utf-8")
        if len(b) != ex["identifierByteLength"]:
            errors.append(f"rule {key}: identifier byte length")
        if "0x" + keccak256(b).hex() != ex["evidenceRuleHash"]:
            errors.append(f"rule {key}: evidenceRuleHash != keccak256(UTF-8 identifier)")

    ids = set()
    for v in doc["vectors"]:
        vid = v["id"]
        if vid in ids:
            errors.append(f"{vid}: duplicate id")
        ids.add(vid)
        r = v["receipt"]
        exp = v["expected"]
        ctx = v["context"]
        if digest(r, domain) != exp["digest"]:
            errors.append(f"{vid}: digest mismatch")
        sig = v.get("signature")
        sig_err = None
        if sig is not None:
            # v3.1: verify, don't just measure. 65 bytes, low-s, and recovery == evaluator.
            sig_err = signature_error(digest(r, domain), sig, r["evaluator"])
        if is_independent(r) != exp["isIndependent"]:
            errors.append(f"{vid}: isIndependent mismatch")
        if "fresh" in exp:
            fs = ctx.get("firstSeenAt")
            fresh = r["observedAt"] <= ctx["now"] < r["validUntil"] and not (fs is not None and fs < r["observedAt"])
            if exp["fresh"] != fresh:
                errors.append(f"{vid}: fresh {exp['fresh']} != {fresh}")

        serr = structural_error(r)
        if (serr is None) != exp["structuralValid"]:
            errors.append(f"{vid}: structuralValid {serr or True} != {exp['structuralValid']}")
        if serr is not None and exp.get("structuralError") != serr:
            errors.append(f"{vid}: structuralError {serr} != {exp.get('structuralError')}")

        berr = binding_error(r, ctx, domain)
        if (berr is None) != exp["bindingValid"]:
            errors.append(f"{vid}: bindingValid mismatch ({berr})")
        if berr is not None and exp.get("rejectionReason") != berr:
            errors.append(f"{vid}: rejectionReason {exp.get('rejectionReason')} != {berr}")

        # v3.1: a receipt signature that is malformed, high-s or by another signer is rejected
        # in consumer step 2 with rejectionReason InvalidSignature (no effective verdict).
        if exp.get("rejectionReason") == "InvalidSignature":
            if sig is None:
                errors.append(f"{vid}: InvalidSignature expected but the vector carries no signature")
            elif sig_err is None:
                errors.append(f"{vid}: expected rejectionReason InvalidSignature but the signature verifies")
            if exp.get("structuralValid") is not True or exp.get("bindingValid") is not True:
                errors.append(f"{vid}: an InvalidSignature vector must be structurally and binding valid")
        elif sig is not None and sig_err is not None:
            errors.append(f"{vid}: signature check failed ({sig_err})")

        # an attestation bundle, when present, must carry its own correct digest
        if ctx.get("attestation") is not None:
            att = ctx["attestation"]
            if "digest" in att and att["digest"].lower() != attestation_digest(att["signed"], domain).lower():
                errors.append(f"{vid}: attestation digest mismatch")

        # expected decision
        if exp["disposition"] == "REJECT":
            if exp.get("effectiveVerdict") is not None:
                errors.append(f"{vid}: REJECT must have no effective verdict")
        elif "incomingVerdict" in exp:
            pass  # V09/V13: the incoming conflicting receipt is rejected; stored record checked below
        else:
            d = decision(r, ctx, domain)
            if d["effectiveVerdict"] != exp.get("effectiveVerdict"):
                errors.append(f"{vid}: effectiveVerdict {d['effectiveVerdict']} != {exp.get('effectiveVerdict')}")
            if d["reasonCode"] != exp.get("effectiveReasonCode"):
                errors.append(f"{vid}: effectiveReasonCode {d['reasonCode']} != {exp.get('effectiveReasonCode')}")
            if d["disposition"] != exp.get("disposition"):
                errors.append(f"{vid}: disposition {d['disposition']} != {exp.get('disposition')}")
            if d["actionAllowed"] != exp.get("actionAllowed"):
                errors.append(f"{vid}: actionAllowed {d['actionAllowed']} != {exp.get('actionAllowed')}")
            if d["countsAsIndependentQualitySignal"] != exp.get("countsAsIndependentQualitySignal"):
                errors.append(f"{vid}: countsAsIndependentQualitySignal {d['countsAsIndependentQualitySignal']} != {exp.get('countsAsIndependentQualitySignal')}")
            if "attestationCheck" in exp:
                ac = exp["attestationCheck"]
                dc = d["attestationCheck"] or {"present": False, "valid": False, "reason": "ATTESTATION_MISSING"}
                for k in ("present", "valid", "reason"):
                    if dc.get(k) != ac.get(k):
                        errors.append(f"{vid}: attestationCheck.{k} {dc.get(k)} != {ac.get(k)}")
            elif d["attestationCheck"] is not None and d["attestationCheck"]["present"]:
                errors.append(f"{vid}: unexpected attestationCheck in decision")

        # alternative policy outcome (V02, V15, V36)
        alt = exp.get("alternativePolicyOutcome")
        if alt:
            p2 = dict(ctx)
            p2["policy"] = alt["policy"]
            if "now" in alt:
                p2["now"] = alt["now"]
            d2 = decision(r, p2, domain)
            if d2["disposition"] != alt.get("disposition"):
                errors.append(f"{vid}: alternative disposition {d2['disposition']} != {alt.get('disposition')}")
            if d2["actionAllowed"] != alt.get("actionAllowed"):
                errors.append(f"{vid}: alternative actionAllowed mismatch")
            if d2["reasonCode"] != alt.get("reasonCode"):
                errors.append(f"{vid}: alternative reasonCode {d2['reasonCode']} != {alt.get('reasonCode')}")
            if "countsAsIndependentQualitySignal" in alt and d2["countsAsIndependentQualitySignal"] != alt["countsAsIndependentQualitySignal"]:
                errors.append(f"{vid}: alternative countsAsIndependentQualitySignal mismatch")
        # after-deadline outcome (V07)
        ad = exp.get("afterDeadline")
        if ad:
            p3 = dict(ctx)
            p3["now"] = ad["now"]
            d3 = decision(r, p3, domain)
            if d3["effectiveVerdict"] != ad.get("effectiveVerdict") or d3["disposition"] != ad.get("disposition"):
                errors.append(f"{vid}: afterDeadline outcome mismatch ({d3['effectiveVerdict']}/{d3['disposition']})")

        # first-seen time: observedAt is the evaluator's claim, not the decision time
        if "firstSeenAt" in ctx:
            ot = exp.get("observationTime")
            if not isinstance(ot, dict):
                errors.append(f"{vid}: firstSeenAt requires expected.observationTime")
            else:
                if ot.get("observedAtIsEvaluatorClaim") is not True:
                    errors.append(f"{vid}: observedAtIsEvaluatorClaim must be true")
                if ot.get("decisionTimeEstablished") is not False:
                    errors.append(f"{vid}: decisionTimeEstablished must be false without an external anchor")
                if ot.get("signingTimeUpperBound") != ctx["firstSeenAt"]:
                    errors.append(f"{vid}: signingTimeUpperBound != context.firstSeenAt")
                if ot.get("signingTimeUpperBoundSource") != "consumerFirstSeen":
                    errors.append(f"{vid}: signingTimeUpperBoundSource must be consumerFirstSeen")
                after = ctx["firstSeenAt"] < r["observedAt"]
                if ot.get("observedAtAfterFirstSeen") is not after:
                    errors.append(f"{vid}: observedAtAfterFirstSeen mismatch")
                if after and exp.get("effectiveReasonCode") != "NOT_YET_OBSERVED":
                    errors.append(f"{vid}: observedAt later than firstSeenAt must be NOT_YET_OBSERVED")

        if exp["disposition"] == "EXECUTE" and not exp["actionAllowed"]:
            errors.append(f"{vid}: EXECUTE requires actionAllowed")
        if exp["disposition"] != "EXECUTE" and exp["actionAllowed"]:
            errors.append(f"{vid}: non-EXECUTE disposition has actionAllowed=true")

        # criteriaHash / evidenceRuleHash coverage rules
        if r["verdict"] in (1, 2, 5) and r["criteriaHash"] == ZERO32 and exp["structuralValid"]:
            errors.append(f"{vid}: PASS/FAIL/ABSTAIN needs non-zero criteriaHash")
        if r["verdict"] in (1, 2) and (r["evidenceRuleHash"] == ZERO32 or r["observationFinality"] == 0) and exp["structuralValid"]:
            errors.append(f"{vid}: PASS/FAIL needs non-zero evidenceRuleHash and non-zero observationFinality")

        # optional paired receipt (V11): second criteria, both valid
        paired = exp.get("pairedReceipt")
        if paired:
            pr = paired["receipt"]
            pe = paired["expected"]
            pctx = dict(ctx)
            pctx.update(pe.get("contextPatch", {}))
            if digest(pr, domain) != pe["digest"]:
                errors.append(f"{vid}: paired digest mismatch")
            if structural_error(pr) is not None or not pe["structuralValid"]:
                errors.append(f"{vid}: paired receipt must be structurally valid")
            if binding_error(pr, pctx, domain) is not None or not pe["bindingValid"]:
                errors.append(f"{vid}: paired receipt must bind its own criteria")
            if pr["criteriaHash"] == r["criteriaHash"]:
                errors.append(f"{vid}: paired receipt must use a different criteriaHash")
            if pe["disposition"] != "EXECUTE":
                errors.append(f"{vid}: paired receipt should execute under its own criteria")
            if "countsAsIndependentQualitySignal" in pe:
                pd = decision(pr, pctx, domain)
                if pd["countsAsIndependentQualitySignal"] != pe["countsAsIndependentQualitySignal"]:
                    errors.append(f"{vid}: paired countsAsIndependentQualitySignal mismatch")

        # V09/V13: explicit consume call inputs
        for call in exp.get("consumeCalls", []):
            inp = call["input"]
            if not all(k in inp for k in ("requestId", "attemptId", "digest")):
                errors.append(f"{vid}: consume call missing explicit input")
        if vid == "V09":
            kinds = {c["error"] for c in exp.get("consumeCalls", [])}
            if kinds != {None, "DigestMismatch"}:
                errors.append("V09: consumeCalls must show exact retry false and DigestMismatch")
            if "AlreadyConsumed" in json.dumps(exp.get("consumeCalls", [])):
                errors.append("V09: AlreadyConsumed must not appear as a registry error")
        if vid == "V13":
            if exp.get("retainedRecord", {}).get("actionable") is not True:
                errors.append("V13: retained PASS must stay actionable before consumption")

    # coverage
    verdicts = {v["receipt"]["verdict"] for v in doc["vectors"]}
    for code, name in [(1, "PASS"), (2, "FAIL"), (3, "UNKNOWN"), (4, "STALE"), (5, "ABSTAIN"), (6, "HOLD")]:
        if code not in verdicts:
            errors.append(f"coverage: missing {name}")
    if not any(v["receipt"]["independence"] == 1 for v in doc["vectors"]):
        errors.append("coverage: missing SELF_REPORTED")
    if not any(v["receipt"]["independence"] == 2 for v in doc["vectors"]):
        errors.append("coverage: missing INDEPENDENT")
    if not any("duplicate" in v["name"].lower() for v in doc["vectors"]):
        errors.append("coverage: missing duplicate retry")
    if not any(v["receipt"]["criteriaHash"] == ZERO32 and v["expected"]["structuralValid"] for v in doc["vectors"]):
        errors.append("coverage: missing valid zero-criteriaHash vector")
    if not any(v["expected"].get("structuralError") == "InvalidIndependence" for v in doc["vectors"]):
        errors.append("coverage: missing negative independence vector")
    if not any(v["expected"].get("structuralError") == "InvalidBinding" and v["receipt"]["verdict"] == 5 for v in doc["vectors"]):
        errors.append("coverage: missing ABSTAIN-without-criteria vector")
    if not any(v["expected"]["bindingValid"] is False and v["receipt"]["verdict"] == 1 for v in doc["vectors"]):
        errors.append("coverage: missing criteriaHash binding-mismatch vector")
    if not any(v["expected"].get("pairedReceipt") for v in doc["vectors"]):
        errors.append("coverage: missing two-criteria paired vector")
    if not any(v["receipt"]["independence"] == 1 and v["expected"]["isIndependent"] for v in doc["vectors"]):
        errors.append("coverage: missing distinct-address SELF_REPORTED vector")
    if not any(v["expected"].get("effectiveReasonCode") == "NOT_YET_OBSERVED" for v in doc["vectors"]):
        errors.append("coverage: missing NOT_YET_OBSERVED (first-seen) vector")
    if not any("firstSeenAt" in v["context"] and v["context"]["firstSeenAt"] < v["receipt"]["observedAt"] for v in doc["vectors"]):
        errors.append("coverage: missing firstSeenAt-before-observedAt negative vector")
    if not any("firstSeenAt" in v["context"] and v["context"]["firstSeenAt"] > v["receipt"]["observedAt"] for v in doc["vectors"]):
        errors.append("coverage: missing after-the-fact (earlier observedAt) negative vector")
    # v3 coverage
    if not any(v["receipt"]["verdict"] == 1 and v["receipt"]["observationFinality"] == 1 for v in doc["vectors"]):
        errors.append("coverage: missing REVERSIBLE PASS vector")
    if not any(v["expected"].get("effectiveReasonCode") == "OBSERVATION_NOT_FINAL" for v in doc["vectors"]):
        errors.append("coverage: missing OBSERVATION_NOT_FINAL vector")
    if not any(v["context"]["policy"].get("independenceRequirement") == "attestation-required" and v["expected"].get("disposition") == "HOLD" for v in doc["vectors"]):
        errors.append("coverage: missing attestation-required HOLD vector (A)")
    if not any(v["context"]["policy"].get("independenceRequirement") == "attestation-required" and v["expected"].get("countsAsIndependentQualitySignal") is True for v in doc["vectors"]):
        errors.append("coverage: missing attestation-required EXECUTE vector (B)")
    for reason in ("ATTESTATION_MISSING", "ATTESTATION_BINDING_MISMATCH", "ATTESTER_NOT_TRUSTED", "ATTESTATION_EXPIRED",
                   "ATTESTER_IS_EVALUATOR", "ATTESTATION_SIGNATURE_INVALID", "ATTESTATION_NOT_YET_VALID"):
        if not any(v["expected"].get("attestationCheck", {}).get("reason") == reason for v in doc["vectors"]):
            errors.append(f"coverage: missing attestation negative control {reason}")
    for reason in sorted({v["expected"].get("attestationCheck", {}).get("reason") for v in doc["vectors"]}
                         - set(ATTESTATION_REASONS) - {None}):
        errors.append(f"coverage: unknown attestationCheck.reason {reason}")
    if not any(v["expected"].get("rejectedField") == "evidenceRuleHash" for v in doc["vectors"]):
        errors.append("coverage: missing evidenceRuleHash binding-mismatch vector")

    # --- V19-V30 coverage (topic #30939 post 18) -----------------------------
    byid = {v["id"]: v for v in doc["vectors"]}
    for wid in [f"V{i:02d}" for i in range(19, 31)]:
        if wid not in ids:
            errors.append(f"coverage: missing {wid}")
    fx = doc.get("signedPassFixture")
    if not isinstance(fx, dict):
        errors.append("coverage: missing signedPassFixture metadata")
    else:
        clock_ids = ["V19", "V20", "V29", "V30"]
        if fx.get("vectors") != clock_ids:
            errors.append("signedPassFixture.vectors must be V19, V20, V29, V30")
        fx_sig = fx.get("signature", "")
        if not isinstance(fx_sig, str) or len(fx_sig) != 132 or not fx_sig.startswith("0x"):
            errors.append("signedPassFixture.signature must be a 65-byte hex string")
        for cid in clock_ids:
            cv = byid.get(cid)
            if cv is None:
                continue
            if cv.get("signature") != fx_sig:
                errors.append(f"{cid}: signature differs from signedPassFixture")
            if cv["expected"]["digest"] != fx.get("digest"):
                errors.append(f"{cid}: digest differs from signedPassFixture")
            if cv["receipt"]["evaluator"].lower() != str(fx.get("evaluator", "")).lower():
                errors.append(f"{cid}: evaluator differs from signedPassFixture")
            if cid in byid and byid["V19"]["receipt"] != cv["receipt"]:
                errors.append(f"{cid}: clock vectors must share one receipt")
        sigvecs = [v["id"] for v in doc["vectors"] if v.get("signature") is not None]
        # v3.1: the four clock vectors share the signed PASS fixture; V39-V41 carry a valid
        # signature over a structurally invalid receipt; V42/V43 are the signature negatives.
        expected_sigvecs = clock_ids + ["V39", "V40", "V41", "V42", "V43"]
        if sigvecs != expected_sigvecs:
            errors.append(f"coverage: signature-carrying vectors {sigvecs} != {expected_sigvecs}")
        r19 = byid.get("V19", {}).get("receipt")
        if r19:
            pts = {
                "V19": (r19["observedAt"] - 1, "UNKNOWN", "NOT_YET_OBSERVED", "HOLD"),
                "V29": (r19["observedAt"], "PASS", "OK", "EXECUTE"),
                "V30": (r19["validUntil"] - 1, "PASS", "OK", "EXECUTE"),
                "V20": (r19["validUntil"], "STALE", "EXPIRED", "HOLD"),
            }
            for cid, (now, ev, reason, disp) in pts.items():
                cv = byid.get(cid)
                if cv is None:
                    continue
                if cv["context"].get("now") != now:
                    errors.append(f"{cid}: context.now {cv['context'].get('now')} != {now}")
                e = cv["expected"]
                if (e.get("effectiveVerdict"), e.get("effectiveReasonCode"), e.get("disposition")) != (ev, reason, disp):
                    errors.append(f"{cid}: clock outcome != {ev}/{reason}/{disp}")
    expected_witness = {
        "V19": "f_now_before_observed", "V20": "f_expired", "V21": "s2_evaluator", "V22": "s2_target",
        "V23": "s3_deliverable", "V24": "s3_evidence", "V25": "s3_window", "V26": "s5_deadline",
        "V27": "s5_validUntil", "V28": "s7_unspecified",
    }
    if doc.get("witnessVectors", {}).get("mapping") != expected_witness:
        errors.append("coverage: witnessVectors.mapping must list the ten witness inputs V19-V28")
    for wid, wkey in expected_witness.items():
        cv = byid.get(wid)
        if cv is None:
            continue
        if cv.get("witness") != wkey:
            errors.append(f"{wid}: witness tag {cv.get('witness')} != {wkey}")
    structural_expected = {
        "V21": "InvalidEvaluator", "V22": "InvalidBinding", "V23": "InvalidBinding", "V24": "EvidenceRequired",
        "V25": "InvalidFreshness", "V26": "InvalidFreshness", "V27": "InvalidFreshness", "V28": "InvalidIndependence",
    }
    for wid, serr in structural_expected.items():
        cv = byid.get(wid)
        if cv is None:
            continue
        if cv["expected"].get("structuralError") != serr:
            errors.append(f"{wid}: structuralError != {serr}")
        if cv["expected"].get("disposition") != "REJECT" or cv["expected"].get("structuralValid") is not False:
            errors.append(f"{wid}: must be a REJECT structural negative")
    if not any(v["receipt"]["verdict"] == 1 and v["context"].get("now", 0) < v["receipt"]["observedAt"]
               and v["expected"].get("effectiveVerdict") == "UNKNOWN"
               and v["expected"].get("effectiveReasonCode") == "NOT_YET_OBSERVED" for v in doc["vectors"]):
        errors.append("coverage: missing now < observedAt PASS -> UNKNOWN clock vector")
    if not any(v["receipt"]["verdict"] == 1 and v["context"].get("now") == v["receipt"]["validUntil"]
               and v["expected"].get("effectiveVerdict") == "STALE" for v in doc["vectors"]):
        errors.append("coverage: missing now == validUntil PASS -> STALE clock vector")
    if not any(v["receipt"]["verdict"] == 1 and v["context"].get("now") == v["receipt"]["observedAt"]
               and v["expected"].get("disposition") == "EXECUTE" for v in doc["vectors"]):
        errors.append("coverage: missing now == observedAt inclusive PASS vector")
    if not any(v["receipt"]["verdict"] == 1 and v["context"].get("now") == v["receipt"]["validUntil"] - 1
               and v["expected"].get("disposition") == "EXECUTE" for v in doc["vectors"]):
        errors.append("coverage: missing now == validUntil - 1 inside PASS vector")

    # --- V39-V51 coverage: Baby Blue Viper conformance extra inputs X01-X13 ----------------
    if [v["id"] for v in doc["vectors"]] != [f"V{i:02d}" for i in range(1, 52)]:
        errors.append("coverage: vectors must be V01..V51 in order (51)")
    conformance = doc.get("conformanceVectors", {})
    expected_map = {f"V{39 + n}": f"X{n + 1:02d}" for n in range(13)}
    if conformance.get("mapping") != expected_map:
        errors.append("coverage: conformanceVectors.mapping must map V39-V51 to X01-X13")
    expected_rules = {
        "V39": "s5_rule", "V40": "s5_finality", "V41": "s5_range", "V42": "sig_signer", "V43": "sig_low_s",
        "V44": "a2_signer", "V45": "a2_low_s", "V46": "a3_requestId", "V47": "a3_targetContract",
        "V48": "a3_evaluator", "V49": "a3_client", "V50": "a3_provider", "V51": "a4_not_yet",
    }
    if conformance.get("rules") != expected_rules:
        errors.append("coverage: conformanceVectors.rules must list the thirteen rule names")
    for vid, rule in expected_rules.items():
        cv = byid.get(vid)
        if cv is None:
            errors.append(f"coverage: missing {vid}")
            continue
        if cv.get("rule") != rule:
            errors.append(f"{vid}: rule tag {cv.get('rule')} != {rule}")
        src = cv.get("source", {})
        if src.get("vector") != expected_map[vid] or src.get("commit") != "83d4972f77b7a69670546e581aea7efaaf2e963b" \
                or src.get("sha256") != "83c25b7246136dcbd50181ce5fff3ac3c799816bee9877cf2bfe7256a903ec2e":
            errors.append(f"{vid}: source must name {expected_map[vid]} at commit 83d4972f with the extra-vectors.json SHA-256")
    # the structural negatives V39-V41: retired by the v3 structural rule, not a verdict
    for vid in ("V39", "V40", "V41"):
        cv = byid.get(vid)
        if cv is not None and (cv["expected"].get("structuralError") != "InvalidBinding"
                               or cv["expected"].get("disposition") != "REJECT"
                               or cv["expected"].get("structuralValid") is not False):
            errors.append(f"{vid}: must be a REJECT structural negative (InvalidBinding)")
    # signature negatives: V42/V43 receipt signatures, V44/V45 attestation signatures
    neg = doc.get("signatureNegatives", {})
    if neg.get("receipt") != {"V42": "wrong_signer", "V43": "high_s"} or neg.get("attestation") != {"V44": "wrong_signer", "V45": "high_s"}:
        errors.append("coverage: signatureNegatives must name V42/V43 (receipt) and V44/V45 (attestation)")
    for vid in ("V42", "V44"):
        cv = byid.get(vid)
        if cv is None:
            continue
        if vid == "V42":
            rec, why = recover_signer(cv["expected"]["digest"], cv["signature"])
            if rec is None or rec == cv["receipt"]["evaluator"].lower().replace("0x", ""):
                errors.append("V42: the wrong-signer signature must recover to a signer other than the evaluator")
        else:
            att = cv["context"]["attestation"]
            rec, why = recover_signer(cv["context"]["attestation"]["digest"], att["signature"])
            if rec is None or rec == att["signed"]["attester"].lower().replace("0x", ""):
                errors.append("V44: the wrong-signer attestation signature must recover to a signer other than the attester")
    for vid in ("V43", "V45"):
        cv = byid.get(vid)
        if cv is None:
            continue
        sig_hex = cv["signature"] if vid == "V43" else cv["context"]["attestation"]["signature"]
        raw = bytes.fromhex(sig_hex[2:])
        if int.from_bytes(raw[32:64], "big") <= SECP256K1_HALF_N:
            errors.append(f"{vid}: must carry a high-s signature (s > n/2)")
        if recover_signer(cv["expected"]["digest"] if vid == "V43" else cv["context"]["attestation"]["digest"], sig_hex)[0] is not None:
            errors.append(f"{vid}: a high-s signature must not pass recover_signer")
    # V43 is the high-s form of the signed PASS fixture; V45 is the high-s form of V32's attestation
    v43, fx_sig = byid.get("V43", {}).get("signature"), doc.get("signedPassFixture", {}).get("signature")
    if v43 and fx_sig and not _is_high_s_form(fx_sig, v43):
        errors.append("V43: not the high-s form (s' = n - s, v flipped) of signedPassFixture.signature")
    v32_att = byid.get("V32", {}).get("context", {}).get("attestation", {})
    v45_att = byid.get("V45", {}).get("context", {}).get("attestation", {})
    if v32_att.get("signature") and v45_att.get("signature") and not _is_high_s_form(v32_att["signature"], v45_att["signature"]):
        errors.append("V45: not the high-s form (s' = n - s, v flipped) of V32's attestation signature")
    # V44-V51: attestation negatives expected as HOLD with INDEPENDENCE_REQUIRED (15), never a numeric reasonCode
    for vid in [f"V{i:02d}" for i in range(44, 52)]:
        cv = byid.get(vid)
        if cv is None:
            continue
        e = cv["expected"]
        if (e.get("disposition"), e.get("effectiveVerdict"), e.get("effectiveReasonCode"), e.get("actionAllowed")) != ("HOLD", "PASS", "INDEPENDENCE_REQUIRED", False):
            errors.append(f"{vid}: an attestation failure must be HOLD / PASS / INDEPENDENCE_REQUIRED (15) / actionAllowed false")
        if e.get("countsAsIndependentQualitySignal") is not False:
            errors.append(f"{vid}: an attestation failure must not count as an independent quality signal")
    # V42/V43: REJECT with InvalidSignature and no effective verdict
    for vid in ("V42", "V43"):
        cv = byid.get(vid)
        if cv is None:
            continue
        e = cv["expected"]
        if (e.get("disposition"), e.get("rejectionReason"), e.get("effectiveVerdict")) != ("REJECT", "InvalidSignature", None):
            errors.append(f"{vid}: a bad receipt signature must be REJECT / InvalidSignature with no effective verdict")

    print(f"vectors: {len(doc['vectors'])}")
    if errors:
        print("FAILED")
        for e in errors:
            print(" -", e)
        return 1
    print("OK: all 51 digests and receipt signatures (low-s ECDSA recovery), structural rules, policy field, attestation checks (signature included), evidence rule/finality, effective verdicts and coverage match")
    return 0


if __name__ == "__main__":
    p = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "verdict-vectors-v3.1.json")
    sys.exit(main(p))
