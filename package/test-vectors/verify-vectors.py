#!/usr/bin/env python3
"""Self-contained verifier for the v2 verdict-vectors.json (ERC-XXXX, 17-field VerdictReceipt).

It needs no third-party package: keccak256 is implemented below.
Run:  python3 verify-vectors.py [path-to-verdict-vectors.json]

v2 changes (2026-12-25):
  * TYPE_STRING / structHash include bytes32 criteriaHash after deliverableHash.
  * Structural rule: PASS, FAIL and ABSTAIN require a non-zero criteriaHash.
  * Binding check compares criteriaHash with context.expectedCriteriaHash.
  * A rejected input (disposition REJECT) has NO effective verdict (null), not UNKNOWN.
  * V09/V10/V11-V16 checks: explicit consume call inputs, paired criteria receipts,
    negative independence vector, distinct-address SELF_REPORTED.
  * V17/V18 (giskard09, #30939 post 7): observedAt is the evaluator's claim. If the
    consumer records a first-seen time (context.firstSeenAt), a PASS receipt whose
    observedAt is later than firstSeenAt is not yet observed -> UNKNOWN
    (NOT_YET_OBSERVED). A receipt signed after the fact with an earlier observedAt
    does not establish the time of the decision (expected.observationTime).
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


# --- EIP-712 (v2: 17 fields, criteriaHash after deliverableHash) -------------

DOMAIN_TYPE_STRING = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
TYPE_STRING = (
    "VerdictReceipt(bytes32 requestId,bytes32 attemptId,address targetContract,"
    "bytes32 subjectId,bytes32 deliverableHash,bytes32 criteriaHash,uint8 verdict,"
    "uint8 independence,uint8 reasonCode,uint64 observedAt,uint64 validUntil,"
    "address evaluator,address client,address provider,bytes32 evidenceRoot,"
    "string escalationURI,uint64 reviewDeadline)"
)

VERDICT_NAMES = {0: "NONE", 1: "PASS", 2: "FAIL", 3: "UNKNOWN", 4: "STALE", 5: "ABSTAIN", 6: "HOLD"}
ZERO32 = "0x" + "00" * 32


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
    )


def digest(r, domain):
    return "0x" + keccak256(b"\x19\x01" + domain_separator(domain) + struct_hash(r)).hex()


def is_independent(r):
    e = r["evaluator"].lower()
    return e != "0x" + "00" * 20 and e != r["client"].lower() and e != r["provider"].lower()


def structural_error(r):
    """Mirror ReferenceVerdictRegistry._validate order; None when valid."""
    if r["evaluator"].lower() == "0x" + "00" * 20:
        return "InvalidEvaluator"
    if r["targetContract"].lower() == "0x" + "00" * 20:
        return "InvalidBinding"
    if r["verdict"] == 0:
        return "InvalidVerdict"
    if r["verdict"] == 1 and r["deliverableHash"].lower() == ZERO32:
        return "InvalidBinding"
    if r["verdict"] in (1, 2, 5) and r["criteriaHash"].lower() == ZERO32:
        return "InvalidBinding"
    if r["verdict"] in (1, 2) and r["evidenceRoot"].lower() == ZERO32:
        return "EvidenceRequired"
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
    return None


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
    if TYPE_STRING.count(",") != 16 or TYPE_STRING.count("(") != 1:
        errors.append("typeString must describe 17 fields")

    # worked criteriaHash examples
    for key, ex in doc.get("criteriaHashEncoding", {}).get("workedExamples", {}).items():
        b = ex["preimage"].encode("utf-8")
        if len(b) != ex["preimageByteLength"]:
            errors.append(f"criteria {key}: byte length")
        if "0x" + keccak256(b).hex() != ex["criteriaHash"]:
            errors.append(f"criteria {key}: criteriaHash != keccak256(UTF-8 preimage)")
        import hashlib
        if hashlib.sha256(b).hexdigest() != ex["sha256OfSamePreimage"]:
            errors.append(f"criteria {key}: sha256 cross-check")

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
        if is_independent(r) != exp["isIndependent"]:
            errors.append(f"{vid}: isIndependent mismatch")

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

        # a rejected input has no effective verdict
        if exp["disposition"] == "REJECT":
            if exp.get("effectiveVerdict") is not None:
                errors.append(f"{vid}: REJECT must have no effective verdict")
        else:
            ev, reason = effective_verdict(r, ctx["now"], ctx.get("firstSeenAt"))
            if VERDICT_NAMES[ev] != exp.get("effectiveVerdict"):
                errors.append(f"{vid}: effectiveVerdict {VERDICT_NAMES[ev]} != {exp.get('effectiveVerdict')}")
            if reason is not None and exp.get("effectiveReasonCode") != reason:
                errors.append(f"{vid}: effectiveReasonCode {exp.get('effectiveReasonCode')} != {reason}")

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

        # criteriaHash coverage rules
        if r["verdict"] in (1, 2, 5) and r["criteriaHash"] == ZERO32 and exp["structuralValid"]:
            errors.append(f"{vid}: PASS/FAIL/ABSTAIN needs non-zero criteriaHash")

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

        # V09/V13: explicit consume call inputs
        for key in ("consumeCalls",):
            for call in exp.get(key, []):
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

    print(f"vectors: {len(doc['vectors'])}")
    if errors:
        print("FAILED")
        for e in errors:
            print(" -", e)
        return 1
    print("OK: all digests, structural rules, criteriaHash binding, effective verdicts and coverage match")
    return 0


if __name__ == "__main__":
    p = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "verdict-vectors.json")
    sys.exit(main(p))
