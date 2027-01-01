#!/usr/bin/env python3
"""Build the v3 verdict-vectors-v3.json from the published v2 vector set.

v3 draft (2027-01-01). Reads the published v2 verdict-vectors.json (tag v2-draft;
path given as the first argument) and writes verdict-vectors-v3.json next to the verifier.

What it does
  * 17 -> 19 fields: appends evidenceRuleHash and observationFinality to every receipt.
  * renames policy.requireIndependentForAction to the explicit independenceRequirement
    ("signed-disclosure-only" / "none") and adds requireFinalObservation.
  * recomputes every digest with eth_utils.keccak (independent of the pure-Python keccak
    in verify-vectors-v3.py) and rewrites old digests inside context / expected.
  * adds V19-V30 (topic #30939 post #18):
      V19  clock: signed PASS at now = observedAt - 1 (1798023479) -> UNKNOWN (NOT_YET_OBSERVED), HOLD
      V20  clock: signed PASS at now = validUntil (1798024200)   -> STALE (EXPIRED), HOLD
      V29  clock: signed PASS at now = observedAt (1798023480)   -> PASS, EXECUTE once
      V30  clock: signed PASS at now = validUntil - 1 (1798024199) -> PASS, EXECUTE once
      V21  witness s2_evaluator:   PASS with zero evaluator          -> REJECT InvalidEvaluator
      V22  witness s2_target:      PASS with zero targetContract     -> REJECT InvalidBinding
      V23  witness s3_deliverable: PASS with zero deliverableHash    -> REJECT InvalidBinding
      V24  witness s3_evidence:    PASS with zero evidenceRoot       -> REJECT EvidenceRequired
      V25  witness s3_window:      PASS with validUntil 0            -> REJECT InvalidFreshness
      V26  witness s5_deadline:    PASS with reviewDeadline == observedAt -> REJECT InvalidFreshness
      V27  witness s5_validUntil:  FAIL with validUntil == observedAt -> REJECT InvalidFreshness
      V28  witness s7_unspecified: PASS with independence UNSPECIFIED -> REJECT InvalidIndependence
    V19/V20/V29/V30 are four clock contexts of ONE signed PASS receipt (only context.now
    changes), signed with a published synthetic test key (0x44...44).
  * adds V31-V38:
      V31  A: receipt alone under attestation-required -> HOLD (INDEPENDENCE_REQUIRED)
      V32  B: same receipt + trusted attester's signed IndependenceAttestation -> EXECUTE
      V33  negative: attestation bound to another subjectId  -> HOLD
      V34  negative: attester not in trustedAttesters        -> HOLD
      V35  negative: attestation expired (now >= validUntil) -> HOLD
      V36  PASS with observationFinality REVERSIBLE under requireFinalObservation -> HOLD
      V37  negative: attester == evaluator (self-attestation) -> HOLD
      V38  evidenceRuleHash differs from the consumer's accepted rule -> REJECT BindingMismatch
  * signs each IndependenceAttestation with a fixed synthetic test key (eth_account).
  * V21-V28 are unsigned structural model inputs from Pavlo Tvardovskyi's witnesses.json.

Run:
  python3 tools/build-vectors-v3.py path/to/v2-verdict-vectors.json
"""
import copy
import json
from pathlib import Path

from eth_account import Account
from eth_keys import keys
from eth_utils import keccak

import sys
V2_JSON = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / "v2-verdict-vectors.json"
OUT = Path(__file__).resolve().parents[1] / "test-vectors/verdict-vectors-v3.json"

DOMAIN = {
    "name": "VerifiableAbstention",
    "version": "1",
    "chainId": 8453,
    "verifyingContract": "0xe7f1725e7734ce288f8367e1bb143e90bb3f0512",
}
DOMAIN_TYPE_STRING = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
TYPE_STRING_V3 = (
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
TYPE_HASH_V3 = "0x" + keccak(text=TYPE_STRING_V3).hex()
ATTESTATION_TYPE_HASH = "0x" + keccak(text=ATTESTATION_TYPE_STRING).hex()
DOMAIN_TYPE_HASH = "0x" + keccak(text=DOMAIN_TYPE_STRING).hex()

ZERO32 = "0x" + "00" * 32
ZERO20 = "0x" + "00" * 20
V2_FIELDS = [
    "requestId", "attemptId", "targetContract", "subjectId", "deliverableHash", "criteriaHash",
    "verdict", "independence", "reasonCode", "observedAt", "validUntil",
    "evaluator", "client", "provider", "evidenceRoot", "escalationURI", "reviewDeadline",
]

# ---------------------------------------------------------------------------
# EIP-712 helpers (eth_utils.keccak)
# ---------------------------------------------------------------------------


def u(v):
    return int(v).to_bytes(32, "big")


def ab(addr):
    return int(addr, 16).to_bytes(32, "big")


def domain_separator(domain):
    return keccak(
        keccak(text=DOMAIN_TYPE_STRING)
        + keccak(text=domain["name"])
        + keccak(text=domain["version"])
        + u(domain["chainId"])
        + ab(domain["verifyingContract"])
    )


DOMAIN_SEPARATOR = "0x" + domain_separator(DOMAIN).hex()


def struct_hash_v3(r):
    return keccak(
        bytes.fromhex(TYPE_HASH_V3[2:])
        + bytes.fromhex(r["requestId"][2:])
        + bytes.fromhex(r["attemptId"][2:])
        + ab(r["targetContract"])
        + bytes.fromhex(r["subjectId"][2:])
        + bytes.fromhex(r["deliverableHash"][2:])
        + bytes.fromhex(r["criteriaHash"][2:])
        + u(r["verdict"]) + u(r["independence"]) + u(r["reasonCode"])
        + u(r["observedAt"]) + u(r["validUntil"])
        + ab(r["evaluator"]) + ab(r["client"]) + ab(r["provider"])
        + bytes.fromhex(r["evidenceRoot"][2:])
        + keccak(text=r["escalationURI"])
        + u(r["reviewDeadline"])
        + bytes.fromhex(r["evidenceRuleHash"][2:])
        + u(r["observationFinality"])
    )


def digest_v3(r):
    return "0x" + keccak(b"\x19\x01" + bytes.fromhex(DOMAIN_SEPARATOR[2:]) + struct_hash_v3(r)).hex()


ATT_FIELDS = ["requestId", "targetContract", "subjectId", "evaluator", "client", "provider",
              "attester", "attestedAt", "validUntil"]


def attestation_struct_hash(a):
    return keccak(
        bytes.fromhex(ATTESTATION_TYPE_HASH[2:])
        + bytes.fromhex(a["requestId"][2:])
        + ab(a["targetContract"])
        + bytes.fromhex(a["subjectId"][2:])
        + ab(a["evaluator"]) + ab(a["client"]) + ab(a["provider"]) + ab(a["attester"])
        + u(a["attestedAt"]) + u(a["validUntil"])
    )


def attestation_digest(a):
    return "0x" + keccak(b"\x19\x01" + bytes.fromhex(DOMAIN_SEPARATOR[2:]) + attestation_struct_hash(a)).hex()


# ---------------------------------------------------------------------------
# Worked hash examples
# ---------------------------------------------------------------------------

CRITERIA = {
    "A": "accept if the delivered file has a valid CSV header (timestamp,amount) and at least 10 data rows; job #42",
    "B": "accept if the delivered file has a valid CSV header (timestamp,amount) and at least 20 data rows; job #42",
}
CA = "0x" + keccak(text=CRITERIA["A"]).hex()
CB = "0x" + keccak(text=CRITERIA["B"]).hex()

RULES = {
    "csvDeliverable": "erc8183/deliverable-file-v1",
    "x402Authorization": "x402-settlement/authorization-v1",
    "x402AmountOnly": "x402-settlement/amount-only-v1",
    "x402Quote": "x402-quote/payment-required-v1",
}
RULE_HASH = {k: "0x" + keccak(text=v).hex() for k, v in RULES.items()}
RULE_CSV = RULE_HASH["csvDeliverable"]
RULE_AUTH = RULE_HASH["x402Authorization"]
RULE_AMOUNT = RULE_HASH["x402AmountOnly"]

# ---------------------------------------------------------------------------
# Synthetic attestation identities (test keys only; no real account)
# ---------------------------------------------------------------------------

KEY = {"trusted": "0x" + "11" * 32, "other": "0x" + "22" * 32, "self": "0x" + "33" * 32}
ADDR = {k: Account.from_key(v).address for k, v in KEY.items()}
ATT_TRUSTED = ADDR["trusted"]
ATT_OTHER = ADDR["other"]
ADDR_SELF = ADDR["self"]


def sign_digest(digest_hex, key_hex):
    pk = keys.PrivateKey(bytes.fromhex(key_hex[2:]))
    sig = pk.sign_msg_hash(bytes.fromhex(digest_hex[2:]))
    return "0x" + sig.to_bytes().hex()


def make_attestation(fields, signer_key):
    a = {k: fields[k] for k in ATT_FIELDS}
    d = attestation_digest(a)
    return {"signed": a, "digest": d, "signature": sign_digest(d, signer_key)}


# ---------------------------------------------------------------------------
# Load v2 and transform
# ---------------------------------------------------------------------------

V2 = json.loads(V2_JSON.read_text(encoding="utf-8"))
OLD = {v["id"]: v for v in V2["vectors"]}


def to_v3_receipt(r, rule, finality):
    out = {k: copy.deepcopy(r[k]) for k in V2_FIELDS}
    out["evidenceRuleHash"] = rule
    out["observationFinality"] = finality
    return out


def v3_policy_from_v2(pol):
    new = {
        "independenceRequirement": "signed-disclosure-only" if pol.get("requireIndependentForAction") else "none",
        "requireFinalObservation": False,
    }
    return new


TRANSFORMED = {}
DIGEST_MAP = {}

for vid, v in OLD.items():
    r2 = v["receipt"]
    if r2["verdict"] in (1, 2):
        r3 = to_v3_receipt(r2, RULE_CSV, 2)   # FINAL under erc8183/deliverable-file-v1
    else:
        r3 = to_v3_receipt(r2, ZERO32, 0)     # rule/finality not stated (allowed for non-action verdicts)
    c3 = copy.deepcopy(v["context"])
    c3["policy"] = v3_policy_from_v2(c3["policy"])
    e3 = copy.deepcopy(v["expected"])
    e3["digest"] = digest_v3(r3)
    if vid == "V01":
        # v3: the signed-disclosure gate is not proof of independence; no attestation is verified here
        e3["countsAsIndependentQualitySignal"] = False
    if "alternativePolicyOutcome" in e3:
        e3["alternativePolicyOutcome"]["policy"] = {
            "independenceRequirement": "signed-disclosure-only",
            "requireFinalObservation": False,
        }
    if "pairedReceipt" in e3:
        pr2 = e3["pairedReceipt"]["receipt"]
        pr3 = to_v3_receipt(pr2, RULE_CSV, 2)
        pe3 = e3["pairedReceipt"]["expected"]
        pe3["digest"] = digest_v3(pr3)
        pe3["countsAsIndependentQualitySignal"] = False
        e3["pairedReceipt"]["receipt"] = pr3
        e3["pairedReceipt"]["expected"] = pe3
    TRANSFORMED[vid] = {"receipt": r3, "context": c3, "expected": e3}
    DIGEST_MAP[v["expected"]["digest"].lower()] = e3["digest"].lower()

# sanity: same input receipt => same digest for shared receipts (V01/V08/V10/V12/V17)
assert TRANSFORMED["V01"]["expected"]["digest"] == TRANSFORMED["V08"]["expected"]["digest"]

# rebuild the 18 old vectors with digest substitution
VECTORS = []
for vid, v in OLD.items():
    t = TRANSFORMED[vid]
    nv = {
        "id": v["id"],
        "name": v["name"],
        "covers": copy.deepcopy(v.get("covers", [])),
        "receipt": t["receipt"],
        "context": t["context"],
        "expected": t["expected"],
        "notes": v.get("notes", ""),
    }
    s = json.dumps(nv, ensure_ascii=False)
    for old, new in DIGEST_MAP.items():
        s = s.replace(old, new)
    nv = json.loads(s)
    VECTORS.append(nv)

BYID = {v["id"]: v for v in VECTORS}

# --- v3 wording for V01 / V11 / V02 / V15 -----------------------------------

BYID["V01"]["covers"] = ["PASS", "INDEPENDENT", "signed-disclosure-only policy", "EXECUTE", "consume-once", "criteriaHash binding"]
BYID["V01"]["notes"] = (
    "The signed-disclosure-only gate: PASS, fresh (observedAt <= now < validUntil), criteriaHash and "
    "evidenceRuleHash equal what the consumer expects, evidenceRuleHash names erc8183/deliverable-file-v1 "
    "and observationFinality is FINAL, and the evaluator is neither client nor provider. V01 does NOT "
    "assume a pre-verified attestation: independence = INDEPENDENT is the evaluator's signed disclosure, "
    "so EXECUTE is allowed under signed-disclosure-only but the receipt is NOT counted as an independent "
    "quality signal (countsAsIndependentQualitySignal = false). Under attestation-required the same "
    "receipt alone is HOLD (V31), and with a trusted attester's signed statement it is EXECUTE and "
    "counted (V32)."
)
BYID["V11"]["notes"] = (
    "Two evaluators can sign PASS and FAIL over the same deliverable and evidence and both be right about "
    "different criteria. Because each receipt binds its own criteriaHash, neither is a conflict: a consumer "
    "decides which criteria it expects (for example the ERC-8183 job description hash). Here the consumer "
    "expects criteria B, so the FAIL bound to B binds (BLOCK), and the paired PASS bound to A binds to a "
    "policy that expects criteria A (EXECUTE under the signed-disclosure-only gate, not counted as an "
    "independent quality signal - no attestation is assumed). Both receipts name "
    "erc8183/deliverable-file-v1 and observationFinality FINAL."
)
BYID["V02"]["notes"] = (
    "A client can still settle its own job (ERC-8183 allows evaluator = client), but the receipt records "
    "SELF_REPORTED. Under independenceRequirement = none it executes and is never counted as an "
    "independent quality signal; under signed-disclosure-only it stays HOLD (INDEPENDENCE_REQUIRED)."
)
BYID["V15"]["notes"] = (
    "The claim the addresses cannot make: two distinct addresses can share an operator or an affiliate. "
    "The signed SELF_REPORTED disclosure stays valid under independenceRequirement = none and is never "
    "counted as independent; under signed-disclosure-only it is HOLD (INDEPENDENCE_REQUIRED)."
)

# --- V19-V30 (topic #30939 post 18) -----------------------------------------
#
# V19, V20, V29, V30: four clock contexts of ONE signed PASS receipt (only
#   context.now changes), the time-window set asked for in posts 17-18.
# V21-V28: the other eight inputs of Pavlo Tvardovskyi's witnesses.json
#   (SHA-256 914652069916ec08b31feeb6ebb8d4ec2ddbe67da9691563f1f761df356098be),
#   one structural rule each; unsigned model inputs (implicit signer = evaluator).
#
# The v2 signed PASS of the reviewers' pair/v2.json (evaluator 0xaa41acbe...,
# digest 0xad2836db...) signed the 17-field type string. The 19-field v3 type
# string changes every digest and that private key is not part of this package,
# so the v3 fixture is re-signed with this published synthetic test key.

SIGNED_PASS_KEY = "0x" + "44" * 32          # synthetic test key only (published below)
SIGNED_PASS_ADDR = Account.from_key(SIGNED_PASS_KEY).address

R_CLOCK = {
    "requestId": "0x6c43e90a64942ca97f2e8275dc87801edad8e55ce85503b63c3d799f71fa7da3",
    "attemptId": "0x01917fd6d52e451234fec4fa6df946d8a78d3cd316617a5bf0b82b83eb135dbc",
    "targetContract": "0x5fbdb2315678afecb367f032d93f642f64180aa3",
    "subjectId": "0xece260aeb29fd3b8be2eba651a09c46041b1cd7236854286c742b4100e925700",
    "deliverableHash": "0x189deb17aeaa5093c5be5d4652bd928f9e6ba24472605f67e1ad8cdd4ad47ec2",
    "criteriaHash": CA,
    "verdict": 1,
    "independence": 2,
    "reasonCode": 1,
    "observedAt": 1798023480,
    "validUntil": 1798024200,
    "evaluator": SIGNED_PASS_ADDR,
    "client": "0x1000000000000000000000000000000000000001",
    "provider": "0x2000000000000000000000000000000000000002",
    "evidenceRoot": "0x565d143eeb0e81fb35514bd969f923f4045d5cddd302f18c206d2b776f1c9521",
    "escalationURI": "",
    "reviewDeadline": 0,
    "evidenceRuleHash": RULE_CSV,
    "observationFinality": 2,
}
D_CLOCK = digest_v3(R_CLOCK)
SIG_CLOCK = sign_digest(D_CLOCK, SIGNED_PASS_KEY)

POLICY_SIGNED_DISCLOSURE = {
    "independenceRequirement": "signed-disclosure-only",
    "requireFinalObservation": False,
}
POLICY_ATTESTATION_REQUIRED = {
    "independenceRequirement": "attestation-required",
    "trustedAttesters": [ATT_TRUSTED],
    "requireFinalObservation": False,
}


def clock_context(now, receipt):
    return {
        "now": now,
        "policy": copy.deepcopy(POLICY_SIGNED_DISCLOSURE),
        "expectedChainId": 8453,
        "expectedTargetContract": receipt["targetContract"],
        "expectedSubjectId": receipt["subjectId"],
        "expectedDeliverableHash": receipt["deliverableHash"],
        "expectedCriteriaHash": receipt["criteriaHash"],
        "signer": receipt["evaluator"],
        "state": {"stored": False, "consumed": False},
    }


def clock_vector(vid, name, covers, now, eff, reason, disposition, action_allowed, counts,
                 fresh, consume, witness, notes, alt=None):
    exp = {
        "digest": D_CLOCK,
        "structuralValid": True,
        "bindingValid": True,
        "isIndependent": True,
        "fresh": fresh,
        "effectiveVerdict": eff,
        "effectiveReasonCode": reason,
        "disposition": disposition,
        "actionAllowed": action_allowed,
        "countsAsIndependentQualitySignal": counts,
        "escalation": None,
        "consumeResult": consume,
    }
    if alt is not None:
        exp["alternativePolicyOutcome"] = alt
    vec = {
        "id": vid,
        "name": name,
        "covers": covers,
        "receipt": copy.deepcopy(R_CLOCK),
        "context": clock_context(now, R_CLOCK),
        "expected": exp,
        "signature": SIG_CLOCK,
        "notes": notes,
    }
    if witness is not None:
        vec["witness"] = witness
    return vec


WITNESS_SOURCE = (
    "Pavlo Tvardovskyi (@pipavlo82) witnesses.json, SHA-256 "
    "914652069916ec08b31feeb6ebb8d4ec2ddbe67da9691563f1f761df356098be (18,747 bytes), "
    "posted 2026-12-25 in topic #30939 post 15; rule names as used by the Baby Blue Viper "
    "(@babyblueviper1) conformance checker at 1da2f117"
)

NOT_ACTIONABLE = {"firstConsumption": False, "consumed": False, "error": "VerdictNotActionable"}

# V19: now = observedAt - 1 -> UNKNOWN (NOT_YET_OBSERVED), HOLD
VECTORS.append(clock_vector(
    "V19",
    "Clock: signed PASS at now < observedAt (1798023479 = observedAt - 1) -> UNKNOWN (NOT_YET_OBSERVED), HOLD",
    ["now < observedAt", "NOT_YET_OBSERVED", "UNKNOWN", "clock edge", "signed PASS fixture", "witness f_now_before_observed"],
    1798023479, "UNKNOWN", "NOT_YET_OBSERVED", "HOLD", False, False, False,
    copy.deepcopy(NOT_ACTIONABLE), "f_now_before_observed",
    "Witness f_now_before_observed (" + WITNESS_SOURCE + "). Same signed PASS receipt as V20, V29 and V30 "
    "(evaluator " + SIGNED_PASS_ADDR + ", digest " + D_CLOCK + "); only context.now changes (1798023479 = observedAt - 1). "
    "A PASS evaluated at now < observedAt is not yet observed: UNKNOWN (NOT_YET_OBSERVED), disposition HOLD, never PASS "
    "(the aged-out PASS is V20; the signed STALE receipt is V05).",
))

# V20: now == validUntil -> STALE (EXPIRED), HOLD
VECTORS.append(clock_vector(
    "V20",
    "Clock: signed PASS at now == validUntil (1798024200, exclusive end) -> STALE (EXPIRED), HOLD",
    ["now >= validUntil", "PASS aged out", "EXPIRED", "STALE", "clock edge", "signed PASS fixture", "witness f_expired"],
    1798024200, "STALE", "EXPIRED", "HOLD", False, False, False,
    copy.deepcopy(NOT_ACTIONABLE), "f_expired",
    "Witness f_expired (" + WITNESS_SOURCE + "). Same signed PASS receipt as V19, V29 and V30; context.now = "
    "1798024200 = validUntil (exclusive end of the half-open window). A PASS presented at now >= validUntil is "
    "STALE (EXPIRED), HOLD, not PASS and not FAIL. This closes the expired-PASS gap named in post 14.",
))

# V29: now == observedAt -> PASS, EXECUTE once (signed-disclosure-only gate)
VECTORS.append(clock_vector(
    "V29",
    "Clock: signed PASS at now == observedAt (1798023480, start boundary inclusive) -> PASS, EXECUTE once (not counted as an independent quality signal)",
    ["observedAt inclusive", "fresh PASS", "EXECUTE", "clock edge", "signed PASS fixture"],
    1798023480, "PASS", "OK", "EXECUTE", True, False, True,
    {"firstConsumption": True, "consumed": True}, None,
    "Same signed PASS receipt as V19, V20 and V30; context.now = 1798023480 = observedAt (inclusive start). "
    "Under policy.independenceRequirement = signed-disclosure-only the gate is the evaluator's signed INDEPENDENT "
    "disclosure, so EXECUTE is allowed once and countsAsIndependentQualitySignal is false. Under "
    "attestation-required the same receipt alone is HOLD (INDEPENDENCE_REQUIRED) — alternativePolicyOutcome. "
    "Matches Registry.t.sol window() testAtStart() -> (true, PASS, OK).",
    alt={"policy": copy.deepcopy(POLICY_ATTESTATION_REQUIRED), "disposition": "HOLD", "actionAllowed": False,
         "reasonCode": "INDEPENDENCE_REQUIRED", "countsAsIndependentQualitySignal": False},
))

# V30: now == validUntil - 1 -> PASS, EXECUTE once
VECTORS.append(clock_vector(
    "V30",
    "Clock: signed PASS at now == validUntil - 1 (1798024199, last second inside) -> PASS, EXECUTE once (not counted as an independent quality signal)",
    ["validUntil - 1 inside", "fresh PASS", "EXECUTE", "clock edge", "signed PASS fixture"],
    1798024199, "PASS", "OK", "EXECUTE", True, False, True,
    {"firstConsumption": True, "consumed": True}, None,
    "Same signed PASS receipt as V19, V20 and V29; context.now = 1798024199 = validUntil - 1 (last second inside "
    "the half-open window). Same outcome as V29: EXECUTE once under signed-disclosure-only, not counted as an "
    "independent quality signal; HOLD (INDEPENDENCE_REQUIRED) under attestation-required — alternativePolicyOutcome. "
    "Matches Registry.t.sol window() testLastSecond() -> (true, PASS, OK).",
    alt={"policy": copy.deepcopy(POLICY_ATTESTATION_REQUIRED), "disposition": "HOLD", "actionAllowed": False,
         "reasonCode": "INDEPENDENCE_REQUIRED", "countsAsIndependentQualitySignal": False},
))


# V21-V28: the eight structural witnesses, one rule each (unsigned model inputs)
def structural_witness(vid, name, covers, witness, mutate, err, independent, fresh, note):
    r = copy.deepcopy(R_CLOCK)
    mutate(r)
    VECTORS.append({
        "id": vid,
        "name": name,
        "covers": covers,
        "witness": witness,
        "receipt": r,
        "context": clock_context(1798023600, r),
        "expected": {
            "digest": digest_v3(r),
            "structuralValid": False,
            "bindingValid": True,
            "isIndependent": independent,
            "fresh": fresh,
            "structuralError": err,
            "effectiveVerdict": None,
            "effectiveReasonCode": None,
            "disposition": "REJECT",
            "actionAllowed": False,
            "countsAsIndependentQualitySignal": False,
            "recordResult": {"error": err, "stored": False, "newEvent": False},
        },
        "notes": (
            "Witness " + witness + " (" + WITNESS_SOURCE + "); unsigned structural model input "
            "(implicit signer = evaluator), noticed by this rule only. " + note + " The v3 receipt carries the "
            "19-field type string (evidenceRuleHash erc8183/deliverable-file-v1, observationFinality FINAL for the "
            "PASS/FAIL witnesses)."
        ),
    })


structural_witness(
    "V21", "Structural witness: PASS with zero evaluator -> REJECT (InvalidEvaluator)",
    ["s2_evaluator", "zero evaluator", "InvalidEvaluator", "structural negative"], "s2_evaluator",
    lambda r: r.__setitem__("evaluator", ZERO20), "InvalidEvaluator", False, True,
    "Zero evaluator (isIndependent is false because the evaluator is zero).",
)
structural_witness(
    "V22", "Structural witness: PASS with zero targetContract -> REJECT (InvalidBinding)",
    ["s2_target", "zero targetContract", "InvalidBinding", "structural negative"], "s2_target",
    lambda r: r.__setitem__("targetContract", ZERO20), "InvalidBinding", True, True,
    "Zero targetContract; the consumer's expected target is zero as well so only the structural rule fails.",
)
structural_witness(
    "V23", "Structural witness: PASS with zero deliverableHash -> REJECT (InvalidBinding)",
    ["s3_deliverable", "zero deliverableHash", "InvalidBinding", "structural negative"], "s3_deliverable",
    lambda r: r.__setitem__("deliverableHash", ZERO32), "InvalidBinding", True, True,
    "Zero deliverableHash on PASS.",
)
structural_witness(
    "V24", "Structural witness: PASS with zero evidenceRoot -> REJECT (EvidenceRequired)",
    ["s3_evidence", "zero evidenceRoot", "EvidenceRequired", "structural negative"], "s3_evidence",
    lambda r: r.__setitem__("evidenceRoot", ZERO32), "EvidenceRequired", True, True,
    "Zero evidenceRoot on PASS: no PASS without evidence.",
)
structural_witness(
    "V25", "Structural witness: PASS with validUntil 0 (no freshness window) -> REJECT (InvalidFreshness)",
    ["s3_window", "validUntil 0", "InvalidFreshness", "structural negative"], "s3_window",
    lambda r: r.__setitem__("validUntil", 0), "InvalidFreshness", True, False,
    "PASS with validUntil 0 and observedAt > 0: a PASS must have validUntil > observedAt.",
)
structural_witness(
    "V26", "Structural witness: PASS with reviewDeadline == observedAt -> REJECT (InvalidFreshness)",
    ["s5_deadline", "reviewDeadline == observedAt", "InvalidFreshness", "structural negative"], "s5_deadline",
    lambda r: r.__setitem__("reviewDeadline", r["observedAt"]), "InvalidFreshness", True, True,
    "A non-zero reviewDeadline must be strictly after observedAt.",
)


def mutate_fail_window(r):
    r["verdict"] = 2
    r["reasonCode"] = 2
    r["validUntil"] = r["observedAt"]


structural_witness(
    "V27", "Structural witness: FAIL with validUntil == observedAt (zero-length window) -> REJECT (InvalidFreshness)",
    ["s5_validUntil", "validUntil == observedAt", "FAIL", "InvalidFreshness", "structural negative"], "s5_validUntil",
    mutate_fail_window, "InvalidFreshness", True, False,
    "FAIL (reasonCode MISMATCH) with validUntil == observedAt: the window is zero-length.",
)
structural_witness(
    "V28", "Structural witness: PASS with independence UNSPECIFIED -> REJECT (InvalidIndependence)",
    ["s7_unspecified", "UNSPECIFIED independence", "InvalidIndependence", "structural negative"], "s7_unspecified",
    lambda r: r.__setitem__("independence", 0), "InvalidIndependence", True, True,
    "A PASS must not leave independence UNSPECIFIED.",
)

# --- new vectors V31-V38 -----------------------------------------------------

R_PASS = copy.deepcopy(BYID["V01"]["receipt"])  # the same receipt as V01
CTX_BASE = copy.deepcopy(BYID["V01"]["context"])


def new_attempt(tag):
    return "0x" + keccak(text="erc-xxxx-v3/" + tag).hex()


def base_att_fields(attempt_tag_suffix=""):
    return {
        "requestId": R_PASS["requestId"],
        "targetContract": R_PASS["targetContract"],
        "subjectId": R_PASS["subjectId"],
        "evaluator": R_PASS["evaluator"],
        "client": R_PASS["client"],
        "provider": R_PASS["provider"],
    }


def attestation_required_policy(trusted):
    return {
        "independenceRequirement": "attestation-required",
        "trustedAttesters": list(trusted),
        "requireFinalObservation": False,
    }


# V31: A - receipt alone -> HOLD (INDEPENDENCE_REQUIRED)
c = copy.deepcopy(CTX_BASE)
c["policy"] = attestation_required_policy([ATT_TRUSTED])
VECTORS.append({
    "id": "V31",
    "name": "Attestation A: receipt alone under attestation-required -> HOLD (INDEPENDENCE_REQUIRED); independence not established",
    "covers": ["attestation-required", "policy field", "INDEPENDENCE_REQUIRED", "no independent signal"],
    "receipt": copy.deepcopy(R_PASS),
    "context": c,
    "expected": {
        "digest": digest_v3(R_PASS),
        "structuralValid": True,
        "bindingValid": True,
        "isIndependent": True,
        "fresh": True,
        "effectiveVerdict": "PASS",
        "effectiveReasonCode": "INDEPENDENCE_REQUIRED",
        "disposition": "HOLD",
        "actionAllowed": False,
        "countsAsIndependentQualitySignal": False,
        "attestationCheck": {"present": False, "valid": False, "reason": "ATTESTATION_MISSING"},
        "escalation": None,
        "consumeResult": {"firstConsumption": False, "consumed": False, "error": "VerdictNotActionable"},
    },
    "notes": (
        "Pipavlo's case A (2026-12-25 review): the V01 receipt is valid and fresh and the evaluator is "
        "distinct from client and provider, but under attestation-required the receipt's signed "
        "INDEPENDENT disclosure is not enough. No attestation is presented, so the disposition is HOLD "
        "(INDEPENDENCE_REQUIRED) and the receipt is not counted as an independent quality signal. The "
        "receipt's stored verdict stays PASS; nothing in the receipt is rewritten."
    ),
})

# V32: B - same receipt + trusted attestation -> EXECUTE
c = copy.deepcopy(CTX_BASE)
c["policy"] = attestation_required_policy([ATT_TRUSTED])
att_fields = base_att_fields()
att_fields.update({"attester": ATT_TRUSTED, "attestedAt": 1798023400, "validUntil": 1798024600})
c["attestation"] = make_attestation(att_fields, KEY["trusted"])
VECTORS.append({
    "id": "V32",
    "name": "Attestation B: same receipt + trusted attester's signed IndependenceAttestation -> EXECUTE, counted as independent quality signal",
    "covers": ["attestation-required", "IndependenceAttestation", "trusted attester", "independent quality signal"],
    "receipt": copy.deepcopy(R_PASS),
    "context": c,
    "expected": {
        "digest": digest_v3(R_PASS),
        "structuralValid": True,
        "bindingValid": True,
        "isIndependent": True,
        "fresh": True,
        "effectiveVerdict": "PASS",
        "effectiveReasonCode": "OK",
        "disposition": "EXECUTE",
        "actionAllowed": True,
        "countsAsIndependentQualitySignal": True,
        "attestationCheck": {"present": True, "valid": True, "reason": None, "attester": ATT_TRUSTED},
        "escalation": None,
        "consumeResult": {"firstConsumption": True, "consumed": True},
    },
    "notes": (
        "Pipavlo's case B: the same signed receipt, same now and same policy, varying only the "
        "attestation. The attester is listed in policy.trustedAttesters, is not the evaluator, and its "
        "EIP-712 IndependenceAttestation binds requestId, targetContract, subjectId, evaluator, client and "
        "provider, with attestedAt 1798023400 <= now 1798023600 < validUntil 1798024600. Only here may "
        "the EXECUTE be counted as an independent quality signal (countsAsIndependentQualitySignal = true)."
    ),
})

# V33: negative - attestation bound to another subjectId
c = copy.deepcopy(CTX_BASE)
c["policy"] = attestation_required_policy([ATT_TRUSTED])
att_fields = base_att_fields()
att_fields.update({"subjectId": "0x" + "ab" * 32, "attester": ATT_TRUSTED,
                   "attestedAt": 1798023400, "validUntil": 1798024600})
c["attestation"] = make_attestation(att_fields, KEY["trusted"])
VECTORS.append({
    "id": "V33",
    "name": "Attestation negative control: valid signature by a trusted attester but bound to another subjectId -> HOLD",
    "covers": ["negative control", "attestation binding", "cross-job replay"],
    "receipt": copy.deepcopy(R_PASS),
    "context": c,
    "expected": {
        "digest": digest_v3(R_PASS),
        "structuralValid": True,
        "bindingValid": True,
        "isIndependent": True,
        "fresh": True,
        "effectiveVerdict": "PASS",
        "effectiveReasonCode": "INDEPENDENCE_REQUIRED",
        "disposition": "HOLD",
        "actionAllowed": False,
        "countsAsIndependentQualitySignal": False,
        "attestationCheck": {"present": True, "valid": False, "reason": "ATTESTATION_BINDING_MISMATCH"},
        "escalation": None,
        "consumeResult": {"firstConsumption": False, "consumed": False, "error": "VerdictNotActionable"},
    },
    "notes": (
        "A real, fresh attestation from the trusted attester for a different job (subjectId) must not "
        "satisfy this action. This is the 'valid attestation for another job' negative control."
    ),
})

# V34: negative - attester not trusted
c = copy.deepcopy(CTX_BASE)
c["policy"] = attestation_required_policy([ATT_TRUSTED])
att_fields = base_att_fields()
att_fields.update({"attester": ATT_OTHER, "attestedAt": 1798023400, "validUntil": 1798024600})
c["attestation"] = make_attestation(att_fields, KEY["other"])
VECTORS.append({
    "id": "V34",
    "name": "Attestation negative control: signed by an attester not in trustedAttesters -> HOLD",
    "covers": ["negative control", "untrusted attester", "policy trustedAttesters"],
    "receipt": copy.deepcopy(R_PASS),
    "context": c,
    "expected": {
        "digest": digest_v3(R_PASS),
        "structuralValid": True,
        "bindingValid": True,
        "isIndependent": True,
        "fresh": True,
        "effectiveVerdict": "PASS",
        "effectiveReasonCode": "INDEPENDENCE_REQUIRED",
        "disposition": "HOLD",
        "actionAllowed": False,
        "countsAsIndependentQualitySignal": False,
        "attestationCheck": {"present": True, "valid": False, "reason": "ATTESTER_NOT_TRUSTED"},
        "escalation": None,
        "consumeResult": {"firstConsumption": False, "consumed": False, "error": "VerdictNotActionable"},
    },
    "notes": (
        "The signature is valid and every field matches, but the signer is not one of the policy's "
        "trustedAttesters. Trust in an attester is a policy choice; the receipt cannot confer it."
    ),
})

# V35: negative - attestation expired
c = copy.deepcopy(CTX_BASE)
c["policy"] = attestation_required_policy([ATT_TRUSTED])
att_fields = base_att_fields()
att_fields.update({"attester": ATT_TRUSTED, "attestedAt": 1798020000, "validUntil": 1798023600})
c["attestation"] = make_attestation(att_fields, KEY["trusted"])
VECTORS.append({
    "id": "V35",
    "name": "Attestation negative control: trusted attestation whose validUntil == now (expired) -> HOLD",
    "covers": ["negative control", "attestation freshness", "validUntil exclusive"],
    "receipt": copy.deepcopy(R_PASS),
    "context": c,
    "expected": {
        "digest": digest_v3(R_PASS),
        "structuralValid": True,
        "bindingValid": True,
        "isIndependent": True,
        "fresh": True,
        "effectiveVerdict": "PASS",
        "effectiveReasonCode": "INDEPENDENCE_REQUIRED",
        "disposition": "HOLD",
        "actionAllowed": False,
        "countsAsIndependentQualitySignal": False,
        "attestationCheck": {"present": True, "valid": False, "reason": "ATTESTATION_EXPIRED"},
        "escalation": None,
        "consumeResult": {"firstConsumption": False, "consumed": False, "error": "VerdictNotActionable"},
    },
    "notes": (
        "The attestation's validity window is half-open like the receipt's: attestedAt <= now < "
        "validUntil. At now == validUntil the attestation is expired (HOLD, not FAIL)."
    ),
})

# V36: reversible PASS under requireFinalObservation -> HOLD (OBSERVATION_NOT_FINAL)
r36 = copy.deepcopy(R_PASS)
r36["attemptId"] = new_attempt("V36")
r36["observationFinality"] = 1   # REVERSIBLE
c = copy.deepcopy(CTX_BASE)
c["policy"] = {"independenceRequirement": "signed-disclosure-only", "requireFinalObservation": True}
VECTORS.append({
    "id": "V36",
    "name": "PASS with observationFinality REVERSIBLE under requireFinalObservation -> HOLD (OBSERVATION_NOT_FINAL), not FAIL",
    "covers": ["observationFinality", "REVERSIBLE", "requireFinalObservation", "OBSERVATION_NOT_FINAL"],
    "receipt": r36,
    "context": c,
    "expected": {
        "digest": digest_v3(r36),
        "structuralValid": True,
        "bindingValid": True,
        "isIndependent": True,
        "fresh": True,
        "effectiveVerdict": "PASS",
        "effectiveReasonCode": "OBSERVATION_NOT_FINAL",
        "disposition": "HOLD",
        "actionAllowed": False,
        "countsAsIndependentQualitySignal": False,
        "escalation": None,
        "consumeResult": {"firstConsumption": False, "consumed": False, "error": "VerdictNotActionable"},
        "alternativePolicyOutcome": {
            "policy": {"independenceRequirement": "signed-disclosure-only", "requireFinalObservation": False},
            "disposition": "EXECUTE",
            "actionAllowed": True,
            "reasonCode": "OK",
            "countsAsIndependentQualitySignal": False,
        },
    },
    "notes": (
        "The same PASS bound to erc8183/deliverable-file-v1 but with observationFinality = REVERSIBLE. "
        "The evaluator's signed observation point is provisional (for example an inclusion not yet "
        "finalized). It is not FAIL and not PASS under a policy that requires a final observation: the "
        "disposition is HOLD with OBSERVATION_NOT_FINAL. With requireFinalObservation = false the same "
        "receipt is EXECUTE (still not an independent quality signal)."
    ),
})

# V37: negative - attester == evaluator (self-attestation)
r37 = copy.deepcopy(R_PASS)
r37["attemptId"] = new_attempt("V37")
r37["evaluator"] = ADDR_SELF
c = copy.deepcopy(CTX_BASE)
c["policy"] = attestation_required_policy([ADDR_SELF])   # even if the policy lists it
c["signer"] = ADDR_SELF
att_fields = {
    "requestId": r37["requestId"],
    "targetContract": r37["targetContract"],
    "subjectId": r37["subjectId"],
    "evaluator": r37["evaluator"],
    "client": r37["client"],
    "provider": r37["provider"],
    "attester": ADDR_SELF,
    "attestedAt": 1798023400,
    "validUntil": 1798024600,
}
c["attestation"] = make_attestation(att_fields, KEY["self"])
VECTORS.append({
    "id": "V37",
    "name": "Attestation negative control: attester == evaluator (self-attestation) -> HOLD even when the policy lists it",
    "covers": ["negative control", "self-attestation", "attester != evaluator"],
    "receipt": r37,
    "context": c,
    "expected": {
        "digest": digest_v3(r37),
        "structuralValid": True,
        "bindingValid": True,
        "isIndependent": True,
        "fresh": True,
        "effectiveVerdict": "PASS",
        "effectiveReasonCode": "INDEPENDENCE_REQUIRED",
        "disposition": "HOLD",
        "actionAllowed": False,
        "countsAsIndependentQualitySignal": False,
        "attestationCheck": {"present": True, "valid": False, "reason": "ATTESTER_IS_EVALUATOR"},
        "escalation": None,
        "consumeResult": {"firstConsumption": False, "consumed": False, "error": "VerdictNotActionable"},
    },
    "notes": (
        "An attestation must come from a party other than the evaluator. Here the evaluator signs its own "
        "statement with a valid signature and the policy even lists that address; the hard rule "
        "attester != evaluator still rejects it (HOLD, INDEPENDENCE_REQUIRED)."
    ),
})

# V38: evidenceRuleHash differs from the rule the consumer accepts -> REJECT BindingMismatch
r38 = copy.deepcopy(R_PASS)
r38["attemptId"] = new_attempt("V38")
r38["evidenceRuleHash"] = RULE_AMOUNT
c = copy.deepcopy(CTX_BASE)
c["expectedEvidenceRuleHash"] = RULE_AUTH
VECTORS.append({
    "id": "V38",
    "name": "evidenceRuleHash differs from the rule the consumer accepts (amount-only vs authorization) -> REJECT (BindingMismatch)",
    "covers": ["evidenceRuleHash binding", "boundBy rule identifier", "BindingMismatch"],
    "receipt": r38,
    "context": c,
    "expected": {
        "digest": digest_v3(r38),
        "structuralValid": True,
        "bindingValid": False,
        "isIndependent": True,
        "fresh": True,
        "effectiveVerdict": None,
        "effectiveReasonCode": None,
        "rejectionReason": "BindingMismatch",
        "rejectedField": "evidenceRuleHash",
        "disposition": "REJECT",
        "actionAllowed": False,
        "countsAsIndependentQualitySignal": False,
        "recordResult": {"error": "BindingMismatch", "signerRecovered": False, "stored": False},
        "consumerNote": (
            "A receipt whose evidence rule is x402-settlement/amount-only-v1 is not the claim a consumer "
            "that accepts only x402-settlement/authorization-v1 asked for. Like criteriaHash in V12, the "
            "mismatch rejects the input; it carries no effective verdict."
        ),
    },
    "notes": (
        "Biubrave's boundBy distinction as a binding field: evidence for the same transfer read under "
        "amount-only (exact amount and recipient only) is a weaker claim than under authorization (plus a "
        "unique EIP-3009 AuthorizationUsed event from the sender in the same transaction). A consumer "
        "that fixes the accepted rule compares evidenceRuleHash and rejects a mismatch (same class as "
        "V12). The synthetic job fields are shared with V01; only attemptId and evidenceRuleHash differ."
    ),
})

# numeric order V01..V38 in the file
VECTORS.sort(key=lambda v: int(v["id"][1:]))

# ---------------------------------------------------------------------------
# Document
# ---------------------------------------------------------------------------

worked_rules = {}
for k, ident in RULES.items():
    b = ident.encode("utf-8")
    worked_rules[k] = {
        "identifier": ident,
        "identifierEncoding": "UTF-8 bytes, exactly as written: no normalization, no trimming, no added newline",
        "identifierByteLength": len(b),
        "hashFunction": "keccak256",
        "evidenceRuleHash": "0x" + keccak(b).hex(),
    }

doc = {
    "standard": "ERC-XXXX: Verifiable Abstention and Evidence Binding",
    "version": "3.0.0-draft",
    "date": "2027-01-01",
    "status": "DRAFT - ERC-XXXX v3 draft package (2027-01-01)",
    "description": (
        "38 deterministic decision vectors for the v3 VerdictReceipt (19 fields: adds evidenceRuleHash "
        "and observationFinality), the explicit consumer independence policy (none / signed-disclosure-only "
        "/ attestation-required), the IndependenceAttestation statement, the finality gate and the "
        "fail-closed decision rules of ERC-XXXX. V01-V18 are rebuilt from the v2 set with new digests; "
        "V19-V30 are the time-window and structural-witness set announced in topic #30939 post 18 "
        "(V19, V20, V29, V30: four clock contexts of one signed PASS fixture; V21-V28: eight structural "
        "witnesses from Pavlo Tvardovskyi's witnesses.json); V31-V38 are new in v3."
    ),
    "domain": DOMAIN,
    "eip712": {
        "domainTypeString": DOMAIN_TYPE_STRING,
        "domainTypeHash": DOMAIN_TYPE_HASH,
        "typeString": TYPE_STRING_V3,
        "typeHash": TYPE_HASH_V3,
        "domainSeparator": DOMAIN_SEPARATOR,
        "fieldCount": 19,
    },
    "independenceAttestation": {
        "typeString": ATTESTATION_TYPE_STRING,
        "typeHash": ATTESTATION_TYPE_HASH,
        "domain": "same EIP-712 domain as VerdictReceipt (name VerifiableAbstention, version 1, chainId, verifyingContract)",
        "statement": (
            "The attester states that, for this requestId, targetContract and subjectId, the evaluator "
            "identified in the statement is not controlled by the client or the provider. It is a signed "
            "statement by a party other than the evaluator; it is not proof of independence."
        ),
        "fields": {
            "requestId": "the logical action request the attestation is about",
            "targetContract": "the contract where the verdict is consumed",
            "subjectId": "the job / order / payment id within targetContract",
            "evaluator": "the evaluator whose independence is attested",
            "client": "the client of the action",
            "provider": "the provider of the action",
            "attester": "the signer; must be in policy.trustedAttesters and must not equal evaluator",
            "attestedAt": "unix seconds when the attester signed",
            "validUntil": "exclusive end of the attestation validity window; must be > attestedAt",
        },
        "verificationRules": [
            "presented only under policy.independenceRequirement = attestation-required",
            "attester != address(0), attester != evaluator, attester in policy.trustedAttesters",
            "valid EIP-712 signature by attester under the same domain (ECDSA low-s, or ERC-1271)",
            "requestId, targetContract, subjectId, evaluator, client and provider equal the receipt's",
            "validUntil > attestedAt and attestedAt <= now < validUntil (half-open)",
            "any failure -> HOLD with INDEPENDENCE_REQUIRED (consumer-side denial, not a verdict on the subject)",
        ],
        "testIdentities": {
            "trustedAttester": {"address": ATT_TRUSTED, "privateKey": KEY["trusted"], "note": "synthetic test key only"},
            "otherAttester": {"address": ATT_OTHER, "privateKey": KEY["other"], "note": "synthetic test key only"},
            "selfAttester": {"address": ADDR_SELF, "privateKey": KEY["self"], "note": "synthetic test key only; also evaluator in V37"},
        },
    },
    "signedPassFixture": {
        "description": (
            "One signed PASS receipt referenced from all four clock contexts (V19, V20, V29, V30); only "
            "context.now changes between them. 19-field v3 receipt: evidenceRuleHash names "
            "erc8183/deliverable-file-v1 and observationFinality is FINAL (2)."
        ),
        "evaluator": SIGNED_PASS_ADDR,
        "privateKey": SIGNED_PASS_KEY,
        "privateKeyNote": (
            "synthetic test key only (no account, no funds); published so any reader can re-sign the "
            "19-field digest and check the signature"
        ),
        "digest": D_CLOCK,
        "signature": SIG_CLOCK,
        "signatureLengthBytes": 65,
        "vectors": ["V19", "V20", "V29", "V30"],
        "clockContexts": {
            "V19": {"now": 1798023479, "relation": "observedAt - 1", "outcome": "UNKNOWN / NOT_YET_OBSERVED / HOLD"},
            "V29": {"now": 1798023480, "relation": "observedAt (inclusive start)", "outcome": "PASS / OK / EXECUTE once"},
            "V30": {"now": 1798024199, "relation": "validUntil - 1", "outcome": "PASS / OK / EXECUTE once"},
            "V20": {"now": 1798024200, "relation": "validUntil (exclusive end)", "outcome": "STALE / EXPIRED / HOLD"},
        },
        "replacesV2Fixture": (
            "The signed PASS used in the reviewers' pair/v2.json (evaluator 0xaa41acbe99564a495ca0ae115e61683dfa5fb1fc, "
            "digest 0xad2836db578219221391b47e4e0aa7e972c5a4308154b3373fa6c63dbb6f35be) signed the 17-field v2 "
            "type string. The 19-field v3 type string changes every digest and that private key is not part of "
            "this package, so the v3 fixture is re-signed with the published synthetic test key above. The v2 "
            "signature (0x6d70d0ae...) does not verify against the v3 digest and is not reused."
        ),
    },
    "witnessVectors": {
        "source": WITNESS_SOURCE,
        "scopeNote": (
            "V21-V28 are unsigned structural model inputs (witness scope: implicit signer equals evaluator, "
            "disclosure gate only); V19, V20, V29 and V30 use the signed PASS fixture. Each witness input "
            "is noticed by its own rule only."
        ),
        "mapping": {
            "V19": "f_now_before_observed",
            "V20": "f_expired",
            "V21": "s2_evaluator",
            "V22": "s2_target",
            "V23": "s3_deliverable",
            "V24": "s3_evidence",
            "V25": "s3_window",
            "V26": "s5_deadline",
            "V27": "s5_validUntil",
            "V28": "s7_unspecified",
        },
    },
    "criteriaHashEncoding": copy.deepcopy(V2["criteriaHashEncoding"]),
    "evidenceRuleHashEncoding": {
        "definition": (
            "evidenceRuleHash = keccak256(UTF-8 bytes of the evidence-rule identifier). The identifier is a "
            "versioned name whose text is a fixed, versioned definition maintained outside the receipt; "
            "the bytes are hashed exactly as written: no normalization, no trimming, no added newline."
        ),
        "zeroValue": "0 means the evidence rule is not stated; allowed only for verdicts other than PASS and FAIL",
        "notDerivableFromEvidenceRoot": (
            "evidenceRoot is only a digest of evidence references. It does not say which rule closed the "
            "observation, so the identifier is its own signed field."
        ),
        "workedExamples": worked_rules,
    },
    "enums": {
        "verdict": copy.deepcopy(V2["enums"]["verdict"]),
        "independence": copy.deepcopy(V2["enums"]["independence"]),
        "observationFinality": {"UNSPECIFIED": 0, "REVERSIBLE": 1, "FINAL": 2},
        "reasonCode": dict(copy.deepcopy(V2["enums"]["reasonCode"]), OBSERVATION_NOT_FINAL=16),
    },
    "policyFields": {
        "independenceRequirement": {
            "values": ["none", "signed-disclosure-only", "attestation-required"],
            "none": "no independence gate; only PASS freshness and finality policy apply; never an independent quality signal",
            "signed-disclosure-only": "PASS requires independence = INDEPENDENT (the evaluator's signed disclosure); EXECUTE is allowed but countsAsIndependentQualitySignal is false",
            "attestation-required": "PASS requires independence = INDEPENDENT AND a valid IndependenceAttestation from policy.trustedAttesters; EXECUTE is counted as an independent quality signal only here",
        },
        "trustedAttesters": {"type": "address[]", "usedWhen": "independenceRequirement = attestation-required"},
        "requireFinalObservation": {
            "type": "boolean", "default": False,
            "description": "when true, a PASS whose observationFinality is not FINAL is HOLD (OBSERVATION_NOT_FINAL), not FAIL",
        },
    },
    "decisionRules": [
        "No receipt, an unreadable receipt, or verdict NONE is UNKNOWN. It is never PASS.",
        "PASS requires non-zero evidenceRoot, non-zero criteriaHash, non-zero evidenceRuleHash, non-zero deliverableHash, observationFinality FINAL or REVERSIBLE, evaluator != address(0), validUntil > observedAt, and observedAt <= now < validUntil.",
        "FAIL requires non-zero evidenceRoot, criteriaHash, evidenceRuleHash and observationFinality and means the evidence establishes a mismatch; absence of evidence is UNKNOWN.",
        "ABSTAIN requires non-zero criteriaHash: an abstention names the question it declined to answer. UNKNOWN, STALE and HOLD may carry criteriaHash 0 where no criteria are determinable; evidenceRuleHash and observationFinality may be 0 for verdicts other than PASS and FAIL.",
        "A PASS receipt presented at now >= validUntil is evaluated as STALE (EXPIRED), not PASS and not FAIL (V20).",
        "A PASS receipt presented at now < observedAt is UNKNOWN (NOT_YET_OBSERVED), disposition HOLD, and is never treated as PASS (V19).",
        "observedAt is the evaluator's claim and does not attest when the receipt was signed. A consumer that records a first-seen time (firstSeenAt: when it first recorded the signed receipt digest in a store the evaluator does not control) treats a receipt whose observedAt is later than firstSeenAt as not yet observed: UNKNOWN (NOT_YET_OBSERVED), disposition HOLD, and it must not be treated as current (V17). A receipt signed after the fact with an earlier observedAt does not establish the time of the decision; firstSeenAt is only an upper bound on when the signature existed (V18).",
        "Independence is gated by the named policy field independenceRequirement. none: no gate. signed-disclosure-only: the receipt's signed INDEPENDENT disclosure is the gate (PASS with independence != INDEPENDENT -> HOLD INDEPENDENCE_REQUIRED); it is not proof and is never counted as an independent quality signal. attestation-required: the receipt must be INDEPENDENT and a valid IndependenceAttestation from policy.trustedAttesters, bound to requestId, targetContract, subjectId, evaluator, client and provider, fresh at now, with attester != evaluator; otherwise HOLD INDEPENDENCE_REQUIRED; only here does EXECUTE count as an independent quality signal. The address predicate isIndependent(evaluator, client, provider) is derived by any reader; evaluator == client or provider MUST be SELF_REPORTED and INDEPENDENT in that case is rejected (InvalidIndependence, V14). SELF_REPORTED with distinct addresses is valid (V15).",
        "Observation finality: observationFinality is the evaluator's signed claim that the observation point the named evidence rule allows is FINAL or still REVERSIBLE when the observation was taken. Under policy.requireFinalObservation = true a PASS whose observationFinality is not FINAL is HOLD (OBSERVATION_NOT_FINAL), not FAIL, and it never upgrades to PASS (V36).",
        "Only PASS authorizes execution, and only once per requestId (consume-once).",
        "recordVerdict is idempotent for a repeated (requestId, attemptId, digest) and reverts with AttemptConflict when the digest differs.",
        "UNKNOWN, STALE, ABSTAIN and HOLD never authorize an action. An escalation pointer (escalationURI, reviewDeadline) routes them to review; a deadline that passes never upgrades the verdict.",
        "A binding mismatch (chainId, targetContract, subjectId, deliverableHash, criteriaHash, and evidenceRuleHash when the policy fixes the accepted rule) rejects the receipt: disposition REJECT, no effective verdict, and no action. A rejected input is not UNKNOWN (V10, V12, V38).",
        "The only schema commitment is the EIP-712 type hash. There is no separate application-level schema hash field.",
    ],
    "vectors": VECTORS,
}

OUT.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
print("wrote", OUT, "vectors", len(VECTORS))
for v in VECTORS:
    print(v["id"], v["expected"]["disposition"], v["expected"].get("effectiveVerdict"), v["expected"]["digest"][:18])
