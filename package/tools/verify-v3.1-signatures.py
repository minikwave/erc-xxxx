#!/usr/bin/env python3
"""Independent cross-check for verdict-vectors-v3.1.json (v3.1 draft, 2027-01-01).

Uses eth_utils.keccak / eth_keys (third-party libs available in this environment) instead of
the pure-Python keccak and secp256k1 recovery inside test-vectors/verify-vectors-v3.1.py, and
recomputes every EIP-712 digest (receipt and IndependenceAttestation) from the signed fields.

Signature rules enforced here (ERC-XXXX v3.1, delta over v3.0.0-draft):
  * low-s: a signature whose s > n/2 is rejected before recovery. The high-s form of a valid
    signature recovers to the same address (EIP-2), so low-s is a separate rule.
  * a receipt signature must recover to `evaluator`; an attestation signature must recover to
    `attester`.
  * the negative signature fixtures named in the vector file's `signatureNegatives` block
    (V42 wrong signer, V43 high-s receipt; V44 wrong signer, V45 high-s attestation) are
    checked SEPARATELY and must FAIL in the expected way. Every other signature in the file
    must verify.

Run:
  python3 tools/verify-v3.1-signatures.py
"""
import json
import sys
from pathlib import Path

from eth_keys import keys
from eth_utils import keccak

HERE = Path(__file__).resolve().parents[1]
VEC = HERE / "test-vectors/verdict-vectors-v3.1.json"

SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0

DOMAIN_TYPE_STRING = "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
TYPE_STRING = (
    "VerdictReceipt(bytes32 requestId,bytes32 attemptId,address targetContract,"
    "bytes32 subjectId,bytes32 deliverableHash,bytes32 criteriaHash,uint8 verdict,"
    "uint8 independence,uint8 reasonCode,uint64 observedAt,uint64 validUntil,"
    "address evaluator,address client,address provider,bytes32 evidenceRoot,"
    "string escalationURI,uint64 reviewDeadline,bytes32 evidenceRuleHash,uint8 observationFinality)"
)
ATT_TYPE_STRING = (
    "IndependenceAttestation(bytes32 requestId,address targetContract,bytes32 subjectId,"
    "address evaluator,address client,address provider,address attester,"
    "uint64 attestedAt,uint64 validUntil)"
)


def u(v):
    return int(v).to_bytes(32, "big")


def ab(a):
    return int(a, 16).to_bytes(32, "big")


def ds(domain):
    return keccak(
        keccak(text=DOMAIN_TYPE_STRING) + keccak(text=domain["name"])
        + keccak(text=domain["version"]) + u(domain["chainId"]) + ab(domain["verifyingContract"])
    )


def receipt_digest(r, sep):
    sh = keccak(
        keccak(text=TYPE_STRING)
        + bytes.fromhex(r["requestId"][2:]) + bytes.fromhex(r["attemptId"][2:])
        + ab(r["targetContract"]) + bytes.fromhex(r["subjectId"][2:])
        + bytes.fromhex(r["deliverableHash"][2:]) + bytes.fromhex(r["criteriaHash"][2:])
        + u(r["verdict"]) + u(r["independence"]) + u(r["reasonCode"])
        + u(r["observedAt"]) + u(r["validUntil"])
        + ab(r["evaluator"]) + ab(r["client"]) + ab(r["provider"])
        + bytes.fromhex(r["evidenceRoot"][2:]) + keccak(text=r["escalationURI"])
        + u(r["reviewDeadline"]) + bytes.fromhex(r["evidenceRuleHash"][2:])
        + u(r["observationFinality"])
    )
    return "0x" + keccak(b"\x19\x01" + sep + sh).hex()


def att_digest(a, sep):
    sh = keccak(
        keccak(text=ATT_TYPE_STRING) + bytes.fromhex(a["requestId"][2:]) + ab(a["targetContract"])
        + bytes.fromhex(a["subjectId"][2:]) + ab(a["evaluator"]) + ab(a["client"])
        + ab(a["provider"]) + ab(a["attester"]) + u(a["attestedAt"]) + u(a["validUntil"])
    )
    return "0x" + keccak(b"\x19\x01" + sep + sh).hex()


def recover(sig_hex, digest_hex):
    """(address_lower, None) or (None, reason). Enforces 65 bytes and low-s before recovery."""
    if not isinstance(sig_hex, str) or not sig_hex.startswith("0x"):
        return None, "signature is missing or not 0x hex"
    raw = bytes.fromhex(sig_hex[2:])
    if len(raw) != 65:
        return None, f"length {len(raw)} != 65 bytes"
    s = int.from_bytes(raw[32:64], "big")
    if not 1 <= s < SECP256K1_N:
        return None, "s out of range"
    if s > SECP256K1_HALF_N:
        return None, "high-s (s > n/2)"
    try:
        rec = keys.Signature(raw).recover_public_key_from_msg_hash(
            bytes.fromhex(digest_hex[2:])).to_address().lower()
    except Exception as exc:  # malformed v, r not on the curve, ...
        return None, f"recovery failed: {exc}"
    return rec, None


def main():
    doc = json.loads(VEC.read_text(encoding="utf-8"))
    errs = []
    sep = ds(doc["domain"])
    if "0x" + sep.hex() != doc["eip712"]["domainSeparator"]:
        errs.append("domainSeparator mismatch")
    if "0x" + keccak(text=TYPE_STRING).hex() != doc["eip712"]["typeHash"]:
        errs.append("typeHash mismatch")
    if "0x" + keccak(text=ATT_TYPE_STRING).hex() != doc["independenceAttestation"]["typeHash"]:
        errs.append("attestation typeHash mismatch")
    if doc["eip712"]["typeString"] != TYPE_STRING or doc["eip712"].get("fieldCount") != 19:
        errs.append("typeString/fieldCount")

    neg = doc.get("signatureNegatives", {})
    neg_receipt = neg.get("receipt", {})
    neg_att = neg.get("attestation", {})
    if neg_receipt != {"V42": "wrong_signer", "V43": "high_s"}:
        errs.append(f"signatureNegatives.receipt unexpected: {neg_receipt}")
    if neg_att != {"V44": "wrong_signer", "V45": "high_s"}:
        errs.append(f"signatureNegatives.attestation unexpected: {neg_att}")

    n_receipt_ok = 0
    n_att_ok = 0
    n_receipt_neg = 0
    n_att_neg = 0
    signed_vectors = []
    att_vectors = []

    for v in doc["vectors"]:
        vid = v["id"]
        r = v["receipt"]
        d = receipt_digest(r, sep)
        if d != v["expected"]["digest"]:
            errs.append(f"{vid}: digest mismatch {d} != {v['expected']['digest']}")
        pr = v["expected"].get("pairedReceipt")
        if pr:
            if receipt_digest(pr["receipt"], sep) != pr["expected"]["digest"]:
                errs.append(f"{vid}: paired digest mismatch")

        sig_hex = v.get("signature")
        if sig_hex is not None:
            signed_vectors.append(vid)
            rec, why = recover(sig_hex, d)
            if vid in neg_receipt:
                kind = neg_receipt[vid]
                if kind == "wrong_signer":
                    if rec is None:
                        errs.append(f"{vid}: wrong-signer fixture failed for another reason ({why})")
                    elif rec == r["evaluator"].lower():
                        errs.append(f"{vid}: wrong-signer fixture recovers to the evaluator")
                    else:
                        n_receipt_neg += 1
                        print(f"{vid}: NEGATIVE (wrong signer) rejected: recovers to {rec}, not evaluator {r['evaluator'].lower()}")
                elif kind == "high_s":
                    if why == "high-s (s > n/2)":
                        n_receipt_neg += 1
                        print(f"{vid}: NEGATIVE (high-s) rejected before recovery (s > n/2)")
                    else:
                        errs.append(f"{vid}: high-s fixture was not rejected for high-s ({why or rec})")
                else:
                    errs.append(f"{vid}: unknown negative kind {kind}")
                continue
            if rec is None:
                errs.append(f"{vid}: receipt signature rejected ({why})")
            elif rec != r["evaluator"].lower():
                errs.append(f"{vid}: receipt signer {rec} != evaluator {r['evaluator']}")
            else:
                n_receipt_ok += 1
                print(f"{vid}: receipt digest {d} recovers to {rec} (evaluator ok, low-s)")

        att = v["context"].get("attestation")
        if att:
            att_vectors.append(vid)
            a = att["signed"]
            ad = att_digest(a, sep)
            if ad != att["digest"]:
                errs.append(f"{vid}: attestation digest mismatch")
            rec, why = recover(att["signature"], ad)
            if vid in neg_att:
                kind = neg_att[vid]
                if kind == "wrong_signer":
                    if rec is None:
                        errs.append(f"{vid}: wrong-signer attestation fixture failed for another reason ({why})")
                    elif rec == a["attester"].lower():
                        errs.append(f"{vid}: wrong-signer attestation fixture recovers to the attester")
                    else:
                        n_att_neg += 1
                        print(f"{vid}: NEGATIVE (wrong signer) attestation rejected: recovers to {rec}, not attester {a['attester'].lower()}")
                elif kind == "high_s":
                    if why == "high-s (s > n/2)":
                        n_att_neg += 1
                        print(f"{vid}: NEGATIVE (high-s) attestation rejected before recovery (s > n/2)")
                    else:
                        errs.append(f"{vid}: high-s attestation fixture was not rejected for high-s ({why or rec})")
                else:
                    errs.append(f"{vid}: unknown negative attestation kind {kind}")
                continue
            if rec is None:
                errs.append(f"{vid}: attestation signature rejected ({why})")
            elif rec != a["attester"].lower():
                errs.append(f"{vid}: attestation signer {rec} != attester {a['attester']}")
            else:
                n_att_ok += 1
                print(f"{vid}: attestation digest {ad} recovers to {rec} (attester ok, low-s)")

    # the negative fixtures are the high-s form (s' = n - s, v flipped) of a positive signature
    byid = {v["id"]: v for v in doc["vectors"]}

    def high_s_form(low_hex, high_hex):
        lo = bytes.fromhex(low_hex[2:])
        hi = bytes.fromhex(high_hex[2:])
        return (len(lo) == 65 and len(hi) == 65 and lo[:32] == hi[:32]
                and int.from_bytes(hi[32:64], "big") == SECP256K1_N - int.from_bytes(lo[32:64], "big")
                and (lo[64] - 27 if lo[64] >= 27 else lo[64]) ^ 1 == (hi[64] - 27 if hi[64] >= 27 else hi[64]))

    fx = doc.get("signedPassFixture")
    if not fx:
        errs.append("signedPassFixture metadata missing")
    else:
        pk = keys.PrivateKey(bytes.fromhex(fx["privateKey"][2:]))
        addr = pk.public_key.to_address()
        if addr.lower() != fx["evaluator"].lower():
            errs.append(f"signedPassFixture private key derives to {addr}, not evaluator {fx['evaluator']}")
        if signed_vectors != ["V19", "V20", "V29", "V30", "V39", "V40", "V41", "V42", "V43"]:
            errs.append(f"signature-carrying vectors {signed_vectors} != V19,V20,V29,V30,V39..V43")
        for cid in fx["vectors"]:
            cv = byid.get(cid)
            if cv is None:
                errs.append(f"signedPassFixture vector {cid} missing")
                continue
            if cv.get("signature") != fx["signature"]:
                errs.append(f"{cid}: signature differs from signedPassFixture")
            if receipt_digest(cv["receipt"], sep) != fx["digest"]:
                errs.append(f"{cid}: digest differs from signedPassFixture")
        fx_rec, fx_why = recover(fx["signature"], fx["digest"])
        if fx_rec is None or fx_rec.lower() != fx["evaluator"].lower():
            errs.append(f"signedPassFixture signature does not recover to its evaluator ({fx_why or fx_rec})")
        else:
            print(f"signedPassFixture: digest {fx['digest']} recovers to {fx_rec} (evaluator ok, low-s; private key derives to the same address)")
        if "V43" in byid and not high_s_form(fx["signature"], byid["V43"]["signature"]):
            errs.append("V43 is not the high-s form of the signed PASS fixture signature")
        if "V32" in byid and "V45" in byid and not high_s_form(
                byid["V32"]["context"]["attestation"]["signature"], byid["V45"]["context"]["attestation"]["signature"]):
            errs.append("V45 is not the high-s form of V32's attestation signature")

    for k, ex in doc["criteriaHashEncoding"]["workedExamples"].items():
        if "0x" + keccak(text=ex["preimage"]).hex() != ex["criteriaHash"]:
            errs.append(f"criteria {k} hash")
    for k, ex in doc["evidenceRuleHashEncoding"]["workedExamples"].items():
        if "0x" + keccak(text=ex["identifier"]).hex() != ex["evidenceRuleHash"]:
            errs.append(f"rule {k} hash")

    print(f"vectors: {len(doc['vectors'])}; receipt signatures verified: {n_receipt_ok} "
          f"(positive), negative receipt fixtures rejected: {n_receipt_neg} of {len(neg_receipt)}; "
          f"attestations: {len(att_vectors)}, signatures verified: {n_att_ok} (positive), "
          f"negative attestation fixtures rejected: {n_att_neg} of {len(neg_att)}")
    if errs:
        print("FAILED")
        for e in errs:
            print(" -", e)
        return 1
    print("OK: independent EIP-712 recomputation matches every digest; every positive signature is low-s and "
          "recovers to its named signer (receipt -> evaluator, attestation -> attester); the four negative "
          "signature fixtures are rejected for the expected reason (wrong signer / high-s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
