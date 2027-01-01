#!/usr/bin/env python3
"""Independent cross-check for verdict-vectors-v3.json (v3 draft, 2027-01-01).

Uses eth_utils.keccak / eth_keys (third-party libs available in this environment) instead of
the pure-Python keccak inside test-vectors/verify-vectors-v3.py, and checks the ECDSA
signatures carried by context.attestation and by the signed PASS fixture (top-level
"signature" of V19, V20, V29, V30: one receipt, one signature).

Run:
  python3 tools/verify-v3-signatures.py
"""
import json
import sys
from pathlib import Path

from eth_keys import keys
from eth_utils import keccak

HERE = Path(__file__).resolve().parents[1]
VEC = HERE / "test-vectors/verdict-vectors-v3.json"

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

    n_att = 0
    n_sig = 0
    n_receipt_ok = 0
    signed_vectors = []
    for v in doc["vectors"]:
        r = v["receipt"]
        d = receipt_digest(r, sep)
        if d != v["expected"]["digest"]:
            errs.append(f"{v['id']}: digest mismatch {d} != {v['expected']['digest']}")
        pr = v["expected"].get("pairedReceipt")
        if pr:
            if receipt_digest(pr["receipt"], sep) != pr["expected"]["digest"]:
                errs.append(f"{v['id']}: paired digest mismatch")
        sig_hex = v.get("signature")
        if sig_hex is not None:
            signed_vectors.append(v["id"])
            sig = bytes.fromhex(sig_hex[2:])
            if len(sig) != 65:
                errs.append(f"{v['id']}: receipt signature length {len(sig)}")
            else:
                rec = keys.Signature(sig).recover_public_key_from_msg_hash(bytes.fromhex(d[2:])).to_address()
                if rec.lower() != r["evaluator"].lower():
                    errs.append(f"{v['id']}: receipt signer {rec} != evaluator {r['evaluator']}")
                else:
                    n_receipt_ok += 1
                    print(f"{v['id']}: receipt digest {d} recovers to {rec} (evaluator ok)")
        att = v["context"].get("attestation")
        if att:
            n_att += 1
            a = att["signed"]
            ad = att_digest(a, sep)
            if ad != att["digest"]:
                errs.append(f"{v['id']}: attestation digest mismatch")
            sig = bytes.fromhex(att["signature"][2:])
            if len(sig) != 65:
                errs.append(f"{v['id']}: signature length {len(sig)}")
                continue
            rec = keys.Signature(sig).recover_public_key_from_msg_hash(bytes.fromhex(ad[2:])).to_address()
            if rec.lower() != a["attester"].lower():
                errs.append(f"{v['id']}: signer {rec} != attester {a['attester']}")
            else:
                n_sig += 1
                print(f"{v['id']}: attestation digest {ad} recovers to {rec} (attester ok)")
    # signed PASS fixture: one receipt referenced from all four clock contexts
    fx = doc.get("signedPassFixture")
    if not fx:
        errs.append("signedPassFixture metadata missing")
    else:
        pk = keys.PrivateKey(bytes.fromhex(fx["privateKey"][2:]))
        addr = pk.public_key.to_address()
        if addr.lower() != fx["evaluator"].lower():
            errs.append(f"signedPassFixture private key derives to {addr}, not evaluator {fx['evaluator']}")
        byid = {v["id"]: v for v in doc["vectors"]}
        if sorted(signed_vectors) != ["V19", "V20", "V29", "V30"]:
            errs.append(f"signed vectors {signed_vectors} != V19, V20, V29, V30")
        for cid in fx["vectors"]:
            cv = byid.get(cid)
            if cv is None:
                errs.append(f"signedPassFixture vector {cid} missing")
                continue
            if cv.get("signature") != fx["signature"]:
                errs.append(f"{cid}: signature differs from signedPassFixture")
            if receipt_digest(cv["receipt"], sep) != fx["digest"]:
                errs.append(f"{cid}: digest differs from signedPassFixture")
        fx_sig = bytes.fromhex(fx["signature"][2:])
        if len(fx_sig) == 65:
            fx_rec = keys.Signature(fx_sig).recover_public_key_from_msg_hash(bytes.fromhex(fx["digest"][2:])).to_address()
            if fx_rec.lower() != fx["evaluator"].lower():
                errs.append(f"signedPassFixture signature recovers to {fx_rec}, not {fx['evaluator']}")
            else:
                print(f"signedPassFixture: digest {fx['digest']} recovers to {fx_rec} (evaluator ok; private key derives to the same address)")
        else:
            errs.append(f"signedPassFixture signature length {len(fx_sig)}")

    for k, ex in doc["criteriaHashEncoding"]["workedExamples"].items():
        if "0x" + keccak(text=ex["preimage"]).hex() != ex["criteriaHash"]:
            errs.append(f"criteria {k} hash")
    for k, ex in doc["evidenceRuleHashEncoding"]["workedExamples"].items():
        if "0x" + keccak(text=ex["identifier"]).hex() != ex["evidenceRuleHash"]:
            errs.append(f"rule {k} hash")

    print(f"vectors: {len(doc['vectors'])}, attestations: {n_att} (recovered ok: {n_sig}), "
          f"receipt signatures: {len(signed_vectors)} vectors of one fixture (recovered ok: {n_receipt_ok})")
    if errs:
        print("FAILED")
        for e in errs:
            print(" -", e)
        return 1
    print("OK: independent EIP-712 recomputation matches every digest; every attestation signature recovers to its attester and the signed PASS fixture recovers to its evaluator")
    return 0


if __name__ == "__main__":
    sys.exit(main())
