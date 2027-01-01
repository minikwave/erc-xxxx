#!/usr/bin/env python3
"""Merge the thirteen Baby Blue Viper extra inputs (X01-X13) into the v3 vector set as V39-V51.

v3.1.0-draft delta (v3.1 draft, 2027-01-01). Reads the published v3.0.0-draft
verdict-vectors-v3.json (38 vectors, V01-V38) and extra-vectors.json from the Baby Blue
Viper conformance checker at commit 83d4972f77b7a69670546e581aea7efaaf2e963b, and writes
test-vectors/verdict-vectors-v3.1.json (51 vectors).

Import of a vector (what is kept verbatim, what is added)
  * receipt, context, signature, digest and every expected key of X01-X13 are kept
    byte-for-byte (the script asserts that every key of the source expected block is
    present with an equal value in the merged expected block).
  * added to every merged expected block: "isIndependent" and "fresh", derived from the
    receipt and context exactly as for V01-V38.
  * added to X04/X05 (V42/V43): "structuralValid": true and "bindingValid": true, which
    the source block omits because the only failing step is the signature
    ("rejectionReason": "InvalidSignature").
  * added to the vector: "rule" (the checker's rule name, e.g. sig_low_s) and a "source"
    block naming X-id, repository, commit, path and SHA-256 of extra-vectors.json.
  * top-level metadata added: conformanceVectors (source, scope note, V->X mapping, rules)
    and signatureNegatives (which vectors carry a signature that must fail, and how).

Usage
  python3 tools/merge-extra-vectors-v3.1.py <verdict-vectors-v3.json (v3.0.0-draft)> <extra-vectors.json> [output.json]
  (no output argument: writes test-vectors/verdict-vectors-v3.1.json next to this script)
"""
import copy
import hashlib
import importlib.util
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
DEFAULT_OUT = HERE / "test-vectors" / "verdict-vectors-v3.1.json"

EXTRA_SHA256 = "83c25b7246136dcbd50181ce5fff3ac3c799816bee9877cf2bfe7256a903ec2e"
EXTRA_BYTES = 38692
BBV_COMMIT = "83d4972f77b7a69670546e581aea7efaaf2e963b"
BBV_REPO = "babyblueviper1/invinoveritas"
BBV_PATH = "examples/verifiable-abstention-conformance-20270101/extra-vectors.json"
BBV_POST = "topic #30939 post #22 (2027-01-01)"

# X01..X13 -> V39..V51
MERGED_NAMES = {
    "X01": "PASS with evidenceRuleHash = 0 -> REJECT (InvalidBinding)",
    "X02": "PASS with observationFinality = UNSPECIFIED (0) -> REJECT (InvalidBinding)",
    "X03": "PASS with observationFinality = 3 (out of range) -> REJECT (InvalidBinding)",
    "X04": "Receipt signed by a key that is not its evaluator -> REJECT (InvalidSignature)",
    "X05": "The evaluator's own signature in its high-s form -> REJECT (InvalidSignature)",
    "X06": "Attestation naming a trusted attester, signed by another key -> HOLD (ATTESTATION_SIGNATURE_INVALID)",
    "X07": "The attester's own signature in its high-s form -> HOLD (ATTESTATION_SIGNATURE_INVALID)",
    "X08": "Attestation for another requestId -> HOLD (ATTESTATION_BINDING_MISMATCH)",
    "X09": "Attestation for another targetContract -> HOLD (ATTESTATION_BINDING_MISMATCH)",
    "X10": "Attestation for another evaluator -> HOLD (ATTESTATION_BINDING_MISMATCH)",
    "X11": "Attestation for another client -> HOLD (ATTESTATION_BINDING_MISMATCH)",
    "X12": "Attestation for another provider -> HOLD (ATTESTATION_BINDING_MISMATCH)",
    "X13": "Attestation used one second before attestedAt -> HOLD (ATTESTATION_NOT_YET_VALID)",
}

COVERS = {
    "X01": ["structural validity", "evidenceRuleHash required for PASS and FAIL", "InvalidBinding"],
    "X02": ["structural validity", "observationFinality required for PASS and FAIL", "InvalidBinding"],
    "X03": ["structural validity", "observationFinality range 0-2", "InvalidBinding"],
    "X04": ["signature", "wrong signer", "InvalidSignature"],
    "X05": ["signature", "low-s", "InvalidSignature"],
    "X06": ["attestation", "signature", "wrong signer", "ATTESTATION_SIGNATURE_INVALID"],
    "X07": ["attestation", "signature", "low-s", "ATTESTATION_SIGNATURE_INVALID"],
    "X08": ["attestation binding", "requestId", "ATTESTATION_BINDING_MISMATCH"],
    "X09": ["attestation binding", "targetContract", "ATTESTATION_BINDING_MISMATCH"],
    "X10": ["attestation binding", "evaluator", "ATTESTATION_BINDING_MISMATCH"],
    "X11": ["attestation binding", "client", "ATTESTATION_BINDING_MISMATCH"],
    "X12": ["attestation binding", "provider", "ATTESTATION_BINDING_MISMATCH"],
    "X13": ["attestation window", "attestedAt", "ATTESTATION_NOT_YET_VALID"],
}

NOTES = {
    "X01": "Same signed PASS receipt as V29 with evidenceRuleHash set to 0. The signature is a valid low-s signature by the evaluator, and the binding is intact; the receipt is rejected by the structural rule that a PASS names the evidence rule that produced its observation (InvalidBinding, no effective verdict).",
    "X02": "Same signed PASS receipt with observationFinality = UNSPECIFIED (0). A PASS states whether its observation point is final or reversible; UNSPECIFIED is a structural InvalidBinding, not a verdict.",
    "X03": "Same signed PASS receipt with observationFinality = 3, outside the defined range 0-2. A Solidity enum field rejects it at ABI decoding; the model rule returns InvalidBinding.",
    "X04": "The receipt is the signed PASS fixture (digest 0x3f9cc73e...05a9ae, the same digest as V19, V20, V29, V30), but the 65-byte signature was produced by another synthetic key (0x1563...5508, the 'other attester' test key) and recovers to that address, not to evaluator 0x7564...bDaC. A valid signature by the wrong signer is not a verdict on the subject: consumer step 2 rejects it with InvalidSignature (no effective verdict, no numeric reasonCode).",
    "X05": "The evaluator's own signature from signedPassFixture replaced by its high-s form (s' = n - s, v flipped). ecrecover of the high-s form returns the evaluator address as well, so only the low-s rule (s <= n/2) rejects it: consumer step 2, InvalidSignature. The reference registry's _recover returns address(0) for s > n/2 and reverts InvalidSignature(address(0), evaluator).",
    "X06": "The attestation names the trusted attester 0x19E7...ff2A and binds the receipt, but its 65-byte signature was produced by another key (0x1563...5508). The attestation signature check (before the trust list and the binding fields) fails: ATTESTATION_SIGNATURE_INVALID, HOLD with INDEPENDENCE_REQUIRED (15), countsAsIndependentQualitySignal false.",
    "X07": "The attester's own signature over the same attestation digest as V32 in its high-s form. ecrecover returns the attester address, but s > n/2 is not a valid attestation signature: ATTESTATION_SIGNATURE_INVALID, HOLD with INDEPENDENCE_REQUIRED (15).",
    "X08": "A valid signature by the trusted attester over an attestation for another requestId (0xabab...abab). The binding check on the six fields fails: ATTESTATION_BINDING_MISMATCH.",
    "X09": "A valid signature by the trusted attester over an attestation for another targetContract. ATTESTATION_BINDING_MISMATCH.",
    "X10": "A valid signature by the trusted attester over an attestation for another evaluator. ATTESTATION_BINDING_MISMATCH.",
    "X11": "A valid signature by the trusted attester over an attestation for another client. ATTESTATION_BINDING_MISMATCH.",
    "X12": "A valid signature by the trusted attester over an attestation for another provider. ATTESTATION_BINDING_MISMATCH.",
    "X13": "The V32 attestation evaluated at now = attestedAt - 1 (1798023399): the attestation exists, its signature, trust, binding and window are valid, but the half-open window has not started. ATTESTATION_NOT_YET_VALID.",
}


def load_verifier():
    sys.dont_write_bytecode = True
    path = HERE / "test-vectors" / "verify-vectors-v3.1.py"
    spec = importlib.util.spec_from_file_location("verify_vectors_v31", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main(v3_path, extra_path, out_path):
    raw = Path(extra_path).read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != EXTRA_SHA256 or len(raw) != EXTRA_BYTES:
        raise SystemExit(f"extra-vectors.json is not the expected file: sha256 {sha}, {len(raw)} bytes")
    extra = json.loads(raw.decode("utf-8"))
    doc = json.loads(Path(v3_path).read_text(encoding="utf-8"))
    ver = load_verifier()
    domain = doc["domain"]

    xs = extra["vectors"]
    if [x["id"] for x in xs] != [f"X{i:02d}" for i in range(1, 14)]:
        raise SystemExit("extra-vectors.json must hold X01..X13")
    if [v["id"] for v in doc["vectors"]] != [f"V{i:02d}" for i in range(1, 39)]:
        raise SystemExit("input must be the 38-vector v3.0.0-draft set V01..V38")

    field_names = [f.split()[1] for f in ver.TYPE_STRING.split("(", 1)[1].rstrip(")").split(",")]

    merged = []
    mapping, rules = {}, {}
    for n, x in enumerate(xs):
        vid = f"V{39 + n}"
        xid = x["id"]
        r = x["receipt"]
        if list(r.keys()) != field_names:
            raise SystemExit(f"{xid}: receipt is not the 19 fields in type-string order")
        if ver.digest(r, domain) != x["expected"]["digest"]:
            raise SystemExit(f"{xid}: digest does not recompute")
        att = x["context"].get("attestation")
        if att is not None and ver.attestation_digest(att["signed"], domain) != att["digest"]:
            raise SystemExit(f"{xid}: attestation digest does not recompute")
        now, rr = x["context"]["now"], r
        fresh = rr["observedAt"] <= now < rr["validUntil"]

        exp = copy.deepcopy(x["expected"])
        if "structuralValid" not in exp:
            # X04 / X05: the only failing step is the signature
            if exp.get("rejectionReason") != "InvalidSignature":
                raise SystemExit(f"{xid}: expected block without structuralValid is not an InvalidSignature case")
            exp["structuralValid"] = True
            exp["bindingValid"] = True
        exp["isIndependent"] = ver.is_independent(r)
        exp["fresh"] = fresh

        v = {
            "id": vid,
            "name": MERGED_NAMES[xid],
            "covers": COVERS[xid],
            "rule": x["rule"],
            "source": {
                "vector": xid,
                "repository": BBV_REPO,
                "commit": BBV_COMMIT,
                "path": BBV_PATH,
                "sha256": EXTRA_SHA256,
            },
            "receipt": r,
            "context": x["context"],
        }
        if x.get("signature") is not None:
            v["signature"] = x["signature"]
        v["expected"] = exp
        v["notes"] = NOTES[xid]
        merged.append(v)
        mapping[vid] = xid
        rules[vid] = x["rule"]

    doc["vectors"] = doc["vectors"] + merged
    doc["version"] = "3.1.0-draft"
    doc["status"] = (
        "v3.1.0-draft - published draft package (2027-01-01); delta over v3.0.0-draft "
        "commit 5a521d4a99f38bd46f20d13e0b138cff66229c12"
    )
    doc["description"] = (
        "51 deterministic decision vectors for the v3 VerdictReceipt (19 fields: adds evidenceRuleHash "
        "and observationFinality), the explicit consumer independence policy (none / signed-disclosure-only / "
        "attestation-required), the IndependenceAttestation statement, the finality gate and the fail-closed "
        "decision rules of ERC-XXXX. V01-V18 are rebuilt from the v2 set with new digests; V19-V30 are the "
        "time-window and structural-witness set announced in topic #30939 post 18 (V19, V20, V29, V30: four "
        "clock contexts of one signed PASS fixture; V21-V28: eight structural witnesses from Pavlo Tvardovskyi's "
        "witnesses.json); V31-V38 are new in v3.0.0-draft; V39-V51 are the thirteen extra inputs X01-X13 of the "
        "Baby Blue Viper conformance checker (commit 83d4972, extra-vectors.json SHA-256 83c25b72...03ec2e): "
        "the evidence-rule and finality structural negatives, the receipt signature negatives (wrong signer, "
        "high-s), the attestation signature negatives, the attestation binding fields and the not-yet-valid window."
    )

    doc["conformanceVectors"] = {
        "source": (
            "Baby Blue Viper (@babyblueviper1) conformance checker, " + BBV_REPO + " commit " + BBV_COMMIT
            + ", " + BBV_PATH + " (38,692 bytes, SHA-256 " + EXTRA_SHA256 + "), posted in " + BBV_POST
        ),
        "scopeNote": (
            "V39-V51 are the thirteen extra inputs X01-X13 of the Baby Blue Viper conformance checker, one per "
            "rule the checker had not yet noticed. The 41 rules that checker switches off one at a time are that "
            "checker's off-chain rule set, not the full list of requirements of this draft; across all 51 inputs "
            "the checker notices 41/41. The thirteen inputs do not exercise the ERC-1271 contract-signer path or "
            "the two Solidity contracts. The registry verifies only the receipt and does not verify attestations: "
            "an IndependenceAttestation is checked consumer-side."
        ),
        "mapping": mapping,
        "rules": rules,
    }
    doc["signatureNegatives"] = {
        "description": (
            "Signature-carrying vectors whose signature must fail. A receipt signature is checked in consumer "
            "step 2 (disposition REJECT, rejectionReason InvalidSignature); an attestation signature is checked "
            "inside attestationCheck (HOLD, INDEPENDENCE_REQUIRED (15), ATTESTATION_SIGNATURE_INVALID). Every "
            "other signature in this file is a valid low-s ECDSA signature by its named signer."
        ),
        "receipt": {"V42": "wrong_signer", "V43": "high_s"},
        "attestation": {"V44": "wrong_signer", "V45": "high_s"},
        "expectedRejectionReason": "InvalidSignature",
        "expectedAttestationReason": "ATTESTATION_SIGNATURE_INVALID",
    }

    # keep the documented top-level key order: insert the two new blocks after witnessVectors
    order = [
        "standard", "version", "date", "status", "description", "domain", "eip712", "independenceAttestation",
        "signedPassFixture", "witnessVectors", "conformanceVectors", "signatureNegatives",
        "criteriaHashEncoding", "evidenceRuleHashEncoding", "enums", "policyFields", "decisionRules", "vectors",
    ]
    if set(order) != set(doc.keys()):
        raise SystemExit(f"unexpected top-level keys: {sorted(set(doc) ^ set(order))}")
    doc = {k: doc[k] for k in order}

    Path(out_path).write_text(json.dumps(doc, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {out_path}")
    print(f"vectors: {len(doc['vectors'])} (V01-V38 kept, V39-V51 from X01-X13)")
    print("mapping:", ", ".join(f"{k}={v}" for k, v in mapping.items()))


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        raise SystemExit(__doc__)
    main(sys.argv[1], sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else DEFAULT_OUT)
