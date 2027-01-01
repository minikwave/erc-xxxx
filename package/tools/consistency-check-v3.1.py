#!/usr/bin/env python3
"""Consistency check: type strings / type hashes / coverage across verifier, vector JSON, spec and contract.

Run from the package root:  python3 tools/consistency-check-v3.1.py
(standard library only; it loads test-vectors/verify-vectors-v3.1.py as the verifier module)
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("ver", HERE / "test-vectors/verify-vectors-v3.1.py")
ver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ver)
doc = json.loads((HERE / "test-vectors/verdict-vectors-v3.1.json").read_text(encoding="utf-8"))
contract = (HERE / "contracts/IVerifiableAbstention.sol").read_text(encoding="utf-8")
spec_text = (HERE / "erc-xxxx-v3.1.0.md").read_text(encoding="utf-8")
ok = True


def check(cond, label):
    global ok
    print(("OK   " if cond else "FAIL ") + label)
    if not cond:
        ok = False


def h(s):
    return "0x" + ver.keccak256(s.encode()).hex()


check(ver.TYPE_STRING == doc["eip712"]["typeString"], "verifier TYPE_STRING == doc")
check(ver.ATTESTATION_TYPE_STRING == doc["independenceAttestation"]["typeString"], "verifier ATTESTATION_TYPE_STRING == doc")


def squash(s):
    return re.sub(r"\s+", "", s)


check(squash(doc["eip712"]["typeString"]) in squash(contract), "contract contains doc typeString")
check(squash(doc["independenceAttestation"]["typeString"]) in squash(contract), "contract contains attestation typeString")
check(squash(doc["eip712"]["typeString"]) in squash(spec_text), "spec contains doc typeString")
check(h(doc["eip712"]["typeString"]) == doc["eip712"]["typeHash"], "doc typeHash == keccak256(typeString) " + doc["eip712"]["typeHash"][:10] + "...")
check(h(doc["independenceAttestation"]["typeString"]) == doc["independenceAttestation"]["typeHash"], "doc attestation typeHash == 0x3f3a1bfa...")
check(doc["eip712"]["fieldCount"] == 19 and doc["eip712"]["typeString"].count(",") == 18, "fieldCount 19")

# field order of every receipt equals the type-string order
fields = re.findall(r"[A-Za-z0-9]+ [A-Za-z0-9]+", doc["eip712"]["typeString"].split("(", 1)[1].rstrip(")"))
names = [f.split()[1] for f in fields]
bad = [v["id"] for v in doc["vectors"] if list(v["receipt"].keys()) != names]
check(len(bad) == 0, f"every receipt has the 19 fields in type-string order ({len(doc['vectors'])}/{len(doc['vectors'])})")

# 51 unique ids, numeric order V01..V51
ids = [v["id"] for v in doc["vectors"]]
check(ids == [f"V{i:02d}" for i in range(1, 52)], "vectors are V01..V51 in order (51)")

# policy values used are known
used = {v["context"]["policy"]["independenceRequirement"] for v in doc["vectors"]}
check(used <= set(ver.POLICY_VALUES), "policy.independenceRequirement values are in POLICY_VALUES: " + ",".join(sorted(used)))

# signed PASS fixture shared by the four clock contexts; V39-V43 carry receipt signatures
fx = doc["signedPassFixture"]
sigvecs = [v["id"] for v in doc["vectors"] if v.get("signature")]
check(sigvecs == ["V19", "V20", "V29", "V30", "V39", "V40", "V41", "V42", "V43"],
      "signature-carrying vectors == V19,V20,V29,V30,V39..V43 (9)")
check(all(v.get("signature") == fx["signature"] and v["expected"]["digest"] == fx["digest"]
          for v in doc["vectors"] if v["id"] in fx["vectors"]), "four clock vectors share one digest and one signature")
check(len(bytes.fromhex(fx["signature"][2:])) == 65, "signedPassFixture signature is 65 bytes")
check(all(v["receipt"] == doc["vectors"][18]["receipt"] for v in doc["vectors"] if v["id"] in fx["vectors"]),
      "four clock vectors share one receipt (only context.now changes)")

# attestation-carrying vectors
attvecs = [v["id"] for v in doc["vectors"] if v["context"].get("attestation")]
check(attvecs == ["V32", "V33", "V34", "V35", "V37", "V44", "V45", "V46", "V47", "V48", "V49", "V50", "V51"],
      "attestation-carrying vectors == V32..V35,V37,V44..V51 (13)")

# the nine attestationCheck.reason labels: verifier tuple == spec table order == labels used in the doc
table = re.findall(r"^\| \d \| `(ATTEST[A-Z_]+)` \|", spec_text, flags=re.M)
check(list(ver.ATTESTATION_REASONS) == table, "verifier ATTESTATION_REASONS == spec attestationCheck.reason table (9, in order)")
check(len(table) == 9, "spec attestationCheck.reason table has 9 rows")
used_reasons = {v["expected"].get("attestationCheck", {}).get("reason") for v in doc["vectors"]} - {None}
check(used_reasons <= set(ver.ATTESTATION_REASONS), "every attestationCheck.reason used is one of the nine fixed labels")

# v3.1 names in the spec: REJECT reason InvalidSignature and the three consumer rejection labels
check("`InvalidSignature`" in spec_text and "DomainChainMismatch" in spec_text, "spec names the REJECT reason InvalidSignature")
check("Fifty-one deterministic decision vectors" in spec_text and "verdict-vectors-v3.1.json" in spec_text,
      "spec Test Cases cite the 51-vector v3.1 file")
check(all(f"| {vid} |" in spec_text for vid in ids[38:]), "spec Test Cases table has a row for each of V39..V51")
check("reason code" in spec_text.lower() and "do not add values to it" in spec_text,
      "spec states the numeric reasonCode table (0-16) is unchanged")
check("83d4972f77b7a69670546e581aea7efaaf2e963b" in spec_text
      and "83c25b7246136dcbd50181ce5fff3ac3c799816bee9877cf2bfe7256a903ec2e" in spec_text,
      "spec Acknowledgements / Test Cases credit babyblueviper1 commit 83d4972 and the extra-vectors.json SHA-256")
check("ERC-1271" in spec_text and "does not verify attestations" in spec_text, "spec states the scope limits of V39-V51")

# conformance source: every V39..V51 names X01..X13 and the commit/sha
conf = doc["conformanceVectors"]
check(conf["mapping"] == {f"V{39 + n}": f"X{n + 1:02d}" for n in range(13)}, "conformanceVectors.mapping V39..V51 -> X01..X13")
check(all(v["source"]["commit"] == "83d4972f77b7a69670546e581aea7efaaf2e963b"
          and v["source"]["sha256"] == "83c25b7246136dcbd50181ce5fff3ac3c799816bee9877cf2bfe7256a903ec2e"
          for v in doc["vectors"][38:]), "V39..V51 source blocks carry the BBV commit and SHA-256")

# enum: reason 16 exists in verifier and contract
check(ver.REASON_NAMES.get(16) == "OBSERVATION_NOT_FINAL" and "OBSERVATION_NOT_FINAL" in contract,
      "reason code 16 OBSERVATION_NOT_FINAL in verifier and contract")

print("ALL OK" if ok else "FAILED")
raise SystemExit(0 if ok else 1)
