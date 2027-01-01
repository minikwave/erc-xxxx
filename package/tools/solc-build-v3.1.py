"""Compile the two v3.1 source files with a native solc 0.8.24 binary.

Run from the folder that contains contracts/:
  python3 tools/solc-build-v3.1.py /path/to/solc-0.8.24
(the binary path may also be given in the SOLC environment variable; the default is `solc`)
"""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys

solc = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SOLC", "solc")
version = subprocess.check_output([solc, "--version"], text=True).splitlines()[-1]
if "0.8.24+commit.e11b9ed9" not in version:
    raise SystemExit(version)
src = {str(f): {"content": f.read_text()} for f in sorted(Path("contracts").glob("*.sol"))}
assert len(src) == 2, src.keys()
settings = {
    "optimizer": {"enabled": True, "runs": 200},
    "evmVersion": "shanghai",
    "outputSelection": {"*": {"*": ["abi", "evm.deployedBytecode.object"]}},
}
result = json.loads(subprocess.check_output(
    [solc, "--standard-json"],
    input=json.dumps({"language": "Solidity", "sources": src, "settings": settings}),
    text=True,
))
diags = result.get("errors", [])
if any(e["severity"] == "error" for e in diags):
    raise SystemExit(diags)
code = bytes.fromhex(
    result["contracts"]["contracts/ReferenceVerdictRegistry.sol"]["ReferenceVerdictRegistry"]["evm"]["deployedBytecode"]["object"]
)
print(json.dumps({
    "version": version,
    "optimizer": settings["optimizer"],
    "evm": "shanghai",
    "diagnostics": diags,
    "registryRuntimeTemplateBytes": len(code),
    "templateSha256": hashlib.sha256(code).hexdigest(),
}, indent=2))
