"""Cross-checks that the Burp-jar SBOM (tools/burp_sbom.py) and the pinned
checksums .github/build-jar.sh enforces at build time never drift apart —
the same drift-guard pattern as test_docs_consistency.py, applied to the
supply-chain pins instead of doc claims.
"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import burp_sbom  # noqa: E402  (path inserted above)


def _pinned_hashes_in_build_script() -> dict:
    text = (ROOT / ".github" / "build-jar.sh").read_text(encoding="utf-8")
    out = {}
    for var, key in (("MONTOYA_SHA256", "montoya-api"), ("GSON_SHA256", "gson")):
        m = re.search(rf"^{var}=([0-9a-f]{{64}})$", text, re.MULTILINE)
        assert m, f"{var} not found (or not a bare 64-hex sha256) in build-jar.sh"
        out[key] = m.group(1)
    return out


def test_sbom_hashes_match_build_script_pins():
    pinned = _pinned_hashes_in_build_script()
    sbom_hashes = {d["name"]: d["sha256"] for d in burp_sbom.BURP_DEPENDENCIES}
    assert sbom_hashes == pinned, (
        f"tools/burp_sbom.py and .github/build-jar.sh disagree on a pinned "
        f"jar hash: sbom={sbom_hashes} build-jar.sh={pinned}"
    )


def test_sbom_is_valid_cyclonedx_json():
    sbom = burp_sbom.build_sbom()
    assert sbom["bomFormat"] == "CycloneDX"
    names = {c["name"] for c in sbom["components"]}
    assert names == {"montoya-api", "gson"}
    for c in sbom["components"]:
        assert c["purl"].startswith("pkg:maven/")
        assert len(c["hashes"][0]["content"]) == 64


def test_sbom_cli_writes_valid_json(tmp_path):
    out = tmp_path / "burp.sbom.cdx.json"
    subprocess.run(
        [sys.executable, str(ROOT / "tools" / "burp_sbom.py"), str(out)],
        check=True, cwd=ROOT,
    )
    data = json.loads(out.read_text(encoding="utf-8"))
    assert len(data["components"]) == 2
