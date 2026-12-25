"""CycloneDX SBOM for the Burp extension's two pinned Java dependencies.

The release workflow's main SBOM step (`cyclonedx-py environment ...`) only
sees the Python venv — it has no visibility into burp/lib/*.jar, which are
fetched and pinned separately by `.github/build-jar.sh`. Without this, the
release's supply-chain story covered the Python runtime but not the two jars
that actually end up inside tatar-relay-burp.jar.

The component list below is the single source of truth for those two jars'
identity and pinned hash. `.github/build-jar.sh` pins the same two SHA-256
values independently (it has to: it runs in bash, before Python is even
necessarily installed) — `tests/test_burp_sbom.py` cross-checks the two
never drift apart.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# (name, group, version, sha256) — sha256 is of the exact .jar as published
# on Maven Central, verified against a fresh download when first pinned here
# and in .github/build-jar.sh (see that file's verify_sha256).
BURP_DEPENDENCIES = [
    {
        "name": "montoya-api",
        "group": "net.portswigger.burp.extensions",
        "version": "2023.12.1",
        "sha256": "f7e33a403e9c3760deb727ca05ec5ca2624d0a55b44b317717d4188432d1b4b1",
    },
    {
        "name": "gson",
        "group": "com.google.code.gson",
        "version": "2.10.1",
        "sha256": "4241c14a7727c34feea6507ec801318a3d4a90f070e4525681079fb94ee4c593",
    },
]


def _component(dep: dict) -> dict:
    purl = f"pkg:maven/{dep['group']}/{dep['name']}@{dep['version']}?type=jar"
    return {
        "type": "library",
        "group": dep["group"],
        "name": dep["name"],
        "version": dep["version"],
        "purl": purl,
        "bom-ref": purl,
        "hashes": [{"alg": "SHA-256", "content": dep["sha256"]}],
        "scope": "required",
    }


def build_sbom() -> dict:
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "tatar-relay-burp",
                "description": "Tatar Relay Burp Suite extension (Montoya API)",
            }
        },
        "components": [_component(d) for d in BURP_DEPENDENCIES],
    }


def main() -> None:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    sbom = build_sbom()
    text = json.dumps(sbom, indent=2) + "\n"
    if out_path:
        out_path.write_text(text, encoding="utf-8")
        print(f"wrote {out_path} ({len(BURP_DEPENDENCIES)} component(s))")
    else:
        print(text, end="")


if __name__ == "__main__":
    main()
