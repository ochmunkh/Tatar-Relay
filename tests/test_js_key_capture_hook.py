"""Functional check for the Web Crypto `importKey` hook in
examples/js-hooks/session_key_capture.js.

The hook captures a raw-imported key as a "session key" candidate. Two bugs
here, found in code review, meant it could capture the wrong thing: (1) it
did not check the algorithm at all, so an HMAC key, an ECDSA raw point, or
any other >=16-byte raw import got treated like an AES session key; (2) it
read `keyData.buffer` directly, which is the *whole* backing ArrayBuffer of
a typed-array view — ignoring the view's own byteOffset/byteLength, so a key
passed as a slice of a larger buffer could capture neighbouring bytes instead
of (or along with) the real key.

This has no other test harness in the repo (it is a script injected into the
target page, not part of the Python/Java engine), so it is exercised here by
loading the real hook file under a minimal Node + WebCrypto environment.
Skipped, not failed, when `node` is not on PATH: the engine itself and its
own test suite do not depend on this file running.
"""
import json
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

HOOK = Path(__file__).resolve().parent.parent / "examples" / "js-hooks" / "session_key_capture.js"
NODE = shutil.which("node")

_HARNESS = textwrap.dedent(r"""
// Minimal browser-like globals so examples/js-hooks/session_key_capture.js
// can be loaded under plain Node and its importKey wrapper exercised.
// window.crypto here ends up being Node's own real WebCrypto (Node does not
// allow overriding the global `crypto`), which is fine: it gives realistic
// algorithm-normalization behavior, closer to a real browser than a hand
// rolled fake would be. Only importKey is used by these cases.
global.window = global;
global.document = { addEventListener: function () {} };
global.addEventListener = function () {};

var fs = require('fs');
var src = fs.readFileSync(process.argv[2], 'utf8');
eval(src);

function u8(bytes) { return new Uint8Array(bytes); }

function runImport(name, keyData, algoObj) {
  global.window.__TR_KEY__ = undefined;
  var usages = algoObj.name === 'HMAC' ? ['sign', 'verify'] : ['encrypt', 'decrypt'];
  return global.crypto.subtle.importKey('raw', keyData, algoObj, true, usages)
    .then(function () { return { name: name, captured: global.window.__TR_KEY__ || null }; })
    .catch(function (e) { return { name: name, captured: null, error: String(e) }; });
}

// A view with a non-zero byteOffset over a larger buffer, flanked by bytes
// that must NOT leak into the captured key if the offset is respected.
var backing = new ArrayBuffer(64);
new Uint8Array(backing).fill(0xFF);
var view = new Uint8Array(backing, 16, 16);
view.fill(0xAA);

var results = [];
runImport('hmac_key_not_captured', u8(new Array(32).fill(0x11)), { name: 'HMAC', hash: 'SHA-256' })
  .then(function (r) { results.push(r);
    return runImport('aes_gcm_key_captured', u8(new Array(16).fill(0x22)), { name: 'AES-GCM' }); })
  .then(function (r) { results.push(r);
    return runImport('view_offset_respected', view, { name: 'AES-CBC' }); })
  .then(function (r) { results.push(r);
    console.log(JSON.stringify(results));
    process.exit(0);
  }).catch(function (e) {
    console.log(JSON.stringify({ error: String(e), partial: results }));
    process.exit(1);
  });
""")


@pytest.mark.skipif(NODE is None, reason="node not on PATH")
def test_import_key_hook_filters_algorithm_and_respects_view_offset(tmp_path):
    harness = tmp_path / "harness.js"
    harness.write_text(_HARNESS, encoding="utf-8")
    proc = subprocess.run(
        [NODE, str(harness), str(HOOK)],
        capture_output=True, text=True, timeout=15,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    results = json.loads(proc.stdout.strip().splitlines()[-1])
    by_name = {r["name"]: r for r in results}

    # An HMAC key is not a symmetric-cipher session key — must not be
    # captured just because it is >=16 raw bytes.
    assert by_name["hmac_key_not_captured"]["captured"] is None

    # A straightforward AES key import is still captured correctly.
    assert by_name["aes_gcm_key_captured"]["captured"] == "22" * 16

    # A typed-array *view* (non-zero byteOffset over a larger buffer) must
    # capture exactly its own bytes, not the surrounding buffer (which is
    # filled with 0xFF here and must not appear in the result).
    assert by_name["view_offset_respected"]["captured"] == "aa" * 16
