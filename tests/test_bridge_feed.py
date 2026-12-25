"""Profile.feed() (extraction vars) wired into the Bridge — the real path
Burp and `relay bridge` use.

Profile.feed() already worked and was already wired into the mitmproxy
reference frontend (frontends/mitmproxy_addon.py), which reads it straight
off the raw wire body of every in-scope response. The Bridge/Burp path had
no equivalent: a profile declaring a `from: extraction` var had nothing to
feed it there, so the operator had to copy a session key out of the editor
by hand and pass it back in with --var/captured_vars for every new session
— exactly the manual step extraction vars exist to avoid.

This file proves the Bridge now feeds extraction vars from the DECRYPTED
plaintext of a response, and that a LATER decrypt on the SAME profile (a
fresh BridgeService._decrypt call, with its own fresh Context/VarStore)
picks the extracted value up automatically.
"""
import base64
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tatar_relay import Context, Engine, HttpMessage, Profile
from tatar_relay.bridge import BridgeService
from tatar_relay.variables import VarStore

SESSION_KEY = bytes(range(32))

FEED_PROFILE = """
name: feed-test
scope: { hosts: [ "api.example.com" ] }
vars:
  session_key:
    from: extraction
    source: response
    match: "^/auth/login$"
    locate: [ { json_path: "$.sessionKey" } ]
    transform: [ hex_decode ]
response:
  envelope: { locate: [ { in: raw } ] }
  transform: [ as_json ]
request:
  envelope: { locate: [ { in: raw } ] }
  transform:
    - base64_decode
    - aes_decrypt: { mode: gcm, key: "${session_key}", iv: { source: prefix, length: 12 } }
    - as_json
"""


def _gcm_body(pt: bytes, key: bytes) -> bytes:
    """The raw HTTP body bytes for the `request` pipeline above: ASCII
    base64(nonce || ct) text, since its first transform step is
    base64_decode. This is NOT the JSON-RPC "wire" field (which base64-
    encodes these bytes again, for binary-safe transport) — callers must
    base64-encode this once more before putting it in a decrypt message."""
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, pt, None)
    return base64.b64encode(nonce + ct)  # bytes, ASCII-safe


def _rpc_wire(body: bytes) -> str:
    """JSON-RPC "wire" field: base64 of the raw HTTP body bytes."""
    return base64.b64encode(body).decode("ascii")


def _svc():
    svc = BridgeService()
    svc.add_profile(Profile.loads(FEED_PROFILE))
    return svc


def test_session_key_extracted_from_a_login_response_feeds_a_later_decrypt():
    svc = _svc()

    # 1. The login response arrives — plaintext JSON carrying the session key
    #    (nothing to decrypt here; "response" pipeline is identity/as_json).
    login_wire = json.dumps({"sessionKey": SESSION_KEY.hex(), "ok": True}).encode()
    dec = svc.handle({
        "method": "decrypt", "profile": "feed-test", "channel": "response",
        "wire": base64.b64encode(login_wire).decode(),
        "host": "api.example.com", "path": "/auth/login",
    })
    assert dec["ok"] is True
    assert svc.extracted_vars["feed-test"]["session_key"] == SESSION_KEY

    # 2. A LATER, separate request — no session_key supplied by the caller at
    #    all. If the fed value were not picked up, this would fail with
    #    unknown template variable / a wrong key (tag_mismatch), not succeed.
    body = _gcm_body(json.dumps({"amount": 100}).encode(), SESSION_KEY)
    out = svc.handle({
        "method": "decrypt", "profile": "feed-test", "channel": "request",
        "wire": _rpc_wire(body), "host": "api.example.com", "path": "/v2/pay",
    })
    assert out["ok"] is True
    assert out["plaintext"] == {"amount": 100}


def test_an_explicit_var_still_overrides_the_extracted_one():
    svc = _svc()
    svc.handle({
        "method": "decrypt", "profile": "feed-test", "channel": "response",
        "wire": base64.b64encode(json.dumps({"sessionKey": SESSION_KEY.hex()}).encode()).decode(),
        "host": "api.example.com", "path": "/auth/login",
    })
    other_key = bytes(range(32, 64))
    body = _gcm_body(json.dumps({"x": 1}).encode(), other_key)
    out = svc.handle({
        "method": "decrypt", "profile": "feed-test", "channel": "request",
        "wire": _rpc_wire(body), "host": "api.example.com", "path": "/v2/pay",
        "vars": {"session_key": other_key.hex()},
    })
    assert out["ok"] is True
    assert out["plaintext"] == {"x": 1}


def test_a_response_that_does_not_match_the_path_does_not_feed_anything():
    svc = _svc()
    out = svc.handle({
        "method": "decrypt", "profile": "feed-test", "channel": "response",
        "wire": base64.b64encode(json.dumps({"unrelated": True}).encode()).decode(),
        "host": "api.example.com", "path": "/some/other/endpoint",
    })
    assert out["ok"] is True
    assert "feed-test" not in svc.extracted_vars


def test_feed_is_a_no_op_for_a_profile_with_no_vars_at_all():
    """Every existing profile without `vars:` must see zero behaviour change —
    _feed() has to be safe to call unconditionally on every decrypt."""
    svc = BridgeService()
    svc.add_profile(Profile.loads("""
name: no-vars
scope: { hosts: [ "api.example.com" ] }
request:
  envelope: { locate: [ { in: raw } ] }
  transform: [ as_json ]
"""))
    out = svc.handle({
        "method": "decrypt", "profile": "no-vars", "channel": "request",
        "wire": base64.b64encode(b'{"a":1}').decode(), "host": "api.example.com",
    })
    assert out["ok"] is True
    assert svc.extracted_vars == {}
