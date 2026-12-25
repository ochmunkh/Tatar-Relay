"""envelope `{ in: none }` — the body-less variant of the full symmetric
envelope (Class C): a channel (typically a GET request with an empty body)
whose only encrypted material lives in envelope.headers[]. There is no
payload to locate in the body at all.

Before this, the only locate strategies were raw/json_field/header/regex —
all of which either always match (raw) or fail with locate_failed on an
empty body (json_field/regex find nothing to match). A profile for a
body-less handshake had no declarative way to say "there is genuinely no
body payload here, only headers" without lying (e.g. declaring `raw` and
then discarding the always-empty "plaintext" result).
"""
import base64
import json
import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tatar_relay import Profile, Engine, Context, HttpMessage
from tatar_relay.variables import VarStore
from tatar_relay.errors import DecryptError

KEY = bytes(range(32))


def _gcm_b64(pt: bytes, key: bytes = KEY) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, pt, None)
    return base64.b64encode(nonce + ct).decode("ascii")


def _ctx(**kw) -> Context:
    c = Context(request=HttpMessage(host="api.example.com", **kw))
    vs = VarStore(); vs.set("session_key", KEY)
    c.vars = vs
    return c


HEADERS_ONLY = """
name: headers-only-get
scope: { hosts: [ "api.example.com" ] }
request:
  envelope:
    locate: [ { in: none } ]
    headers:
      - name: "X-Device-Id"
        transform:
          - base64_decode
          - aes_decrypt: { mode: gcm, key: "${session_key}", iv: { source: prefix, length: 12 } }
          - as_text
  transform: []
"""


def test_empty_body_decrypts_via_headers_only():
    eng = Engine(Profile.loads(HEADERS_ONLY))
    ctx = _ctx()
    ctx.request.headers = {"X-Device-Id": _gcm_b64(b"pixel-7-abcd1234")}

    plain = eng.decrypt("request", b"", ctx)

    assert plain == ""                      # nothing on the body side
    assert ctx.request.header("X-Device-Id") == "pixel-7-abcd1234"


def test_edited_header_reseals_and_body_stays_empty():
    eng = Engine(Profile.loads(HEADERS_ONLY))
    ctx = _ctx()
    ctx.request.headers = {"X-Device-Id": _gcm_b64(b"pixel-7-abcd1234")}
    eng.decrypt("request", b"", ctx)

    ctx.request.set_header("X-Device-Id", "pixel-7-EDITED")
    wire_out = eng.encrypt("request", "", ctx)

    assert wire_out == b""                  # body: none in, none out
    # the header on ctx.request is now the freshly re-encrypted wire value —
    # decrypting it again on a fresh context proves it round-trips correctly
    nxt = _ctx()
    nxt.request.headers = dict(ctx.request.headers)
    assert eng.decrypt("request", b"", nxt) == ""
    assert nxt.request.header("X-Device-Id") == "pixel-7-EDITED"


def test_a_nonempty_body_passes_through_unchanged():
    """`none` means "don't touch the body" even if one happens to be present
    (e.g. a GET with a trivial/irrelevant body) — it is not implicitly `raw`."""
    eng = Engine(Profile.loads(HEADERS_ONLY))
    ctx = _ctx()
    ctx.request.headers = {"X-Device-Id": _gcm_b64(b"pixel-7-abcd1234")}

    plain = eng.decrypt("request", b"whatever-this-is-ignored", ctx)
    assert plain == ""
    wire_out = eng.encrypt("request", "", ctx)
    assert wire_out == b"whatever-this-is-ignored"   # carried through untouched


def test_validate_sample_synthesizes_an_empty_body_from_scratch():
    """relay validate --sample style encrypt-with-no-prior-decrypt must not
    crash just because the envelope has no payload to synthesize a skeleton from."""
    eng = Engine(Profile.loads(HEADERS_ONLY))
    ctx = _ctx()
    wire = eng.encrypt("request", "", ctx)
    assert wire == b""


def test_regex_locate_still_fails_closed_on_an_empty_body():
    """Unchanged, deliberate behaviour: a profile that actually needs a body
    payload (regex/json_field) still refuses an empty body rather than
    silently treating it like `none` — `none` must be declared explicitly."""
    prof = Profile.loads("""
name: regex-needs-a-body
scope: { hosts: [ "api.example.com" ] }
request:
  envelope:
    locate: [ { in: regex, pattern: "\\"([A-Za-z0-9+/=]{8,})\\"" } ]
  transform: []
""")
    eng = Engine(prof)
    ctx = _ctx()
    with pytest.raises(DecryptError) as exc:
        eng.decrypt("request", b"", ctx)
    assert exc.value.category == "locate_failed"


def test_bridge_decrypts_a_headers_only_profile_end_to_end():
    """Through the real bridge entry point (not a hand-built Context), the
    same way RelayHttpRequestEditor/the CLI would call it for a GET."""
    from tatar_relay.bridge import BridgeService

    svc = BridgeService()
    svc.add_profile(Profile.loads(HEADERS_ONLY))
    out = svc.handle({
        "method": "decrypt", "profile": "headers-only-get", "channel": "request",
        "wire": "", "host": "api.example.com",
        "headers": {"X-Device-Id": _gcm_b64(b"pixel-7-abcd1234")},
        "vars": {"session_key": KEY.hex()},
    })
    assert out["ok"] is True
    assert out["plaintext"] == ""
    assert out["headers"]["X-Device-Id"] == "pixel-7-abcd1234"

    enc = svc.handle({
        "method": "encrypt", "ctx_token": out["ctx_token"], "plaintext": "",
        "host": "api.example.com",
    })
    assert enc["ok"] is True
    assert enc["wire"] == ""
    # headers echo back the (unedited) re-encrypted value — decryptable again
    out2 = svc.handle({
        "method": "decrypt", "profile": "headers-only-get", "channel": "request",
        "wire": "", "host": "api.example.com", "headers": enc["headers"],
        "vars": {"session_key": KEY.hex()},
    })
    assert out2["ok"] is True
    assert out2["headers"]["X-Device-Id"] == "pixel-7-abcd1234"
