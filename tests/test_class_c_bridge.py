"""Class C headers must actually reach decrypt/encrypt through the real
entry points (Bridge JSON-RPC and the CLI), not just the Engine directly.

tests/test_class_c.py proved the engine-level machinery (envelope.headers[],
set_header, strip_prefix) is correct and reversible, by hand-constructing an
HttpMessage(headers={...}) and calling Engine.decrypt/encrypt on it. But the
real paths a profile is actually used through — BridgeService (what Burp and
`relay bridge` talk to) and the CLI's `_build_ctx` — built their
Context/HttpMessage with no `headers=` at all, so `ctx.request.headers` was
always {}. A profile with a Class C envelope.headers[] sub-pipeline therefore
had its header mechanism never activate in practice: `relay run`, `relay
bridge`'s decrypt/encrypt, and the Burp extension (which goes through the
same BridgeService.handle) all silently skipped every declared header,
whatever the profile said. This file pins the fix: headers now flow in (wire
values, for decrypt to read) and out (decrypted values on decrypt, edited
values back in and re-encrypted values out on encrypt) through both of those
real entry points.

It also pins a second bug the same gap caused: Context.response defaults to
None, and a "response"-channel header mechanism reads ctx.response — so a
response-channel profile built with `request=HttpMessage(...)` only (as
bridge.py and cli.py both did) would crash with an AttributeError on that
None instead of simply finding no headers, the moment it declared a header
sub-pipeline, a header-based envelope locate, or a header-based reseal on the
response side.
"""
import base64
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from tatar_relay import Context, Engine, HttpMessage, Profile
from tatar_relay.bridge import BridgeService
from tatar_relay.variables import VarStore

KEY = bytes(range(32))

FULL_ENVELOPE = """
name: full-envelope-bridge
scope: { hosts: [ "api.example.com" ] }
request:
  envelope:
    locate: [ { in: raw } ]
    headers:
      - name: "X-Meta"
        transform:
          - base64_decode
          - aes_decrypt: { mode: gcm, key: "${session_key}", iv: { source: prefix, length: 12 } }
          - as_text
  transform:
    - base64_decode
    - aes_decrypt: { mode: gcm, key: "${session_key}", iv: { source: prefix, length: 12 } }
    - as_json
  reseal:
    - serialize: { mode: compact }
response:
  envelope:
    locate: [ { in: raw } ]
    headers:
      - name: "X-Trace"
        transform:
          - base64_decode
          - aes_decrypt: { mode: gcm, key: "${session_key}", iv: { source: prefix, length: 12 } }
          - as_text
  transform:
    - base64_decode
    - aes_decrypt: { mode: gcm, key: "${session_key}", iv: { source: prefix, length: 12 } }
    - as_json
  reseal:
    - serialize: { mode: compact }
"""


def _gcm_b64(pt: bytes, key: bytes = KEY) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, pt, None)
    return base64.b64encode(nonce + ct).decode("ascii")


def _svc():
    svc = BridgeService()
    svc.add_profile(Profile.loads(FULL_ENVELOPE))
    return svc


def _wire(body_plain: dict) -> str:
    eng = Engine(Profile.loads(FULL_ENVELOPE))
    c = Context(request=HttpMessage(host="api.example.com"))
    vs = VarStore(); vs.set("session_key", KEY); c.vars = vs
    return base64.b64encode(eng.encrypt("request", body_plain, c)).decode()


# -- the real gap: bridge decrypt/encrypt now actually carry headers --------

def test_bridge_decrypt_returns_decrypted_headers():
    svc = _svc()
    msg = {
        "method": "decrypt", "profile": "full-envelope-bridge", "channel": "request",
        "wire": _wire({"amount": 100}),
        "headers": {"X-Meta": _gcm_b64(b"device=pixel"), "X-Plain": "keep-me"},
        "vars": {"session_key": KEY.hex()}, "host": "api.example.com",
    }
    out = svc.handle(msg)
    assert out["ok"] and out["plaintext"] == {"amount": 100}
    # the header was decrypted in place and handed back — this is the part
    # that was simply missing before: headers_in never reached ctx at all
    assert out["headers"]["X-Meta"] == "device=pixel"
    assert out["headers"]["X-Plain"] == "keep-me"      # untouched passthrough


def test_bridge_encrypt_applies_edited_headers_and_returns_resealed_ones():
    svc = _svc()
    dec = svc.handle({
        "method": "decrypt", "profile": "full-envelope-bridge", "channel": "request",
        "wire": _wire({"amount": 100}),
        "headers": {"X-Meta": _gcm_b64(b"device=pixel")},
        "vars": {"session_key": KEY.hex()}, "host": "api.example.com",
    })
    plain = dec["plaintext"]; plain["amount"] = 999
    enc = svc.handle({
        "method": "encrypt", "ctx_token": dec["ctx_token"], "plaintext": plain,
        "headers": {"X-Meta": "device=pixel-edited"},   # edited plaintext value
        "host": "api.example.com",
    })
    assert enc["ok"]
    resealed_header = enc["headers"]["X-Meta"]
    assert resealed_header != dec["headers"]["X-Meta"]  # it was re-encrypted

    # prove it decrypts back to the EDITED value, not the original
    redec = svc.handle({
        "method": "decrypt", "profile": "full-envelope-bridge", "channel": "request",
        "wire": base64.b64encode(base64.b64decode(enc["wire"])).decode(),
        "headers": {"X-Meta": resealed_header},
        "vars": {"session_key": KEY.hex()}, "host": "api.example.com",
    })
    assert redec["plaintext"] == {"amount": 999}
    assert redec["headers"]["X-Meta"] == "device=pixel-edited"


def test_bridge_omits_headers_key_for_a_profile_without_header_pipes():
    """Additive contract: a plain profile's response shape is unchanged."""
    plain_profile = """
name: plain
scope: { hosts: [ "api.example.com" ] }
request:
  envelope: { locate: [ { in: raw } ] }
  transform: [ base64_decode, as_text ]
  reseal: [ { serialize: { mode: compact } } ]
"""
    svc = BridgeService(); svc.add_profile(Profile.loads(plain_profile))
    wire = base64.b64encode(b"aGVsbG8=").decode()
    out = svc.handle({"method": "decrypt", "profile": "plain", "channel": "request",
                       "wire": wire, "host": "api.example.com"})
    assert out["ok"]
    assert "headers" not in out


# -- the second bug: response-channel headers used to crash on None ---------

def test_bridge_response_channel_header_pipe_does_not_crash_on_none_response():
    svc = _svc()
    body_wire = base64.b64encode(_gcm_b64(json.dumps({"status": "ok"}).encode()).encode()).decode()
    out = svc.handle({
        "method": "decrypt", "profile": "full-envelope-bridge", "channel": "response",
        "wire": body_wire,
        "headers": {"X-Trace": _gcm_b64(b"req-42")},
        "vars": {"session_key": KEY.hex()}, "host": "api.example.com",
    })
    # Before the fix: Context(request=HttpMessage(...)) only, so ctx.response
    # was None and the header sub-pipeline's `ctx.response.header(...)` raised
    # an unclassified AttributeError instead of returning a structured result.
    assert out["ok"], out
    assert out["plaintext"] == {"status": "ok"}
    assert out["headers"]["X-Trace"] == "req-42"


# -- CLI: `relay run --header NAME=VALUE` --------------------------------

def test_cli_run_decrypts_and_prints_a_class_c_header(tmp_path, capsys):
    from tatar_relay.cli import main
    prof = tmp_path / "full-envelope.yaml"
    prof.write_text(FULL_ENVELOPE, encoding="utf-8")
    wire = tmp_path / "wire.bin"
    wire.write_bytes(base64.b64decode(_wire({"amount": 7})))

    rc = main(["run", str(prof), "-i", str(wire),
               "--host", "api.example.com",
               "--var", f"session_key={KEY.hex()}",
               "--header", f"X-Meta={_gcm_b64(b'device=pixel')}"])
    assert rc == 0
    out = capsys.readouterr()
    assert '"amount": 7' in out.out
    assert "device=pixel" in out.err   # the decrypted header value, printed


def test_cli_run_without_header_flag_is_unchanged():
    """A profile with no --header given still runs — Class C stays opt-in."""
    from tatar_relay.cli import main
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        from pathlib import Path
        prof = Path(d) / "plain.yaml"
        prof.write_text("""
name: plain2
scope: { hosts: [ "api.example.com" ] }
request:
  envelope: { locate: [ { in: raw } ] }
  transform: [ as_text ]
""", encoding="utf-8")
        wire = Path(d) / "wire.bin"
        wire.write_bytes(b"hello")
        rc = main(["run", str(prof), "-i", str(wire), "--host", "api.example.com"])
        assert rc == 0
