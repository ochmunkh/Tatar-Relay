# Frozen Contracts (v1)

These five interfaces are the stable surface of Tatar Relay. Community profiles
and hooks are written against them, so they are **versioned**: additive changes
are minor; renames/removals are breaking.

## #1 — Profile v1 schema
`tatar_relay/profile.py`. YAML with `name`, `scope` (fail-closed `hosts`,
optional `paths`), `vars` (extraction + `live`), and `request`/`response`
pipelines, each `{ envelope, transform, reseal }`. `envelope` may also carry
`headers[]` — per-header sub-pipelines for the full symmetric envelope class
(additive in v0.5). `envelope.locate`'s `in:` kind gained `none` (additive in
v0.9): declares a channel with no body-level payload at all (e.g. a body-less
GET whose only encrypted material lives in `envelope.headers[]`) — it always
matches regardless of body content, unlike `regex`/`json_field` which fail
closed (`locate_failed`) on an empty body. An optional `schema_version`
(integer; absent means 1) is checked fail-closed: a profile declaring a newer
generation than this build supports is refused rather than mis-read
(additive). See `examples/acme-bank-mobile.yaml`, `examples/full-envelope.yaml`
and `examples/headers-only-get.yaml`.

## #2 — Context API
`tatar_relay/context.py`. The object every step and hook receives:
`direction`, `channel`, `request`, `response`, `matched`, `vars`, `session`,
`log()`, `fail()`. `HttpMessage` exposes `header()` and, additively since v0.5,
`set_header()`. Per-flow state lives in `session`; module globals must not be
used for state. `log()` output is readable, not write-only: `relay preview`
prints it after each step, and a failing pipeline carries it in
`DecryptError.detail["logs"]` so a frontend can show it too.

## #3 — Step interface
`tatar_relay/steps/base.py`. `forward(data, ctx)` (decrypt) and
`backward(data, ctx)` (its exact inverse), plus `in_type`/`out_type` for
load-time type checking. Register with `@register("name")`.

## #4 — Error taxonomy
`tatar_relay/errors.py`. `DecryptError(category, message, step, direction,
channel, detail)`. Categories are a closed vocabulary (`padding`,
`tag_mismatch`, `wrong_key_size`, `signature_invalid`, `type_mismatch`,
`locate_failed`, `decode_failed`, `extraction_failed`, `scope_violation`,
`profile_invalid`, `hook_error`, `config_error`, `unsupported_cipher`,
`timeout`, `internal`). `decode_failed`
is additive and separates "this one message is not shaped the way the
profile expects" (ignore the flow) from `config_error`, "your profile is wrong"
(fix the YAML). `ScopeViolation` and `ProfileError` carry the matching category
too, so a frontend triages them the same way. Frontends catch these; the proxy
never crashes.

## #5 — Bridge (JSON-RPC)
`tatar_relay/bridge.py`. How non-Python frontends (Burp/Java) reach the core.

```jsonc
// Burp → Core  ("host"/"path" optional and additive: when "host" is
//                present the profile's fail-closed scope is checked per request.
//                "headers" is optional and additive too (v0.9): wire-form
//                header values, for a profile's envelope.headers[]
//                sub-pipeline — absent/omitted means "no headers", same as
//                before v0.9)
{"method":"decrypt","channel":"request","profile":"acme","wire":"<base64>",
 "flow_id":"a1","vars":{"session_key":"<hex>"},
 "host":"api.example.com","path":"/v2/pay",
 "headers":{"X-Meta":"<base64-ciphertext>"}}
// Core → Burp  ("headers" present only when the profile declares a header
//               sub-pipeline for this channel: the same names, decrypted)
{"ok":true,"plaintext":<json>,"ctx_token":"t-9f","headers":{"X-Meta":"device=pixel"}}
// Burp → Core  ("headers" carries EDITED plaintext values to re-encrypt;
//               absent means "no header edits")
{"method":"encrypt","channel":"request","plaintext":<json>,"ctx_token":"t-9f",
 "host":"api.example.com","path":"/v2/pay",
 "headers":{"X-Meta":"device=pixel-edited"}}
// a ctx_token may be reused to seal many plaintexts (Burp Intruder workflow)
// Core → Burp  ("headers" present under the same condition as decrypt's
//               reply: the re-encrypted, wire-form values to apply)
{"ok":true,"wire":"<base64>","diff":{"changed_bytes":14},
 "headers":{"X-Meta":"<base64-ciphertext>"}}
```

v0.1 transport is localhost HTTP JSON (easy to debug); a Unix-domain-socket /
Named-Pipe transport is a drop-in optimization for high-volume traffic.
