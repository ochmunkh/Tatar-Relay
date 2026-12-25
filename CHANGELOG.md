# Changelog

Бүх тэмдэглэлтэй өөрчлөлтүүд энд бүртгэгдэнэ.
Формат: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
Хувилбар: [Semantic Versioning](https://semver.org/)

---

## [Unreleased]

### Security
- **Threat model нь код/тесттэй хоёр талаар бэхлэгдсэн.** `tools/claims_check.py`
  нь `THREAT_MODEL.md`-ийн T-мөр бүр байгаа тест/код/workflow-г иш татсан эсэхийг,
  мөн аюулгүй байдлын тест бүр ямар нэг мөрөөр иш татагдсан эсэхийг шалгана
  (CI-д `Threat-model claim/test gate`). Мета-тест нь хугацаа хоцорсон иш,
  устсан тест, нэр солигдсон функцийг барьж байгааг баталгаажуулна.
- **Тайлсан plaintext = дайсагч өгөгдөл (T10).** `tests/test_hostile_plaintext.py`:
  control/NUL/мөр таслагч/bidi/markup/1 MiB plaintext decrypt -> encrypt-ээр
  өөрчлөгдөхгүй, bridge-ийн JSON нэг мөр хэвээр, алдаа ангилагдсан.
- **Засвар:** UTF-8 биш plaintext `as_text`/`as_json` дээр ангилаагүй `internal`
  алдаа болдог байсныг `type_mismatch` болгов (plaintext-ийн байтыг алдаанд
  давтахгүй).
- **Burp Comment багана:** `Seal.preview` нь control, bidi, мөр/догол таслагч
  тэмдэгтийг цэвэрлэж, surrogate хослолыг таслахгүй.
- **`allow_python_hooks` type confusion засав.** `security.allow_python_hooks`
  нь зөвхөн литерал YAML boolean (`true`/`false`) байхыг шаардана; өмнө нь
  `bool(...)` хөрвүүлэлт ашигласан тул quoted `"false"` мэт string утга
  Python-д `True` болж, declarative-only хамгаалалтыг тойрч болдог байсан.
  Одоо ямар ч bool биш утга профайлыг load хийхээс татгалзана.
- **Response editor scope parity.** Burp Repeater-ийн RESPONSE editor
  re-encrypt хийхдээ host/path дамжуулдаггүй байсан тул scope дахин
  шалгагддаггүй байв (request editor болон Intruder seal-тай parity
  алдагдсан). Одоо гурав адил host/path дамжуулж, scope-ийг дахин шалгана.
- **`relay inspect`-ийн gzip decompression bomb-оос хамгаалалт.** Untrusted
  captured blob дээр ажилладаг `inspect()` урьд нь `gzip.decompress()`-ийг
  ямар ч хязгаарлалтгүй дуудаж байсан (`gunzip` transform step-ийн 64 MiB
  cap-тай зөрчилдөж байв). Одоо адил streaming+cap ашиглана; cap хэтэрвэл
  decoded bytes-аа хэвээр нь (compressed хэлбэрээр) орхиж, OOM-д хүргэхгүй.
- **`inflate` codec: `gunzip`-тэй тэнцүү хамгаалалт.** `Inflate.forward()`
  flush-ийн дараах cap дахин шалгалт болон бүрэн бус (truncated) DEFLATE
  stream-ийг илрүүлэх `d.eof` шалгалтгүй байсныг `gunzip`-тэй адил болгов.
- **Session-key capture hook: алгоритмаар шүүж, view offset-ийг зөв тооцно.**
  `examples/js-hooks/session_key_capture.js`-ийн WebCrypto `importKey` hook
  өмнө нь ямар ч ≥16 байт raw key-г (HMAC, ECDSA raw point гэх мэт, AES-ийн
  session key биш) session key мэт барьдаг байсан, мөн typed-array view-ийн
  `byteOffset`/`byteLength`-ийг тооцдоггүй тул том buffer дотрох view
  дамжуулахад буруу байт барих боломжтой байв. Одоо зөвхөн AES-/ChaCha20-
  Poly1305 алгоритмыг хүлээн авч, view-ийн яг өөрийн байтыг авна.
- **`scope.hosts` regex одоо бүтэн hostname-тэй л таарна (scope bypass).**
  `Scope.matches_host` өмнө нь `re.search` ашигладаг байсан тул pattern нь
  host-ийн АЛЬ НЭГ хэсэгт олдвол л хангалттай байв. Жишээ нь, бүх жишээ
  профайлын хэрэглэдэг хэлбэр `"api\\.example\\.com$"` (зөвхөн төгсгөлд
  anchor-той) нь `evilapi.example.com` мэт host-той ч таарч, scope-ийг
  тойрох боломжтой байсан. Одоо `re.fullmatch` ашигладаг тул pattern нь
  host-ийн БҮХЭЛ утгыг тайлбарлах ёстой; олон subdomain зөвшөөрөх бол
  `.*\\.example\\.com` мэт тодорхой бичнэ. `scope.paths` хэвээрээ
  prefix/substring хэлбэрээр ажиллана (host бол жинхэнэ зөвшөөрлийн хил,
  path зөвхөн нарийвчлал тул семантик өөрчлөөгүй). Шалгасан: бүх шипдсэн
  болон локал жишээ профайл бүгд хуучин бүтэн hostname pattern
  ашигладаг (`"<host>\\.com$"` хэв маяг) тул энэ засвар эвдээгүй.
- **Class C (`envelope.headers[]`) одоо Bridge/CLI-ээр бодитоор ажиллана
  (v0.5-д engine түвшинд дэмжигдсэн ч Bridge/CLI-д хэзээ ч холбогдоогүй
  байсан).** `BridgeService._decrypt`/`_encrypt` болон CLI-ийн `_build_ctx`
  нь `HttpMessage`-ийг `headers=`-гүйгээр үүсгэдэг байсан тул профайлын
  зарласан header sub-pipeline бодит Bridge/CLI/Burp замаар хэзээ ч
  ажиллахгүй, чимээгүй алгасагддаг байв. Одоо decrypt/encrypt JSON-RPC
  мессеж бүрт нэмэлт `headers` талбар (хоёр чиглэлд, зөвхөн профайл
  header_pipes зарласан үед) + CLI-д `--header NAME=VALUE` flag нэмэгдсэн.
- **Response channel дээрх header mechanism `None` дээр унадаг байсныг
  зассан.** `Context.response` анхдагчаар `None` байдаг тул `channel:
  response`-той профайлын header sub-pipeline (эсвэл header-based envelope
  locate/reseal) бодит Bridge/CLI замаар ажиллахад unclassified
  `AttributeError`-оор унадаг байв (хуучин кодоор баталгаажуулсан). Одоо
  channel-аас хамааруулж `ctx.request`/`ctx.response`-г зөв бүтээнэ.
- **Burp extension (`RelayHttpRequestEditor`/`RelayHttpResponseEditor`)
  Class C header-уудыг бодитоор дамжуулдаг боллоо** — өмнө нь зөвхөн Python
  engine/CLI түвшинд л холбогдсон байсан бол (дээрх 2 bullet) одоо Burp-ийн
  өөрийн editor-ууд ч мөн адил: decrypt хийхдээ Burp-ийн бодит бүх
  HTTP header-ийг bridge рүү дамжуулж (`BridgeClient.decryptBytes(...,
  headers)`), encrypt/reseal хийхдээ bridge-ийн **шинээр нууцласан**
  header утгыг (`EncryptResult.headers`, шинэ nonce тул wire утга бүр
  солигддог) гарах HTTP мессеж дээр бодитоор бичиж тавьдаг боллоо
  (`HttpRequest/HttpResponse.withUpdatedHeader`). Үүнгүйгээр body шинэ
  ciphertext авсан ч header хуучин (resealed бус) ciphertext хэвээр үлдэж,
  Class C профайл Burp-аар бодитоор ажиллахгүй байх байсан. `BridgeClient`-д
  шинэ `headers`-той decrypt/decryptBytes overload, мөн `EncryptResult`
  (wire + headers) буцаадаг `encryptFull(...)` нэмэгдсэн; Intruder seal
  зам (`RelayHttpHandler`) өөрчлөгдөөгүй — тэнд header-editing UI байхгүй
  тул энэ удаад хамаарахгүй. Шинэ Java тест (`LogicTest`): локал fake
  bridge (`com.sun.net.httpserver.HttpServer`) ашиглан decrypt request-д
  headers object илгээгдэж байгааг, мөн decrypt/encrypt хариунаас
  headers зөв parse хийгдэж байгааг баталгаажуулсан.
- **Burp extension jar-ын dependency-уудад checksum pin + тусдаа Java SBOM
  нэмсэн** (supply-chain hardening). Өмнө нь `.github/build-jar.sh` нь
  Montoya API/Gson jar-ыг checksum шалгалтгүйгээр `curl`-аар татдаг байсан —
  BUILD.md-д хүлээгдэх SHA-256 бичсэн ч юу ч үүнийг баталгаажуулдаггүй байв.
  Одоо татсан (эсвэл кэшлэгдсэн) jar бүрийг BUILD.md-ийн яг тэр SHA-256-тай
  тулгаж шалгаад, таарахгүй бол файлыг устгаад CI-г зогсооно (checksum хоёул
  Maven Central-аас шинээр татаж тулгасан: Montoya API болон Gson). Мөн
  release workflow-д Java SBOM (`tools/burp_sbom.py` → CycloneDX JSON, Montoya
  API + Gson хоёрын purl/hash) нэмэгдсэн — өмнө нь зөвхөн Python venv-ийн SBOM
  гардаг байсан тул tatar-relay-burp.jar дотор очдог 2 Java dependency
  supply-chain баримтжуулалтад "үл үзэгдэх" байсан. `tests/test_burp_sbom.py`
  нь `tools/burp_sbom.py`-ийн pinned hash болон `build-jar.sh`-ийн pinned
  hash хоёр хоорондоо зөрөхгүй байгааг CI-д байнга шалгана (3 шинэ тест).
- **Envelope `{ in: none }` — body-гүй (headers-only) channel дэмжлэг.**
  Нэг target-ийн GET handshake шиг body-гүй, зөвхөн `envelope.headers[]`-ээр
  шифрлэгдсэн утга дамждаг channel-д өмнө нь ямар ч locate стратеги тохирохгүй
  байв: `regex`/`json_field` нь хоосон body дээр "no match" болж
  `locate_failed`-ээр унадаг, харин `raw`-г хуурамчаар ашиглавал хоосон
  "plaintext" утга хэрэггүй гарна. `envelope.locate: [ { in: none } ]`
  (additive, Profile v1 contract #1) нь энэ тохиолдлыг ил тод зарладаг:
  body-ийн агуулгаас үл хамааран үргэлж тохирч, `""`-г payload болгож
  буцаана (headers л бодит decrypt/encrypt хийнэ), `rebuild` дээр анхны
  body-г (ихэвчлэн хоосон) хэвээр нь буцаана. `regex`/`json_field` нь
  өөрчлөгдөөгүй — хоосон body дээр хэвээрээ fail-closed. Шинэ public demo
  `examples/headers-only-get.yaml`. 6 шинэ тест (`tests/test_envelope_none.py`,
  engine+bridge хоёр түвшинд), хуучин кодын эсрэг тулгаж баталгаажуулсан
  (5/6 хуучин кодоор унасан, зөвхөн "regex хэвээрээ fail-closed" гэсэн
  өөрчлөгдөөгүй зан төлөвийг шалгасан тест хоёр талдаа pass).
- **Session key автомат extract — `Profile.feed()`-ийг Bridge/Burp замд холбосон.**
  Extraction var (`vars: { x: { from: extraction, ... } }`) механизм өмнө нь зөвхөн
  `frontends/mitmproxy_addon.py` (v0.1 reference frontend)-д л холбогдсон байсан бол
  `tatar_relay/bridge.py`-ийн `BridgeService` (Burp/`relay bridge`-ийн бодитоор ашигладаг
  зам) үүнийг огт дуудахгүй байв — тиймээс session/login key шиг нэг channel дээр
  (жишээ нь auth хариунаас) гарч ирээд өөр channel дээр (жишээ нь дараагийн request)
  хэрэглэгдэх ёстой утгыг оператор гараар хуулж `--var`/captured_vars-аар дамжуулах
  шаардлагатай байв. Одоо `BridgeService._decrypt()` амжилттай decrypt бүрийн дараа
  (wire биш, **decrypt хийгдсэн plaintext**-ээс) `profile.feed(...)`-ийг дуудаж,
  гарсан утгыг `self.extracted_vars[profile.name]`-д хадгална; дараагийн ямар ч decrypt
  дуудлага (ижил профайл дээр) энэ утгыг template variable болгон автоматаар авна.
  Нэг message дотор илэрхий өгсөн `vars` үргэлж хамгийн өндөр приоритеттэй хэвээр —
  extracted утгыг overrides хийнэ. Profile-д `vars:` declaration огт байхгүй бол
  алхам бүрэн no-op (өмнөх зан төлөвт өөрчлөлт гарахгүй). 4 шинэ тест
  (`tests/test_bridge_feed.py`, бодит `BridgeService.handle()`-ээр, хоёр тусдаа
  decrypt дуудлага хооронд утга дамжиж байгааг баталгаажуулдаг), хуучин кодын
  эсрэг тулгаж баталгаажуулсан (3/4 хуучин кодоор унасан — `extracted_vars` гэдэг
  attribute өөрөө байхгүй байсан тул `AttributeError`).
- **Flaky тест засвар: `test_the_regressed_case_fails_loudly_never_silently[...cbc-padding]`.**
  CI (commit `84bddda`-ийн py3.13 job дээр баримтжуулсан, дараа нь локал дахин үзүүлсэн) дээр
  найман тутмын нэгд орчим санамсаргүйгээр "DID NOT RAISE DecryptError" гэж унадаг нэг тест олдов —
  CBC-ийн PKCS7 padding шалгалт буруу key-ээр decrypt хийхэд `os.urandom(16)` IV-аас хамаарч ойролцоогоор
  1/256 магадлалтайгаар санамсаргүй байдлаар "хүчинтэй padding" мэт харагддагтай холбоотой (зөвхөн CBC
  параметр дээр л ажиглагдсан нь яг энэ онолтой тохирно — GCM/ChaCha бол AEAD tag шалгадаг тул энэ эрсдэлгүй).
  CBC-ийн тохиолдлыг тогтмол IV-тай болгож, тухайн IV-тэй буруу key нь баталгаатайгаар хүчингүй pad byte
  (тооцоолж баталгаажуулсан: 117) өгдгийг тусад нь шалгасан — тест нь магадлалын bet биш, детерминистик боллоо.
- Нийт: **357 тест** (Python) + Java LogicTest (22) /ExtensionLoadTest (10).

## [0.8.0] — 2026-11-22 · Bridge & supply-chain hardening, async Burp editors, Intruder fuzzing

### Burp extension (Java)
- **Тайлалт UI thread-ээс гадна (async).** Editor таб bridge дээр царцахаа
  больсон: `decrypting...` харуулаад үр дүн ирэхэд дүүргэнэ; хуучирсан хариу
  (хэрэглэгч өөр мессеж дарсан) хаягдана. Нийтлэг daemon pool, extension unload
  үед цэвэрхэн зогсоно.
- **Intruder / Repeater дээр шифрлэгдсэн API-г fuzz хийх.** Баруун товшоод
  "send plaintext to Intruder/Repeater" — тайлсан JSON-г template болгож
  илгээнэ; HTTP handler нь илгээхийн өмнө body-г encrypt + reseal хийж,
  `X-Tatar-Relay-Template` header-ийг устгана (token target руу очихгүй).
  Response бүр тайлагдаж Comment баганад preview гарна. Fail-closed: seal
  амжилтгүй бол plaintext илгээхгүй, body хасаж улаанаар тэмдэглэнэ.
- **Binary body-г гажуудуулахгүй** — editor нь body-г яг байтаар нь дамжуулдаг
  болсон (өмнө нь UTF-8 string-ээр хөрвүүлж, түүхий ciphertext эвдэрч болзошгүй
  байсан). Pretty JSON дээр HTML escaping унтраасан тул `<script>` зэрэг payload
  `\u003c` болж харагдахгүй.
- Шинэ `AsyncDecrypt`, `Seal`, `RelayHttpHandler`, `RelayContextMenu`; `BridgeClient`
  timeout тохируулж болдог (`-Dtatar.timeout`). Шинэ `LogicTest` (17 шалгалт,
  Burp-гүй), `ExtensionLoadTest` шинэ бүртгэлүүдийг шалгана — CI-д ажиллана.

### Core
- **Bridge-ийн encrypt талд scope шалгалт.** `encrypt` нь optional `host`/`path`
  авч, нэг `ctx_token`-оор олон удаа seal хийхэд (Intruder) профайлын fail-closed
  scope-ыг дахин шалгана (Contract #5-д additive). `tests/test_bridge_seal.py`.
- Нийт: **311 тест** (Python) + Java LogicTest/ExtensionLoadTest.


### Аюулгүй байдал (tool-ын өөрийн)
- **Bridge-ийг сүлжээнд token-гүй нээхгүй** — loopback бус хаяг дээр `--token`
  байхгүй бол асахаас татгалзана (fail-closed). Ингэснээр LAN дээрх хэн нэгэн
  bridge-ийг decrypt/encrypt oracle болгож ашиглах боломжгүй.
- **Браузерээс ирсэн хүсэлт ба DNS rebinding-ийг татгалзана** — `Origin`
  header-тэй хүсэлт (Burp extension хэзээ ч илгээдэггүй) болон loopback бус
  `Host`-ыг `403`-аар буцаана.
- **Нөөцийн хязгаар** — request body 16 MiB (`413`), flow store LRU-аар
  хязгаарлагдсан, `ctx_token` 128-bit санамсаргүй болсон.
- **Capture sidecar үргэлж loopback** — bridge сүлжээнд нээгдсэн ч `/key`
  руу LAN-аас хуурамч түлхүүр оруулах боломжгүй.
- `relay bridge --host` тайлбар болон user-guide §9-д шинэ дүрмийг тусгав.

### Supply chain ба repo-гийн бодлого
- **`security.yml` workflow** — repo policy guard, gitleaks (checksum-оор
  баталгаажсан binary, бүтэн түүх), `pip-audit`, CodeQL (Python + Java);
  долоо хоног бүр мөн ажиллана. Bot / автомат PR ашиглахгүй.
- **Бүх GitHub Actions commit SHA-гаар pin** хийгдсэн.
- **Release-д CycloneDX SBOM** (цэвэр venv-ээс) ба **Sigstore-оор гарын
  үсэг зурсан build provenance** нэмэгдэв; SBOM нь `SHA256SUMS`-д орсон.
- **`tools/policy_check.py`** — хориотой нэр, attribution, bot author-ыг
  tracked файл (зураг/pptx metadata оролцуулан), commit message, author-аас
  илрүүлнэ; нэрсийг зөвхөн SHA-256 hash-аар хадгалж, log-д ч хэвлэхгүй.
- `.gitleaks.toml` — зөвхөн тодорхой синтетик тест векторыг allowlist хийнэ.

### Баримт
- `THREAT_MODEL.md` (хөрөнгө, итгэлцлийн хил, STRIDE аюул → хяналт → код/тест),
  `CRYPTO.md` (алгоритмын жагсаалт, legacy MD5/SHA-1 зөвхөн interop-д гэдэг
  тайлбар), `SECURITY.md` дэмжигдэх хувилбар 0.7.x, CONTRIBUTING-д бодлого.
- **Тестийн тоолол локал/CI хооронд зөрдөг байсныг засав** — gitignore-д
  байдаг `tests/test_*_local.py` (операторын хувийн тест) тоонд ордог байсан тул
  10-р сарын 18-аас хойш CI-ийн docs шалгалт 1-ээр зөрж улаан болж байв;
  одоо хоёр тал ижил тоолно.
- Нийт: **311 тест**.

## [0.7.0] — 2026-11-10 · Declarative key derivation, inflate codec

### Нэмэгдсэн зүйлс
- **Declarative key derivation** — `vars:`-д `from: hkdf` ба `from: ecdh` эх
  сурвалж нэмэв (`tatar_relay/derive.py`). ECDH shared secret → HKDF → AES key
  гэх түгээмэл handshake-ийг **Python hook-гүйгээр** declarative задлах боломжтой
  болов. HKDF нь RFC 5869 вектороор, ECDH (x25519/p256) round-trip-аар тест хийсэн.
  Деривацийн var нь live тул `--var`/captured secret-ийг хардаг; `allow_python_hooks=false`
  профайлд ажиллана (hook биш).
- **`inflate` codec** — zlib / raw DEFLATE (`Content-Encoding: deflate`), урвуутай,
  `gunzip` шиг decompression-bomb-ын эсрэг output cap-тай.
- **Golden corpus**-д DEFLATE+AES-CBC case нэмэв (`golden-deflate-cbc`).
- **`relay explain`** — профайлын pipeline-ийг нууц мэдээлэлгүйгээр статикаар
  тайлбарлана (envelope locate, step бүрийн in→out type, header дэд-pipeline,
  reseal). `preview`-ээс ялгаатай нь бодит дата/түлхүүр шаардахгүй; литерал
  түлхүүрийг `<redacted>` болгоно.
- **Profile `schema_version`** (Contract #1-д additive) — заавал биш бүхэл тоо,
  байхгүй бол 1. Энэ build-ийн дэмждэгээс шинэ хувилбар зарласан профайлыг
  fail-closed татгалзана (хуучин build шинэ профайлыг чимээгүй буруу уншихгүй).
- **Bridge-ийн гүйцэтгэлийн timeout** — decrypt/encrypt тус бүр wall-clock
  төсөвтэй (`--timeout`, default 30с). Хугацаа хэтэрвэл Burp extension-ийг
  түгжихгүйгээр `timeout` ангиллын алдаа буцаана; гацсан Python hook bridge-ийг
  зогсоохоо больсон.
- **Дэмжээгүй cipher-ийн ойлгомжтой алдаа** — `aes_decrypt` дэмждэггүй mode дээр
  `unsupported_cipher` ангиллаар (native: cbc, gcm) hook/эрэлтийн зөвлөмжтэй
  алдаа өгнө. `relay inspect`-ийн draft нь ажиглагдсан дэмжээгүй cipher-ийг
  (ж: RSA) AES гэж таамаглахын оронд тодорхой тэмдэглэнэ.
- **Golden corpus** (`tests/test_golden_corpus.py`): AES-CBC (hex), gzip+CBC,
  AES-GCM nonce-prefix дээр байт-тогтвортой / round-trip регресс.
- **Community-health файлууд**: `SECURITY.md` (эмзэг байдлыг хувийн сувгаар мэдээлэх),
  `CODE_OF_CONDUCT.md`, PR болон issue template.
- **Scope-ын шалгалт bridge ба CLI дээр.** Contract #5-д `host` / `path` гэсэн
  заавал биш талбар нэмэгдсэн. `host` ирвэл profile-ын fail-closed scope-ыг
  request тус бүрт шалгана (`Profile.authorize`) — урьд нь bridge нь host-ыг
  profile-ын өөрийн scope-оос бүрдүүлдэг тул шалгалт хэзээ ч онхгүй байсан.
  `host` илгээхгүй frontend урьдын адил ажиллана (backward compatible), гэвч
  `relay bridge` асахад товч сануулга хэвлэнэ. CLI-д `--path` flag нэмэгдсэн.
- **`relay steps`** — боломжтой transform step-үүдийг хэвлэнэ (`known_steps()`-ийг
  анх удаа хэрэглэж байна).
- **`decode_failed`** алдааны категори (Contract #4-д additive). "Профайл буруу"
  (`config_error`) болон "энэ нэг мессеж профайлын хүлээж байгаа хэлбэртэй биш"
  хоёрыг ангилж байна — эсрэг зөв арга хэмжээ шаарддаг хоёр тохиолдол.
- **`extraction_failed`** категори анх удаа бодитоор шидэгдэж байна: handshake
  мессеж ирсэн боловч locate тохирсонгүй бол чимээгүй өнгөрөхөө өмнө
  хувьсагчын нэрийг нэрлэж алдаа өгнө. mitmproxy addon-ы `response()` нь
  `feed()`-ийн цорын нэг production дуудагч бөгөөд урьд нь `except RelayError:
  pass` байсан — өөрөөр хэлбэл алдаа операторт хүрдэггүй байсан. Одоо
  `ctx.log.warn` руу гарна (давхардсан мөрийг дарна);
  `tests/test_mitmproxy_addon.py` үүнийг stub mitmproxy-ээр батална.
- **`ctx.log()` харагдадаг болсон** (Contract #2). `relay preview` дээр step бүрийн
  дараа хэвлэнэ, алдаа гарвал `DecryptError.detail["logs"]`-д дагалдана — урьд нь
  hook-ын diagnostic нь хэн ч уншдаггүй list руу бичигддаг байсан. CLI-д ч
  хэвлэгдэнэ: `DecryptError.__str__` нь `detail`-ыг хэвлэдэггүй тул `main` нь
  цуглуулсан log-оо хаядаг байсан. `relay preview` нь Engine-ийн `_run`-ыг
  тойрдог тул унасан step-ийн log-ыг өөрөө хавсаргана.
- **Doc-drift тестүүд** (`tests/test_docs_consistency.py`, `tests/test_cli_docs.py`,
  `tests/test_version.py`): тестийн тоо, README-ийн хоёр хэлнии бүлэгийн
  тэнцүү, холбоосын зөв байдал, user-guide-ын CLI тушаалууд болон хувилбарын
  нэг эх сурвалжийг шалгана. Нийт: **272 тест**.

<!-- TODO(mn): the four bullets below are English placeholders written by a
     non-Mongolian speaker. They need an idiomatic Mongolian translation before
     release — do not machine-translate them. -->
- **CI** — `.github/workflows/ci.yml`, the repo's first workflow. On push and
  pull request: install with the `dev` extra, a scoped `ruff` pass (only the
  rules that flag real errors), the README parity check, then `pytest -q`.
- **`CONTRIBUTING.md`** — the repo had none. It states that
  `tatar_relay/__init__.py` is the version's single source of truth, how each
  other place derives from or is checked against it, and the release steps.
  `tests/test_version.py` now fails if that file stops saying so, asserts on
  what `--version` actually prints, and compares the installed distribution
  metadata with `__version__` when the package is installed.
- **`tools/readme_parity.py`** — compares the bilingual README's two halves
  structurally (heading count, fenced code-block count, table row count) and
  names the exact mismatch. CI runs it as its own step and
  `tests/test_docs_consistency.py` runs the same comparison, which now covers
  code blocks and tables as well as headings.
- **`burp/BUILD.md`** — the Burp extension had never been compiled, because the
  Montoya API jar was absent. It now builds: `javac --release 17` against
  `montoya-api 2023.12.1` and `gson 2.10.1` fetched from Maven Central, with no
  errors and no warnings under `-Xlint:all`. BUILD.md gives the Gradle route,
  the plain-`javac` route, how to load the jar in Burp and how to verify it
  loaded, and marks which steps are verified and which are not.

### Өөрчлөгдсөн / хатууруулсан
- **Key capture sidecar-ын нээлттэй байдлыг багасгасан.** `/status` нь
  session key-г буцаахаа больсон (`{"ok":true,"ready":…}` болсон) — sidecar нь
  cross-origin зөвшөөрдөг тул тестерийн browser-т нээлттэй дурын хуудас
  түлхүүрийг уншиж чаддаг байсан. CORS зөвхөн `/key`, `/observe` хоёрт
  үлдсэн (hook энэ хоёрыг л дууддаг). `/reset`, `/schemes` нь шинэ
  `--capture-token` / `relay capture --token`-ыг шаардана (анхдагчаар асаагүй).
- **`${session_key}` бүх талдаа ижил байт болж уншигдах болсон.**
  `variables.coerce_key()` нэг дүрэм болж гарсан; `hmac_verify` ба reseal `sign`
  хоёр адилхан уншина. Урьд нь 64 hex тэмдэгттэй str түлхүүрийг `hmac_verify`
  32 байт, `sign` 64 байт болгож авдаг байсан.
  **Анзаарах:** `aes_decrypt` / `chacha20_decrypt`-д орох prefix-гүй 32/64 hex
  тэмдэгттэй **string** түлхүүр одоо hex гэж тайлагдана (өмнө нь UTF-8).
  Хуучин уншлагыг хүсвэл `str:` prefix тавь. `bytes` түлхүүр ба
  `evp_aes_decrypt`-ын passphrase (текст байх үүргэтэй) өөрчлөгдөөгүй.
  Энэ өөрчлөлтийг **зориудаар хадгалсан**: AES түлхүүрийг бичих хэвийн хэлбэр
  бол 32/48/64 hex тэмдэгт бөгөөд гурвуулаа өмнө нь буруу уншигдаж байсан —
  32 тэмдэгтийн хувьд **чимээгүй**, учир нь 32 UTF-8 байт нь өөрөө хүчинтэй
  AES-256 урт тул size шалгалтыг давж, буруу түлхүүрээр тайлдаг байсан. Зөвхөн
  hex цифрээс тогтсон, тэгш урттай **текст** түлхүүр хоёр дахин багасах нь
  зардал боловч cipher бүр үүнийг `padding` / `tag_mismatch` /
  `wrong_key_size`-аар хатуу татгалзана — гаднаас зөв харагдах plaintext
  хэзээ ч буцахгүй. Сонгосон уншлагыг `ctx.log()` болон `wrong_key_size`-ын
  мессеж нэрлэж хэлнэ, `tests/test_key_semantics.py` хоёр талыг хоёуланг
  бэхэлнэ.
- **codecs-ын runtime алдаанууд** (base64 / hex / gunzip / `nonce_body` /
  `strip_prefix`) `config_error` биш `decode_failed` болсон. `configure()` доторх
  тохиргооны шалгалтууд `config_error` хэвээр.
- **`ScopeViolation`, `ProfileError`** нь `category` атрибут авсан (`scope_violation`,
  `profile_invalid`), bridge тэднийг `internal` болгож дардаггүй болсон.

### Засварласан
<!-- TODO(mn): English placeholder — needs an idiomatic Mongolian translation. -->
- **`serve_capture`'s `"HTTPServer"` return annotation** was a dangling forward
  reference: `http.server` is imported inside the function body, so the name was
  never visible at module level and the new CI linter rejected it (F821).
  Declared under `TYPE_CHECKING`; the lazy runtime import is unchanged. Note
  this does not make `typing.get_type_hints(serve_capture)` resolve — the import
  only runs under `TYPE_CHECKING`, so at runtime the name is still absent.
- **`relay --version`** хуучин тоо хэвлэхээ больсон. `pyproject.toml` ба
  `tatar_relay/__init__.py` хоёр тусдаа `0.1.0` гэж бичигдсэн байсан;
  одоо `__version__` нэг л удаа бичигдэж, pyproject түүнийг уншдаг болсон.
- **Profile бичих үед гардаг дөрөв төрлийн алдаа** traceback биш, нэг мөр
  алдаа болсон: step-ийн нэрийн алдаа (`difflib`-ээр санал болгоно),
  байхгүй profile, эвдэрсэн YAML (мөрийн дугаартай), ба hex биш `--var`.
  `relay preview --channel response` нь pipeline байхгүй бол санаашрахаа больсон.
- **Hook-ийн signature-ын баримтжуулга.** `docs/how-to-add-algorithm.md` ба
  `docs/algorithms.md` дээр 5 жороос `params: dict` гедэг гуравдах аргумент
  арилсан — `steps/pyhook.py` нь `fn(data, ctx)` гэж л дууддаг тул repo-гийн
  цорын ганц RSA-hybrid hook жишээ ажиллахгүй байсан.
- **`docs/user-guide.md` §8 (CLI).** Байхгүй `tatar-relay` бинар, байхгүй
  flag-ууд (`run --port`, `inspect --profile/--request`) ба байхгүй proxy режимийг
  зассан; 9 тушаал бүгд бичигдсэн, `relay preview`-г тергүүнд тавьсан.
- **README** — тестийн тоо зассан; монгол хэсэгт дутаж байсан
  `### Хөгжүүлэлт`, `### Замын зураг` бүлэг ба `CONTRACTS.md` холбоос нэмэгдсэн.

### Хассан
- `datatypes.runtime_type()` — repo-д хэзээ ч дуудагдаагүй.
- `steps/crypto.py` ба `steps/chacha.py`-ын хуулбар `_resolve_key` — нэг болгож
  `steps/base.py::resolve_key`-д нэгтгэсэн. cli/bridge-ийн var coercion мөн адил.
- 9 ашиглагдаагүй import.

---

## [0.6.1] — Hardening: input caps, typed HMAC keys, fuzz tests

### Нэмэгдсэн зүйлс
- **Fuzz / hostile-input тестүүд** (`tests/test_fuzz.py`): truncated blob,
  буруу UTF-8, non-hex/non-base64 junk, decompression bomb бүгд categorized
  `DecryptError` шиднэ, uncaught exception гардаггүй. Нийт: **124 тест**.

### Өөрчлөгдсөн / хатууруулсан
- **`gunzip`** — streaming decompression + гаралтын хэмжээний хязгаар
  (`max_size`, default 64 MiB) → decompression bomb-оос хамгаална; дутуу/
  тасарсан gzip урсгалыг илрүүлж алдаа өгдөг болсон.
- **`base64_decode`** — гаралтын хэмжээний хязгаар (`max_size`).
- **`hmac_verify`** түлхүүр — `str:` / `hex:` / `b64:` prefix дэмжинэ (bridge-тэй
  нэгэн адил). Bare утга урьдын адил (hex-if-valid-else-utf8) — backward compatible.
- **`hex_decode`, `nonce_body`, `evp_aes_decrypt`** — UTF-8 биш байт орж ирэхэд
  `UnicodeDecodeError` шидэлгүй categorized `DecryptError` буцаадаг болсон.

### Засварласан
- `auth.py` docstring: `signature_mismatch` → `signature_invalid` (код + CONTRACTS-тай нийцүүлэв).

---

## [0.6.0] — Native EVP_BytesToKey passphrase mode + bridge typed vars

### Нэмэгдсэн зүйлс
- **`evp_aes_decrypt`** native transform step (`tatar_relay/steps/kdf.py`):
  EVP_BytesToKey passphrase-mode (`{ct, iv, s}`) body-г hook-гүйгээр задалдаг.
  KDF: `EVP_BytesToKey(passphrase, salt, MD5, 1 iter)` → 32B key + 16B IV →
  AES-256-CBC + PKCS7. Passphrase-ийг `str:` typed var-аар дамжуулна.
  OpenSSL-ийн pinned test vector-оор баталгаажсан.
- **Bridge typed var coercion** (`str:` / `b64:` / `hex:` / bare = hex):
  passphrase (string) болон session key (hex) хоёрыг нэг bridge дотор хэрэглэх
  боломжтой болсон. Өмнөх хувилбарт бүх var-г hex гэж таасан нь passphrase-ийн
  `bytes.fromhex()` алдаа үүсгэдэг байсан.
- **`examples/evp-aes-passphrase.yaml`** — algorithm-only Class B demo profile.
- **Windows console Unicode fix** — `relay validate` дэх `✓✗→⚠` тэмдэгтүүд
  cp1252 консолд UnicodeEncodeError үүсгэж байсан; ASCII equivalent-аар сольсон.

### Тест
- 6 шинэ тест (`tests/test_evp_aes.py`): OpenSSL vector, round-trip, wrong passphrase.
- 2 шинэ тест (`tests/test_bridge_vars.py`): str: prefix, bare=hex regression.
- Нийт: **83 тест**, бүгд давна.

---

## [0.5.0] — Full symmetric envelope (body + encrypted headers)

### Нэмэгдсэн зүйлс
- **Encrypted-header дэд-pipeline** — `envelope.headers[]` доор header тус бүрд
  мини transform дараалал өгч, **body БА тусад нь шифрлэгдсэн олон header**-ыг хамт
  задалж/засаж/дахин шифрлэдэг боллоо ("full symmetric envelope" ангилал).
  `ChannelPipeline._decrypt_headers` / `_encrypt_headers` (`engine.py`). Header
  доторх `python` step-ийг `_has_python` guard мөн хамгаална.
- **Header envelope re-encrypt write-back** — `HttpMessage.set_header()` (Contract #2-т
  additive) нэмж, `header` envelope-ийн `rebuild()` нь re-encrypt хийсэн утгыг header
  руу буцааж бичдэг болсон. Өмнө нь header засвар чимээгүй алдагддаг байсан.
- **`strip_prefix`** codec — тогтмол угтвар (fixed IV / wrapping tag) салгаж/сэргээж
  урвуутай. `value` (stateless) эсвэл `length` (flow-д барих) горим. `tatar_relay/steps/codecs.py`.
- **`examples/full-envelope.yaml`** — алгоритм-only demo (body + 2 encrypted header + strip_prefix).
- 10 шинэ тест (нийт 75 pass): `tests/test_class_c.py`.

---

## [0.4.0] — Crypto detection & profile drafting

### Нэмэгдсэн зүйлс
- **Crypto observer** — JS hook нь одоо key-ийн зэрэгцээ крипто дуудалт бүрийн
  **fingerprint** (algorithm, mode, IV/nonce урт, key урт, tag урт)-ыг `/observe`
  руу илгээнэ. WebCrypto `encrypt`/`decrypt` + passphrase-mode `encrypt`/`decrypt` ажиглана.
  Bridge нь `Detected: AES-GCM · 12B nonce …` гэж хэвлэж, схем солигдвол
  **`⚠ NEW SCHEME`** гэж сэрэмжлүүлж, `observations.jsonl`-д бичнэ.
  (`capture.py: ObservationLog`, `/observe`, `/schemes`.)
- **Smart `relay inspect`** — урт mod 16, AEAD/nonce-prefix, ECB давталт, base64
  variant, JSON талбарын нэрсийн дохиог шинжилж **draft profile YAML** гаргана
  (`--emit-profile`). `observations.jsonl` байвал нэгтгэж cipher/nonce-уртыг бодит
  утгаар дүүргэнэ (`--observations`). "Магадлал, батламж биш" зарчим хэвээр.
- 8 шинэ тест (нийт 65 pass).

---

## [0.3.0] — Native ciphers өргөтгөл

### Нэмэгдсэн зүйлс
- **`chacha20_decrypt`** — ChaCha20-Poly1305 AEAD native transform step (32-байт key,
  nonce prefix, `tag_mismatch`/`wrong_key_size` алдаа). `tatar_relay/steps/chacha.py`.
- **`nonce_body`** codec — `<enc nonce><enc body>` хэлбэрийн талбарыг задалж raw
  `nonce||body` болгоно (nonce_encoding hex/base64/raw, body_encoding base64/hex/raw).
  Ингэснээр hex-nonce + base64 GCM/ChaCha талбарыг **Python hook-гүйгээр** declarative-аар
  задлах боломжтой боллоо. `tatar_relay/steps/codecs.py`.
- 7 шинэ тест (нийт 57 pass).

---

## [0.2.1] — Burp response editor tab

### Нэмэгдсэн зүйлс
- **Burp response editor tab** — Burp дотор response body-г profile-ийн `response`
  pipeline-аар задалж, plaintext-ээр харах/засах боломжтой боллоо. Request/response
  хоёулаа Burp дотроос гаралгүй задарна. (`RelayHttpResponseEditor` +
  `RelayResponseEditorProvider`; extension хоёр editor provider бүртгэнэ.)
  `response` pipeline-гүй profile нь tab дотор шалтгаанаа харуулна (fail-safe).
- Rebuilt `tatar-relay-burp.jar` (Java 17 bytecode, gson bundled).

---

## [0.1.1] — Correctness fixes

### Засагдсан зүйлс
- **`reseal.sign`** одоо `hmac_sha512` ба `hmac_sha1`-г бодитоор дэмжинэ
  (өмнө нь код зөвхөн `hmac_sha256` зөвшөөрч, документтэй зөрчилдөж байсан).
- **`serialize: preserve`** одоо `compact`-аас ялгаатай — стандарт зайтай JSON
  (`", "` / `": "`) гаргана. Өмнө нь хоёул compact гаргадаг байв. Spaced JSON
  илгээдэг server-ийн байтад илүү тохирно.

### Нэмэгдсэн зүйлс
- **Bridge shared-secret auth** (заавал биш): `relay bridge --token <secret>`
  эсвэл `TATAR_RELAY_TOKEN`. Идэвхжсэн үед `X-Relay-Token` header шаардана
  (constant-time), эс тэгвээс `401`. Анхдагчаар auth байхгүй — backward-compatible.
  Burp Java client `-Dtatar.relay.token` / `TATAR_RELAY_TOKEN` уншина.

---

## [0.1.0] — 2024 оны эхний хувилбар

### Нэмэгдсэн зүйлс

#### Үндсэн архитектур
- **Envelope / Transform / Reseal** pipeline загвар
- **ChannelPipeline**: decrypt (forward) болон encrypt (backward) чиглэл
- **Fail-closed scope**: `scope.hosts` хоосон бол profile ачаалахгүй
- **DataType шалгалт**: step хоорондын төрлийн зохицол compile time-д шалгагдана
- **Алдааны taxonomy** (Frozen Contract #4): `category + step + direction + channel`

#### Transform Steps
- `aes_decrypt` — AES-CBC ба AES-GCM (bidirectional, PKCS7/AEAD)
- `base64_decode` — Base64 decode/encode (bidirectional)
- `hex_decode` — Hex decode/encode (bidirectional)
- `gunzip` — Gzip decompress/compress (bidirectional)
- `as_json` — JSON bytes ↔ dict (bidirectional)
- `as_text` — bytes ↔ str (bidirectional)
- **`hmac_verify`** — HMAC шалгалт (forward), pass-through (backward)
  - Алгоритм: SHA-256 (анхдагч), SHA-512, SHA-1
  - Encoding: hex (анхдагч), base64
  - Source: `field=` (payload дотроос) эсвэл `expected=` (хувьсагчаас)
  - `strip_field=true`: MAC canonical sorted JSON-оос тооцогдоно

#### Reseal Steps
- `set` — dict carrier-д талбар нэмэх/дарах
- `sign` — HMAC-SHA256/SHA512 гарын үсэг (hmac_sha256, hmac_sha512)
- `serialize` — JSON dict → bytes (preserve / canonical / compact)

#### Envelope Strategies
- `raw` — бүхэл body = payload
- `json_field` — JSON объектын нэг талбар
- `header` — HTTP header утга
- `regex` — regex capture group 1

#### Variables & Templates
- `VarStore` — typed key-value store (bytes, str, bool, live vars)
- `Renderer` — `${...}` template engine
- Built-in functions: `${timestamp_ms()}`, `${random_hex(N)}`
- Built-in extras: `${payload}`, `${payload_b64}`, `${header.Name}`

#### Profile
- YAML дэмжих (`Profile.load()`, `Profile.loads()`)
- Extraction vars: JSONPath, header, regex — `Profile.feed()` автоматаар татна
- Python hook: `allow_python_hooks: true` зөвшөөрлийн хяналт
- Build-time шалгалт: configure() бүгд profile ачаалах үед дуудагдана

#### Python Hook (дэвшилтэт)
- `pyhook` step: `forward` / `backward` Python функц
- ECDH P-256 + AES-128-GCM жишиг hook
- `allow_python_hooks: false` (анхдагч аюулгүй тохиргоо)

#### Тест хамрах хүрээ
- 64 тест — бүгд давна
- `test_hmac_verify.py` — 16 тест (hex/base64/sha512, field/expected/strip_field, config errors, backward pass-through, engine integration)
- `test_engine.py`, `test_crypto.py`, `test_codecs.py`, `test_profile.py`, `test_variables.py`

#### Документаци
- `docs/user-guide.md` — quickstart, workflow, бүрэн YAML reference
- `docs/architecture.md` — pipeline загвар, component diagram, extension points
- `docs/algorithms.md` — бүх step болон алгоритмын reference
- `docs/how-to-add-algorithm.md` — native step, Python hook, reseal step нэмэх заавар

---

### Алдааны ангилал (errors.py)

| Категори | Тайлбар |
|----------|---------|
| `padding` | AES-CBC PKCS7 unpad алдаа |
| `tag_mismatch` | AES-GCM auth tag буруу |
| `wrong_key_size` | Key урт буруу |
| `signature_invalid` | HMAC тохирохгүй |
| `type_mismatch` | Step хооронд төрөл тохирохгүй |
| `locate_failed` | Envelope locate strategy тохирсонгүй |
| `extraction_failed` | Хувьсагч татаж чадаагүй |
| `scope_violation` | Зөвшөөрөгдөөгүй host/path |
| `profile_invalid` | Profile ачаалах алдаа |
| `hook_error` | Python hook алдаа |
| `config_error` | Step тохиргоо буруу |
| `internal` | Ангилагдаагүй алдаа |

---

### Мэдэгдэж буй хязгаарлалтууд

- Multipart/form-data envelope дэмжигдэхгүй (v0.2 зорилт)
- WebSocket урсгал дэмжигдэхгүй
- JWE / JWT native step байхгүй (Python hook-оор хийж болно)
- RSA native step байхгүй (Python hook-оор хийж болно)

---

[0.1.0]: https://github.com/ochmunkh/Tatar-Relay/releases/tag/v0.1.0
