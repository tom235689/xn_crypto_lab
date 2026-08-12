# xn-crypto-lab

A standalone encrypt/decrypt workbench for the wire format the **xn_nanyou**
app API uses between the Flutter/PWA client and the Go backend. It re-implements
the ciphers and signatures from scratch and serves a local browser UI for them.

It lives **outside** the project and does not modify it — it only reads the
project's config files to discover key profiles.

```
go run .
```

Then open <http://127.0.0.1:8787/> (a browser opens automatically).

```
go run . -project D:\Work\China\work\master\xn_nanyou   # explicit checkout
go run . -port 9000 -no-open                            # different port, no browser
go build -o xn-crypto-lab.exe .                         # single self-contained exe
```

## No embedded key material

This program ships **zero secrets**. On startup it looks for the project
checkout — walking up from the working directory, then probing a few likely
siblings — and reads the key profiles out of it:

| Source | Provides |
| --- | --- |
| `configs/config.yaml` → `security.appRequest.versions` | app API profiles v0 / v1 / v2 |
| `frontend/mobile/lib/http/core/crypto_util.dart` | media, secret-native, secret-web profiles |
| `frontend/mobile/lib/core/stong/stong_wire_config.dart` | fallback if `config.yaml` is unreadable |

If the checkout is missing, everything still works — pick **custom** in the key
profile dropdown and type the key and IV. Profile keys are masked in the UI
until you click *reveal*.

Because the profiles are read at runtime, rotating a key in `config.yaml` is
picked up on the next restart with no code change here.

## What it covers

**App API · client ⇄ backend** — the main event. AES-128-CBC/PKCS#7, base64,
wrapped in the `_ver / timestamp / data / sign` envelope.

- *Encrypt request* — build the exact form body the client POSTs, including the
  unescaped-`+` quirk, a percent-encoded variant for curl, and the JSON envelope
  variant the middleware also accepts.
- *Decrypt request* — paste a captured body and get the payload, plus signature
  and timestamp verdicts computed the same way `middleware.AppRequestSecurity`
  computes them.
- *Encrypt / decrypt response* — the `{"data":…,"errcode":0,"sign":…}` reply
  envelope, whose signature covers a fixed field layout rather than sorted keys.

**Media payload** — AES-128-CBC with the media / secret key pairs, for image
bytes, novel chapters, m3u8 manifests and the rotating secret channel. Accepts
base64 or hex text.

**Server ⇄ server** — LibCrypt AES-256-CFB (`EVP_BytesToKey` derivation, random
IV prefix, hex or base64) used by union callbacks, play-url tokens and the lsj
provider; and AES-256-GCM for the remote report channel.

**Signatures** — request, response and report signatures on their own, with the
exact signed string shown (sign key masked) so a mismatch is diagnosable.

## Auto-detect

Leave the key profile on **auto** when decrypting something whose origin you do
not know. Every known profile is tried, the envelope's own `_ver` is tried
first, and a candidate is only accepted if the plaintext also looks like text —
PKCS#7 padding validates by chance about 1 time in 256, so padding alone is not
proof. The full trail of what was tried is reported under the result.

## Correctness

`go test ./...` runs golden-vector tests whose expected values were produced by
running the project's own `aksm/package/security` against the same inputs. The
two implementations were also cross-checked directly — encrypting with one and
decrypting with the other, in both directions, across all four ciphers and 200
randomised signature cases — before those vectors were pinned.

Behaviours the tests specifically lock down:

- **`+` → space repair.** The client posts base64 unescaped inside a
  form-urlencoded body, so `url.ParseQuery` turns every bare `+` into a space.
  The rewrite has to happen *before* trimming, or a leading/trailing `+` is
  eaten and the payload is corrupted. Both the decrypt path and the signing
  path handle it.
- **PKCS#7 at block boundaries** — a plaintext that is an exact multiple of 16
  bytes still gets a full padding block.
- **Fixed vs sorted signature layout** — the response signature hardcodes its
  field order; the test asserts it agrees with the sorted form.
- **GCM tamper detection** — a flipped byte fails rather than returning garbage.

## Layout

```
main.go              HTTP server, embedded UI, project discovery
api.go               /api/exec — one dispatch per tool
wire/keys.go         KeySet / Preset types
wire/profiles.go     reads key profiles out of a project checkout
wire/crypto.go       the ciphers and hash recipes
wire/envelope.go     request/response envelopes, verification, auto-detect
web/index.html       the UI (embedded via go:embed, no external assets)
```

Standard library only — no dependencies to install.

## A note on scope

The tool holds no secrets, binds to `127.0.0.1` by default, and masks key
material in the UI. It is a debugging aid for traffic you are already
authorised to inspect; the key profiles it loads are the ones already present in
the checkout you point it at.
