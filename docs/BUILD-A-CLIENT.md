# Build your own im-CryptoKey (client side)

This document is the **client-side** counterpart of [`QUICKSTART.md`](QUICKSTART.md).
QUICKSTART tells your *server* how to accept key logins. This one tells you how to build the
*thing the user holds* — an im-CryptoKey / authenticator that can sign for any RP that speaks protocol
**CKX-K v0.5**.

Read this if you want to answer: *"can we ship our own authenticator instead of depending on
cryptokey.im?"* — **Yes.** That is the point of publishing the protocol, the frozen test vectors and
the conformance harness. What you build is up to you; nothing here is a hosted service.

### First, the path we recommend

**Platforms that just need key login should point users at `https://cryptokey.im/key/` and scan.** It
is a signed, offline-capable PWA; the user's key never leaves their device and you never touch it. For
most integrators this is the whole job — you accept CKX-K assertions on your server
([`QUICKSTART.md`](QUICKSTART.md)) and the client side is somebody else's problem.

Building your own client is a **different, larger** commitment: you take custody of private keys,
recovery codes and the upgrade path. Nothing here lowers that bar — this document is a specification,
not a shortcut. Concretely:

- We do **not** ship the reference im-CryptoKey's application source. You get the protocol, the frozen
 vectors, the conformance harness, the browser-safe SDK and a runnable sample RP — not the PWA.
- "It works with our server" is not a claim we can make for you. If your client matches the vectors
 and the six pieces below, it interoperates; if it does not, it silently produces credentials nobody
 can verify. Test with `ckxk-selftest.mjs --vectors` before you ship.
- Interop is one-directional and unforgiving: an im-CryptoKey built against a *different* `M` layout is not
 "95% compatible", it is a different protocol. Match the bytes.

---

## 1. What this repository gives you

| Artifact | Path | Why it matters |
| --- | --- | --- |
| Normative spec | `docs/zh/spec.md` | wire formats, canonical origin, error codes, generation rules |
| QR / envelope formats | `docs/zh/payloads.md` | what the client parses and what it signs |
| RP integration | `docs/zh/rp.md`, `docs/QUICKSTART.md` | the server side you must interop with |
| Pitfalls (14+ symptoms) | `docs/PITFALLS.md` | every trap we hit, so you do not re-hit them |
| **Frozen test vectors** | `test-vectors/ckxk-v1.json` | 26 vectors: if you match these bytes, you interoperate |
| **Conformance harness** | `tools/ckxk-selftest.mjs` | `--vectors` runs the vectors against *your* SDK build; `--probe <url>` checks a live RP |
| Reference SDK (ESM, zero deps) | `sdk/ckxk.esm.js` + `sdk/ckxk.d.ts` | Ed25519 sign/verify, `buildM`, `assertOrigin`, envelope builders |
| SDK source | `src/index.js` | the same code, readable, no build step required |
| Runnable RP | `sample/ckxk-rp-min/` | a complete server + browser page you can run in 60 s |

The SDK is client-safe: it uses WebCrypto only, takes no network, and never touches a server.

---

## 2. What you must implement yourself

The reference **im-CryptoKey app** (the PWA at `https://cryptokey.im/key/`) is shipped as a signed
single-file artifact, not as source in this repository. Building an equivalent client means
implementing these six pieces — all specified, none of them secret:

1. **Key storage** — generate an Ed25519 key pair on-device; keep the private key non-exportable where
  the platform allows it (`extractable: false`). Never send it anywhere.
2. **Credential record** — per RP: `credId`, `rpId`, `origin`, `generation`, public key, and a
  human label. This is what makes "which site is this code for" unambiguous.
3. **Pairing** — parse the RP's pairing payload (see `payloads.md` §2), show the RP's `rpId`/`origin`
  to the user for a **domain check**, then produce the enroll response your RP expects.
4. **Login** — receive a challenge (`sid` + `nonce`), build `M` with `buildM()`, sign it, return
  `{ credId, signature, alg }`. The RP verifies; you never send a reusable secret.
5. **TOTP absorption (optional but recommended)** — if the RP also issues a TOTP seed, store it and
  render codes next to the key-login entry. Users then need one app, not two. Rules: the code is
  rendered once, never re-rendered into another element, and the countdown must not change layout
  height (see `PITFALLS.md`).
6. **Backup / recovery** — encrypted vault export (KDF + AES-GCM, versioned header) and, for
  im-CryptoKey-only accounts, one-time recovery codes. Getting this wrong is the most common way to lock
  users out — see `docs/zh/rp.md` §6.

## 3. Conformance: prove it before you ship

```bash
# 1. Do you match the frozen vectors byte-for-byte?
node tools/ckxk-selftest.mjs --vectors

# 2. Does your client work against a live RP?
node tools/ckxk-selftest.mjs --probe http://127.0.0.1:8787
```

If `--vectors` passes, your cryptography interoperates. If `--probe` passes, your wire format does.
Both are offline-friendly; neither needs an account with us.

## 4. Interop ground rules (non-negotiable)

- **Canonical origin** — `https`, no path, no query, no trailing dot, lowercase host, port omitted
 when 443. Anything else is `CKXK_BAD_ORIGIN`. Do not "helpfully" normalise; reject.
- **Never trust the QR** for the RP public key on the verification path — pin the key you got at
 pairing time.
- **One error for "wrong user" and "no such user"** — you will be tempted to add a specific code;
 that turns your server into an account-enumeration oracle. `CKXK_ASSERTION_INVALID` for all of them.
- **No reusable secrets** — if your design has a shared secret travelling to the server, you have
 rebuilt TOTP and lost the point.

## 5. What we do **not** claim

- Not "equivalent to Passkey/WebAuthn". The protocol borrows ideas; it is not that standard.
- Not "phishing impossible". Phishing-resistant **only if** the user checks the domain shown at
 pairing time.
- Not "works if the site is down" for *the RP you integrate* — the RP is your server; if it is down,
 nothing logs in. What survives our site going down is your ability to build and run **your own**
 client and RP from these documents.

## 6. License

SDK, sample and spec: Apache-2.0 (see `LICENSE` / `NOTICE`). You may ship a commercial
authenticator on top of it. Attribution is required; the CryptoKey.im name and logo are not
included in that grant.
