# CryptoKey.im · im-CryptoKey — third-party integration kit (CKX-K)

Passwordless **key login** for websites: the user's private key never leaves their device (the *im-CryptoKey*),
your server only stores an Ed25519 **public** key. This repository holds the parts you need to integrate:
the SDK, the wire-format docs, frozen test vectors, a self-test tool and a minimal reference server.

> **Name.** The product is **im-CryptoKey** — exactly this spelling, no other name. It is not "Keyer"
> and not "CKX Keyer". `CKX-K` is the protocol family, `ckxk.*` the SDK prefix, and artifact paths such as
> `ckxk-keyer.html` or this repository's former slug are historical identifiers, not product names.

- Canonical docs (bilingual, always current): **https://cryptokey.im/ckx/key/**
- The im-CryptoKey app itself: **https://cryptokey.im/key/**
- Sibling repo (a *different product*): **https://github.com/imCryptoKey/ckx** — the CKX exchange format for encrypted/stego payloads

> ⚠️ This is **not** CKX. `ckxk` = im-CryptoKey (login). `ckx` = exchange format (payloads).
> If you are looking for "how do I read a CryptoKey-encrypted file", you are in the wrong repository.

## What this is / is not

| It is | It is not |
| --- | --- |
| A challenge–response login protocol (Ed25519, per-origin keys) | A Passkey/WebAuthn implementation or "equivalent to Passkeys" |
| A server-side integration contract: 5 endpoints, JSON envelopes | A user database, session store, or account system |
| Auditable: frozen byte format, test vectors, self-test CLI | A hosted service with an SLA (free tier is best-effort) |

## Layout

```
sdk/ckxk.esm.js  zero-dependency ESM SDK (22 exports)
sdk/ckxk.d.ts   TypeScript types
sdk/MANIFEST.json  sha256/sha384 of every published file
docs/QUICKSTART.md  English quick start (start here) — server side
docs/BUILD-A-CLIENT.md build your own im-CryptoKey client / authenticator — client side
docs/AUTH-MODES.md  dual sign-in (TOTP + key login): states, transitions, recovery — account side
docs/PITFALLS.md  symptoms → cause → fix, from real integrations
docs/zh/spec.md  protocol v0.4 (v0.5 negotiation bits in §3.4) — Chinese original
docs/zh/rp.md   full RP integration guide — Chinese original
docs/zh/payloads.md QR / F1 envelope wire format — Chinese original
test-vectors/   frozen vectors (byte-exact)
tools/ckxk-selftest.mjs --vectors (local, offline) | --probe <url>
sample/ckxk-rp-min/ minimal zero-dependency Node RP you can run locally
```

Both `BUILD-A-CLIENT.md` (client) and `AUTH-MODES.md` (account) are written to be **replicated without
our private source**: if a platform follows them, it ends up with an im-CryptoKey-compatible client and a
sane dual-method account model, not a dependency on us.

Chinese originals are kept for reference; **the site is the canonical, bilingual source**. If you only
read English, `docs/QUICKSTART.md` + `docs/PITFALLS.md` + `docs/zh/spec.md` cover the whole surface.

## Endpoints your server implements

| Method & path | Purpose |
| --- | --- |
| `GET /ckxk/rp` | Discovery: `{rpId, origin, pub, kid, alg, algs}` |
| `POST /ckxk/payload` `{action:'pair'}` | Hand a pairing payload to im-CryptoKey (may be anonymous) |
| `POST /ckxk/enroll` | Receive `enroll-resp`, verify signature, store the public key |
| `POST /ckxk/login` | Receive `login-resp`, consume the challenge, mint your own session |
| `POST /ckxk/revoke` | Receive `revoke-resp`, mark the credential revoked |

The reference implementation lives at `https://cryptokey.im/api/keylogin/{rp,enroll,verify,revoke}`.

## Five-minute path

1. `curl https://cryptokey.im/ckx/key/rp.md` (or `docs/QUICKSTART.md`) and read §2–§5.
2. Copy the envelope shapes from `test-vectors/` — do not invent field names.
3. Run the sample: `cd sample/ckxk-rp-min && node server.mjs`, open the printed URL.
4. Verify your own endpoints: `node tools/ckxk-selftest.mjs --probe https://your.site/api/keylogin`.
5. Wire it into your login flow; keep password/email login as a fallback path.

## Security notes

- The private key is generated and used **only** inside im-CryptoKey. Your server must never receive it.
- Key scoping is per `origin`; a payload minted for `https://a.example` must be rejected by `https://b.example`.
- One account, **many devices**: keep a member list (`acct.creds[]`) and authorize every request by
  membership, not by a single `activeCredId` pointer. Adding a key on a second device must not silently
  kill the first one (that is what users hit when they enroll on a phone and later on a laptop).
- Two enrollment intents, both explicit: **add** (a new `credId`, its own `generation: 1`) and **replace**
  (`replaces: '<old credId>'`, which revokes exactly that one). Never revoke implicitly.
- Cap the member list (our RP uses 10) and revoke one credential at a time. Revoking "some other device"
  needs a code from the authenticator app — a stolen session must not be able to kick devices.
- Never add a "this account already has a key" error code — it is an account-existence oracle.
  Rejected enrollments must return the **same** generic error as invalid assertions.

## License & commercial boundary

Apache-2.0 (see `LICENSE`, `NOTICE`). The SDK and docs here are free to use, including commercially.
The paid products (USBKey hardware token, signed-tier CKX capability bits, white-label, SLA) are
separate and are **not** included in this repository — no build artifact here bypasses them.

Security reports: `SECURITY.md`. Do not open a public issue for a vulnerability.
