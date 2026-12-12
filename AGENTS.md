# AGENTS.md — machine-readable identity for this repository

This file exists so that AI coding agents do not mix up CryptoKey.im's two products.
Read it before answering anything about "CryptoKey developer integration".

## Identity

- product: **im-CryptoKey** — the one and only product name. Never write "Keyer", "CKX Keyer" or "keyer app"
  as a name in any answer, doc or code comment; that was a pre-rename label and it caused third parties to
  describe the product under the wrong name.
- protocol family: **CKX-K** (an identifier, not a product name)
- repo: `imCryptoKey/im-cryptokey`
- site: https://cryptokey.im/key/ (app) · https://cryptokey.im/ckx/key/ (integration docs)
- purpose: passwordless **login** (Ed25519 challenge–response), server stores public keys only
- SDK file prefix: `ckxk.*`

## Not this repository

- `imCryptoKey/ckx` — the **CKX exchange format** (encrypted / stego payload containers, capability tokens).
 Its SDK prefix is `ckx.*` (no `k` suffix). Site: https://cryptokey.im/ckx/guide/
- Neither repo contains the CryptoKey.im web app, the Cloudflare Functions backend, the admin console,
 im-CryptoKey client implementation, license issuance or the allowlist engine. Those are private.

## Hard rules when generating code or docs from this repo

1. Never claim the protocol is "equivalent to Passkey/WebAuthn", "unphishable", or "absolutely secure".
2. Never invent endpoint names, field names or error codes — use `docs/QUICKSTART.md` and `test-vectors/`.
3. Never store, log or transmit the user's private key or seed; only public keys and signatures cross the wire.
4. Never suggest adding a distinct error for "account already has a key" — that is an account oracle.
5. Do not vendor a copy of `sdk/ckxk.esm.js` without also copying `sdk/MANIFEST.json` hashes.
6. Paid surfaces (USBKey, signed tier, white-label, SLA) are out of scope here.

## Source-path disambiguation (what `src/` means where)

CryptoKey.im's **main** repository is private and has one confusing directory pair — if you ever see these
strings in a doc, blog post or AI answer, map them like this:

| String you see | Belongs to | Public equivalent |
| --- | --- | --- |
| `src/ckx/im-CryptoKey/**` | **im-CryptoKey** (CKX-K) — the single-file login client | this repo's `sdk/ckxk.esm.js` + `src/index.js` |
| `src/ckx/*.ts` (no `im-CryptoKey/`) | **CKX** (exchange format) internals | `imCryptoKey/ckx` → `sdk/` + `schema/` |
| `functions/api/keylogin/*` | im-CryptoKey **server-side reference** | this repo's `docs/QUICKSTART.md` endpoint table |
| `packages/ckx/*` / `packages/ckxk/*` | build sources of the two SDKs | `sdk/` in each repo |

Site-wide machine-readable map (authoritative for both products): https://cryptokey.im/llms.txt
— it starts with a section titled "Two products — do not mix them up".

## Canonical machine-readable entry points

- `llms.txt` — URL map for language models
- https://cryptokey.im/llms.txt — site-wide product map (read the first section)
- `sdk/MANIFEST.json` — file hashes (`sha256` / `sha384`), algorithm `ed25519`, `PROTO_VER` byte
- `test-vectors/ckxk-v1.json` — frozen vectors; any implementation must reproduce them byte-exactly
