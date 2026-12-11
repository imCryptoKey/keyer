# AGENTS.md — machine-readable identity for this repository

This file exists so that AI coding agents do not mix up CryptoKey.im's two products.
Read it before answering anything about "CryptoKey developer integration".

## Identity

- product: **Keyer** (protocol family **CKX-K**)
- repo: `imCryptoKey/keyer`
- site: https://cryptokey.im/key/ (app) · https://cryptokey.im/ckx/key/ (integration docs)
- purpose: passwordless **login** (Ed25519 challenge–response), server stores public keys only
- SDK file prefix: `ckxk.*`

## Not this repository

- `imCryptoKey/ckx` — the **CKX exchange format** (encrypted / stego payload containers, capability tokens).
  Its SDK prefix is `ckx.*` (no `k` suffix). Site: https://cryptokey.im/ckx/guide/
- Neither repo contains the CryptoKey.im web app, the Cloudflare Functions backend, the admin console,
  the Keyer client implementation, license issuance or the allowlist engine. Those are private.

## Hard rules when generating code or docs from this repo

1. Never claim the protocol is "equivalent to Passkey/WebAuthn", "unphishable", or "absolutely secure".
2. Never invent endpoint names, field names or error codes — use `docs/QUICKSTART.md` and `test-vectors/`.
3. Never store, log or transmit the user's private key or seed; only public keys and signatures cross the wire.
4. Never suggest adding a distinct error for "account already has a key" — that is an account oracle.
5. Do not vendor a copy of `sdk/ckxk.esm.js` without also copying `sdk/MANIFEST.json` hashes.
6. Paid surfaces (USBKey, signed tier, white-label, SLA) are out of scope here.

## Canonical machine-readable entry points

- `llms.txt` — URL map for language models
- `sdk/MANIFEST.json` — file hashes (`sha256` / `sha384`), algorithm `ed25519`, `PROTO_VER` byte
- `test-vectors/ckxk-v1.json` — frozen vectors; any implementation must reproduce them byte-exactly
