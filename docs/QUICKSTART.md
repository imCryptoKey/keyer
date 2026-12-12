# CKX-K Quickstart — adding key login to your server

> Protocol **v0.5** (wire fields) · hard byte version `PROTO_VER = 0x04` · audience: third-party server
> engineers. Only what your server must do; the client (phone / PWA / single-file *im-CryptoKey*) is ours. Chinese original: `docs/zh/rp.md`.

## What this is in 30 seconds

Key login is an **Ed25519 challenge–response** login. On enrollment the user's im-CryptoKey generates a key pair
locally and returns only `{credId, pub, sig}`; on every login it signs a **one-time challenge** your server
minted. The private key is created and used inside im-CryptoKey and never crosses the wire — **your server
only ever stores the public key**. A dump of your credential table therefore cannot forge a login: there
is no secret in it, and each attempt needs a fresh challenge. Trust anchor = **the public key in your
database**; cryptokey.im is not in the login path — we ship the client, spec and vectors, with no broker
and no relay endpoint.

## Endpoints your server implements

| Your endpoint | Purpose | Reference path on cryptokey.im |
| --- | --- | --- |
| `GET /ckxk/rp` | Public discovery: `{rpId, origin, pub, kid, alg, algs}` | `GET /api/keylogin/rp` |
| `POST /ckxk/payload` `{action:'pair'}` | Mint the pairing payload (may be anonymous) | `POST /api/keylogin/rp` |
| `POST /ckxk/payload` `{action:'enroll'}` | Mint the enrollment payload (**requires a logged-in session**) | `POST /api/keylogin/rp` |
| `POST /ckxk/payload` `{action:'login'}` | Mint the login payload (no session; the credential holder starts it) | `POST /api/keylogin/rp` |
| `POST /ckxk/payload` `{action:'revoke'}` | Mint the revoke payload (**requires a logged-in session**) | `POST /api/keylogin/rp` |
| `POST /ckxk/enroll` | Receive `enroll-resp`, verify, register the public key | `POST /api/keylogin/enroll` |
| `POST /ckxk/login` | Receive `login-resp`, consume the challenge, mint **your** session | `POST /api/keylogin/verify` |
| `POST /ckxk/revoke` | Receive `revoke-resp`, set the credential to `revoked` | `POST /api/keylogin/revoke` |

Always JSON: success `{ok:true,...}`, failure `{ok:false,code:'CKXK_*'}`. Store challenges with a `600s`
TTL and set the redemption lifetime (`maxAgeSec`) **to the same value** — otherwise "the QR code has 7
minutes left but redeeming fails after 3".

Two tables are enough. **Credential**: `credId` (16B, base64url), `pub` (32B raw Ed25519, base64url),
`generation` (first enrollment = `1`, `+1` per rotation), `status` (`active` / `revoked`), `user_id`.
**Challenge**: `sid` (32B, yours, single-use), `kind` (`enroll` / `login` / `revoke`), bound `user_id` /
`credId` / `generation`, `x` (the 32B `nonce` or `challenge`), `m` (pre-built signature bytes), `createdAt`
(**numeric milliseconds**), `maxAgeSec`.

## 1. Discovery

`GET /ckxk/rp` returns `{rpId, origin, pub, kid, alg, algs}`. `rpId` is the lowercase host of `origin`,
character for character; `algs` is currently `['ed25519']`. Publishing this lets clients — and
`ckxk-selftest.mjs --probe` — check your payloads without a GUI.

## 2. Pair

The im-CryptoKey learns your RP public key once, from an independent channel. Payload:

`{ckxk:'pair', v:4, rpId:'app.example.com', origin:'https://app.example.com', pub:'<32B base64url>', algs:['ed25519'], label:'Your site name', totp:'otpauth://totp/...' }`

- **Fingerprint comparison is mandatory.** Show `base32(SHA-256(pub))[0..8]` grouped 4-4 (e.g. `K7QM-3XPD`)
 and have the user compare it with im-CryptoKey screen. **Never** trust a public key that arrived inside an
 enrollment or login QR code.
- `totp` is optional and independent of signing; checking the 6-digit code yourself means RFC 6238
 (SHA-1 / 6 digits / 30s, ±1 window).

## 3. Enroll

Mint the payload inside a session you have already strongly authenticated:

`{ckxk:'enroll', v:4, rpId:'app.example.com', origin:'https://app.example.com', sid:'<32B base64url>', nonce:'<32B base64url>', envSig:'<64B base64url>', algs:['ed25519'], generation:1 }`

`nonce` **must** be yours — accepting the client's throws away freshness. `generation` is the generation
you expect this enrollment to land on: `old + 1` when the account already has an active credential (im-CryptoKey then rotates and supersedes the old entry instead of adding a second key), `1` for a new user. The
`sid` is signed in the enrollment envelope but not in `M`; for enrollment `challenge := nonce`.

The im-CryptoKey answers `{ckxk:'enroll-resp', v:4, kind:1, alg:'ed25519', sid, credId, pub, sig}`. Verify in this
order: atomically take the challenge by `sid` and check `kind === 'enroll'` → reject an unknown `alg` with
`CKXK_UNSUPPORTED_ALG` → `verifyEnrollment({publicKeyRaw, credId, rpId, origin, nonce, generation,
signature})` with **the generation you stored** → show the fingerprint → write the row.

On failure return `CKXK_INVALID_CHALLENGE` (unknown / expired / used / wrong kind) or
`CKXK_ASSERTION_INVALID` (signature). Do **not** invent a "this account already has a key" code — it turns
the endpoint into an account-existence oracle. If the user already has an active key and no rotation was
offered, the honest path is UI copy: "this account already has a login key — unbind it on the site, or let
the site issue a rotation QR (generation +1)".

## 4. Login

Pick the credential, generate a fresh 32B `challenge`, and pin `credId` + `generation` **now**:

`{ckxk:'login', v:4, rpId:'app.example.com', origin:'https://app.example.com', sid:'<32B base64url>', challenge:'<32B base64url>', envSig:'<64B base64url>', algs:['ed25519'] }`

Build `M` at mint time and store it in the challenge row; the login/revoke envelope signs the challenge
with an empty `sid`. The im-CryptoKey answers `{ckxk:'login-resp', v:4, kind:2, alg:'ed25519', sid, credId, sig}`.

Then: **claim** `sid` atomically (one `sid`, one claim), check the `credId` matches the one bound to the
challenge, run `verifyAssertion({..., challenge, generation, signature, expectKind: 0x02})` against the
`m` **you stored**, and finally issue **your existing session** — not a new session object, and never the
challenge itself as a token. Missing / expired / used / mismatched `credId` → `CKXK_INVALID_CHALLENGE`;
signature failure → `CKXK_ASSERTION_INVALID`. Never rebuild `M` from client-echoed `rpId` / `origin` /
`generation`, and never split the failure reason further.

## 5. Revoke and rotation

- Routine rotation (we suggest every 180 days): mint an `enroll` payload with `generation = current + 1`;
 when the new row lands, set the old one to `revoked` **in the same transaction**.
- Lost device / restore from backup: require an independent strong re-authentication, then rotate.
 Restoring an old private key is **not** an accepted recovery path.
- User-initiated unbind: mint a `revoke` payload — since v0.5 it names the key, so im-CryptoKey does not
 guess which entry to sign:

`{ckxk:'revoke', v:4, rpId:'app.example.com', origin:'https://app.example.com', algs:['ed25519'], sid, challenge, envSig, credId, generation }`

The reply is `{ckxk:'revoke-resp', v:4, kind:3, sid, credId, sig}`, verified with
`verifyAssertion({expectKind:0x03,...})`. Then set the row to `revoked` and invalidate every unused
challenge for that `credId`. Until you do, im-CryptoKey keeps showing "waiting for RP confirmation".

## Server-side checks you cannot skip

1. **Origin binding** — canonical `https://<lowercase ascii host>[:port]`: no path, query, trailing dot,
  `userinfo`, IP literal, IDN (`xn--` → `CKXK_IDN_UNSUPPORTED`). Pick one spelling (with or without `:443`)
  and keep it byte-identical in payload, `M` and envelope.
2. **Single-use challenges** — claiming a `sid` must be atomic (unique constraint / `SETNX` / KV claim-token
  plus read-back); two concurrent submissions must yield exactly one success.
3. **Generation comes from your database** — for enrollment the base is the **current credential's**
  generation (fall back to the account counter for old rows), never a value echoed by the client.
4. **One active credential per account** — `UNIQUE(user_id) WHERE status='active'`. Rotation is
  `revoke(old) → activate(new)` in one transaction; the old `credId` must fail at once with 403.
5. **Uniform errors** — one generic `CKXK_ASSERTION_INVALID` outward. The `login` payload endpoint is
  unauthenticated and gets scanned, so "no such account", "no active credential", "revoked" and "locked"
  must return byte-identical responses.
6. **No secrets in logs** — never log `challenge`, `sig`, `pub`, `sid` or request bodies on `/ckxk/*`.
7. **Rate limits belong to you** — enrollment 5/hour per account and 20/hour per IP; login assertions
  10/minute per account, 5 failures lock that `credId` for 15 minutes; revoke/rotate 3/day behind strong
  authentication.

## Minimal Node server

Zero dependencies (Node 20 WebCrypto). `db`, `b64u` / `unb64u`, `fail` are yours; the runnable version — console, in-memory tables, single-use challenges, e2e test — is `sample/ckxk-rp-min/`.

```js
import { randomBytes, generateKeyPairSync } from 'node:crypto';
import { importPrivateKeyPkcs8, publicKeyFingerprint, signEnvelope, verifyEnrollment }
 from './vendor/ckxk.esm.js';

const RP_ID = 'app.example.com';
const ORIGIN = 'https://app.example.com';             // one spelling, forever

const { privateKey, publicKey } = generateKeyPairSync('ed25519'); // back this up offline
const rpPriv = await importPrivateKeyPkcs8(privateKey.export({ type: 'pkcs8', format: 'der' }));
const rpPubRaw = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' })).subarray(-32);
console.log('RP fingerprint', await publicKeyFingerprint(rpPubRaw)); // compare on both screens

// mint the enroll payload (inside a strongly authenticated session)
const sid = randomBytes(32);
const nonce = randomBytes(32);                  // enroll: challenge := nonce
const generation = 1;                       // rotation = old + 1
const { signature: envSig } = await signEnvelope(rpPriv, { kind: 0x01, origin: ORIGIN, challenge: nonce, sid });
await db.putChallenge({ sid, kind: 'enroll', userId, nonce, generation, createdAt: Date.now(), maxAgeSec: 600 });
const qr = JSON.stringify({ ckxk: 'enroll', v: 4, rpId: RP_ID, origin: ORIGIN,
 sid: b64u(sid), nonce: b64u(nonce), envSig: b64u(envSig), algs: ['ed25519'], generation });

// handle enroll-resp {ckxk:'enroll-resp',v:4,kind:1,alg,sid,credId,pub,sig}
const chal = await db.takeChallenge(resp.sid);          // atomic claim
if (!chal || chal.kind !== 'enroll') return fail(400, 'CKXK_INVALID_CHALLENGE');
if (resp.alg && resp.alg !== 'ed25519') return fail(400, 'CKXK_UNSUPPORTED_ALG');
const r = await verifyEnrollment({
 publicKeyRaw: unb64u(resp.pub), credId: unb64u(resp.credId), rpId: RP_ID, origin: ORIGIN,
 nonce: chal.nonce, generation: chal.generation, signature: unb64u(resp.sig),
});
if (!r.ok) return fail(401, 'CKXK_ASSERTION_INVALID');
// show publicKeyFingerprint(unb64u(resp.pub)), let the user confirm, then insert the row
```

## Errors your code will see

| HTTP | `code` | When |
| --- | --- | --- |
| 400 | `CKXK_INVALID_CHALLENGE` | challenge / `sid` missing, expired, used, or not matching `credId` |
| 400 | `CKXK_UNSUPPORTED_ALG` | the client's `alg` is outside your supported set |
| 401 | `CKXK_ASSERTION_INVALID` | signature did not verify — **also covers** unknown / revoked / superseded credentials (see below) |
| 409 | `CKXK_STALE_GENERATION` | generation behind — probably rotated elsewhere |
| 429 | `CKXK_RATE_LIMITED` | over limit / locked out |

### One failure code, on purpose

Every "this assertion does not prove a live credential" outcome returns **the same**
`401 CKXK_ASSERTION_INVALID`: unknown `credId`, revoked credential, superseded credential, bad signature.
The reason belongs in your server log, never in the response.

Why: `credId` is attacker-chosen input. If `404` meant "no such credential" and `403` meant
"revoked", anyone could walk the id space and learn which accounts exist and which devices were
recently unlinked. The only place a distinct code is fine is an endpoint that takes **no client-supplied
`credId`** (e.g. "list my credentials"), where there is nothing to probe.

The one thing you *should* surface is UX: if the user's own key was just revoked on another device, tell
them in your UI — you know it from that session, not from a distinguishable error code.

## What you may and may not claim

You may say: the credential never leaves the device (non-extractable mode); a breach of your database
cannot forge a login; replay and cross-site reuse are blocked; phishing is blunted because the signature
binds the canonical origin and the user checks the domain. You may not say: that this implements
Passkey/WebAuthn or is equivalent to it, that it stays safe under live relay, that compromise is
impossible, or that it is rollback-proof without a trusted baseline. Residual risk: a user can be tricked
into signing a real site's challenge in im-CryptoKey and relaying the result to that site — common to every
scheme the browser itself does not enforce.

## Further reading and self-check

- Full RP guide (this page, in depth): https://cryptokey.im/ckx/key/rp.md
- Frozen byte format: https://cryptokey.im/ckx/key/spec.md
- QR payloads and the `CKXKE1` envelope: https://cryptokey.im/ckx/key/payloads.md
- Pitfalls (symptom → cause → fix): https://cryptokey.im/ckx/key/pitfalls.md
- Frozen vectors: https://cryptokey.im/ckx/key/vectors/ckxk-v1.json
- SDK and hashes: https://cryptokey.im/ckx/key/sdk/ckxk.esm.js · `.../sdk/MANIFEST.json`
- Self-test: `node tools/ckxk-selftest.mjs --vectors` · `--probe https://your.site`
- Minimal reference server: `sample/ckxk-rp-min/`

Integration order that works: pair → enroll (`generation=1`, add) → login → enroll on a second device (`generation=1`, add — first key must keep working) → replace (`replaces:'<old credId>'`, only that key dies) → revoke a member from another device (requires a TOTP code) → last key + no TOTP is an explicit account destruction, not a 409.
