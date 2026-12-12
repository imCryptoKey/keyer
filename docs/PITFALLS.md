# CKX-K pitfalls — symptom → cause → fix

> For third parties who finished an RP against `rp.md` and are now debugging.
> **Every row below is a real failure from our own RP between v1.6.22 and v1.6.51 — not a theoretical
> review.** Field names, error codes and constants are the ones you will see on the wire.
> Chinese original: `docs/zh/pitfalls.md`.
> Self-check: `node tools/ckxk-selftest.mjs --vectors` (frozen vectors, offline) and `--probe <url>`.

Rows are grouped by the layer you are most likely to be debugging. Each row is one line of
**symptom → cause → fix**, and every fix is what we actually shipped.

## A. Challenges and freshness

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 1 | A challenge fails with `CKXK_INVALID_CHALLENGE` right after it was minted — or it never expires | `createdAt` was stored as an ISO string (`new Date().toISOString()`); subtracting `Date.now()` gives `NaN`, and `NaN > maxAge` is always `false` | Store `Date.now()` (number, milliseconds) and reject with an explicit `if (!Number.isFinite(createdAt) \|\| now - createdAt > maxAgeMs)`. Never rely on implicit NaN comparison. |
| 2 | The QR code still shows 7 minutes left, but redeeming returns `invalid_challenge` | The storage TTL (`expiresInSec`) was raised from 180s to 600s while redemption still tested 180s — half the change landed | Write `maxAgeSec` into the challenge row and prefer it at redemption; define both constants in one place and change them together. Air-gapped hand-off wants 600s on both sides. |
| 3 | The same `login-resp` succeeds twice, or two concurrent requests both pass | `get` → verify → `delete` is not atomic, and KV has no CAS | Claim atomically: unique-constraint insert, or `SET claimed:<sid> 1 NX EX 600`, or (KV) write `claimed:<sid>` with a random token, read it back to confirm it is yours, then verify; on verification failure still mark it used. Test: two `Promise.all` submissions of one `sid`, exactly one success. |

## B. Payloads, envelopes, origin

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 4 | The im-CryptoKey reports "envelope verification failed", or your `envSig` never matches im-CryptoKey's | `sid` was pushed into the login/revoke envelope. Only **enrollment** (`kind=0x01`) signs `sid`; login/revoke must carry an empty `sid` (length prefix `0`) | Sign `{kind: 0x02, origin, challenge, sid: new Uint8Array(0)}`. `sid` exists only in payload JSON and response JSON, to be claimed once. Memory aid: envelope = version + purpose + origin + challenge (+ `sid` for enrollment); `M` = … + `rpId` + `credId` + `generation`. |
| 5 | An `enroll-resp` pasted into the page decodes to garbage or a wrong length | The response was treated as binary needing another base64 pass, or an already-string `sid` was encoded again | The response is **plain JSON text** whose fields are already unpadded base64url. `JSON.parse` it directly; for URLs use `encodeURIComponent`, not base64. The QR payload is plain JSON too. |
| 6 | The offline single-file im-CryptoKey opens, but login fails silently or "succeeds" without redeeming | `file://` has `Origin: null`, and the code contained "skip the check when origin is empty" — which voids origin binding entirely | `file://` requires the RP-signed `CKXKE1` envelope (`envSig`), verified with the RP public key obtained from a separate pairing; reject anything without `envSig`. `http://` is not supported at all. |
| 7 | Users on an internationalised domain are rejected with `CKXK_IDN_UNSUPPORTED` | Fake A-labels cannot be distinguished from real ones, so v0.4/v0.5 do not support IDN | Use a plain ASCII login domain (e.g. `login.example.com`). Do **not** convert Unicode domains to punycode on the server "for the user" — that is exactly the phishing surface. |
| 8 | A security review calls it CSRF-style login forgery | The `Origin` request header was treated as proof of identity | `Origin` is an admission filter only (not on the allowlist → reject); identity comes from signature verification plus your own session cookie/token. `sid` and `challenge` are minted server-side and bound to the account; never accept an account id from the client. |

## C. Credentials, rotation, revoke

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 9 | After a device change the old device still logs in — or the new key enrolls but login always fails | Rotation inserted a new row without revoking the old, or login picked "the first" credential by `user_id` | `UNIQUE(user_id) WHERE status='active'`; rotate as `revoke(old) → activate(new)` with `generation = old + 1` in one transaction; resolve the credential by `credId` and check `cred.user_id` against the active pointer. Verify: old `credId` must stop working immediately — and it must fail with the **same** `401 CKXK_ASSERTION_INVALID` as any other bad assertion (a distinct 403 tells an attacker the device was unlinked). |
| 10 | The second enrollment (rotation) always returns `CKXK_STALE_GENERATION`, or the signature will not verify | Two generation fields were mixed up: account-level `generation` (fencing/audit) and `credGeneration` (the live credential). The payload must use **the credential's** generation `+ 1` | `const base = credGeneration ?? generation ?? 0; const next = base + 1;` — write `next` into payload and challenge row, verify with the stored value. Carry `generation` as bigint/string, not a JS number above `2^53`. If no rotation was offered im-CryptoKey signs `generation=1`, verification fails and you may only answer the generic 401 — so the page must offer "unbind, or request a rotation QR (generation +1)". |
| 11 | A user revokes and immediately rotates, and the new key shows up as revoked | Unbind did "set `cred=revoked`, then unconditionally `acct.activeCredId=null`"; a rotation landing in between wrote the new pointer, then the unconditional clear wiped it | Clear pointers conditionally (`if (acct.activeCredId === revokingCredId) clear`) and update field-level, never read-object → edit → write-back. In a KV mutator, `return null` to abort when the precondition fails — never `return {...cur}`, which writes the stale snapshot back. |
| 12 | After the user hits "cancel" the account is half-bound: a `credId` with no public key, or a permanent "pending revoke" | The multi-step write (challenge → credential → pointer → audit) ran only the first steps | Put challenge/row/pointer in one transaction (or one `Promise.all` with reverse-order compensation). While a revoke is unconfirmed the UI must show "waiting for RP confirmation" and must not mark the key usable. |

## D. Errors, logs, copy

| # | Symptom | Cause | Fix |
| --- | --- | --- | --- |
| 13 | An audit finds full signatures or challenges in your logs | Verbose logging or an error reporter captured request bodies | Log only the first 8 characters of `credId`, the result code, time and an IP prefix. Filter request bodies explicitly in error reporting; do not collect bodies on `/ckxk/*` at all. |
| 14 | Literal `**bold**` asterisks appear in your admin or page copy | React renders `{text}` as plain text; Markdown is not parsed | Keep `**` out of UI strings; use a full sentence or a dedicated emphasis element. |

## Pre-launch checklist

Tick all of these before calling the integration done:

1. `buildM` reproduces the frozen vectors byte for byte (`--vectors` all PASS).
2. `origin` keeps one spelling (with or without `:443`) and is byte-identical in payload, `M` and envelope.
3. The challenge row has `maxAgeSec` paired with the storage TTL, and `createdAt` is numeric milliseconds.
4. Two concurrent submissions of one `sid` yield exactly one success.
5. One active credential per account (`UNIQUE(user_id) WHERE status='active'`, rotation in a transaction).
6. After rotation the old `credId` is 403 at once.
7. After revoke the old `credId` is 403 at once and every unused challenge for it is dead.
8. Login failures are uniformly `CKXK_ASSERTION_INVALID` outward, with no sub-reason.
9. `/ckxk/*` never feeds request bodies into logs or error reporting.
10. A `file://` payload without `envSig` is rejected.

## Symptom → error code index

| What you see | Row |
| --- | --- |
| `CKXK_INVALID_CHALLENGE` on a fresh challenge | A1, A2 |
| `invalid_challenge` for a response the user just pasted | A2 |
| Two successes for one `sid` | A3 |
| Envelope verification failure on im-CryptoKey side | B4 |
| `enroll-resp` that will not parse / wrong byte lengths | B5 |
| Silent `file://` failure | B6 |
| `CKXK_IDN_UNSUPPORTED` | B7 |
| `CKXK_STALE_GENERATION` on rotation | C10 |
| Old key still works after rotation or revoke | C9, C11 |
| Account stuck in half-bound / pending state | C12 |
