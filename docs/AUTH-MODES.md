# Two sign-in methods, one account: TOTP + key login (reference design)

This is the **account-level** companion of [`BUILD-A-CLIENT.md`](BUILD-A-CLIENT.md). That document
explains how to build the client. This one answers a different question:

> *If a platform accepts both classic TOTP and key login, how should the account choose? And what
> breaks when users are allowed to pick only one?*

We run this design in production at `https://cryptokey.im` (`/key/` and the account panel). It is
published as a **reference instance**, not as a specification you must follow verbatim — but every
invariant in §4 was learned by breaking it first.

> **The client is not part of this publication.** The reference im-CryptoKey PWA is a signed artifact at
> `https://cryptokey.im/key/`, not open source. Integrators accept assertions server-side; users scan
> the QR with that PWA. If you intend to build your own client, read
> [`BUILD-A-CLIENT.md`](BUILD-A-CLIENT.md) first — it is a specification, not a head start.

---

## 1. The three account states

A user does not "have a method". A user has an **allowed-method** setting:

| `auth_mode` | TOTP seed | Key credential | Who can sign in |
| --- | --- | --- | --- |
| `totp` | present | revoked | authenticator app only |
| `both` (default) | present | active | either one |
| `im-CryptoKey` | **deleted** | active | key login only, plus one-time recovery codes |

`both` is the recommended default. It is the only state where losing either device is survivable
without a support ticket.

Two implementation notes that matter more than they look:

- **`im-CryptoKey` really deletes the TOTP seed.** Do not set it to `null` / `""`. A blank field is
 indistinguishable from "TOTP broken" and some code paths will happily accept it.
- **`totp` really revokes the credential** (`status: "revoked"` plus a reason field). Flipping a
 boolean while the old public key still verifies is not a mode change, it is a lie.

## 2. Transition matrix

| From → To | Preconditions | Side effects |
| --- | --- | --- |
| any → `both` | TOTP seed present **and** an active credential | none (idempotent) |
| `totp` → `im-CryptoKey` | active credential | issue recovery codes if none left, then delete TOTP seed |
| `both` → `im-CryptoKey` | active credential | same as above (irreversible: requires explicit ack) |
| `both` → `totp` | TOTP seed present | revoke credential, keep seed |
| `im-CryptoKey` → `totp` | — | **refused**: the seed is gone; there is nothing to fall back to |
| `im-CryptoKey` → `both` | — | **refused** for the same reason |

A `im-CryptoKey`-only account can only leave that state by re-enrolling TOTP through a recovery flow, or by
creating a new account. Say so in the UI before the user commits — not afterwards.

## 2.1 Disabling a method is a destructive act, so re-authenticate for it

Every transition that removes a method is a write to the account's *survivability*, so treat it as a
fresh authentication instead of a settings toggle:

- **Require the current TOTP code at the moment of the switch.** Not a password, not a checkbox —
 the live 6-digit code. For a `im-CryptoKey`-only account there is no code to check, so that direction has
 to be proved by a signature from the key being revoked.
- **Refuse the request when the proof is missing**, with distinct codes so the UI can explain
 (`CONFIRM_CODE_REQUIRED` vs `TOTP_INVALID`) instead of one generic "save failed".
- **A boolean acknowledgement alone is worthless** (a script sets it in one line). Keep it for the
 irreversible-seed case as a second gate, never as the only gate.
- **The last method is allowed to be removed, but only on purpose.** Do not "protect" the user by
 hard-refusing it: the people who reach that button will conclude the app is broken and file a
 ticket. Make it explicit instead (red panel, a countdown that keeps the confirm button disabled
 for a few seconds, then the code).

## 2.2 `none`: the account exists but cannot sign in

Removing the last method lands the account in a fourth state, `none`. It is not `deleted` and it is
not an error state:

| What | After `none` |
| --- | --- |
| credential | `revoked`, reason `account_destroyed`; active pointer cleared, generation bumped |
| TOTP seed | **deleted** (not blanked) |
| recovery codes | **deleted** — leaving them is a backdoor: a code buys a new key and the login is back |
| account record | kept: nickname, plan, orders, licences, `destroyed_at` timestamp |
| nickname | still owned by this account; do not free it for reuse |
| sign-in | by code → a dedicated `account_locked` (403), not "wrong code"; by key → no active credential |
| recovery | operator action only |

Two rules about how you *talk* about `none`:

1. **The UI must not advertise the operator path.** Say "this account can no longer sign in", full
  stop. Telling the user "support can restore it" turns a deliberate, irreversible act into an
  invitation to ask support to undo it.
2. **The operator path must actually exist** — or `none` becomes data loss. In our console it is a
  "rebind authenticator" action that mints a fresh seed, clears `key_only`, restores an `auth_mode`
  that matches whether an active credential is left, and clears `destroyed_at`.

Write the deletion of recovery codes *after* the credential revoke succeeds, in the same request, and
audit the whole thing (`keylogin.destroy`) — otherwise you cannot answer "did this user self-destruct
or was it a bug?".

## 3. Where users enter this state

Registration and the account panel are two doors to the same setting, and they must not disagree:

- Registration offers "authenticator app" or "key login only". The second option creates the account
 **without** a TOTP seed from the first byte, so there is never a window where the account is
 half-provisioned.
- After login, the account panel lets the user bind the *other* method and then pick a mode. Binding
 the missing method is a prerequisite, so the UI disables the impossible options instead of letting
 the user submit and read a `400`.

## 4. Invariants (each one is a past incident)

1. **Reading the mode requires a session.** Otherwise `POST …/auth-mode {nickname}` answers "is this
  a key-login account?" for any nickname = account enumeration oracle. Same rule as the login error
  codes: one unified response for "not your account" and "no such account".
2. **Recovery codes are issued *before* the TOTP seed is deleted.** Reverse that order and a failed
  write between the two steps leaves an account with no second factor and no recovery path. Persist
  the codes, re-read them, and only then drop the seed.
3. **Recovery codes are shown exactly once.** Store only a hash (SHA-256 of the normalized code) and
  return the plaintext in the response that created them. Ten codes is a good number: enough to
  survive a few lost phones, few enough that users actually copy them.
4. **The TOTP seed must be removed inside a read-modify-write, not by writing a whole user object.**
  The account record is shared with plan, session and admin state. Blunt writes silently resurrect
  an old seed an operator just reset — which is exactly the seed an attacker may already know.
5. **Mode changes are audited** (`from → to`, plus whether recovery codes were issued or the
  credential was revoked). Never log seeds, codes or their hashes.
6. **Rate-limit the endpoint in both directions** (read and write). It is low-frequency by nature;
  the limit exists to stop a stolen session from toggling modes to strand the owner.
7. **Idempotency:** re-submitting the current mode must return success without issuing new codes and
  without touching state, or double-taps eat a user's recovery codes.

## 5. What the login endpoints must check

The mode setting is only real if every entry point honours it:

- Password/TOTP endpoint: if the account has no TOTP seed, return a distinct "key-only" code so the
 UI can point the user at the right button — but **not** before credentials are otherwise valid.
- Key-login verification: a credential must be `status: "active"`. Revocation on mode change gives
 you this for free; do not add a second, easier-to-forget check.
- Recovery endpoint: one-time consumption of a code, atomic (compare-and-delete semantics), and the
 same unified error for "wrong code" and "no such account".

## 6. Interop notes for third-party RPs

- **You do not have to copy our UI.** Copy the state machine (§1–§2) and the invariants (§4).
 Everything else — layout, copy, code length — is yours.
- **Do not invent "this account already has a key" as a distinct error code.** It is the single most
 tempting shortcut and it hands out a credential oracle. Put the guidance in UI copy on an
 already-authenticated screen instead.
- **Never claim passkey equivalence.** This is a signed-challenge scheme with device-held keys. It
 is not WebAuthn, it is not attestation, and it is not phishing-proof: a look-alike domain that the
 user scans into their client is still a look-alike domain. Mitigation is a domain check in the
 client at pairing time (see `BUILD-A-CLIENT.md` §2.3), not magic.
- **Recovery codes are part of the product**, not a nice-to-have. Any design that allows a
 key-only account without printed recovery codes will eventually lose an account permanently —
 including one of yours.

## 7. Reference instance

| Piece | Where |
| --- | --- |
| Endpoint shape | `POST /api/keylogin/auth-mode` with `{ action: "get" \| "set", target, ackIrreversible }` |
| Credential lifecycle | `docs/zh/rp.md` §6 (enroll / revoke / recover) |
| Client implementation | `BUILD-A-CLIENT.md` §2 |
| Wire formats | `docs/zh/payloads.md` |
| Live example | create an account at `https://cryptokey.im/?tab=passwords`, then open the account panel |

Our own web app source, backend Functions and admin console are private. The design above is
deliberately complete enough to rebuild the behaviour without them; if something is missing, that is
a documentation bug — open an issue.
