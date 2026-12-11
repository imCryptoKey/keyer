/*! @cryptokey/ckxk v0.1.0 — CKX-K reference implementation (protocol v0.4)
 *  Served as a static ESM so integrators can `import` it without npm.
 *  Integrity: /ckx/key/sdk/MANIFEST.json · Docs: /ckx/key/rp.md
 *  Zero dependencies. WebCrypto only (browser or Node >= 20).
 */

// packages/ckxk/src/index.js
var PROTO_VER = 4;
var MAGIC = "CKXK1";
var ENVELOPE_MAGIC = "CKXKE1";
var KIND = Object.freeze({ enroll: 1, login: 2, revoke: 3 });
var enc = new TextEncoder();
function f(bytes) {
  if (bytes.length > 4294967295) throw new CkxkError("CKXK_FIELD_TOO_LONG");
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}
var U64_MAX = 0xffffffffffffffffn;
function fU64(n) {
  let big;
  try {
    big = typeof n === "bigint" ? n : BigInt(n);
  } catch {
    throw new CkxkError("CKXK_BAD_GENERATION");
  }
  if (typeof n === "number" && !Number.isInteger(n)) throw new CkxkError("CKXK_BAD_GENERATION");
  if (big < 0n || big > U64_MAX) throw new CkxkError("CKXK_BAD_GENERATION");
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, big, false);
  return f(b);
}
function concat(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}
function buildM({ kind, rpId, origin, credId, challenge, generation }) {
  assertKind(kind);
  if (typeof rpId !== "string" || rpId.length === 0) throw new CkxkError("CKXK_BAD_RPID");
  assertOrigin(origin, rpId);
  assertBytes(credId, 16, "CKXK_BAD_CREDID");
  assertBytes(challenge, 32, "CKXK_BAD_CHALLENGE");
  return concat([
    enc.encode(MAGIC),
    new Uint8Array([0]),
    new Uint8Array([PROTO_VER]),
    new Uint8Array([kind]),
    f(enc.encode(rpId)),
    f(enc.encode(origin)),
    f(credId),
    f(challenge),
    fU64(generation)
  ]);
}
function parseM(m) {
  let off = 0;
  const take = (n) => {
    if (off + n > m.length) throw new CkxkError("CKXK_M_TRUNCATED");
    const s = m.subarray(off, off + n);
    off += n;
    return s;
  };
  const magic = new TextDecoder().decode(take(5));
  if (magic !== MAGIC) throw new CkxkError("CKXK_M_BAD_MAGIC");
  const domain = take(1)[0];
  if (domain !== 0) throw new CkxkError("CKXK_M_BAD_DOMAIN");
  const ver = take(1)[0];
  if (ver !== PROTO_VER) throw new CkxkError("CKXK_M_BAD_VERSION");
  const kind = take(1)[0];
  assertKind(kind);
  const readField = () => {
    const lenBuf = take(4);
    const len = new DataView(lenBuf.buffer, lenBuf.byteOffset, 4).getUint32(0, false);
    return take(len);
  };
  const rpId = new TextDecoder().decode(readField());
  const origin = new TextDecoder().decode(readField());
  const credId = readField();
  const challenge = readField();
  const genField = readField();
  if (genField.length !== 8) throw new CkxkError("CKXK_M_BAD_GENERATION");
  const generation = new DataView(genField.buffer, genField.byteOffset, 8).getBigUint64(0, false);
  if (off !== m.length) throw new CkxkError("CKXK_M_TRAILING_BYTES");
  assertBytes(credId, 16, "CKXK_BAD_CREDID");
  assertBytes(challenge, 32, "CKXK_BAD_CHALLENGE");
  if (!isAscii(rpId) || !isAscii(origin)) throw new CkxkError("CKXK_M_NON_ASCII");
  assertOrigin(origin, rpId);
  return { kind, rpId, origin, credId, challenge, generation, ver };
}
function buildEnvelope({ kind, origin, challenge, sid }) {
  assertKind(kind);
  assertOrigin(origin);
  assertBytes(challenge, 32, "CKXK_BAD_CHALLENGE");
  const sidBytes = sid ?? new Uint8Array(0);
  if (!(sidBytes instanceof Uint8Array)) throw new CkxkError("CKXK_BAD_SID");
  if (kind === KIND.enroll && sidBytes.length !== 32) throw new CkxkError("CKXK_BAD_SID");
  if (kind !== KIND.enroll && sidBytes.length !== 0) throw new CkxkError("CKXK_BAD_SID");
  return concat([
    enc.encode(ENVELOPE_MAGIC),
    new Uint8Array([0]),
    new Uint8Array([PROTO_VER]),
    new Uint8Array([kind]),
    f(enc.encode(origin)),
    f(challenge),
    f(sidBytes)
  ]);
}
var HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
var isAscii = (s) => /^[\x20-\x7e]*$/.test(s);
var ORIGIN_RE = /^https:\/\/([^/?#@:]+)(?::(\d{1,5}))?$/;
function assertOrigin(origin, rpId) {
  if (typeof origin !== "string") throw new CkxkError("CKXK_BAD_ORIGIN");
  if (!isAscii(origin)) throw new CkxkError("CKXK_BAD_ORIGIN");
  if (origin !== origin.toLowerCase() && !origin.startsWith("https://")) throw new CkxkError("CKXK_BAD_ORIGIN");
  const m = ORIGIN_RE.exec(origin);
  if (!m) throw new CkxkError("CKXK_BAD_ORIGIN");
  const [, host, portStr = "443"] = m;
  if (portStr.length > 1 && portStr.startsWith("0")) throw new CkxkError("CKXK_BAD_ORIGIN");
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new CkxkError("CKXK_BAD_ORIGIN");
  if (/^\[/.test(host) || /\d+\.\d+\.\d+\.\d+/.test(host) || host.includes(":")) throw new CkxkError("CKXK_BAD_ORIGIN");
  if (!HOST_RE.test(host)) throw new CkxkError("CKXK_BAD_ORIGIN");
  if (host.split(".").some((l) => l.startsWith("xn--"))) throw new CkxkError("CKXK_IDN_UNSUPPORTED");
  if (rpId !== void 0 && rpId !== host) throw new CkxkError("CKXK_ORIGIN_RPID_MISMATCH");
  return { host, port };
}
function assertKind(kind) {
  if (kind !== KIND.enroll && kind !== KIND.login && kind !== KIND.revoke) throw new CkxkError("CKXK_BAD_KIND");
}
function assertBytes(v, len, code) {
  if (!(v instanceof Uint8Array) || v.length !== len) throw new CkxkError(code);
}
var CkxkError = class extends Error {
  constructor(code, detail) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "CkxkError";
    this.code = code;
  }
};
var subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new CkxkError("CKXK_NO_WEBCRYPTO");
  return s;
};
async function importPublicKey(raw32) {
  assertBytes(raw32, 32, "CKXK_BAD_PUBLIC_KEY");
  return subtle().importKey("raw", raw32, { name: "Ed25519" }, true, ["verify"]);
}
async function importPrivateKeyPkcs8(pkcs8) {
  return subtle().importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
}
async function signM(privateKey, m) {
  return new Uint8Array(await subtle().sign({ name: "Ed25519" }, privateKey, m));
}
async function verifyM(publicKey, m, signature) {
  try {
    return await subtle().verify({ name: "Ed25519" }, publicKey, signature, m);
  } catch {
    return false;
  }
}
async function signEnrollment({ privateKey, credId, rpId, origin, nonce, generation = 1 }) {
  const m = buildM({ kind: KIND.enroll, rpId, origin, credId, challenge: nonce, generation });
  return { m, signature: await signM(privateKey, m) };
}
async function signLogin({ privateKey, credId, rpId, origin, challenge, generation = 1 }) {
  const m = buildM({ kind: KIND.login, rpId, origin, credId, challenge, generation });
  return { m, signature: await signM(privateKey, m) };
}
async function signRevoke({ privateKey, credId, rpId, origin, challenge, generation }) {
  const m = buildM({ kind: KIND.revoke, rpId, origin, credId, challenge, generation });
  return { m, signature: await signM(privateKey, m) };
}
async function signEnvelope(privateKey, fields) {
  const e = buildEnvelope(fields);
  return { e, signature: await signM(privateKey, e) };
}
async function verifyEnvelope(publicKeyRaw, fields, signature) {
  let e;
  try {
    e = buildEnvelope(fields);
  } catch (err) {
    return { ok: false, code: err.code ?? "CKXK_ENVELOPE_INVALID" };
  }
  const key = await importPublicKey(publicKeyRaw);
  const ok = await verifyM(key, e, signature);
  return ok ? { ok: true } : { ok: false, code: "CKXK_ENVELOPE_INVALID" };
}
var B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32(bytes) {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) {
    value = value << 8 | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[value >>> bits - 5 & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[value << 5 - bits & 31];
  return out;
}
async function publicKeyFingerprint(raw32) {
  assertBytes(raw32, 32, "CKXK_BAD_PUBLIC_KEY");
  const digest = new Uint8Array(await subtle().digest("SHA-256", raw32));
  const b32 = base32(digest).slice(0, 8);
  return `${b32.slice(0, 4)}-${b32.slice(4)}`;
}
async function verifyAssertion({
  publicKeyRaw,
  credId,
  rpId,
  origin,
  challenge,
  generation,
  signature,
  expectKind = KIND.login
}) {
  let m;
  try {
    m = buildM({ kind: expectKind, rpId, origin, credId, challenge, generation });
  } catch (e) {
    return { ok: false, code: e.code ?? "CKXK_M_INVALID" };
  }
  const key = await importPublicKey(publicKeyRaw);
  const ok = await verifyM(key, m, signature);
  return ok ? { ok: true } : { ok: false, code: "CKXK_ASSERTION_INVALID" };
}
async function verifyEnrollment({ publicKeyRaw, credId, rpId, origin, nonce, generation = 1, signature }) {
  return verifyAssertion({ publicKeyRaw, credId, rpId, origin, challenge: nonce, generation, signature, expectKind: KIND.enroll });
}
var src_default = {
  PROTO_VER,
  MAGIC,
  ENVELOPE_MAGIC,
  KIND,
  buildM,
  parseM,
  assertOrigin,
  buildEnvelope,
  importPublicKey,
  importPrivateKeyPkcs8,
  signM,
  verifyM,
  signEnrollment,
  signLogin,
  signRevoke,
  signEnvelope,
  verifyEnvelope,
  verifyAssertion,
  verifyEnrollment,
  base32,
  publicKeyFingerprint,
  CkxkError
};
export {
  CkxkError,
  ENVELOPE_MAGIC,
  KIND,
  MAGIC,
  PROTO_VER,
  assertOrigin,
  base32,
  buildEnvelope,
  buildM,
  src_default as default,
  importPrivateKeyPkcs8,
  importPublicKey,
  parseM,
  publicKeyFingerprint,
  signEnrollment,
  signEnvelope,
  signLogin,
  signM,
  signRevoke,
  verifyAssertion,
  verifyEnrollment,
  verifyEnvelope,
  verifyM
};
