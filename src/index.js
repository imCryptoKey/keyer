/**
 * @cryptokey/ckxk — CKX-K 协议 v0.4 参考实现
 *
 * 范围（刻意最小）：
 *  - `M` 的字节编码/解析（冻结规范，见 docs/zh/spec.md §3）
 *  - `origin` 规范式的严格校验（拒绝 IP 字面量、userinfo、尾点、前导零端口、非 https、带路径）
 *  - Ed25519 签名/验签（WebCrypto，零依赖）
 *  - 注册/登录/撤销三态的**校验方**（RP 侧）与**签名方**（Keyer 侧）薄封装
 *
 * 明确不做：UI、存储、备份容器、网络传输、TOTP 兼容。
 * 安全声明：本库不提供"绝对安全"保证；它只保证**字节一致**与**拒绝不合规输入**。
 */

export const PROTO_VER = 0x04;
export const MAGIC = 'CKXK1';
/** F1 气隙信封（RP 私钥签名，见协议 §6）："CKXKE1"(6) ‖ 0x00 ‖ ver ‖ kind ‖ f(origin) ‖ f(challenge) ‖ f(sid) */
export const ENVELOPE_MAGIC = 'CKXKE1';
export const KIND = Object.freeze({ enroll: 0x01, login: 0x02, revoke: 0x03 });

const enc = new TextEncoder();

/* ------------------------------------------------------------------ 字节编码 */

function f(bytes) {
  if (bytes.length > 0xffffffff) throw new CkxkError('CKXK_FIELD_TOO_LONG');
  const out = new Uint8Array(4 + bytes.length);
  new DataView(out.buffer).setUint32(0, bytes.length, false);
  out.set(bytes, 4);
  return out;
}

const U64_MAX = 0xffffffffffffffffn;

/** generation：接受 number 或 bigint，内部一律 BigInt，覆盖完整 u64 区间（避免 2^53 精度塌陷）。 */
function fU64(n) {
  let big;
  try { big = typeof n === 'bigint' ? n : BigInt(n); } catch { throw new CkxkError('CKXK_BAD_GENERATION'); }
  if (typeof n === 'number' && !Number.isInteger(n)) throw new CkxkError('CKXK_BAD_GENERATION');
  if (big < 0n || big > U64_MAX) throw new CkxkError('CKXK_BAD_GENERATION');
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, big, false);
  return f(b);
}

function concat(parts) {
  const total = parts.reduce((n, p) => n + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.length; }
  return out;
}

/**
 * 构建签名对象 M。
 * M = "CKXK1"(5) ‖ 0x00 ‖ ver(1) ‖ kind(1) ‖ f(rpId) ‖ f(origin) ‖ f(credId) ‖ f(challenge) ‖ f(generation)
 */
export function buildM({ kind, rpId, origin, credId, challenge, generation }) {
  assertKind(kind);
  if (typeof rpId !== 'string' || rpId.length === 0) throw new CkxkError('CKXK_BAD_RPID');
  assertOrigin(origin, rpId);
  assertBytes(credId, 16, 'CKXK_BAD_CREDID');
  assertBytes(challenge, 32, 'CKXK_BAD_CHALLENGE');
  return concat([
    enc.encode(MAGIC),
    new Uint8Array([0x00]),
    new Uint8Array([PROTO_VER]),
    new Uint8Array([kind]),
    f(enc.encode(rpId)),
    f(enc.encode(origin)),
    f(credId),
    f(challenge),
    fU64(generation),
  ]);
}

/** 严格解析 M（只用于互操作调试；验签走 verifyAssertion）。 */
export function parseM(m) {
  let off = 0;
  const take = (n) => {
    if (off + n > m.length) throw new CkxkError('CKXK_M_TRUNCATED');
    const s = m.subarray(off, off + n);
    off += n;
    return s;
  };
  const magic = new TextDecoder().decode(take(5));
  if (magic !== MAGIC) throw new CkxkError('CKXK_M_BAD_MAGIC');
  const domain = take(1)[0];
  if (domain !== 0x00) throw new CkxkError('CKXK_M_BAD_DOMAIN');
  const ver = take(1)[0];
  if (ver !== PROTO_VER) throw new CkxkError('CKXK_M_BAD_VERSION');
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
  if (genField.length !== 8) throw new CkxkError('CKXK_M_BAD_GENERATION');
  const generation = new DataView(genField.buffer, genField.byteOffset, 8).getBigUint64(0, false); // BigInt，禁止 Number() 截断
  if (off !== m.length) throw new CkxkError('CKXK_M_TRAILING_BYTES'); // 精确长度
  assertBytes(credId, 16, 'CKXK_BAD_CREDID');
  assertBytes(challenge, 32, 'CKXK_BAD_CHALLENGE');
  // 文本字段必须为纯 ASCII，且 origin 必须再次通过规范式校验（不接受"解码时宽松、验签时严格"的错位）
  if (!isAscii(rpId) || !isAscii(origin)) throw new CkxkError('CKXK_M_NON_ASCII');
  assertOrigin(origin, rpId);
  return { kind, rpId, origin, credId, challenge, generation, ver };
}

/**
 * 构建 F1 信封签名对象 E。
 * E = "CKXKE1"(6) ‖ 0x00 ‖ ver(1) ‖ kind(1) ‖ f(origin) ‖ f(challenge) ‖ f(sid)
 *  - 注册（kind=0x01）：sid 必须 32B（与 `M` 一样，challenge := nonce）
 *  - 登录/撤销：sid 传空 Uint8Array（长度前缀 0）
 * 用途：`file://` / 气隙场景下，Keyer 用**独立配对**的 RP 公钥验签，确认本次 origin+challenge 确由该 RP 签发，
 * 避免「二维码自报来源」。
 */
export function buildEnvelope({ kind, origin, challenge, sid }) {
  assertKind(kind);
  assertOrigin(origin);
  assertBytes(challenge, 32, 'CKXK_BAD_CHALLENGE');
  const sidBytes = sid ?? new Uint8Array(0);
  if (!(sidBytes instanceof Uint8Array)) throw new CkxkError('CKXK_BAD_SID');
  if (kind === KIND.enroll && sidBytes.length !== 32) throw new CkxkError('CKXK_BAD_SID');
  if (kind !== KIND.enroll && sidBytes.length !== 0) throw new CkxkError('CKXK_BAD_SID');
  return concat([
    enc.encode(ENVELOPE_MAGIC),
    new Uint8Array([0x00]),
    new Uint8Array([PROTO_VER]),
    new Uint8Array([kind]),
    f(enc.encode(origin)),
    f(challenge),
    f(sidBytes),
  ]);
}

/* ------------------------------------------------------------------ origin 规范式 */

const HOST_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const isAscii = (s) => /^[\x20-\x7e]*$/.test(s);
// 端口可省略（默认 443）：绝大多数站点是 `https://example.com`，不带显式端口。
const ORIGIN_RE = /^https:\/\/([^/?#@:]+)(?::(\d{1,5}))?$/;

/**
 * 唯一可接受的 origin 形式：`https://<punycode 小写 host>:<port>`
 * 拒绝：缺端口、前导零端口、IP 字面量(含 IPv6)、userinfo、host 尾点、非 https、路径/查询/片段、大写 scheme。
 */
/**
 * 校验 `origin` 规范式，返回 `{host, port}`。规则与 `docs/zh/spec.md` §3.2 逐条对齐：
 *  - 强制 `https://`；
 *  - 端口**可省略，省略即 443**；显式写 `:443` 与省略**语义等价**（本函数不归一化字符串，也不改写返回值之外的任何东西）；
 *    但调用方必须**选定一种写法并在载荷 / `M` / 信封三处逐字节相同** —— 等价的是语义，不是字节。
 *  - 端口 `1–65535` 十进制、无前导零（`0443` 拒）；
 *  - host 必须是小写 DNS A-label：拒绝 IP 字面量（含 IPv6）、userinfo、尾点、单标签、IDN（`xn--`）；
 *  - 无尾斜杠、无路径/查询/片段；`rpId` 传入时必须是**同一个** host 字符串。
 */
export function assertOrigin(origin, rpId) {
  if (typeof origin !== 'string') throw new CkxkError('CKXK_BAD_ORIGIN');
  if (!isAscii(origin)) throw new CkxkError('CKXK_BAD_ORIGIN'); // 拒绝 NUL/BOM/控制字符/非 ASCII
  // 不做任何归一化（含大小写）：`HTTPS://` / 大写 host 一律拒绝，见向量 rejectCases.origin
  if (origin !== origin.toLowerCase()) throw new CkxkError('CKXK_BAD_ORIGIN');
  const m = ORIGIN_RE.exec(origin);
  if (!m) throw new CkxkError('CKXK_BAD_ORIGIN');
  // 省略端口 ≡ 443（v0.5 起；v0.4 原文要求端口必须显式写出，已作废）
  const [, host, portStr = '443'] = m;
  if (portStr.length > 1 && portStr.startsWith('0')) throw new CkxkError('CKXK_BAD_ORIGIN'); // 0443
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new CkxkError('CKXK_BAD_ORIGIN');
  if (/^\[/.test(host) || /\d+\.\d+\.\d+\.\d+/.test(host) || host.includes(':')) throw new CkxkError('CKXK_BAD_ORIGIN');
  if (!HOST_RE.test(host)) throw new CkxkError('CKXK_BAD_ORIGIN'); // 含尾点、IP、单标签
  // v0.4 明确不支持 IDN：所有 xn-- 标签一律拒绝（假 A-label 无法与合法 punycode 区分时，宁可拒绝）。
  if (host.split('.').some((l) => l.startsWith('xn--'))) throw new CkxkError('CKXK_IDN_UNSUPPORTED');
  if (rpId !== undefined && rpId !== host) throw new CkxkError('CKXK_ORIGIN_RPID_MISMATCH');
  return { host, port };
}

/* ------------------------------------------------------------------ 校验工具 */

function assertKind(kind) {
  if (kind !== KIND.enroll && kind !== KIND.login && kind !== KIND.revoke) throw new CkxkError('CKXK_BAD_KIND');
}

function assertBytes(v, len, code) {
  if (!(v instanceof Uint8Array) || v.length !== len) throw new CkxkError(code);
}

export class CkxkError extends Error {
  constructor(code, detail) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'CkxkError';
    this.code = code;
  }
}

/* ------------------------------------------------------------------ Ed25519（WebCrypto） */

const subtle = () => {
  const s = globalThis.crypto?.subtle;
  if (!s) throw new CkxkError('CKXK_NO_WEBCRYPTO');
  return s;
};

export async function importPublicKey(raw32) {
  assertBytes(raw32, 32, 'CKXK_BAD_PUBLIC_KEY');
  return subtle().importKey('raw', raw32, { name: 'Ed25519' }, true, ['verify']);
}

export async function importPrivateKeyPkcs8(pkcs8) {
  return subtle().importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
}

export async function signM(privateKey, m) {
  return new Uint8Array(await subtle().sign({ name: 'Ed25519' }, privateKey, m));
}

export async function verifyM(publicKey, m, signature) {
  try {
    return await subtle().verify({ name: 'Ed25519' }, publicKey, signature, m);
  } catch {
    return false;
  }
}

/* ------------------------------------------------------------------ Keyer 侧（签名方） */

/** 注册：RP 给的非 32B `nonce` 即 challenge（规范 §3.1：challenge := nonce）。 */
export async function signEnrollment({ privateKey, credId, rpId, origin, nonce, generation = 1 }) {
  const m = buildM({ kind: KIND.enroll, rpId, origin, credId, challenge: nonce, generation });
  return { m, signature: await signM(privateKey, m) };
}

export async function signLogin({ privateKey, credId, rpId, origin, challenge, generation = 1 }) {
  const m = buildM({ kind: KIND.login, rpId, origin, credId, challenge, generation });
  return { m, signature: await signM(privateKey, m) };
}

export async function signRevoke({ privateKey, credId, rpId, origin, challenge, generation }) {
  const m = buildM({ kind: KIND.revoke, rpId, origin, credId, challenge, generation });
  return { m, signature: await signM(privateKey, m) };
}

/* ------------------------------------------------------------------ RP 侧（F1 信封） */

export async function signEnvelope(privateKey, fields) {
  const e = buildEnvelope(fields);
  /* 对外主名是 envelope（与 ckxk.d.ts 一致）；`e` 保留为兼容别名（不要在新代码里用）。 */
  return { envelope: e, e, signature: await signM(privateKey, e) };
}

/** 校验 F1 信封：必须用**配对得到**的 RP 公钥（不得取自二维码）。 */
export async function verifyEnvelope(publicKeyRaw, fields, signature) {
  let e;
  try {
    e = buildEnvelope(fields);
  } catch (err) {
    return { ok: false, code: err.code ?? 'CKXK_ENVELOPE_INVALID' };
  }
  const key = await importPublicKey(publicKeyRaw);
  const ok = await verifyM(key, e, signature);
  return ok ? { ok: true } : { ok: false, code: 'CKXK_ENVELOPE_INVALID' };
}

/* ------------------------------------------------------------------ 公钥指纹（人工核对用） */

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32（无填充），用于把指纹变成可肉眼比对的字符。 */
export function base32(bytes) {
  let bits = 0, value = 0, out = '';
  for (const b of bytes) {
    value = (value << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(value >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

/**
 * 公钥指纹：SHA-256(pub) → base32 → 取前 8 字符，按 4-4 分组（如 `K7QM-3XPD`）。
 * 只用于**人工核对**（注册时向用户展示），不参与签名；SHA-256 在 Node 与浏览器一致。
 */
export async function publicKeyFingerprint(raw32) {
  assertBytes(raw32, 32, 'CKXK_BAD_PUBLIC_KEY');
  const digest = new Uint8Array(await subtle().digest('SHA-256', raw32));
  const b32 = base32(digest).slice(0, 8);
  return `${b32.slice(0, 4)}-${b32.slice(4)}`;
}

/* ------------------------------------------------------------------ RP 侧（校验方） */

/**
 * 校验断言（登录/撤销）。调用方负责：challenge 一次性与 TTL、账号状态、限速。
 * 本函数只做三件事：字节重建 → kind/ver 校验 → 验签。
 */
export async function verifyAssertion({
  publicKeyRaw, credId, rpId, origin, challenge, generation, signature, expectKind = KIND.login,
}) {
  let m;
  try {
    m = buildM({ kind: expectKind, rpId, origin, credId, challenge, generation });
  } catch (e) {
    return { ok: false, code: e.code ?? 'CKXK_M_INVALID' };
  }
  const key = await importPublicKey(publicKeyRaw);
  const ok = await verifyM(key, m, signature);
  return ok ? { ok: true } : { ok: false, code: 'CKXK_ASSERTION_INVALID' };
}

/** 注册响应校验：用响应里的 pub 验证持钥证明（kind=0x01，challenge := nonce）。 */
export async function verifyEnrollment({ publicKeyRaw, credId, rpId, origin, nonce, generation = 1, signature }) {
  return verifyAssertion({ publicKeyRaw, credId, rpId, origin, challenge: nonce, generation, signature, expectKind: KIND.enroll });
}

export default {
  PROTO_VER, MAGIC, ENVELOPE_MAGIC, KIND,
  buildM, parseM, assertOrigin, buildEnvelope,
  importPublicKey, importPrivateKeyPkcs8, signM, verifyM,
  signEnrollment, signLogin, signRevoke, signEnvelope, verifyEnvelope,
  verifyAssertion, verifyEnrollment,
  base32, publicKeyFingerprint, CkxkError,
};
