/**
 * rp.mjs —— CKX-K 最小 RP 核心（内存实现，供示例与自测共用）
 *
 * 这份文件刻意只做「协议要求你做的事」，不做任何 UI/框架：
 *   - 生成载荷（pair / enroll / login / revoke）
 *   - 验签（enroll / login / revoke），一次性认领挑战
 *   - **成员表模型**（v1.6.69 起本站的真实口径）：一个账号可以有多把钥（本示例上限 10 把），
 *     以「这把 credId 在不在成员表里」授权，而不是「是不是唯一那把 active 钥」；
 *     加第二台设备**不会**踢掉第一台；换钥必须显式 `replaces: '<旧 credId>'`，只撤那一把。
 *
 * 生产环境请把 `Map` 换成你的数据库，并保证两件事（见 /ckx/key/pitfalls.md §3 §5）：
 *   1. 认领挑战是**原子**的（唯一约束 / SETNX / 认领令牌 + 回读）；
 *   2. 成员表是**一对多**（`credential(user_id, cred_id, generation, status)`，按 credId 唯一），
 *      **不要**用 `UNIQUE(user_id) WHERE status='active'` —— 那正是「第二台设备一注册，第一台就登不上」的成因。
 *
 * 这里用 `used` 标志模拟原子认领：Node 单线程内「读-改-写」不会被打断。
 */

import { generateKeyPairSync, randomBytes } from 'node:crypto';
import {
  buildM, signEnvelope, verifyAssertion, verifyEnrollment, publicKeyFingerprint, importPrivateKeyPkcs8,
} from './ckxk.esm.js';

export const PROTO_VER = 4;
export const ALGS = Object.freeze(['ed25519']);
/** 气隙搬运要留时间：存储 TTL 与核销寿命必须成对（pitfalls §2）。 */
export const CHAL_MAX_AGE_MS = 600_000;
const SID_MAX_AGE_MS = 600_000;

const b64u = (buf) => Buffer.from(buf).toString('base64url');
const unb64u = (str) => Buffer.from(String(str || ''), 'base64url');

/**
 * @param {{rpId: string, origin: string, label?: string, log?: (reason: string) => void}} opts
 *   origin 选定一种写法（带/不带 :443）后**永不变形**：载荷、M、信封三处逐字符相同。
 *   log 是**服务端日志**回调：细分失败原因只走这里，绝不进响应体（见下方 reject）。
 */
export async function createRp({ rpId, origin, label = 'ckxk-rp-min', log = () => {} }) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  // SDK 走 WebCrypto：把 Node KeyObject 转成 PKCS#8 DER 再导入（私钥只在内存）
  const rpPriv = await importPrivateKeyPkcs8(new Uint8Array(privateKey.export({ type: 'pkcs8', format: 'der' })));
  const pubRaw = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }).subarray(-32));

  /** sid → 挑战 */
  const challenges = new Map();
  /** credId → 凭据 */
  const creds = new Map();
  /** 演示只有一个账号：成员表 = creds 里 status==='active' 的那些；acctGeneration 只当围栏 */
  const account = { userId: 'demo', acctGeneration: 0 };

  /** 账号上限：本站 10 把；示例同口径，超了回 CKXK_TOO_MANY_CREDS（409），不要静默替换。 */
  const MAX_CREDS = 10;
  const members = () => [...creds.values()].filter((c) => c.status === 'active');
  /** Map 保序 ⇒ 最后一个就是「最近加的那把」，仅用于默认选谁出挑战，不是授权依据。 */
  const latestCred = () => members()[members().length - 1] || null;
  const activeCount = () => members().length;

  /**
   * 对外统一失败（**唯一**的断言失败出口）：
   *   - 账号 oracle：`CKXK_CRED_UNKNOWN` / `CKXK_CRED_REVOKED` / `CKXK_STALE_GENERATION` 一旦分开返回，
   *     攻击者就能拿一个 `credId` 探出「存在 / 已被撤销」，等于账号凭据枚举口（见 rp.md §9）。
   *   - 所以响应体永远只有一个 `CKXK_ASSERTION_INVALID`（401），细分原因只进 `log()`（服务端日志）。
   *   - 日志里只写**原因词**，不写 credId / 签名 / 公钥 / challenge（pitfalls §12）。
   */
  const reject = (reason) => {
    log(`assertion rejected: ${reason}`);
    return { ok: false, code: 'CKXK_ASSERTION_INVALID' };
  };

  const newSid = () => {
    const sid = randomBytes(32);
    return { sid, sidStr: b64u(sid) };
  };

  /* ------------------------------------------------------------ pair */

  async function pairPayload() {
    return {
      ckxk: 'pair', v: PROTO_VER, rpId, origin, label,
      pub: b64u(pubRaw), algs: ALGS.slice(),
      // 可选：给了 im-CryptoKey 首屏就显示 6 位动态码（本地计算，不上传）
      totp: 'JBSWY3DPEHPK3PXP',
    };
  }

  const fingerprint = () => publicKeyFingerprint(pubRaw);

  /* ------------------------------------------------------------ enroll */

  /**
   * 出注册载荷。两种意图，都显式：
   *   - **add**（第二台设备）：不传 replaces → 新成员追加，已有设备继续可用；
   *   - **replace**（换本机这把）：`replaces: '<旧 credId>'` → 只撤那一把，再追加新的。
   *
   * `generation` 是**每把钥自己的**代次：新 credId 一律从 1 起（同 credId 重绑才是旧+1）。
   * 不要沿用「账号 active 钥代次 + 1」——那会把多设备打回单钥模型。
   */
  async function enrollPayload({ replaces } = {}) {
    const target = replaces ? creds.get(String(replaces)) : null;
    if (replaces && (!target || target.status !== 'active')) {
      // 要撤的那把不在成员表里：不做任何猜测，也不回「有没有这把」的细分码
      return { ok: false, code: 'CKXK_CRED_UNKNOWN' };
    }
    if (!replaces && activeCount() >= MAX_CREDS) {
      return { ok: false, code: 'CKXK_TOO_MANY_CREDS', max: MAX_CREDS };
    }

    const sid = randomBytes(32);
    const nonce = randomBytes(32);
    const generation = 1;

    const { signature: envSig } = await signEnvelope(rpPriv, {
      kind: 0x01, origin, challenge: nonce, sid, // 注册信封**签 sid**
    });

    challenges.set(b64u(sid), {
      kind: 'enroll', userId: account.userId, sid, nonce, generation,
      replaces: replaces ? String(replaces) : null,
      acctGeneration: account.acctGeneration,
      createdAt: Date.now(), used: false,
    });

    return {
      ok: true,
      ckxk: 'enroll', v: PROTO_VER, rpId, origin, algs: ALGS.slice(),
      sid: b64u(sid), nonce: b64u(nonce), envSig: b64u(envSig), generation,
      replaces: replaces ? String(replaces) : undefined,
      activeCount: activeCount(),
    };
  }

  /** @param {{sid:string, credId:string, pub:string, sig:string, alg?:string}} resp */
  async function submitEnroll(resp) {
    const chal = claim(resp.sid, 'enroll');
    if (!chal) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
    if (resp.alg && resp.alg !== 'ed25519') return { ok: false, code: 'CKXK_UNSUPPORTED_ALG' };
    // 账号围栏：成员表在挑战签发后被改过 ⇒ 这份在途挑战作废（409 让客户端重新取载荷）
    if (chal.acctGeneration !== account.acctGeneration) {
      return { ok: false, code: 'CKXK_STALE_GENERATION' };
    }

    const credId = unb64u(resp.credId);
    const pub = unb64u(resp.pub);
    if (credId.length !== 16 || pub.length !== 32 || unb64u(resp.sig).length !== 64) {
      return { ok: false, code: 'CKXK_BAD_PAYLOAD' };
    }

    const r = await verifyEnrollment({
      publicKeyRaw: pub, credId, rpId, origin,
      nonce: chal.nonce, generation: chal.generation, signature: unb64u(resp.sig),
    });
    if (!r.ok) return { ok: false, code: 'CKXK_ASSERTION_INVALID' };

    // 只撤**显式点名**的那一把；add 不撤任何东西
    let replaced = null;
    if (chal.replaces) {
      const old = creds.get(chal.replaces);
      if (!old || old.status !== 'active') return { ok: false, code: 'CKXK_CRED_UNKNOWN' };
      old.status = 'revoked';
      replaced = old.credId;
    }

    const credIdStr = b64u(credId);
    creds.set(credIdStr, { credId: credIdStr, pub, generation: chal.generation, status: 'active' });
    account.acctGeneration += 1; // 成员变化 ⇒ 围栏 +1（在途挑战全部作废）

    return {
      ok: true, credId: credIdStr, generation: chal.generation,
      replaced, activeCount: activeCount(),
      fingerprint: await publicKeyFingerprint(pub),
    };
  }

  /* ------------------------------------------------------------ login */

  /**
   * 出登录载荷。`credId` 可省略（默认「最近加的那把」，只影响默认行为，不是授权）。
   * 「从未登记」与「已撤销」**合并成同一个码**，所以这个入口不构成凭据枚举口。
   */
  async function loginPayload({ credId } = {}) {
    const cred = credId ? creds.get(String(credId)) : latestCred();
    if (!cred || cred.status !== 'active') return { ok: false, code: 'CKXK_CRED_UNKNOWN' };

    const sid = randomBytes(32);
    const challenge = randomBytes(32);
    const { signature: envSig } = await signEnvelope(rpPriv, {
      kind: 0x02, origin, challenge, sid: new Uint8Array(0), // 登录**不签 sid**
    });

    // 发载荷时 credId + generation 已确定 ⇒ M 可以当场钉死，验签只认这份字节
    const m = buildM({
      kind: 0x02, rpId, origin, credId: unb64u(cred.credId), challenge, generation: cred.generation,
    });

    challenges.set(b64u(sid), {
      kind: 'login', userId: account.userId, credId: cred.credId, generation: cred.generation,
      acctGeneration: account.acctGeneration,
      sid, challenge, m, createdAt: Date.now(), used: false,
    });

    return {
      ok: true,
      payload: {
        ckxk: 'login', v: PROTO_VER, rpId, origin, algs: ALGS.slice(),
        sid: b64u(sid), challenge: b64u(challenge), envSig: b64u(envSig),
      },
    };
  }

  /** @param {{sid:string, credId:string, sig:string, alg?:string}} resp */
  async function submitLogin(resp) {
    const chal = claim(resp.sid, 'login', resp.credId);
    if (!chal) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
    if (resp.alg && resp.alg !== 'ed25519') return { ok: false, code: 'CKXK_UNSUPPORTED_ALG' };

    if (chal.acctGeneration !== account.acctGeneration) return reject('stale_account_generation'); // 成员表变过
    // 授权只看成员表：这把 credId 还在不在（**不**看「是不是唯一那把」）
    const cred = creds.get(chal.credId);
    if (!cred) return reject('cred_unknown');                  // 内部：credId 从未登记
    if (cred.status !== 'active') return reject('cred_revoked'); // 内部：已被撤销 / 已被 replaces 取代

    const r = await verifyAssertion({
      publicKeyRaw: cred.pub, credId: unb64u(cred.credId), rpId, origin,
      challenge: chal.challenge, generation: cred.generation,
      signature: unb64u(resp.sig), expectKind: 0x02,
    });
    if (!r.ok) return reject(r.code || 'signature_invalid');

    return { ok: true, userId: account.userId, generation: cred.generation, session: 'demo-session' };
  }

  /* ------------------------------------------------------------ revoke */

  async function revokePayload({ credId } = {}) {
    const cred = credId ? creds.get(credId) : latestCred();
    // 「从未登记」与「已撤销」合并成同一个码（本页是强认证会话内的自己账号操作，但仍不区分）；
    // 对外响应里只有一个 CKXK_CRED_UNKNOWN，细分原因不进响应体。
    if (!cred || cred.status !== 'active') return { ok: false, code: 'CKXK_CRED_UNKNOWN' };

    const sid = randomBytes(32);
    const challenge = randomBytes(32);
    const { signature: envSig } = await signEnvelope(rpPriv, {
      kind: 0x03, origin, challenge, sid: new Uint8Array(0),
    });
    const m = buildM({
      kind: 0x03, rpId, origin, credId: unb64u(cred.credId), challenge, generation: cred.generation,
    });
    challenges.set(b64u(sid), {
      kind: 'revoke', userId: account.userId, credId: cred.credId, generation: cred.generation,
      acctGeneration: account.acctGeneration,
      sid, challenge, m, createdAt: Date.now(), used: false,
    });

    return {
      ok: true,
      payload: {
        ckxk: 'revoke', v: PROTO_VER, rpId, origin, algs: ALGS.slice(),
        sid: b64u(sid), challenge: b64u(challenge), envSig: b64u(envSig),
        credId: cred.credId, generation: cred.generation,
      },
    };
  }

  async function submitRevoke(resp) {
    const chal = claim(resp.sid, 'revoke', resp.credId);
    if (!chal) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };

    const cred = creds.get(chal.credId);
    if (!cred) return reject('revoke_cred_unknown');

    const r = await verifyAssertion({
      publicKeyRaw: cred.pub, credId: unb64u(cred.credId), rpId, origin,
      challenge: chal.challenge, generation: cred.generation,
      signature: unb64u(resp.sig), expectKind: 0x03,
    });
    if (!r.ok) return reject(r.code || 'revoke_signature_invalid');

    cred.status = 'revoked';
    account.acctGeneration += 1; // 成员变化 ⇒ 围栏 +1

    return { ok: true, credId: cred.credId, generation: cred.generation, activeCount: activeCount() };
  }

  /* ------------------------------------------------------------ 挑战认领 */

  /**
   * 一次性认领：不存在 / 过期 / 已用 / kind 不符 / credId 不符 一律返回 null（对外统一错误）。
   * 认领后立刻置 used，即使后续验签失败也不会给第二次机会。
   */
  function claim(sidStr, kind, credId) {
    const chal = challenges.get(String(sidStr || ''));
    if (!chal || chal.used) return null;
    chal.used = true; // 先占位再判，失败也作废
    if (chal.kind !== kind) return null;
    if (Date.now() - chal.createdAt > CHAL_MAX_AGE_MS) return null;
    if (credId && chal.credId && chal.credId !== credId) return null;
    return chal;
  }

  /* ------------------------------------------------------------ 状态 */

  const state = () => ({
    rpId, origin,
    account: { userId: account.userId, acctGeneration: account.acctGeneration, activeCount: activeCount() },
    credentials: [...creds.values()].map((c) => ({
      credId: c.credId, generation: c.generation, status: c.status,
    })),
    challenges: challenges.size,
  });

  return {
    pairPayload, fingerprint,
    enrollPayload, submitEnroll,
    loginPayload, submitLogin,
    revokePayload, submitRevoke,
    state,
    // 供自测使用
    _priv: rpPriv, _pubRaw: pubRaw,
  };
}
