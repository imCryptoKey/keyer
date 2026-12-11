/**
 * rp.mjs —— CKX-K 最小 RP 核心（内存实现，供示例与自测共用）
 *
 * 这份文件刻意只做「协议要求你做的事」，不做任何 UI/框架：
 *   - 生成载荷（pair / enroll / login / revoke）
 *   - 验签（enroll / login / revoke），一次性认领挑战
 *   - 单活动钥 + generation 单调递增（换钥 supersedes 旧钥）
 *
 * 生产环境请把 `Map` 换成你的数据库，并保证两件事（见 /ckx/key/pitfalls.md §3 §5）：
 *   1. 认领挑战是**原子**的（唯一约束 / SETNX / 认领令牌 + 回读）；
 *   2. `UNIQUE(user_id) WHERE status='active'`。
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
  /** 演示只有一个账号 */
  const account = { userId: 'demo', activeCredId: null, generation: 0 };

  const activeCred = () => (account.activeCredId ? creds.get(account.activeCredId) : null);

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
      // 可选：给了 Keyer 首屏就显示 6 位动态码（本地计算，不上传）
      totp: 'JBSWY3DPEHPK3PXP',
    };
  }

  const fingerprint = () => publicKeyFingerprint(pubRaw);

  /* ------------------------------------------------------------ enroll */

  async function enrollPayload() {
    const sid = randomBytes(32);
    const nonce = randomBytes(32);
    // v0.5：代次基准 = **当前凭据**的代次（不是账号围栏代次），见 pitfalls §6
    const generation = (activeCred()?.generation || account.generation || 0) + 1;

    const { signature: envSig } = await signEnvelope(rpPriv, {
      kind: 0x01, origin, challenge: nonce, sid, // 注册信封**签 sid**
    });

    challenges.set(b64u(sid), {
      kind: 'enroll', userId: account.userId, sid, nonce, generation,
      createdAt: Date.now(), used: false,
    });

    return {
      ckxk: 'enroll', v: PROTO_VER, rpId, origin, algs: ALGS.slice(),
      sid: b64u(sid), nonce: b64u(nonce), envSig: b64u(envSig), generation,
    };
  }

  /** @param {{sid:string, credId:string, pub:string, sig:string, alg?:string}} resp */
  async function submitEnroll(resp) {
    const chal = claim(resp.sid, 'enroll');
    if (!chal) return { ok: false, code: 'CKXK_INVALID_CHALLENGE' };
    if (resp.alg && resp.alg !== 'ed25519') return { ok: false, code: 'CKXK_UNSUPPORTED_ALG' };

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

    // 换钥：同一事务内 revoke(old) + activate(new)
    if (account.activeCredId) {
      const cur = creds.get(account.activeCredId);
      if (cur) cur.status = 'revoked';
    }
    const credIdStr = b64u(credId);
    creds.set(credIdStr, { credId: credIdStr, pub, generation: chal.generation, status: 'active' });
    account.activeCredId = credIdStr;
    account.generation = chal.generation;

    return { ok: true, credId: credIdStr, generation: chal.generation, fingerprint: await publicKeyFingerprint(pub) };
  }

  /* ------------------------------------------------------------ login */

  async function loginPayload() {
    // 载荷端点只看**本会话账号**的当前凭据（不接收客户端 credId），所以回 404 不构成枚举口；
    // 一旦有客户端可控 credId 参与，就只能回统一的 CKXK_ASSERTION_INVALID（见 reject）。
    const cred = activeCred();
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

    const cred = creds.get(chal.credId);
    if (!cred) return reject('cred_unknown');                 // 内部：credId 从未登记
    if (cred.status !== 'active') return reject('cred_revoked'); // 内部：已被撤销
    if (cred.credId !== account.activeCredId) return reject('cred_superseded'); // 内部：已被换钥取代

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
    const cred = credId ? creds.get(credId) : activeCred();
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
    // 条件写：只有指针仍指向这把才清（pitfalls §7）
    if (account.activeCredId === cred.credId) account.activeCredId = null;

    return { ok: true, credId: cred.credId, generation: cred.generation };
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
    account: { userId: account.userId, activeCredId: account.activeCredId, generation: account.generation },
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
