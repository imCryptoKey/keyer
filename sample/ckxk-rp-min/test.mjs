/**
 * test.mjs —— 无需联网、无需 im-CryptoKey App 的端到端自测。
 *
 * 它扮演两个角色：RP（rp.mjs）与 im-CryptoKey 客户端（用 SDK 的 signEnrollment / signLogin / signRevoke 签名）。
 *
 * 覆盖的**协议契约**（成员表模型，v1.6.69 起本站同口径）：
 *   配对 → 注册第一把(g=1) → 登录 → **加第二把（不踢掉第一把）** → 换钥（replaces，只撤点名那把）
 *   → 撤销一把（另一把继续可用）→ 撤掉最后一把 → 账号已无常驻钥
 *
 *   node test.mjs          # 期望全部 PASS
 */

import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { importPrivateKeyPkcs8, signEnrollment, signLogin, signRevoke, publicKeyFingerprint } from './ckxk.esm.js';
import { createRp } from './rp.mjs';

const RP_ID = 'app.example.com';
const ORIGIN = 'https://app.example.com';
const rp = await createRp({ rpId: RP_ID, origin: ORIGIN, label: 'selftest' });

let pass = 0;
const fails = [];
const check = (name, cond, extra) => {
  if (cond) { pass++; console.log(`  ✅ ${name}`); } else { fails.push(name); console.log(`  ❌ ${name}${extra ? ` — ${extra}` : ''}`); }
};

const newCred = async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const priv = await importPrivateKeyPkcs8(new Uint8Array(privateKey.export({ type: 'pkcs8', format: 'der' })));
  const pub = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }).subarray(-32));
  const credId = new Uint8Array(randomBytes(16));
  return { priv, pub, credId };
};

const b64u = (buf) => Buffer.from(buf).toString('base64url');

/** 走完一次注册（add 或 replace），返回 {ok, ...} */
const enroll = async (cred, { replaces } = {}) => {
  const e = await rp.enrollPayload(replaces ? { replaces } : {});
  if (!e.ok) return { ok: false, code: e.code };
  const { signature } = await signEnrollment({
    privateKey: cred.priv, credId: cred.credId, rpId: RP_ID, origin: ORIGIN,
    nonce: Buffer.from(e.nonce, 'base64url'), generation: e.generation,
  });
  const r = await rp.submitEnroll({
    ckxk: 'enroll-resp', v: 4, kind: 1, alg: 'ed25519', sid: e.sid,
    credId: b64u(cred.credId), pub: b64u(cred.pub), sig: b64u(signature),
  });
  return r;
};

/** 领一张登录挑战并签名提交，返回 {ok, ...} */
const login = async (credIdStr, cred) => {
  const l = await rp.loginPayload({ credId: credIdStr });
  if (!l.ok) return { ok: false, code: l.code };
  const st = rp.state().credentials.find((c) => c.credId === credIdStr);
  const generation = st ? st.generation : 1;
  const { signature } = await signLogin({
    privateKey: cred.priv, credId: cred.credId, rpId: RP_ID, origin: ORIGIN,
    challenge: Buffer.from(l.payload.challenge, 'base64url'), generation,
  });
  return rp.submitLogin({ sid: l.payload.sid, credId: credIdStr, sig: b64u(signature), alg: 'ed25519' });
};

console.log('— 配对 / 身份 —');
const pair = await rp.pairPayload();
check('pair 载荷字段齐备（ckxk/v/rpId/origin/pub/algs）',
  pair.ckxk === 'pair' && pair.v === 4 && pair.rpId === RP_ID && pair.origin === ORIGIN
  && b64u(Buffer.from(pair.pub, 'base64url')).length > 0 && Array.isArray(pair.algs) && pair.algs.includes('ed25519'));
check('RP 指纹为 4-4 分组（如 K7QM-3XPD）', /^[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(await rp.fingerprint()));

console.log('— 第一把钥（add，g=1）—');
const k1 = await newCred();
const e1 = await rp.enrollPayload();
check('第一把：载荷 generation=1', e1.ok === true && e1.generation === 1);
const { signature: sig1 } = await signEnrollment({
  privateKey: k1.priv, credId: k1.credId, rpId: RP_ID, origin: ORIGIN,
  nonce: Buffer.from(e1.nonce, 'base64url'), generation: e1.generation,
});
const r1 = await rp.submitEnroll({ ckxk: 'enroll-resp', v: 4, kind: 1, alg: 'ed25519', sid: e1.sid, credId: b64u(k1.credId), pub: b64u(k1.pub), sig: b64u(sig1) });
check('第一把：验签通过并登记', r1.ok === true && r1.generation === 1 && r1.activeCount === 1, JSON.stringify(r1));
check('返回指纹与客户端一致', r1.ok === true && r1.fingerprint === await publicKeyFingerprint(k1.pub));
const replay = await rp.submitEnroll({ sid: e1.sid, credId: b64u(k1.credId), pub: b64u(k1.pub), sig: b64u(sig1) });
check('同一 sid 重放被拒（一次性认领）', replay.ok === false && replay.code === 'CKXK_INVALID_CHALLENGE');
const credId1 = b64u(k1.credId);
const ok1 = await login(credId1, k1);
check('第一把：登录验签通过', ok1.ok === true, JSON.stringify(ok1));

console.log('— 第二台设备（add，不踢掉第一台）—');
const k2 = await newCred();
const r2 = await enroll(k2);
check('第二把：add 成功且 generation 仍从 1 起', r2.ok === true && r2.generation === 1 && r2.replaced === null, JSON.stringify(r2));
check('第二把：成员表现在 2 把', r2.ok === true && r2.activeCount === 2);
const ok1again = await login(credId1, k1);
check('加第二把后：第一把**仍然能登录**（不回退成单钥模型）', ok1again.ok === true, JSON.stringify(ok1again));
const credId2 = b64u(k2.credId);
const ok2 = await login(credId2, k2);
check('第二把：也能登录', ok2.ok === true, JSON.stringify(ok2));

console.log('— 换钥（replaces，只撤点名那把）—');
const k3 = await newCred();
const r3 = await enroll(k3, { replaces: credId2 });
check('换钥：新钥登记、且只撤了被点名那把', r3.ok === true && r3.replaced === credId2 && r3.activeCount === 2, JSON.stringify(r3));
const dead2 = await login(credId2, k2);
check('被 replaces 的旧钥不能再登录（合并成统一码，不泄漏「已撤销」）',
  dead2.ok === false && dead2.code === 'CKXK_CRED_UNKNOWN', JSON.stringify(dead2));
const alive1 = await login(credId1, k1);
check('换钥不影响其它设备（第一把仍可登录）', alive1.ok === true, JSON.stringify(alive1));
const badReplace = await rp.enrollPayload({ replaces: credId2 });
check('对已失效的 credId 再 replaces 被拒（不做二次猜测）', badReplace.ok === false && badReplace.code === 'CKXK_CRED_UNKNOWN');

console.log('— 撤销（本机持钥签名）—');
const credId3 = b64u(k3.credId);
const rv = await rp.revokePayload({ credId: credId3 });
check('revoke 载荷带 credId + generation', rv.ok === true && rv.payload.credId === credId3 && rv.payload.generation === 1);
const { signature: sigR } = await signRevoke({
  privateKey: k3.priv, credId: k3.credId, rpId: RP_ID, origin: ORIGIN,
  challenge: Buffer.from(rv.payload.challenge, 'base64url'), generation: rv.payload.generation,
});
const rvOk = await rp.submitRevoke({ sid: rv.payload.sid, credId: credId3, sig: b64u(sigR) });
check('撤销验签通过且成员表剩 1 把', rvOk.ok === true && rvOk.activeCount === 1, JSON.stringify(rvOk));
const alive1b = await login(credId1, k1);
check('撤销一把后另一台设备照常登录', alive1b.ok === true, JSON.stringify(alive1b));

console.log('— 已撤销凭据只回统一码（账号 oracle）—');
// 挑战是为 k1 领的，先撤掉 k1，再提交这张在途挑战
const pending = await rp.loginPayload({ credId: credId1 });
const rvk1 = await rp.revokePayload({ credId: credId1 });
const { signature: sigR1 } = await signRevoke({
  privateKey: k1.priv, credId: k1.credId, rpId: RP_ID, origin: ORIGIN,
  challenge: Buffer.from(rvk1.payload.challenge, 'base64url'), generation: rvk1.payload.generation,
});
const rvk1Ok = await rp.submitRevoke({ sid: rvk1.payload.sid, credId: credId1, sig: b64u(sigR1) });
check('撤最后一把成功（成员表 0）', rvk1Ok.ok === true && rvk1Ok.activeCount === 0, JSON.stringify(rvk1Ok));
const { signature: sigP } = await signLogin({
  privateKey: k1.priv, credId: k1.credId, rpId: RP_ID, origin: ORIGIN,
  challenge: Buffer.from(pending.payload.challenge, 'base64url'), generation: 1,
});
const staleSubmit = await rp.submitLogin({ sid: pending.payload.sid, credId: credId1, sig: b64u(sigP) });
check('在途挑战遇到成员变化 → 统一失败码（不区分「已撤销」）',
  staleSubmit.ok === false && staleSubmit.code === 'CKXK_ASSERTION_INVALID', JSON.stringify(staleSubmit));
const none = await rp.loginPayload();
check('无成员时登录载荷被拒（宏观状态，不涉及具体 credId）', none.ok === false && none.code === 'CKXK_CRED_UNKNOWN');
const st = rp.state();
check('state 反映成员表口径（activeCount=0，无 activeCredId 指针）',
  st.account.activeCount === 0 && !('activeCredId' in st.account), JSON.stringify(st.account));

console.log(fails.length ? `\n❌ ${pass} PASS / ${fails.length} FAIL` : `\n✅ 全部通过：${pass} 项`);
process.exit(fails.length ? 1 : 0);
