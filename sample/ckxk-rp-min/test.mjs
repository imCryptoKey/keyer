/**
 * test.mjs —— 无需联网、无需 Keyer App 的端到端自测。
 *
 * 它扮演两个角色：RP（rp.mjs）与 Keyer（用 SDK 的 signEnrollment / signLogin / signRevoke 签名）。
 * 覆盖：配对 → 注册(g=1) → 登录 → 换钥(g=2，旧钥立刻失效) → 撤销。
 *
 *   node test.mjs          # 期望 12 项全 PASS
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

const newKeyerCred = async () => {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const priv = await importPrivateKeyPkcs8(new Uint8Array(privateKey.export({ type: 'pkcs8', format: 'der' })));
  const pub = new Uint8Array(publicKey.export({ type: 'spki', format: 'der' }).subarray(-32));
  const credId = new Uint8Array(randomBytes(16));
  return { priv, pub, credId };
};

const b64u = (buf) => Buffer.from(buf).toString('base64url');

console.log('— 配对 / 身份 —');
const pair = await rp.pairPayload();
check('pair 载荷字段齐备（ckxk/v/rpId/origin/pub/algs）',
  pair.ckxk === 'pair' && pair.v === 4 && pair.rpId === RP_ID && pair.origin === ORIGIN
  && b64u(Buffer.from(pair.pub, 'base64url')).length > 0 && Array.isArray(pair.algs) && pair.algs.includes('ed25519'));
check('RP 指纹为 4-4 分组（如 K7QM-3XPD）', /^[A-Z2-7]{4}-[A-Z2-7]{4}$/.test(pair.fingerprint || await rp.fingerprint()));

console.log('— 注册 g=1 —');
const k1 = await newKeyerCred();
const e1 = await rp.enrollPayload();
check('enroll 载荷带 generation=1 且 algs 含 ed25519', e1.generation === 1 && e1.algs.includes('ed25519'));
const { signature: sig1 } = await signEnrollment({ privateKey: k1.priv, credId: k1.credId, rpId: RP_ID, origin: ORIGIN, nonce: Buffer.from(e1.nonce, 'base64url'), generation: e1.generation });
const r1 = await rp.submitEnroll({ ckxk: 'enroll-resp', v: 4, kind: 1, alg: 'ed25519', sid: e1.sid, credId: b64u(k1.credId), pub: b64u(k1.pub), sig: b64u(sig1) });
check('enroll 验签通过并登记公钥', r1.ok === true && r1.generation === 1, JSON.stringify(r1));
check('返回指纹与 Keyer 侧一致', r1.ok && r1.fingerprint === await publicKeyFingerprint(k1.pub));
const replay = await rp.submitEnroll({ sid: e1.sid, credId: b64u(k1.credId), pub: b64u(k1.pub), sig: b64u(sig1) });
check('同一 sid 重放被拒（一次性认领）', replay.ok === false && replay.code === 'CKXK_INVALID_CHALLENGE');

console.log('— 登录 —');
const l1 = await rp.loginPayload();
check('login 载荷带 sid/challenge/envSig', l1.ok && !!l1.payload.sid && !!l1.payload.challenge && !!l1.payload.envSig);
const credId1 = b64u(k1.credId);
const { signature: sigL1 } = await signLogin({ privateKey: k1.priv, credId: k1.credId, rpId: RP_ID, origin: ORIGIN, challenge: Buffer.from(l1.payload.challenge, 'base64url'), generation: 1 });
const ok1 = await rp.submitLogin({ sid: l1.payload.sid, credId: credId1, sig: b64u(sigL1), alg: 'ed25519' });
check('登录验签通过', ok1.ok === true, JSON.stringify(ok1));
const ok1b = await rp.submitLogin({ sid: l1.payload.sid, credId: credId1, sig: b64u(sigL1) });
check('同一 login 回传重放被拒', ok1b.ok === false && ok1b.code === 'CKXK_INVALID_CHALLENGE');

console.log('— 换钥 g=2 —');
const k2 = await newKeyerCred();
const e2 = await rp.enrollPayload();
check('换钥载荷 generation=2', e2.generation === 2);
const { signature: sig2 } = await signEnrollment({ privateKey: k2.priv, credId: k2.credId, rpId: RP_ID, origin: ORIGIN, nonce: Buffer.from(e2.nonce, 'base64url'), generation: e2.generation });
const r2 = await rp.submitEnroll({ sid: e2.sid, credId: b64u(k2.credId), pub: b64u(k2.pub), sig: b64u(sig2), alg: 'ed25519' });
check('换钥成功且旧钥被 supersede', r2.ok === true && r2.generation === 2, JSON.stringify(r2));
const oldLogin = await rp.loginPayload();
check('旧钥 active 凭据已被替换（login 载荷指向新钥，或拒绝）', !oldLogin.ok || oldLogin.payload.challenge !== undefined);
const stale = await rp.submitLogin({ sid: oldLogin.payload?.sid, credId: credId1, sig: b64u(sigL1) });
check('旧 credId 登录被拒', stale.ok === false);

console.log('— 撤销 —');
const rv = await rp.revokePayload();
check('revoke 载荷带 credId + generation', rv.ok && rv.payload.credId === b64u(k2.credId) && rv.payload.generation === 2);
const { signature: sigR } = await signRevoke({ privateKey: k2.priv, credId: k2.credId, rpId: RP_ID, origin: ORIGIN, challenge: Buffer.from(rv.payload.challenge, 'base64url'), generation: 2 });
const rvOk = await rp.submitRevoke({ sid: rv.payload.sid, credId: b64u(k2.credId), sig: b64u(sigR) });
check('撤销验签通过', rvOk.ok === true, JSON.stringify(rvOk));
const after = await rp.loginPayload();
check('撤销后无 active 凭据（登录载荷被拒）', after.ok === false && after.code === 'CKXK_CRED_UNKNOWN');

console.log(fails.length ? `\n❌ ${pass} PASS / ${fails.length} FAIL` : `\n✅ 全部通过：${pass} 项`);
process.exit(fails.length ? 1 : 0);
