#!/usr/bin/env node
/**
 * ckxk-selftest.mjs —— CKX-K 接入自检（零依赖，单文件，Node ≥ 20）
 *
 * 两种用法：
 *
 *   1) 验「字节实现对不对」（离线，不需要任何服务）
 *        node ckxk-selftest.mjs --vectors
 *        node ckxk-selftest.mjs --vectors ./ckxk-v1.json
 *     它会用**本文件自带的 30 行 buildM**（不复用我们的 SDK）复现 M，
 *     再用 node:crypto 独立验签 —— 你自己写的实现也可以用同样方式对拍。
 *
 *   2) 探「你的 RP 端点合不合规」
 *        node ckxk-selftest.mjs --probe https://app.example.com
 *        node ckxk-selftest.mjs --probe https://app.example.com --paths /ckxk/rp,/ckxk/payload
 *     检查发现端点、pair 载荷结构、匿名 enroll 是否被拒、匿名 login 是否返回结构化错误。
 *
 * 退出码：0 全通过 ｜ 1 有 FAIL ｜ 2 用法/环境错误
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const VECTORS_URL = 'https://cryptokey.im/ckx/key/vectors/ckxk-v1.json';
const VECTORS_LOCAL = path.resolve(here, '..', '..', 'docs', 'ckx', 'test-vectors', 'ckxk-v1.json');

const args = process.argv.slice(2);
const argOf = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const has = (name) => args.includes(name);

/* ------------------------------------------------------------------ 最小实现（独立） */

const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n, 0);
  return b;
};
const u64 = (n) => {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(n), 0);
  return b;
};
const field = (buf) => Buffer.concat([u32(buf.length), buf]);

/** M = "CKXK1" ‖ 0x00 ‖ ver ‖ kind ‖ f(rpId) ‖ f(origin) ‖ f(credId) ‖ f(challenge) ‖ f(generation) */
function buildM({ kind, rpId, origin, credId, challenge, generation }) {
  return Buffer.concat([
    Buffer.from('CKXK1', 'ascii'), Buffer.from([0x00, 0x04, kind]),
    field(Buffer.from(rpId, 'utf8')),
    field(Buffer.from(origin, 'utf8')),
    field(Buffer.from(credId)),
    field(Buffer.from(challenge)),
    field(u64(generation)), // generation 同样带 u32 长度前缀（恒为 8）
  ]);
}

/** origin 规范式（与规范 §3.2 同口径）。返回 {host, port} 或抛错。 */
function assertOrigin(origin, rpId) {
  if (typeof origin !== 'string' || !/^[\x20-\x7e]+$/.test(origin)) throw new Error('CKXK_BAD_ORIGIN');
  const m = /^https:\/\/([^/:?#@]+)(?::(\d{1,5}))?$/.exec(origin);
  if (!m) throw new Error('CKXK_BAD_ORIGIN');
  const [, host, portStr = '443'] = m;
  if (portStr.length > 1 && portStr.startsWith('0')) throw new Error('CKXK_BAD_ORIGIN');
  const port = Number(portStr);
  if (!(port >= 1 && port <= 65535)) throw new Error('CKXK_BAD_ORIGIN');
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(host)) throw new Error('CKXK_BAD_ORIGIN');
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host)) throw new Error('CKXK_BAD_ORIGIN');
  if (host.split('.').some((l) => l.startsWith('xn--'))) throw new Error('CKXK_IDN_UNSUPPORTED');
  if (rpId !== undefined && rpId !== host) throw new Error('CKXK_ORIGIN_RPID_MISMATCH');
  return { host, port };
}

/* ------------------------------------------------------------------ 结果统计 */

let pass = 0;
const fails = [];
const ok = (msg) => { pass++; console.log(`  ✅ ${msg}`); };
const bad = (msg, detail) => {
  fails.push(msg);
  console.log(`  ❌ ${msg}${detail ? `\n     ${String(detail).replace(/\n/g, '\n     ')}` : ''}`);
};
const warn = (msg) => console.log(`  ⚠️  ${msg}`);

const finish = () => {
  console.log(fails.length ? `\n❌ FAIL：${pass} PASS / ${fails.length} FAIL` : `\n✅ PASS：${pass} 项全通过`);
  process.exit(fails.length ? 1 : 0);
};

/* ------------------------------------------------------------------ 1. 向量 */

async function loadVectors(arg) {
  if (arg) {
    if (/^https?:\/\//.test(arg)) {
      const res = await fetch(arg);
      if (!res.ok) throw new Error(`抓取向量失败 HTTP ${res.status}`);
      return { doc: await res.json(), from: arg };
    }
    const p = path.resolve(process.cwd(), arg);
    if (!fs.existsSync(p)) throw new Error(`找不到向量文件 ${p}`);
    return { doc: JSON.parse(fs.readFileSync(p, 'utf8')), from: p };
  }
  if (fs.existsSync(VECTORS_LOCAL)) return { doc: JSON.parse(fs.readFileSync(VECTORS_LOCAL, 'utf8')), from: VECTORS_LOCAL };
  const res = await fetch(VECTORS_URL);
  if (!res.ok) throw new Error(`抓取向量失败 HTTP ${res.status}`);
  return { doc: await res.json(), from: VECTORS_URL };
}

async function runVectors() {
  const { doc, from } = await loadVectors(argOf('--vectors'));
  console.log(`— 冻结向量（${from}）—`);
  console.log(`  spec=${doc.spec} protoVer=0x0${doc.protoVer} cases=${doc.vectors.length}`);

  if (doc.protoVer !== 4) bad(`向量协议版本不是 4（${doc.protoVer}）`);
  else ok('协议版本 0x04');

  const { seedHex, publicKeyHex, spkiPrefixHex } = doc.testKey || {};
  const pubKey = seedHex && publicKeyHex && spkiPrefixHex
    ? crypto.createPublicKey({
      key: Buffer.concat([Buffer.from(spkiPrefixHex, 'hex'), Buffer.from(publicKeyHex, 'hex')]),
      format: 'der', type: 'spki',
    })
    : null;

  for (const v of doc.vectors) {
    const id = v.id || '(no id)';
    const inp = v.input || {};
    let m;
    try {
      m = buildM({
        kind: inp.kind,
        rpId: inp.rpId,
        origin: inp.origin,
        credId: Buffer.from(inp.credIdHex, 'hex'),
        challenge: Buffer.from(inp.challengeHex, 'hex'),
        generation: inp.generation,
      });
    } catch (e) {
      bad(`${id} buildM 抛错：${e.message}`);
      continue;
    }

    const expect = Buffer.from(v.mHex, 'hex');
    const match = m.equals(expect);
    if (match) ok(`${id} M 逐字节一致（${m.length} B）`);
    else bad(`${id} M 不一致`, `期望 ${v.mHex}\n实际 ${m.toString('hex')}`);

    if (pubKey && v.signatureHex) {
      const good = crypto.verify(null, m, pubKey, Buffer.from(v.signatureHex, 'hex'));
      if (good) ok(`${id} 签名可验（独立 node:crypto）`);
      else bad(`${id} 签名验不过（要么你的 M 不对，要么向量坏了）`);
    }
  }

  // 拒绝用例：这些输入必须被拒（自己实现时照此对拍）
  const rejects = [
    ['http://app.example.com', 'app.example.com', 'CKXK_BAD_ORIGIN', '非 https'],
    ['https://app.example.com/', 'app.example.com', 'CKXK_BAD_ORIGIN', '带路径'],
    ['https://app.example.com:0443', 'app.example.com', 'CKXK_BAD_ORIGIN', '前导零端口'],
    ['https://1.2.3.4', '1.2.3.4', 'CKXK_BAD_ORIGIN', 'IP 字面量'],
    ['https://xn--fiqs8s.example.com', 'xn--fiqs8s.example.com', 'CKXK_IDN_UNSUPPORTED', 'IDN'],
    ['https://app.example.com', 'other.example.com', 'CKXK_ORIGIN_RPID_MISMATCH', 'rpId 与 host 不一致'],
    ['https://app.example.com.', 'app.example.com.', 'CKXK_BAD_ORIGIN', '尾点'],
  ];
  console.log('— 拒绝用例（你的实现也必须拒）—');
  for (const [origin, rpId, code, why] of rejects) {
    try {
      assertOrigin(origin, rpId);
      bad(`${why} 被接受（应拒 ${code}）`, origin);
    } catch (e) {
      if (e.message === code) ok(`${why} → ${code}`);
      else bad(`${why} 拒绝码不对`, `期望 ${code}，实际 ${e.message}`);
    }
  }

  console.log('— 代次边界 —');
  for (const [gen, shouldPass] of [[1, true], [0, false], [-1, false], [2 ** 53, true], [2n ** 64n - 1n, true]]) {
    try {
      const m = buildM({
        kind: 2, rpId: 'app.example.com', origin: 'https://app.example.com',
        credId: Buffer.alloc(16), challenge: Buffer.alloc(32), generation: gen,
      });
      const tail = m.subarray(-8);
      const asBig = tail.readBigUInt64BE(0);
      if (m.subarray(-12, -8).readUInt32BE(0) !== 8) throw new Error('generation 缺少 u32 长度前缀');
      const expected = BigInt(gen < 0 ? 0 : gen);
      if (shouldPass && asBig === expected) ok(`generation=${gen} → u64 编码 ${asBig}`);
      else if (!shouldPass) warn(`generation=${gen} 被本文件接受（生产实现应对 <1 直接拒）`);
      else bad(`generation=${gen} 编码错误：${asBig}`);
    } catch (e) {
      if (!shouldPass) ok(`generation=${gen} 被拒（${e.message}）`);
      else bad(`generation=${gen} 不应抛错：${e.message}`);
    }
  }
}

/* ------------------------------------------------------------------ 2. 探测 RP */

const b64uLen = (s) => {
  try { return Buffer.from(String(s), 'base64url').length; } catch { return -1; }
};

async function probe(baseArg, pathsArg) {
  const base = baseArg.replace(/\/+$/, '');
  const u = new URL(base);
  const paths = (pathsArg || '/ckxk/rp,/ckxk/payload').split(',').map((s) => s.trim()).filter(Boolean);

  console.log(`— 探测 ${base} —`);

  // ① 发现端点
  let disc = null;
  let discPath = null;
  for (const p of paths.slice(0, 1).concat(paths.slice(1))) {
    try {
      const res = await fetch(base + p, { headers: { accept: 'application/json' } });
      const ctype = res.headers.get('content-type') || '';
      if (res.status !== 200 || !ctype.includes('json')) {
        warn(`GET ${p} → ${res.status} ${ctype.split(';')[0] || '(no ctype)'}`);
        continue;
      }
      disc = await res.json();
      discPath = p;
      break;
    } catch (e) {
      warn(`GET ${p} 请求失败：${e.message}`);
    }
  }
  if (!disc) {
    bad('没有找到公开发现端点（试过：' + paths.join(', ') + '）', '文档要求 GET 返回 {rpId, origin, pub, alg}');
    finish();
  }
  ok(`发现端点 ${discPath} 返回 JSON`);

  // ② 发现端点字段
  const host = u.hostname;
  if (disc.rpId === host) ok(`rpId 与域名一致（${disc.rpId}）`);
  else bad(`rpId 与域名不一致：${disc.rpId} ≠ ${host}`);

  const dOrigin = String(disc.origin || '');
  const isLocal = ['localhost', '127.0.0.1', '[::1]'].includes(host);
  try {
    const o = assertOrigin(dOrigin, disc.rpId);
    if (o.host !== host) bad(`origin host 与探测域名不一致：${o.host} ≠ ${host}`);
    else ok(`origin 合规（${dOrigin}）`);
  } catch (e) {
    // 本地演练（http://localhost）不是违规，只是还没上线；生产域名必须 https
    if (isLocal) warn(`本地演练：origin=${dOrigin} 不是规范式（生产必须 https://<ascii 域名>[:port]）`);
    else bad(`origin 不合规：${dOrigin}`, e.message);
  }
  if (!isLocal && /^https:/.test(dOrigin) !== (u.protocol === 'https:')) warn(`探测协议 ${u.protocol} 与 origin ${dOrigin} 不同`);

  if (b64uLen(disc.pub) === 32) ok('pub 为 32B Ed25519 公钥');
  else bad(`pub 长度不是 32B（${b64uLen(disc.pub)}）`);
  if (disc.alg === 'ed25519' || disc.algs?.includes?.('ed25519')) ok('alg/algs 声明 ed25519');
  else bad(`未声明 ed25519（alg=${JSON.stringify(disc.alg)} algs=${JSON.stringify(disc.algs)}）`);

  // ③ pair 载荷
  const payloadPath = paths[1] || '/ckxk/payload';
  try {
    const res = await fetch(base + payloadPath, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'pair' }),
    });
    const body = await res.json();
    const p = body.payload && typeof body.payload === 'object' ? body.payload : body;
    if (p.ckxk !== 'pair') bad(`pair 载荷 ckxk 字段不是 'pair'（${p.ckxk}）`);
    else if (p.v !== 4) bad(`pair 载荷 v 不是 4（${p.v}）`);
    else ok('pair 载荷 {ckxk:"pair", v:4}');
    if (b64uLen(p.pub) === 32) ok('pair 载荷 pub 32B');
    else bad(`pair 载荷 pub 长度 ${b64uLen(p.pub)}`);
    if (p.origin === dOrigin) ok('pair 载荷 origin 与发现端点一致');
    else bad(`pair 载荷 origin 不一致：${p.origin} ≠ ${dOrigin}`);
    if (!p.algs) warn('pair 载荷没带 algs（v0.4 兼容，但建议带 ["ed25519"]）');
    else if (!Array.isArray(p.algs)) bad(`algs 不是数组：${typeof p.algs}`);
    else ok(`pair 载荷 algs=${JSON.stringify(p.algs)}`);

    // ④ 匿名 enroll 必须被拒（注册要强认证会话）
    const eRes = await fetch(base + payloadPath, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'enroll' }),
    });
    const eType = eRes.headers.get('content-type') || '';
    if (eRes.status === 200) {
      const eBody = await eRes.json().catch(() => ({}));
      if (eBody && (eBody.payload || eBody.sid)) bad('匿名请求拿到了注册载荷（注册必须要求已认证会话）');
      else warn('匿名 enroll 返回 200 但无载荷（建议改成 401/403）');
    } else if (eRes.status === 401 || eRes.status === 403) {
      ok(`匿名 enroll 被拒（HTTP ${eRes.status}）`);
    } else if (/json/.test(eType)) {
      ok(`匿名 enroll 返回结构化错误（HTTP ${eRes.status}）`);
    } else {
      bad(`匿名 enroll 返回 ${eRes.status} ${eType.split(';')[0] || '(no ctype)'}（应为 JSON + 401/403）`);
    }

    // ⑤ 无 credId 的 login 载荷：应给出结构化错误，不能 500 或 HTML
    const lRes = await fetch(base + payloadPath, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'login' }),
    });
    const lType = lRes.headers.get('content-type') || '';
    if (lRes.status === 200) {
      const lBody = await lRes.json().catch(() => ({}));
      if (lBody.payload || lBody.sid) bad('未提供 credId 也签发登录载荷（应按账号/凭据找不到而拒）');
      else warn('login 返回 200 但无载荷');
    } else if (!/json/.test(lType)) {
      bad(`login 错误响应不是 JSON（${lRes.status} ${lType.split(';')[0] || '(no ctype)'}）`);
    } else {
      ok(`login 缺凭据时返回结构化错误（HTTP ${lRes.status}）`);
    }
  } catch (e) {
    bad('载荷端点探测失败', e.message);
  }

  warn('提示：本工具不发送真实签名，只检查载荷结构与准入；完整链路请跑 examples/ckxk-rp-min 的 test.mjs');
  finish();
}

/* ------------------------------------------------------------------ 入口 */

const main = async () => {
  if (has('--vectors')) return runVectors();
  if (has('--probe')) {
    const url = argOf('--probe');
    if (!url) { console.error('用法：--probe https://app.example.com'); process.exit(2); }
    return probe(url, argOf('--paths'));
  }
  console.log(`CKX-K 接入自检（零依赖单文件）
  node ckxk-selftest.mjs --vectors [file|url]     验 buildM 与冻结向量逐字节一致
  node ckxk-selftest.mjs --probe <url> [--paths a,b]  探你的 RP 端点
`);
  process.exit(2);
};

main().catch((e) => { console.error('❌', e.message); process.exit(2); });
