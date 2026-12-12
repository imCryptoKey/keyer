/**
 * server.mjs —— 零依赖 Node 20 示例服务（默认开箱即跑）
 *
 *   node server.mjs                   # https://app.localhost:8787（自签证书，首次自动生成到系统临时目录）
 *   node server.mjs --insecure-local  # http://app.localhost:8787（显式跳过 origin 校验，仅本地演示）
 *   PORT=9000 RPD=app.example.com RPORIGIN=https://app.example.com node server.mjs
 *
 * 为什么默认是 https + `app.localhost` 而不是 `http://localhost`：
 *   CKX-K 的 origin 规范式强制 https、且 host 必须是带点的 DNS 名（IP 字面量与单标签一律拒）。
 *   裸 `localhost` / `http://` 连本示例自己的 `assertOrigin` 都过不去——照抄它联调必然撞墙，
 *   所以默认值本身就是合规的：`app.localhost` 有合法的两段 host（浏览器解析到 127.0.0.1），
 *   配上自签证书就是 `https://app.localhost:8787`，真机 im-CryptoKey 也能直接扫。
 *   浏览器首次会提示「证书不受信任」——接受一次即可（自签证书只用于本机）。
 *   `--insecure-local` 是**逃生口**：只给「连 openssl 都没有」的机器做纯本地演示，
 *   它会让载荷里的 origin 变成 `http://...`（不合规，真机 im-CryptoKey 会拒）。绝不可上线。
 */

import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createRp } from './rp.mjs';
import { assertOrigin } from './ckxk.esm.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8787);
const RP_ID = process.env.RPD || 'app.localhost';
const INSECURE_LOCAL = process.argv.includes('--insecure-local');
const SCHEME = INSECURE_LOCAL ? 'http' : 'https';
const ORIGIN = process.env.RPORIGIN || `${SCHEME}://${RP_ID}${PORT === 443 ? '' : `:${PORT}`}`;
const LABEL = process.env.RPLABEL || 'ckxk-rp-min（示例）';

/* 启动即自检：示例自己必须符合它教你的那条规则（不合法就当场报错，别等联调才发现） */
if (INSECURE_LOCAL) {
  console.warn('⚠️  --insecure-local：跳过 origin 校验，载荷里的 origin 不是合规的 https 规范式。');
  console.warn('⚠️  只能本机演示；真机 im-CryptoKey 会拒这种 origin，上线前务必用真实 https 域名。');
} else {
  try {
    assertOrigin(ORIGIN, RP_ID);
  } catch (e) {
    console.error(`❌ origin 不合规：${ORIGIN}（${e.code || e.message}）`);
    console.error('   要求：https://<小写 ASCII 域名>[:端口]，本机演示用 https://app.localhost:8787。');
    process.exit(2);
  }
}

/** 自签证书：存在就复用，不存在就用 openssl 生成一次（零 npm 依赖）。 */
function ensureCert() {
  // 放系统临时目录：不污染示例目录，也不进 zip
  const dir = path.join(os.tmpdir(), 'ckxk-rp-min-dev-cert');
  const keyPath = path.join(dir, 'dev.key.pem');
  const crtPath = path.join(dir, 'dev.crt.pem');
  if (fs.existsSync(keyPath) && fs.existsSync(crtPath)) return { keyPath, crtPath };
  fs.mkdirSync(dir, { recursive: true });
  const base = ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '365',
    '-keyout', keyPath, '-out', crtPath, '-subj', '/CN=app.localhost'];
  const san = ['-addext', 'subjectAltName=DNS:app.localhost,DNS:localhost,IP:127.0.0.1'];
  let r = spawnSync('openssl', [...base, ...san], { stdio: 'pipe' });
  if (r.status !== 0) r = spawnSync('openssl', base, { stdio: 'pipe' }); // 老 openssl 不支持 -addext
  if (r.status !== 0 || !fs.existsSync(keyPath) || !fs.existsSync(crtPath)) return null;
  return { keyPath, crtPath };
}

const rp = await createRp({
  rpId: RP_ID, origin: ORIGIN, label: LABEL,
  // 细分失败原因只进服务端日志（响应体永远只有 CKXK_ASSERTION_INVALID）
  log: (reason) => console.warn(`[ckxk-rp-min][internal] ${reason}`),
});

const json = (res, body, status = 200) => {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(text),
  });
  res.end(text);
};

/** 演示用「已登录会话」：只有这里签发的 cookie 才能出 enroll/revoke 载荷（模拟你的强认证会话）。 */
const SESSION_COOKIE = 'ckxk_demo_session';
const hasSession = (req) => (req.headers.cookie || '').split(';').some((c) => c.trim() === `${SESSION_COOKIE}=1`);

const readJson = (req) => new Promise((resolve) => {
  let raw = '';
  req.on('data', (c) => { raw += c; if (raw.length > 64 * 1024) req.destroy(); });
  req.on('end', () => { try { resolve(JSON.parse(raw || '{}')); } catch { resolve(null); } });
});

const page = () => fs.readFileSync(path.join(here, 'index.html'));

const handler = async (req, res) => {
  const url = new URL(req.url, `${SCHEME}://${RP_ID}:${PORT}`);
  const { pathname } = url;

  try {
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      const buf = page();
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-length': buf.length });
      return res.end(buf);
    }

    // 公开发现（你的 RP 身份；pub 是公开信息）
    if (req.method === 'GET' && pathname === '/api/rp') {
      return json(res, {
        rpId: RP_ID, origin: ORIGIN, alg: 'ed25519', algs: ['ed25519'],
        pub: (await rp.pairPayload()).pub, fingerprint: await rp.fingerprint(),
      });
    }

    if (req.method === 'GET' && pathname === '/api/state') return json(res, rp.state());

    // 建立演示会话（生产环境 = 用户用密码/2FA 真正登录）
    if (req.method === 'POST' && pathname === '/api/session') {
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'set-cookie': `${SESSION_COOKIE}=1; Path=/; SameSite=Lax; HttpOnly`,
        'cache-control': 'no-store',
      });
      return res.end(JSON.stringify({ ok: true, note: 'demo session（生产 = 密码 + 2FA/Passkey）' }));
    }

    // 出载荷：{action:'pair'|'enroll'|'login'|'revoke'}
    if (req.method === 'POST' && pathname === '/api/payload') {
      const body = await readJson(req);
      if (!body) return json(res, { ok: false, code: 'BAD_JSON' }, 400);
      const action = String(body.action || '');

      if (action === 'pair') return json(res, { ok: true, payload: await rp.pairPayload() });

      if (action === 'enroll') {
        // 注册必须发生在**已强认证的会话**内：没有会话就不给载荷
        if (!hasSession(req)) return json(res, { ok: false, code: 'AUTH_REQUIRED' }, 403);
        // body.replaces：换「本机这把」时点名要撤的旧 credId；省略 = 加一台新设备
        const p = await rp.enrollPayload(body.replaces ? { replaces: String(body.replaces) } : {});
        if (!p.ok) return json(res, p, p.code === 'CKXK_TOO_MANY_CREDS' ? 409 : 404);
        return json(res, { ok: true, payload: p });
      }

      if (action === 'login') {
        // body.credId 可选：不给就按「最近加的那把」出载荷（仅默认行为，不是授权）
        const p = await rp.loginPayload(body.credId ? { credId: String(body.credId) } : {});
        return json(res, p.ok ? { ok: true, payload: p.payload } : p, p.ok ? 200 : 403);
      }

      if (action === 'revoke') {
        if (!hasSession(req)) return json(res, { ok: false, code: 'AUTH_REQUIRED' }, 403);
        const p = await rp.revokePayload({ credId: body.credId });
        return json(res, p.ok ? { ok: true, payload: p.payload } : p, p.ok ? 200 : 404);
      }

      return json(res, { ok: false, code: 'BAD_ACTION' }, 400);
    }

    // 收回传：{resp:{...}}（im-CryptoKey 里复制的整段 JSON）
    if (req.method === 'POST' && ['/api/enroll', '/api/login', '/api/revoke'].includes(pathname)) {
      const body = await readJson(req);
      const resp = body && (body.resp || body);
      if (!resp || typeof resp !== 'object') return json(res, { ok: false, code: 'BAD_JSON' }, 400);

      const map = { '/api/enroll': rp.submitEnroll, '/api/login': rp.submitLogin, '/api/revoke': rp.submitRevoke };
      const out = await map[pathname](resp);
      // 断言失败只有一种对外码（401）：细分原因在服务端日志里，不进响应体
      const status = out.ok ? 200
        : out.code === 'CKXK_RATE_LIMITED' ? 429
          : out.code === 'CKXK_ASSERTION_INVALID' ? 401
            : 400;
      return json(res, out, status);
    }

    return json(res, { ok: false, code: 'NOT_FOUND' }, 404);
  } catch (e) {
    // 红线：不要把 challenge / 签名 / 公钥写进日志（pitfalls §12）
    console.error('[ckxk-rp-min]', e && e.code ? e.code : 'internal');
    return json(res, { ok: false, code: 'INTERNAL' }, 500);
  }
};

let server;
if (INSECURE_LOCAL) {
  server = http.createServer(handler);
} else {
  const cert = ensureCert();
  if (!cert) {
    console.error('❌ 生成自签证书失败（需要 openssl）。两个选择：');
    console.error('   1) 装 openssl（Debian/Ubuntu: apt install openssl；macOS 自带）；');
    console.error('   2) 纯本地看 UI：node server.mjs --insecure-local （origin 不合规，真机 im-CryptoKey 会拒）。');
    process.exit(2);
  }
  server = https.createServer({
    key: fs.readFileSync(cert.keyPath), cert: fs.readFileSync(cert.crtPath),
  }, handler);
}

server.listen(PORT, async () => {
  console.log(`ckxk-rp-min  ${ORIGIN}`);
  if (!INSECURE_LOCAL) console.log('  ⚠️  自签证书：浏览器首次会提示不受信任，接受一次即可（仅本机）。');
  console.log(`  RP 指纹：${await rp.fingerprint()}   （让用户与 im-CryptoKey 里显示的值核对）`);
  console.log(`  rpId=${RP_ID}  origin=${ORIGIN}（载荷、M、信封三处逐字符相同）`);
  console.log('  注意：示例用内存表，重启即清空；生产请换成数据库 + 原子认领。');
});
