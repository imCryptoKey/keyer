/**
 * server.mjs —— 零依赖 Node 20 HTTP 服务（示例）
 *
 *   node server.mjs            # http://127.0.0.1:8787
 *   PORT=9000 RPD=https://app.example.com node server.mjs
 *
 * 注意：本示例用 **http://127.0.0.1** 只为本地演示。CKX-K 要求登录域是 HTTPS
 * ASCII 域名（origin 规范式），上线前把 RPD/ORIGIN 换成你的真实域名。
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRp } from './rp.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT || 8787);
const RP_ID = process.env.RPD || 'localhost';
const ORIGIN = process.env.RPORIGIN || `http://localhost:${PORT}`;
const LABEL = process.env.RPLABEL || 'ckxk-rp-min（示例）';

const rp = await createRp({ rpId: RP_ID, origin: ORIGIN, label: LABEL });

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

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://127.0.0.1:${PORT}`);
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
        const p = await rp.enrollPayload();
        return json(res, { ok: true, payload: p });
      }

      if (action === 'login') {
        const p = await rp.loginPayload();
        return json(res, p.ok ? { ok: true, payload: p.payload } : p, p.ok ? 200 : 403);
      }

      if (action === 'revoke') {
        if (!hasSession(req)) return json(res, { ok: false, code: 'AUTH_REQUIRED' }, 403);
        const p = await rp.revokePayload({ credId: body.credId });
        return json(res, p.ok ? { ok: true, payload: p.payload } : p, p.ok ? 200 : 404);
      }

      return json(res, { ok: false, code: 'BAD_ACTION' }, 400);
    }

    // 收回传：{resp:{...}}（Keyer 里复制的整段 JSON）
    if (req.method === 'POST' && ['/api/enroll', '/api/login', '/api/revoke'].includes(pathname)) {
      const body = await readJson(req);
      const resp = body && (body.resp || body);
      if (!resp || typeof resp !== 'object') return json(res, { ok: false, code: 'BAD_JSON' }, 400);

      const map = { '/api/enroll': rp.submitEnroll, '/api/login': rp.submitLogin, '/api/revoke': rp.submitRevoke };
      const out = await map[pathname](resp);
      const status = out.ok ? 200
        : out.code === 'CKXK_RATE_LIMITED' ? 429
          : out.code === 'CKXK_CRED_REVOKED' ? 403
            : out.code === 'CKXK_CRED_UNKNOWN' ? 404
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
});

server.listen(PORT, async () => {
  console.log(`ckxk-rp-min  http://localhost:${PORT}`);
  console.log(`  RP 指纹：${await rp.fingerprint()}   （让用户与 Keyer 里显示的值核对）`);
  console.log(`  rpId=${RP_ID}  origin=${ORIGIN}`);
  console.log('  注意：示例用内存表，重启即清空；生产请换成数据库 + 原子认领。');
});
