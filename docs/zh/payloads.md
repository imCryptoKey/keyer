# CKX-K 二维码载荷与 F1 信封（v0.4 实现口径）

> 适用：`ckxk-im-CryptoKey.html`（单文件离线版）与将要接入的 RP / 官网 im-CryptoKey 页。
> 冻结字节规范见 `CKX-K-协议-v0.4.md` §3 / §7；本文件只定义**传输外壳**（二维码里放什么）。
> 状态：草案。**信封 `CKXKE1` 尚未并入协议正文**，下一步随 v0.5 一起冻结。

---

## 0. 两种回流模式对载荷的差别

| 模式 | 谁证明「这个 challenge 来自该站点」 | `envSig` |
|---|---|---|
| **F1 气隙**（`file://` 单文件、扫码） | RP 私钥签的 **F1 信封**，im-CryptoKey 用**独立配对**得到的 RP 公钥验签 | **必须有** |
| **F2 直连**（https 网页版，同源） | 浏览器同源策略 + `origin` 绑定（签名里已含规范 origin） | 可省略 |

`file://` 的 Origin 是 `null`，**只允许 F1**：im-CryptoKey 遇到没有 `envSig` 的载荷必须拒绝（不得「放行 null」）。

---

## 1. 通用编码

- 载荷是 **UTF-8 JSON 文本**，放进二维码；也可整段作为 `ckxk://<json>` 或 `?d=<urlencoded json>` 传输。
- 所有字节字段用 **base64url 无填充**（`A-Za-z0-9-_`），长度必须严格匹配。
- `v` 必须等于 `PROTO_VER = 4`（0x04）。
- `origin` 必须已通过 §3.2 规范式（`https://<host>:<port>`，无路径、无尾斜杠、非 IP、非 IDN）。
- `rpId` 必须等于 `origin` 的 host（逐字符小写相同）。

---

## 2. 三种载荷

### 2.1 配对（跨渠道核对 RP 公钥）

```json
{"ckxk":"pair","v":4,"rpId":"app.example.com","origin":"https://app.example.com:443",
 "pub":"<32B base64url>","label":"示例站点"}
```

- 用户必须把页面显示的 **RP 公钥指纹**（`base32(SHA-256(pub))[0..8]`，4-4 分组）与**独立渠道**（站点页面/纸质材料）核对后勾选确认。
- 配对表只能来自这种人工核对，**不得**从注册/登录二维码自带的公钥建立信任。

### 2.2 注册（kind = 0x01）

```json
{"ckxk":"enroll","v":4,"rpId":"app.example.com","origin":"https://app.example.com:443",
 "sid":"<32B base64url>","nonce":"<32B base64url>","envSig":"<64B base64url>"}
```

- `challenge := nonce`（注册专用等价关系，见协议 §3.1），**不得**另生成。
- `sid` 只出现在载荷与 RP 内部绑定，不进 `M`；RP 必须校验它与会话/账号/用途一致且一次性。

im-CryptoKey 回传：

```json
{"ckxk":"enroll-resp","v":4,"kind":1,"sid":"<echo>","credId":"<16B base64url>",
 "pub":"<32B base64url>","sig":"<64B base64url>"}
```

### 2.3 登录（kind = 0x02）

```json
{"ckxk":"login","v":4,"rpId":"app.example.com","origin":"https://app.example.com:443",
 "challenge":"<32B base64url>","envSig":"<64B base64url>"}
```

im-CryptoKey 回传：

```json
{"ckxk":"login-resp","v":4,"kind":2,"credId":"<16B base64url>","sig":"<64B base64url>"}
```

---

## 3. F1 信封 `CKXKE1`

```
E = "CKXKE1"                     # 6B ASCII
  ‖ 0x00                         # 域分离
  ‖ ver(1)                       # = 0x04
  ‖ kind(1)                      # 0x01 注册 | 0x02 登录 | 0x03 撤销
  ‖ f(origin)                    # u32BE(len) ‖ origin 字节（含端口）
  ‖ f(challenge)                 # 32B（注册时 = nonce）
  ‖ f(sid)                       # 注册 32B；登录/撤销为空（长度前缀 0）
envSig = Ed25519(RP 私钥, E)
```

- 覆盖「版本 + 用途 + 完整 origin（含端口） + 挑战 + 会话」；`rpId` 由 origin 的 host 唯一确定。
- 用途分离：`kind` 不同即验签失败（注册信封不能拿去签登录）。
- 换端口/换 origin 即验签失败 —— 这正是「二维码自报来源」的防线。
- 参考实现：`src/index.js` 的 `buildEnvelope / signEnvelope / verifyEnvelope`（有单测）。

---

## 4. RP 侧最小接入（20 行量级）

```js
// 未发布到 npm：不要写 `npm i @cryptokey/ckxk`（404）。拿站点直出的 ESM，或 clone 仓库取 src/index.js。
import { buildEnvelope, signEnvelope, verifyEnrollment, verifyAssertion } from 'https://cryptokey.im/ckx/key/sdk/ckxk.esm.js';

// 1) 生成（强认证会话内）
const sid = crypto.getRandomValues(new Uint8Array(32));
const nonce = crypto.getRandomValues(new Uint8Array(32));
const { signature: envSig } = await signEnvelope(rpPrivateKey, {
  kind: 0x01, origin: 'https://app.example.com:443', challenge: nonce, sid,
});
const qr = { ckxk: 'enroll', v: 4, rpId: 'app.example.com', origin: 'https://app.example.com:443',
             sid: b64u(sid), nonce: b64u(nonce), envSig: b64u(envSig) };

// 2) 校验回传（必须同时校验 sid 一次性、TTL、账号状态、唯一活动钥）
const r = await verifyEnrollment({ publicKeyRaw: pub, credId, rpId, origin, nonce, generation: 1, signature });
```

登录同理，把 `challenge` 换成一次性 32B 随机值、`sid` 传空 `Uint8Array(0)`。

---

## 5. 红线

- 二维码**不得**自带「可信 RP 公钥」；信任只能来自首次配对的人工核对。
- 同一账号同一时刻只允许**一把** active 凭据；已有 active 时首注必须拒绝或改走换钥。
- 回传内容**永不含私钥**；私钥只在 im-CryptoKey 内存与 SAFE v2 加密容器里。
- 恢复备份 ≠ RP 已撤销；UI 必须显示「待 RP 确认撤销」，未确认前不得标为可用。

## 附：可选字段 `totp`（2026-12-08）

`pair` 载荷可带一个可选的 `totp` 字段（Base32 或 `otpauth://` URI，≤300 字符）：

```json
{"ckxk":"pair","v":4,"rpId":"app.example.com","origin":"https://app.example.com",
 "pub":"<32B base64url>","label":"Your App","totp":"JBSWY3DPEHPK3PXP"}
```

- 用途：im-CryptoKey「密钥」首屏为每个已配对站点显示 **RFC 6238 6 位/30 秒** 动态码，给用户一个"看得见会变"的确认信号。
- 与签名登录**互相独立**：不给 `totp` 不影响 enroll/login；给了也只是本地计算，不上传。
- 站点若同时校验动态码，请按 RFC 6238（SHA-1 / 6 位 / 30 秒）实现，并允许 ±1 个窗口漂移。

## 附：origin 端口可省略（2026-12-08）

`origin` 现允许省略端口（等价 443）：`https://app.example.com` 与 `https://app.example.com:443` 等价。
显式端口仍需 `1–65535`、无前导零。原 v0.4「端口必须显式写出」已放宽（真实站点几乎都不写端口）。

## 附：RP 侧 20 行实现（可直接用）

```js
import crypto from 'node:crypto';
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export const newTotpSecret = () => {           // 160-bit → Base32
  let bits = 0, val = 0, out = '';
  for (const b of crypto.randomBytes(20)) {
    val = (val << 8) | b; bits += 8;
    while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
};

export const totp = (secret, at = Date.now()) => {
  let bits = 0, val = 0; const buf = [];
  for (const ch of secret.replace(/[^A-Z2-7]/gi, '').toUpperCase()) {
    val = (val << 5) | B32.indexOf(ch); bits += 5;
    if (bits >= 8) { buf.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  const counter = Math.floor(at / 30000);
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(Math.floor(counter / 2 ** 32), 0);
  msg.writeUInt32BE(counter >>> 0, 4);
  const mac = crypto.createHmac('sha1', Buffer.from(buf)).update(msg).digest();
  const off = mac[mac.length - 1] & 15;
  const bin = ((mac[off] & 127) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  return String(bin % 1e6).padStart(6, '0');
};

export const verifyTotp = (secret, input, at = Date.now()) =>
  [0, -30000, 30000].some((d) => totp(secret, at + d) === String(input).trim());
```

一致性：本仓库 `the implementation` 与本片段在固定时间点逐点比对通过（4/4 匹配），
所以站点校验与用户看到的 6 位码同源同值。
