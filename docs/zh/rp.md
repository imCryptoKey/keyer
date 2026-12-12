# CKX-K im-CryptoKey · RP（第三方）接入说明

> 版本：**协议 v0.5**（线上字段口径）｜硬字节版本 `PROTO_VER = 0x04`｜面向：第三方服务端研发｜目标：**半天可上线**
> 本文只讲「你需要在服务端做什么」。客户端（用户手机/PWA/单文件 im-CryptoKey）由我们提供，你不用写。
>
> 本文在站点上的地址：`https://cryptokey.im/ckx/key/rp.md`（同目录还有 `spec.md`、`payloads.md`、`pitfalls.md`）。

---

## 0. 30 秒理解

```
注册：你在我方已强认证的会话里出二维码 → 用户用 im-CryptoKey 扫码 → im-CryptoKey 本地生成密钥对，
      只把 {credId, 公钥, 持钥签名} 交回 → 你验签 + 让用户核对指纹 → 存下公钥
登录：你生成一次性 challenge → 用户用 im-CryptoKey 签名 → 你验签 → 放行**原会话**
```

**你只需要保存公钥。** 不保存种子、不接收私钥、不做密钥托管——这是它与 TOTP 短信/共享种子的本质区别：
**你的库被撞了也无法伪造用户登录**（攻击者拿不到私钥，且每次登录都要一把新挑战）。

信任锚 = **你数据库里的公钥**。cryptokey.im 不在登录链路里：我们只分发客户端、规范与向量，没有 Broker、没有中继端点。

---

## 1. 前置要求（硬性）

| 要求 | 说明 |
|---|---|
| 登录域是 **ASCII 域名** | 不支持 IDN：任何 `xn--` 标签一律拒绝（`CKXK_IDN_UNSUPPORTED`）。用 `app.example.com` 这类域名 |
| 全站 **HTTPS** | `origin` 必须是 `https://`。IP 字面量、IPv6、userinfo、尾点、路径、查询串都不接受 |
| 端口可以省略 | `https://app.example.com` ≡ `https://app.example.com:443`。**但你必须选定一种写法并在载荷与签名里逐字符一致** |
| 能生成 CSPRNG 32B | challenge / nonce / sid 必须来自 `crypto.randomBytes(32)` 或 `crypto.getRandomValues` |
| 能存一张凭据表 + 一张挑战表 | 见 §3 |
| 服务端时间可控 | 挑战 TTL 由你判；建议 ≤180s（气隙搬运场景 ≤600s，见 §7.2） |

---

## 2. 取参考实现（不需要 npm）

`@cryptokey/ckxk` **尚未发布到 npm**（`npm view @cryptokey/ckxk` → 404）。请直接用我们站点直出的 ESM：

```js
// Node 20+ 与浏览器通用（零依赖，WebCrypto）
import {
  buildM, parseM, assertOrigin, buildEnvelope, signEnvelope, verifyEnvelope,
  signEnrollment, verifyEnrollment, verifyAssertion,
  publicKeyFingerprint, base32, CkxkError,
} from 'https://cryptokey.im/ckx/key/sdk/ckxk.esm.js';
```

- 不想依赖外链：把 `ckxk.esm.js`（约 9.5 kB）下载进你的仓库，`import './vendor/ckxk.esm.js'`。本地 import 与直链**逐字节相同**。
- 完整性：`https://cryptokey.im/ckx/key/sdk/MANIFEST.json` 给出两个文件的 `sha256` / `sha384` / 字节数；类型声明见 `ckxk.d.ts`。发布清单里还有 `exports`（22 个）与协议版本。
- 该库只保证「字节一致」与「拒绝不合规输入」。**不提供**任何 UI / 存储 / 传输 / TOTP 实现——那些是你自己的事。
- 你也可以完全不用这个库：只要按 `spec.md` 复现 `M` 的字节，用任意 Ed25519 实现（如 `node:crypto`、libsodium）验签即可。冻结向量 `vectors/ckxk-v1.json` 是唯一验收口径。

---

## 3. 你需要在数据库里存的（两张表）

**凭据表**

| 列 | 类型 | 说明 |
|---|---|---|
| `cred_id` | char(22) base64url | im-CryptoKey 生成，16B。主键或唯一索引 |
| `pub` | char(43) base64url | 32B raw Ed25519 公钥 |
| `generation` | bigint | 首次注册 = 1；每次换钥 +1。**验签时必须用库里的值，不信客户端** |
| `status` | enum | `active` / `revoked` |
| `user_id` | FK | 绑定的账号 |
| `created_at` / `last_used_at` | timestamp | 审计用 |

**约束（不可省）：同一 `user_id` 在任一时刻只能有一行 `status='active'`**——加唯一索引。
这条挡的是「换个新 `credId` 让旧钥永远不失效」：im-CryptoKey 侧撤销/换钥都依赖你这条不变量。

**挑战表**

| 列 | 说明 |
|---|---|
| `sid` | 32B 随机，你生成，**一次性**，只用于「认领这次挑战」，绝不进签名信封 |
| `kind` | `enroll` / `login` / `revoke`，**不得跨用** |
| `user_id` / `cred_id` / `generation` | 绑定关系；登录/撤销在发挑战时就把 `cred_id`+`generation` 钉死 |
| `x` | 32B `nonce`（注册）或 `challenge`（登录/撤销） |
| `m` | 预存好的签名字节（你算，或收到回传后现算）；**验签只对你存的值做，不信任客户端回传的字段** |
| `expires_at` | 到期时间（`createdAt` 用**数字毫秒**，别用 ISO 字符串） |

---

## 4. 你要实现的端点（与本站实现一一对应）

本站的 RP 实现已经上线，可以直接对照（源码在项目的 `functions/api/keylogin/`）：

| 你的端点 | 作用 | 本站对应 |
|---|---|---|
| `GET /ckxk/rp` | 公开发现：`{rpId, origin, pub, kid, alg, algs}` | `GET /api/keylogin/rp` |
| `POST /ckxk/payload` `{action:'pair'}` | 出配对载荷（可匿名） | `POST /api/keylogin/rp` |
| `POST /ckxk/payload` `{action:'enroll'}` | 出注册载荷（**必须已登录**） | 同上 |
| `POST /ckxk/payload` `{action:'login'}` | 出登录载荷（无需会话，凭据持有者本人发起） | 同上 |
| `POST /ckxk/payload` `{action:'revoke'}` | 出撤销载荷（**必须已登录**） | 同上 |
| `POST /ckxk/enroll` | 收 `enroll-resp`，验签并登记公钥 | `POST /api/keylogin/enroll` |
| `POST /ckxk/login` | 收 `login-resp`，核销挑战并签发你的会话 | `POST /api/keylogin/verify` |
| `POST /ckxk/revoke` | 收 `revoke-resp`，把凭据置 `revoked` | `POST /api/keylogin/revoke` |

约定：回传一律 JSON；成功 `{ok:true,...}`；失败 `{ok:false,code:'CKXK_*'}`（见 §9）。
`sid` 的 KV/DB TTL 建议 **600s**（气隙搬运要留时间），核销寿命（`maxAgeSec`）必须与它**成对**设置，否则会出现「二维码还有 7 分钟，但 3 分钟后就核销失败」。

---

## 5. 配对（pair）：让用户先认识你的公钥

```js
// 你的 RP 长期私钥只用来签 F1 信封（气隙场景），首次部署生成一次、离线备份
import { createPrivateKey, generateKeyPairSync } from 'node:crypto';
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
const rpPubRaw = Buffer.from(publicKey.export({ type: 'spki', format: 'der' })).subarray(-32); // 32B

// POST {action:'pair'} 的返回体（本站实测形状）
{
  ckxk: 'pair', v: 4, rpId: 'app.example.com', origin: 'https://app.example.com',
  pub: '<bas64url 32B>', algs: ['ed25519'], label: '你的站点名',
  totp: 'otpauth://totp/...',            // 可选：让 im-CryptoKey 首页显示 6 位动态码
}
```

规则：

- **指纹核对不可省**：页面显示 `base32(SHA-256(pub))[0..8]`，按 4-4 分组（如 `K7QM-3XPD`），要求用户与 im-CryptoKey 里显示的值人工核对后再勾选。**绝不允许**从注册/登录二维码自带的公钥建立信任。
- `totp` 可选：给了只是让用户「看得见会变」；与签名登录各自独立，不给也能登录。若你也校验动态码，按 RFC 6238（SHA-1/6 位/30s，允许 ±1 窗口）。
- `algs` 见 §10。

---

## 6. 注册（enroll，kind = 0x01）

### 6.1 你出载荷

```js
import { randomBytes } from 'node:crypto';
import { signEnvelope } from 'https://cryptokey.im/ckx/key/sdk/ckxk.esm.js';

const RP_ID = 'app.example.com';
const ORIGIN = 'https://app.example.com';       // 选定写法后**永不变形**
const sid = randomBytes(32);
const nonce = randomBytes(32);                  // 注册时 challenge := nonce
const generation = 1;                           // v0.5：新人 = 1；换钥时 = 旧代次 + 1

const { signature: envSig } = await signEnvelope(rpPrivateKey, {
  kind: 0x01, origin: ORIGIN, challenge: nonce, sid,   // 注册信封**签 sid**
});

// 存挑战（数字毫秒 + 与 TTL 成对的核销寿命）
await db.putChallenge({ sid, kind: 'enroll', userId, nonce, generation, createdAt: Date.now(), maxAgeSec: 600 });

// 给前端的二维码文本（v0.5 带 generation）
JSON.stringify({ ckxk: 'enroll', v: 4, rpId: RP_ID, origin: ORIGIN,
                 sid: b64u(sid), nonce: b64u(nonce), envSig: b64u(envSig),
                 algs: ['ed25519'], generation });
```

要点：

- **`nonce` 必须由你生成**。让客户端提供就等于放弃新鲜性。
- `generation`（v0.5）是「你期望这次注册落到的代次」。im-CryptoKey 会用**这个值**参与签名，而不是它自己猜。
  已有 active 凭据时给 `old + 1`，im-CryptoKey 就会走换钥（旧条目被 supersede），不会再多开一把。
- 载荷里的 `sid` **进信封签名**（注册专用），但**不进 `M`**。`M` 里注册的 challenge 就是 `nonce`。
- **账号已有 active 凭据时，别让用户卡在「格式错误」上**：im-CryptoKey 新建条目只会签 `generation=1`，
  若你没下发换钥（`old + 1`）而用户又没先解绑，验签必然失败——按 §6.2 你只能回统一的
  `CKXK_ASSERTION_INVALID`（**不要**为了可读性拆出「你已经有一把钥匙」的独立错误码，那会变成账号/凭据探测口）。
  正确做法是**前端文案**给后路：「该账号已有一把登录密钥：先在站点侧解绑，或让站点下发换钥二维码（代次 +1）」。
  没有可换钥的会话时（未登录），指到「用密钥登录」或「恢复码换新钥匙」。
- **多设备（本站 v1.6.69 起）**：本站账号改为**成员表**模型（每台设备一把，≤10 把，见 `pitfalls.md` §5.1）。
  于是「账号已有一把钥」**不再**是错误 —— 用户可以在新设备上**直接加一把**，旧设备继续可用。
  要换掉某一把就显式传 `replaces: '<旧 credId>'`（服务端只撤那一把，回执里 `replaced` 告诉你撤了谁）；
  超过 10 把回 `409 CKXK_TOO_MANY_CREDS`。**你可以在自己的 RP 里选任一模型**，但别混着写（见 §5）。

### 6.2 收 `enroll-resp` 并验签

```js
import { verifyEnrollment, publicKeyFingerprint } from 'https://cryptokey.im/ckx/key/sdk/ckxk.esm.js';

// resp: { ckxk:'enroll-resp', v:4, kind:1, alg:'ed25519', sid, credId, pub, sig }
const chal = await db.takeChallenge(resp.sid);          // 原子取出（见 pitfalls §一次性认领）
if (!chal || chal.kind !== 'enroll') return fail('CKXK_INVALID_CHALLENGE');
if (resp.alg && resp.alg !== 'ed25519') return fail('CKXK_UNSUPPORTED_ALG');

const r = await verifyEnrollment({
  publicKeyRaw: unb64u(resp.pub),
  credId: unb64u(resp.credId),
  rpId: RP_ID, origin: ORIGIN,
  nonce: chal.nonce,
  generation: chal.generation,          // 用你存的值
  signature: unb64u(resp.sig),
});
if (!r.ok) return fail('CKXK_ASSERTION_INVALID');       // 对外不区分原因

// 让用户核对 im-CryptoKey 屏上的指纹（同一算法，同一格式）
const fp = await publicKeyFingerprint(unb64u(resp.pub));

// 原子落库：已有 active 时只能走换钥；否则插入
await db.tx(async (t) => {
  const cur = await t.getActiveCredential(chal.userId);
  if (cur && chal.generation <= cur.generation) throw new Error('stale');
  if (cur) await t.revoke(cur.credId);
  await t.insertCredential({ credId: resp.credId, pub: resp.pub, generation: chal.generation,
                             status: 'active', userId: chal.userId });
});
```

---

## 7. 登录（login，kind = 0x02）

### 7.1 你出载荷

```js
const cred = await db.getActiveCredentialByCredId(credIdHint);   // 或按账号取
const challenge = randomBytes(32);
const sid = randomBytes(32);

const { signature: envSig } = await signEnvelope(rpPrivateKey, {
  kind: 0x02, origin: ORIGIN, challenge, sid: new Uint8Array(0),   // 登录**不签 sid**
});

// M 现在就钉死（credId + generation 都确定了），验签只认这份字节
const m = buildM({ kind: 0x02, rpId: RP_ID, origin: ORIGIN,
                   credId: unb64u(cred.credId), challenge, generation: cred.generation });

await db.putChallenge({ sid, kind: 'login', userId: cred.userId, credId: cred.credId,
                        generation: cred.generation, challenge, m, createdAt: Date.now(), maxAgeSec: 600 });

JSON.stringify({ ckxk: 'login', v: 4, rpId: RP_ID, origin: ORIGIN,
                 sid: b64u(sid), challenge: b64u(challenge), envSig: b64u(envSig), algs: ['ed25519'] });
```

### 7.2 收 `login-resp` 并核销

```js
// resp: { ckxk:'login-resp', v:4, kind:2, alg:'ed25519', sid, credId, sig }
const chal = await db.claimChallenge(resp.sid, resp.credId);   // 必须原子：一个 sid 只能被认领一次
if (!chal) return fail('CKXK_INVALID_CHALLENGE');             // 不存在/过期/已用/credId 不匹配

const r = await verifyAssertion({
  publicKeyRaw: unb64u(cred.pub), credId: unb64u(cred.credId),
  rpId: RP_ID, origin: ORIGIN, challenge: chal.challenge,
  generation: chal.generation, signature: unb64u(resp.sig), expectKind: 0x02,
});
if (!r.ok) return fail('CKXK_ASSERTION_INVALID');

// 验签通过 → 签发**你原来的会话**（不是新建一个会话，也不是把 challenge 当 token）
return issueSession(chal.sessionId);
```

必须做到（缺一条就等于没接）：

1. **一次性**：`sid` 认领是原子的（DB 唯一约束 / `SETNX` / KV 的「认领令牌 + 写回后回读」）。并发双提交两次都成功 = P0 重放洞。
2. **绑定**：`sid` 绑定 `user + credId + generation + kind`；`credId` 不一致直接拒（不要「拿 A 的挑战签 B 的钥」）。
3. **只信自己存的 `m`**：不要用客户端回传的 `rpId/origin/generation` 重新拼 M 来验签。
4. **不区分失败原因**：对外统一 `CKXK_ASSERTION_INVALID`，否则等于送对方一个签名 oracle。

---

## 8. 换钥 / 撤销（revoke，kind = 0x03）

| 场景 | 你的动作 |
|---|---|
| 正常轮换（建议 180 天） | 出 `enroll` 载荷，`generation = 当前 + 1`；新凭据落库时把旧行置 `revoked`（同一事务） |
| 用户丢设备 / 从备份恢复 | **必须先走一次独立强认证**（密码 + 现有 2FA / Passkey / 人工核验），再走换钥。**不接受**「导入旧私钥继续用」 |
| 用户主动解绑 | 出 `revoke` 载荷（v0.5 带 `credId` + `generation`，im-CryptoKey 不必猜是哪把），验签后置 `revoked`，并清掉该 `credId` 的所有未用挑战 |

```js
// v0.5：撤销载荷直接点名「哪把钥、哪个代次」
JSON.stringify({ ckxk: 'revoke', v: 4, rpId: RP_ID, origin: ORIGIN, algs: ['ed25519'],
                 sid: b64u(sid), challenge: b64u(challenge), envSig: b64u(envSig),
                 credId: cred.credId, generation: cred.generation });
```

- 撤销回传：`{ ckxk:'revoke-resp', v:4, kind:3, sid, credId, sig }`，用 `verifyAssertion({expectKind:0x03,...})` 验。
- **im-CryptoKey 侧撤销 ≠ 你已撤销**：im-CryptoKey 会显示「待 RP 确认撤销」，直到你这边把行置 `revoked`。
- 恢复备份 = 换钥，不是恢复原钥：备份里的 `credId` 在新设备上新 `generation` 注册，旧行作废。

### 8.1 撤销「最后一种登录方式」= 显式销毁，不要硬拦

如果你的账号同时支持验证码（TOTP）和密钥登录，用户就一定会去按「撤销密钥」——包括那种
**只剩密钥**的账号。三种做法里只有一种是对的：

| 做法 | 结果 |
|---|---|
| 拦死（`409 LAST_METHOD`） | 用户以为按钮坏了，转头找你人工恢复；你多一个工单，他多一次「这产品不行」 |
| 静默允许 | 一次手滑就把账号报废，且用户不知道自己做了什么 |
| **显式允许 + 二次证明 + 强提示**（本站做法） | 谁都知道自己在干什么，误触几乎为零 |

具体三条：

1. **注销任何一种方式，都要现场再证明一次身份**：验证码账号要**当前 6 位码**（不是密码、不是一个勾选框）；
   只剩密钥的账号没有码可验，就要求**撤销载荷本身的签名**（`revoke`，`kind=0x03`）——这本来就是「再登录一次」。
   缺证明时给明确 code（`CONFIRM_CODE_REQUIRED` / `TOTP_INVALID`），别回一句笼统的「保存失败」。
2. **`ackIrreversible` 这类勾选框不能当唯一闸门**（脚本一行就能置 true）。它只适合当第二道闸。
3. **注销全部方式时**：前端用偏红色粗体警告 + **确认按钮静等数秒倒数**（倒计时结束才可点），服务端另收显式
   `ackDestroy` 标记。

落到数据上，账号进入第四种状态 `none`（不是删除，也不是配置错误）：

| 项 | `none` 之后 |
|---|---|
| 凭据 | `revoked`（原因 `account_destroyed`）+ 当前指针清空 + `generation` 自增 |
| TOTP 种子 | **删掉**，不是置空 |
| 恢复码 | **一并删掉**——留着等于后门：拿码换新钥就又能登录 |
| 账号记录 | 保留：昵称、套餐、订单、许可证、`destroyed_at` 时间戳 |
| 昵称 | 仍归这个账号，**不要释放**给后人复用（否则同名会继承别人的订单与许可证历史） |
| 登录 | 验证码路径回**独立** `account_locked`（403，别混进「昵称或验证码错误」）；密钥路径没有活跃凭据 |
| 恢复 | 只有运营/后台一条路 |

**说话方式同样重要**：

- **UI 不要宣传后台可恢复。** 只说「这个账号已无法登录」，到此为止。告诉用户「客服能恢复」，
  等于把一个不可逆的自愿操作变成「先注销，再找客服撤回」的常规操作。
- **但后台这条路必须真的存在**（否则 `none` 就是数据丢失）：运营侧「重绑验证器」现场签发新种子、
  清 `key_only`、按是否还有活跃凭据落 `both`/`totp`、清 `destroyed_at`。

---

## 9. 错误码（对外统一，内部才细分）

| HTTP | body `code` | 何时 |
|---|---|---|
| 400 | `CKXK_INVALID_CHALLENGE` | challenge/sid 不存在 / 过期 / 已用 / 与 `credId` 不匹配 |
| 400 | `CKXK_UNSUPPORTED_ALG` | 客户端回传的 `alg` 不在你的支持集里 |
| 401 | `CKXK_ASSERTION_INVALID` | 验签失败 **以及一切凭据态失败**（从未登记 / 已撤销 / 已被换钥 supersede）—— **不要**区分原因 |
| 409 | `CKXK_STALE_GENERATION` | 载荷里带了明确的代次且落后（你的 UI 已经知道是哪把钥时的纯 UX 提示；无此需求就别发） |
| 429 | `CKXK_RATE_LIMITED` | 超限 / 失败锁定 |
| 403 | `account_locked` | （本站站内登录的返回）账号已被用户注销全部登录方式；**只回这一句，不要提示客服可恢复** |

**断言失败路径没有 403 `CKXK_CRED_REVOKED`、也没有 404 `CKXK_CRED_UNKNOWN`**。这两个值只能出现在你的**服务端日志**里：
收 `login-resp` / `revoke-resp` 时，`credId` 查不到、`status='revoked'`、或**不是该账号的成员**（单活动钥模型下就是 `activeCredId`；多设备模型下是 `creds[]` 成员表），
对外都是 `401 CKXK_ASSERTION_INVALID`。一旦分开返回，攻击者能用一个 `credId` 探出「存在 / 被撤销」，
等于送一个账号凭据枚举口——同一类错误也出现在「你已经有一把钥匙」上（见 §6.1）。
可参考示例实现 `ckxk-rp-min` 的 `rp.mjs`：`reject('cred_revoked')` 只写日志，响应体只有一个通用码。

例外（唯一）：**载荷端点**（`payload {action:'login'|'revoke'}`）可以回 `404 CKXK_CRED_UNKNOWN`，
意思是「**你自己这个会话的账号**当前没有可用凭据」。它只读你自己的账号、不接收客户端的 `credId` 作“存在性”判定，
所以不构成枚举口；但也别把它用在断言回传路径上。

**红线**：不要把 challenge、签名、公钥、`sid` 写进访问日志、错误上报、URL 参数或第三方分析。
本站踩过的坑（会导致「签名对了却一直失败」）：`createdAt` 存成 ISO 字符串、TTL 与核销寿命不成对、KV 终一致性不回读、并发双认领 —— 逐条见 `pitfalls.md`。

---

## 10. 算法协商 `algs`（v0.5）

- 你在载荷里声明 `algs: ['ed25519']`（当前唯一值）。将来加第二算法（如 ML-DSA）时**协议骨架不变**：客户端声明能力、你取交集；交集为空就拒绝并提示升级。
- 可选：接受 `?algs=ed25519,ml-dsa-44` 形式的客户端声明（本站实现如此）。不声明就按默认集处理。
- 回传里带 `alg: 'ed25519'`；`alg` 缺失视为 ed25519（兼容 v4 老客户端），**不认识的值一律拒**。
- 注意：`algs` / `alg` / `generation` / `credId` 只出现在**载荷与回传 JSON**，**绝不进 `M` 或信封字节**。M 的结构是冻结的，改它等于换协议。

---

## 11. F1 气隙信封（只有 `file://` 单文件 im-CryptoKey 需要）

浏览器同源（F2，`https://` 网页版 im-CryptoKey）下，`origin` 绑定已经足够。**`file://` 的 Origin 是 `null`**，所以必须用 RP 私钥签的信封证明「这个 challenge 来自该站点」：

```
E     = "CKXKE1"(6B) ‖ 0x00 ‖ ver(1) ‖ kind(1) ‖ f(origin) ‖ f(challenge) ‖ f(sid)
envSig = Ed25519(RP 私钥, E)      // f(x) = u32BE(len) ‖ bytes
```

- im-CryptoKey 用**独立配对**得到的 RP 公钥验 `envSig`；二维码**不得自带**可信公钥。
- **`file://` 只允许 F1**：遇到没有 `envSig` 的载荷必须拒绝，绝不能「放行 null origin」。
- 用途分离：`kind` 不同即验签失败；换端口/换 origin 即验签失败。

---

## 12. 限速建议（必须自己扛）

- 注册：每账号 5 次/小时；每 IP 20 次/小时
- 登录断言：每账号 10 次/分钟；连续失败 5 次锁 15 分钟（按 `credId` 锁，不是按 IP）
- 撤销/换钥：需强认证，每账号 3 次/天
- 载荷签发（`action:'login'`）免会话 ⇒ 它是被扫的入口：**账号不存在 / 无 active 凭据 / 已撤销 / 已锁定 必须返回逐字节相同的响应**，否则按昵称枚举就是一次探测。

---

## 13. 你可以宣称 / 不可以宣称

**可以**：凭证不出设备（不可导出模式）；服务端被撞库也无法伪造登录；抗重放；抗跨站重用；抗钓鱼（签名绑定规范 origin + 用户核对域名）。

**不可以**：等同 Passkey/WebAuthn；「即使实时中继也无法登录」；绝对安全/零风险；防回滚（无可信外部基线时只能标「新旧未知」）。

**残留风险（需知）**：用户被诱导把真实站点的 challenge 交给 im-CryptoKey、再把结果实时中继回该站点——协议拦不住。这是所有「非浏览器强制绑定」方案的通病。

---

## 14. 自检与联调

1. `node /ckx/key/tools/ckxk-selftest.mjs --vectors` —— 用冻结向量验你的 `buildM` 是否逐字节一致（本地即可，无需联网）。
2. `node /ckx/key/tools/ckxk-selftest.mjs --probe https://app.example.com` —— 探测你的 `pair/enroll/login` 载荷结构与 `algs`，输出 PASS/FAIL + 诊断。
3. 最小可跑服务端 + 静态页：`/ckx/key/sample/ckxk-rp-min.zip`（零依赖 Node 20，含内存版凭据表与一次性挑战）。
4. 联调顺序：配对 → 注册（`generation=1`）→ 登录 → 换钥（`generation=2`，确认旧钥立刻失效）→ 撤销（旧钥再登录必须 401/403）。
5. 多设备（若你选成员表模型）：设备 A 注册 → 设备 B 再注册（不带 `replaces`，`activeCount=2`，A 仍可登录）
   → 带 `replaces:'<A>'` 换钥（`replaced=A`，A 立刻 403，B 不受影响）→ 撤销别的设备那把（会话 + `confirmCode`）→ 撤销最后一把（无 TOTP 时必须明确禁用）。

---

## 15. 文档索引

| 文档 | 地址 |
|---|---|
| 规范（冻结字节） | `/ckx/key/spec.md` |
| 二维码载荷与 F1 信封 | `/ckx/key/payloads.md` |
| 避坑清单（现象→原因→修法） | `/ckx/key/pitfalls.md` |
| 冻结向量 | `/ckx/key/vectors/ckxk-v1.json` |
| 直出 SDK | `/ckx/key/sdk/ckxk.esm.js` · `/ckx/key/sdk/ckxk.d.ts` · `/ckx/key/sdk/MANIFEST.json` |
| 机器可读清单 | `/ckx/key/manifest.json` · `/ckx/key/PAGE-MANIFEST.json` |
| 在线 im-CryptoKey（用户端） | `/key/` |
| 单文件 im-CryptoKey 产物 | `/ckx/im-CryptoKey/ckxk-im-CryptoKey`（带 `.sig` 与 `MANIFEST.json`） |
| AI 只读入口 | `/ckx/key/llms.txt` · `/ckx/key/llms-full.txt` · `/ckx/key/llms.en.txt` |

联调窗口与 SLA 走商务渠道（本页不承诺响应时间）。
