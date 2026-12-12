# ckxk-rp-min —— 最小 RP 参考实现（零依赖）

一个能用 20 分钟读完、跑起来就能联调的 CKX-K 接入参考。**没有 npm 依赖**（Node ≥ 20 内置 WebCrypto）。

```
examples/ckxk-rp-min/
├─ server.mjs    Node 20 服务（默认 https://app.localhost:8787，自签证书）+ 单页控制台
├─ rp.mjs        RP 核心：出载荷 / 验签 / 一次性认领 / 成员表（多设备）
├─ index.html    浏览器控制台（复制载荷进 im-CryptoKey，粘回传提交）
├─ test.mjs      端到端自测：扮演 RP + im-CryptoKey，跑注册→多设备→换钥→撤销（22 项）
└─ README.md     本文件
```

线上可下载包（含 SDK 与类型）：`https://cryptokey.im/ckx/key/sample/ckxk-rp-min.zip`

> **关于 npm**：SDK **没有发布到 npm**——`npm view @cryptokey/ckxk` 会 404，`@cryptokey/ckxk-server` 从来不存在。
> 请用站点直出的 ESM `https://cryptokey.im/ckx/key/sdk/ckxk.esm.js`（类型 `ckxk.d.ts`、哈希 `MANIFEST.json`），
> 或 clone 仓库取 `src/index.js`。**不要**写 `npm i @cryptokey/...`。

---

## 跑起来

```bash
# 本项目仓库里：先用构建产物里的 SDK（zip 包里已自带 ckxk.esm.js）
node the implementation
cp sdk/ckxk.esm.js examples/ckxk-rp-min/

cd examples/ckxk-rp-min
node test.mjs      # 期望：22 项全 PASS（无需网络、无需 App）
node server.mjs    # → https://app.localhost:8787（首次自动生成自签证书）
```

`server.mjs` 默认值本身就是**合规 origin**，不是临时凑出来的：

- `origin = https://app.localhost:8787`、`rpId = app.localhost`（有 `https`、有带点的合法 host，`assertOrigin` 通过）；
- 自签证书首次用 `openssl` 生成到系统临时目录（`<tmp>/ckxk-rp-min-dev-cert/`），之后复用；
- 浏览器第一次会提示「证书不受信任」→ 接受一次即可（只影响本机）；
- 启动失败会直接告诉你原因：证书生成不了（没装 openssl）→ 或者 origin 不合规（你改了 `RPORIGIN`）。

**逃生口**：机器上没有 `openssl` 时，可以 `node server.mjs --insecure-local` 起 `http://app.localhost:8787`。
它**显式跳过** origin 校验、打印两条警告；这种 origin 不合规，**真机 im-CryptoKey 会拒**，只适合看本地 UI。绝不可上线。

改端口/改用你自己域名：

```bash
PORT=9000 RPD=app.example.com RPORIGIN=https://app.example.com node server.mjs
```

浏览器打开后：

1. 点「生成配对载荷」→ 复制 JSON（或整段 `ckxk://<json>`）粘进 im-CryptoKey（在线版 `/key/` 或单文件版）。
2. 核对两边显示的 RP 指纹（4-4 分组，如 `K7QM-3XPD`）后确认配对。
3. 点「生成注册载荷」→ 粘进 im-CryptoKey → 把 `enroll-resp` 整段粘回 → 提交。
4. 登录、再注册一次（= 加第二台设备，**不踢掉第一台**）、换钥（带 `replaces`）、撤销同法。
5. 换钥只让被点名的那把失效；撤销一把后其它设备照常登录。

> **多设备是协议的一部分，不是可选项。** 如果只实现「一个账号一个 active 凭据」，用户在手机上注册完、
> 再在笔记本上注册时，手机立刻登不上——这是真实用户报过的问题，也是 2026-12 之前本站自己的实现。

---

## 这个示例刻意做的三件事

**1. 只信自己存的字节。**
登录载荷签发时就把 `M` 算好存进挑战记录（`credId` + `generation` 已确定），验签时用这份字节，
**不用客户端回传的字段重新拼 M**。

**2. 挑战一次性认领。**
`claim()` 先置 `used` 再判过期/用途/`credId`，失败的提交也不会给第二次机会。
本地示例是单线程内存表；生产要换成唯一约束或 `SETNX`（见 `pitfalls.md` §3）。

**3. 成员表（多设备）+ 每把钥自己的代次 + 失败原因不外泄。**
授权只看「这把 `credId` 在不在成员表里」，**不**看「是不是唯一那把」——所以加第二台设备不会踢掉第一台。
每把钥有**自己的** `generation`（新 credId 一律从 1 起，同 credId 重绑才是旧 + 1）；账号级代次只当围栏，
成员表一变就 +1，在途挑战据此作废（`CKXK_STALE_GENERATION`）。
换钥必须**显式**点名：`replaces: '<旧 credId>'` 只撤那一把，绝不隐式撤销。
成员表上限 10 把，超了回 `409 CKXK_TOO_MANY_CREDS`，不要静默替换。
断言失败**只对外回一个** `401 CKXK_ASSERTION_INVALID`——「从未登记 / 已撤销 / 已被换钥取代」这些细分原因
只进服务端日志（`rp.mjs` 的 `reject()`），否则任何一个 `credId` 都能被拿来探「存在 / 被撤销」，就是账号凭据枚举口。

---

## 上生产要替换的东西

| 示例里的 | 生产里应该是 |
|---|---|
| `Map` 挑战表 / 凭据表 | 数据库：**一对多**成员表（`credential(user_id, cred_id, generation, status)`，`cred_id` 唯一），**不要** `UNIQUE(user_id) WHERE status='active'` |
| `used` 标志 | 原子认领（唯一索引 / `SETNX` / 认领令牌 + 回读） |
| RP 私钥进程内生成 | 部署时生成一次、离线备份（它只用于签 F1 信封） |
| `https://app.localhost:8787`（自签证书） | 真实 **HTTPS ASCII 域名**（`origin` 规范式：端口可省略，省略即 443；选定写法后载荷/M/信封逐字节一致） |
| 内存 session | 你自己的会话机制（CKX-K 只证明「持有私钥」，授权仍归你） |

红线：challenge / 签名 / 公钥 / `sid` **不进日志、不进错误上报、不进 URL**。

---

## 相关文档

- RP 接入说明：<https://cryptokey.im/ckx/key/rp.md>
- 避坑清单：<https://cryptokey.im/ckx/key/pitfalls.md>
- 规范（冻结字节）：<https://cryptokey.im/ckx/key/spec.md>
- 载荷与 F1 信封：<https://cryptokey.im/ckx/key/payloads.md>
- 直出 SDK + 哈希清单：<https://cryptokey.im/ckx/key/sdk/MANIFEST.json>
- 自检工具：`node https://cryptokey.im/ckx/key/tools/ckxk-selftest.mjs --vectors`（下载后本地跑，见该文件头）
