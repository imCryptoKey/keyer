# ckxk-rp-min —— 最小 RP 参考实现（零依赖）

一个能用 20 分钟读完、跑起来就能联调的 CKX-K 接入参考。**没有 npm 依赖**（Node ≥ 20 内置 WebCrypto）。

```
examples/ckxk-rp-min/
├─ server.mjs    Node 20 HTTP 服务（无框架）+ 单页控制台
├─ rp.mjs        RP 核心：出载荷 / 验签 / 一次性认领 / 单活动钥
├─ index.html    浏览器控制台（复制载荷进 Keyer，粘回传提交）
├─ test.mjs      端到端自测：扮演 RP + Keyer，跑注册→登录→换钥→撤销
└─ README.md     本文件
```

线上可下载包（含 SDK 与类型）：`https://cryptokey.im/ckx/key/sample/ckxk-rp-min.zip`

---

## 跑起来

```bash
# 本项目仓库里：先用构建产物里的 SDK（zip 包里已自带 ckxk.esm.js）
node tools/ckx/build-ckxk-sdk.mjs
cp dist/ckx/key/sdk/ckxk.esm.js examples/ckxk-rp-min/

cd examples/ckxk-rp-min
node test.mjs      # 期望：12 项全 PASS（无需网络、无需 App）
node server.mjs    # → http://localhost:8787
```

浏览器打开后：

1. 点「生成配对载荷」→ 复制 JSON（或整段 `ckxk://<json>`）粘进 Keyer（在线版 `/key/` 或单文件版）。
2. 核对两边显示的 RP 指纹（4-4 分组，如 `K7QM-3XPD`）后确认配对。
3. 点「生成注册载荷」→ 粘进 Keyer → 把 `enroll-resp` 整段粘回 → 提交。
4. 登录、换钥（再注册一次，`generation=2`）、撤销同法。
5. 换钥后旧钥立刻失效；撤销后不再有 active 凭据。

---

## 这个示例刻意做的三件事

**1. 只信自己存的字节。**
登录载荷签发时就把 `M` 算好存进挑战记录（`credId` + `generation` 已确定），验签时用这份字节，
**不用客户端回传的字段重新拼 M**。

**2. 挑战一次性认领。**
`claim()` 先置 `used` 再判过期/用途/`credId`，失败的提交也不会给第二次机会。
本地示例是单线程内存表；生产要换成唯一约束或 `SETNX`（见 `pitfalls.md` §3）。

**3. 单活动钥 + 代次单调。**
换钥在同一段逻辑里把旧凭据置 `revoked` 再激活新凭据；`generation = 当前凭据 + 1`。
登录既校验 `credId` 也校验它是当前 `activeCredId`。

---

## 上生产要替换的东西

| 示例里的 | 生产里应该是 |
|---|---|
| `Map` 挑战表 / 凭据表 | 数据库（带唯一约束 `UNIQUE(user_id) WHERE status='active'`） |
| `used` 标志 | 原子认领（唯一索引 / `SETNX` / 认领令牌 + 回读） |
| RP 私钥进程内生成 | 部署时生成一次、离线备份（它只用于签 F1 信封） |
| `http://localhost` | 真实 **HTTPS ASCII 域名**（`origin` 规范式，全站同一种写法） |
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
