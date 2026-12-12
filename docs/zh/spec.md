# CKX-K im-CryptoKey · 协议 v0.4（v0.5 协商位见 §3.4）

> 状态：**草案（待第四次审计确认）**。v0.3 + 第三轮 audit 修订（版本号统一、账号级唯一活动钥、origin 严规则、F1 信封签名、镜像验证）。
> 2026-12-07。宿主：CryptoKey.im（PWA，纯客户端）。

---

## 0. 一句话
RP 在自己**已强认证的会话内**发起注册 → **PWA 本地生成密钥对**并只交出**公钥** → 每次登录由 PWA 对 RP 的一次性挑战**签名**，RP 用公钥验签。
**信任锚 = RP 存的公钥；cryptokey.im 不在登录链路里。**

---

## 1. 三条硬结论（纠正三个常见误解）

1. **公钥只能由持私钥方导出。** RP 生成密钥对再"把私钥交给用户"= RP 见过私钥 = 共享种子，可伪造登录。⇒ PWA 生成，只上报公钥。
2. **不做秒级密钥轮换。** 新鲜性来自**一次性 challenge**，不来自换钥；秒级换钥还要求每秒向 RP 发布新公钥，离线场景无通道。⇒ 改为**事件驱动轮换**（换机/恢复、疑似泄露、到期 180 天）。
3. **"官网挂了也能用"在协议上成立，在产物上要额外做。** 已安装用户继续可用；**新装/升级会断**，除非按 §5 做可移植产物 + 签名发布。

---

## 2. 注册（一次性）

字段（全部为规范字节，见 §3.2）：

| 字段 | 生成方 | 约束 |
|---|---|---|
| `sid` | RP | 32B CSPRNG，绑定账号+会话+用途，TTL ≤10min，一次性 |
| `nonce` | RP | 32B CSPRNG（**只有 RP 生成才能保证新鲜性**） |
| `rpId` | RP | 小写域名，与 `origin` host 严格一致 |
| `origin` | RP | 见 §3.2 规范式 |
| `credId` | **PWA** | 16B 随机，base64url；RP 登记后作为该账号的唯一凭据标识 |
| `pub` | **PWA** | raw 32B Ed25519 公钥，base64url |

**账号级唯一活动钥（不可绕过）**：同一账号在任一时刻**只能有一把 status=active 的凭据**。首次注册若账号已有 active 凭据，必须走 §4 换钥流程，**不得**用新 `credId` 另开一条（否则旧钥永不失效）。

流程：
```
RP(强认证会话内) → QR {v=PROTO_VER=0x04, kind=0x01, rpId, origin, sid, nonce}
PWA → 生成 keypair → 回传 {v, kind, sid, credId, pub, sig}
     sig = Sign(sk, M)   # 用途 0x01
RP → 校验 sid/nonce/TTL/规范字节 → 展示「公钥指纹 = base32(SHA-256(pub))[0..8]，按 4-4 分组」
     → 用户核对 → 原子激活：credId→pub, status=active, keyGen=1
     → 拒绝静默覆盖：若 credId 已 active 且 pub 不同 ⇒ 必须走 §4 轮换/恢复流程
```

---

## 3. 签名字节（冻结，双方必须字节一致）

**协议版本唯一常量**：`PROTO_VER = 0x04`。二维码里的 `v` 与 §3.1 中 `M` 的 `ver` **必须是同一个值**，不一致直接拒绝。

### 3.1 向量
```
M = "CKXK1"                        # 5B ASCII（C-K-X-K-1 共 5 个字符）
  ‖ 0x00                           # 域分离
  ‖ ver(1)                         # = PROTO_VER = 0x04
  ‖ kind(1)                        # 0x01 注册持钥证明 | 0x02 登录断言 | 0x03 撤销确认
  ‖ f(rpId) ‖ f(origin) ‖ f(credId) ‖ f(challenge)
  ‖ f(generation)                  # u64BE，单调递增的密钥代次
f(x) = u32BE(len(bytes(x))) ‖ bytes(x)      # 长度按**编码后字节**计，最大 2^32-1
```
- 校验方 MUST 精确重建，**拒绝**：长度溢出、字段截断、任何尾随字节（`M` 全长度必须精确匹配）。
- 拒绝规则：`kind` 不允许跨用；`ver` 必须等于 `PROTO_VER`；`generation` 必须等于该账号当前代次（首次注册 = 1，换钥 = 旧代次 + 1）。
- **注册专用等价关系**：注册时 `challenge := nonce`（同一 32B，不得另生成）；`sid` 只出现在 QR 与 RP 内部绑定，不进 `M`，但 RP 必须校验 `sid` 与会话/账号/用途一致且一次性。
- `credId` 解码后**必须恰为 16B**；`pub` 解码后必须恰为 32B。
- **不要**再做 base64 后再签名：签的是原始字节；传输用 base64url。

### 3.2 `origin` 规范式（唯一可接受形式）
```
https://<punycode 小写 host>[:<port>]
```
- 强制 `https`；**端口可省略（省略即 443）**，显式写出时必须是 `1–65535` 十进制、**无前导零**（`0443` 拒绝）；无尾斜杠；无路径/查询/片段。
  - 等价口径：`https://app.example.com` ≡ `https://app.example.com:443`。**语义等价，字节不互通**：
    你选定一种写法后，载荷、`M`、F1 信封三处必须**逐字节相同**（只差一个 `:443` 就是签名失败）。
  - 变更记（2026-12-08）：原 v0.4 要求「端口必须显式写出」，实测站点几乎都写 `https://example.com`，导致真实接入失败率极高；现放宽为可选端口，向量 `https://app.example.com` 由「拒绝」改为「接受」。
- host 必须是**非空合法 DNS A-label**：小写、无尾点、禁止 `userinfo`（`@`）、**IP 字面量含 IPv6 一律拒绝**；IDN 先转 punycode。
- 例：`https://app.example.com` ✅（≡ `:443`）；`https://app.example.com:443` ✅；`https://app.example.com:0443` ❌（前导零）；`https://app.example.com.:443` ❌（尾点）；`https://[::1]:443` ❌；`https://a.b@x.com:443` ❌。
- **不做任何归一化后放行**：不合法即拒；`https://APP.example.com` 与 `HTTPS://app.example.com` 都拒绝（不替你转小写）。

### 3.3 算法
签名算法固定 **Ed25519**（`M`/信封字节不含算法字段，域分离靠 `CKXK1` + `ver` + `kind` + `0x00`）。
自定义载荷（二维码 JSON，**不参与签名**）自协议 v0.5 起可带 `algs` 做能力协商，见 §3.4。

### 3.4 算法协商位（v0.5 结构预留，2026-12-10）
**动机**：Ed25519 是椭圆曲线签名，量子计算机可经 Shor 从公钥反解私钥（Grover 只把穷举降到 2^128，
方向不对）。但当前**不做**后量子签名，理由是三笔硬成本：

1. 浏览器 WebCrypto 至今没有稳定的 ML-DSA 签名接口，只能用纯 JS 实现 —— im-CryptoKey 是**离线单文件**，
   vendor 一份未审计的 PQC 代码等于把信任边界挪进产物；
2. im-CryptoKey 副本在用户手里，**无法强制升级**，任何协议破坏性变更都会长期双栈；
3. ML-DSA-44 公钥 1312B、签名 2420B，pub/sig 从 32/64B 涨 40 倍，二维码变大、扫速下降。

所以先把「协商位」焊进协议，将来加算法**不改骨架**：

| 位置 | 字段 | 语义 |
| --- | --- | --- |
| 载荷（pair/enroll/login/revoke） | `algs: string[]` | RP 声明它**接受**的签名算法集合（按偏好排序）；缺省视为 `['ed25519']` |
| 请求 URL | `?algs=ed25519,ml-dsa-44` | 客户端声明自己**能签**的算法；RP 回的是交集，不声明就回默认集 |
| 回传（*-resp） | `alg: string` | 客户端实际使用的算法；缺省视为 `ed25519`（v4 老客户端不带） |
| `GET /api/keylogin/rp`、`/.well-known/ckxk.json` | `algs: string[]` | 机器可读的能力发现 |
| 载荷 `enroll` | `generation: number` | RP **期望**客户端签出的代次（换钥时 = 旧 `credGeneration + 1`）。im-CryptoKey 照此签即可完成换钥，不必先登录失败才发现要换钥 |
| 载荷 `revoke` | `credId: string`、`generation: number` | RP 直接点名**要撤销哪把钥匙、用哪个代次签**，避免 im-CryptoKey 猜条目导致 `stale_generation` |

规则（现在就已生效，服务端只认 `ed25519`）：
- 客户端收到不含自己支持算法的 `algs` → **当场拒绝**并提示更新（错误码 `CKXK_UNSUPPORTED_ALG`），
  不允许「无论如何按 ed25519 签」这种静默降级。
- 服务端收到不认识的 `alg` → `400 CKXK_UNSUPPORTED_ALG`，**先于验签、不消耗一次性挑战**。
- `algs` / `alg` / `generation` / `credId` 都在**自定义载荷与回传 JSON**里，绝不进 `M` 或信封字节
  —— 冻结向量不受影响（`generation` 本来就参与 `M`，这里传的是同一个值，只是**由 RP 明确告知**而非客户端推算）。
- 老站点不带 `generation`/`credId` 时，im-CryptoKey 回落到旧行为（新注册签 1、撤销按站点取条目），**保持向后兼容**。

未来真正上混合签名时的展开方式（写下为的是别再重新设计）：
`alg='ed25519+mldsa44'`，`pub = ed25519pub(32) ‖ mldsa44pub(1312)`，`sig = ed25519sig(64) ‖ mldsa44sig(2420)`，
长度由 `alg` 决定；验签必须**两者都过**（不接受「任一通过」）。`algs` 里没有双栈项时自动退回单 Ed25519。
所以现在**不需要**为了抗量子去改 `credId`/挑战/M 的任何字节。

---

## 4. 生命周期与"丢钥"闭环

| 事件 | RP 侧 | im-CryptoKey 侧 |
|---|---|---|
| 生成 | — | 每 RP 独立密钥；默认 `extractable:false` |
| 到期 | 180 天（可配）；到期前 30 天提示 | 生成新钥 → 走注册（gen+1） |
| 轮换 | **原子**：`activate(new) + revoke(old)`，同一账号加锁串行化 | 旧钥删除 |
| **丢钥恢复** | 必须走**独立强认证**（账号 + 现有 2FA/Passkey/人工核验）触发；恢复动作 = 强制换钥，**不接受**"导入旧私钥继续用" | 从备份恢复后必须重新注册，UI 显示"待 RP 确认撤销" |
| **串行化边界** | 换钥提交、旧断言校验、挑战核销、会话授权**共用同一把账号锁**；换钥提交时须复核该账号挑战是否已核销 | 同账号并发按锁内顺序执行 |
| 撤销 | `active → revoked`；**已发出的挑战立即失效** | 删除条目 |

**关键约束**：本地导入 ≠ RP 已撤销。⇒ im-CryptoKey 必须显示每个条目的 RP 侧确认状态；未确认前**不得**把旧钥标为可用。
**兜底**：因为被取证的设备可以签"未来挑战"，TTL 60s 不能止损；唯一止损是 **RP 侧强制到期 + 撤销**。

---

## 5. 产物与独立性（含"镜像即信任边界"的处理）

| 要求 | 理由 | 验收 |
|---|---|---|
| **单文件离线产物** `ckxk-im-CryptoKey.html`（内联全部依赖，零外发） | 站点消失后可继续用 | 断网冷启动；Network 全程 0 请求 |
| **允许合作方镜像** | 合作方要有自主性 | 镜像后功能一致 |
| **发布必须签名**：`ckxk-im-CryptoKey.html` 的 Ed25519 detached 签名 + 发布公钥 | 单文件/哈希无法独立认证来源；镜像方若改代码即植入后门 | 用户/合作方离线验签通过才使用 |
| **协议与产物版本解耦** | 旧产物对新 RP 仍可用 | 兼容矩阵 ≥24 个月 |

> **镜像只能作为"字节分发渠道"**：验证必须由**镜像之外的可信验证器**用预置公钥完成，随后执行的是**已验签的那份字节**，而不是直接运行镜像网页；无法验签时拒绝加载。

---

## 6. 回流（F3）与**身份来源分离**

| 模式 | 传输 | 谁证明身份 |
|---|---|---|
| **F2 设备直连** | PWA（官网安装）→ POST 到 RP verify 端点 | **签名里的 `rpId + origin`**；传输层 `Origin` **只用于 CORS 准入**（其值是 im-CryptoKey 的源，不是 RP），**不得**当身份 |
| **F1 气隙** | 两段二维码/短串 | 签名同上；**challenge 必须先由 RP 私钥签信封**，im-CryptoKey 用**独立预置**的 RP 公钥验签通过后才签（见下文） |
| **单文件 `file://`** | — | **只允许 F1**。`file://` 的 `Origin` 为 `null`，禁止用 F2，也禁止"放行 null" |

- F1 禁止采信"二维码自报来源"：二维码必须带 **RP 私钥签名的信封**，覆盖 `PROTO_VER ‖ kind ‖ 完整 origin(含端口) ‖ challenge ‖ (注册时 sid)`；im-CryptoKey 用**独立预置**的 RP 公钥验签通过后才允许签名。已存指纹核对**不等于**验证本次挑战来源。
- im-CryptoKey 的 RP 公钥表只能来自独立渠道（首次配对人工核对指纹），**不得**由二维码自带。
- F2 端点：禁重定向、限速、对外统一错误码。

---

## 7. 备份容器（SAFE v2，无 meta）

- 头像 v0.2：`SAFE(4) ‖ ver=2(1) ‖ iters(u32LE) ‖ salt(16) ‖ iv(12) ‖ 密文+tag`；**无 AAD、无外层 meta**。
- KDF：PBKDF2-SHA256，`600000 ≤ iters ≤ 2000000`，越界拒绝且不进 KDF。
- 明文内含：`ckxk:"1"`、`items[]`、`generation`（单调递增）、`manifest{count, sha384}`。
- 导入：全量校验 → **单事务提交**；失败整体拒绝。
- 新旧判定：有可信外部基线时，`generation` 低于基线即拒；**无基线时只能标"新旧未知"**，允许恢复但**强制换钥**，且**不得**对外宣称防回滚。
- 分片：仅对**密文**分片，base64 后走 Shamir。

---

## 8. RP SDK（零依赖，目标 20 行）

> 参考实现**没有发布到 npm**：`npm view @cryptokey/ckxk` → 404，`@cryptokey/ckxk-server` 从来不存在。
> 请用站点直出的 ESM：`https://cryptokey.im/ckx/key/sdk/ckxk.esm.js`（类型 `ckxk.d.ts`，哈希 `sdk/MANIFEST.json`），
> 或 clone 仓库取 `src/index.js`。本包未发布 npm，请勿写 `npm i @cryptokey/...`。

```js
import {
  buildM, parseM, assertOrigin, buildEnvelope, signEnvelope, verifyEnvelope,
  signEnrollment, verifyEnrollment, verifyAssertion, publicKeyFingerprint, base32, CkxkError,
} from 'https://cryptokey.im/ckx/key/sdk/ckxk.esm.js';

// 出载荷：先钉死 origin（选定写法后永不变形），再签信封
assertOrigin(origin, rpId);                       // 不合规当场抛 CkxkError
const { signature: envSig } = await signEnvelope(rpPrivateKey, { kind: 0x01, origin, challenge: nonce, sid });
const m = buildM({ kind: 0x02, rpId, origin, credId, challenge, generation });  // 存库，验签只认这份字节

// 收断言：verifyAssertion 内部重建 M 并逐字节比对，失败一律只对外回一个错误码
const r = await verifyAssertion({ publicKeyRaw, credId, rpId, origin, challenge, generation, signature, expectKind: 0x02 });
if (!r.ok) return fail(401, 'CKXK_ASSERTION_INVALID');
```

库 MUST 提供：规范 origin 校验（含端口可选）、`M` 重建与严格长度校验、信封签名/验签、指纹。
一次性核销、活动公钥+代次查询、限速**属于你的存储层**，库不替你做。

---

## 9. 错误码
`CKXK_INVALID_CHALLENGE`｜`CKXK_ASSERTION_INVALID`｜`CKXK_CRED_REVOKED`｜`CKXK_CRED_UNKNOWN`｜`CKXK_STALE_GENERATION`｜`CKXK_UNSUPPORTED_ALG`（v0.5，回传声明了 RP 不接受的签名算法）｜`CKXK_BACKUP_WEAK_KDF`｜`CKXK_BACKUP_INTEGRITY`｜`CKXK_TRANSPORT_DENIED`｜`CKXK_TOO_MANY_CREDS`（409，多设备模型达到上限）｜`CKXK_BAD_CODE`（401，`confirmCode` 校验失败）｜`CKXK_NO_TOTP`（400，该账号没有 TOTP 种子、走不了「会话 + 验证码」撤销路径）

**多设备（本站 v1.6.69 起）**：账号用**成员表** `creds[]`（≤10 把）作权威，`activeCredId` 只是「最近加的那把」的提示，
登录/撤销按 `isMember(acct, credId)` 判定；每个 `credId` 有自己的 `generation`（新设备 = 1），账号级 `generation` 只作围栏（成员变化 +1）。
加一把**不撤销**别的设备；换钥显式传 `replaces: '<旧 credId>'`。撤销别的设备（手里没有它的私钥）走「会话 + 当前 TOTP 6 位码」。

**对外口径**：`CKXK_CRED_REVOKED` 与 `CKXK_CRED_UNKNOWN` 只是**服务端内部 / 日志**里的细分原因，
对客户端响应必须合并成 `CKXK_ASSERTION_INVALID`（401）；否则「这个 credId 存在 / 已被撤销」就成了账号凭据探测口（见 §11、`rp.md` §9）。

---

## 10. 措辞矩阵
- 可写：凭证不出设备（**仅限不可导出模式**）｜抗静态凭据窃取｜抗重放｜抗跨站重用｜抗钓鱼（限定：签名绑定规范 origin + 用户核对域名）
- 禁写：等同 Passkey｜实时中继也无法登录｜绝对安全/零风险
- 内部已知残留：用户被诱导把真实站点 challenge 交 im-CryptoKey、再中继结果。

---

## 11. 测试向量（冻结后写码）
1. `M` 十六进制固定向量（两端必须逐字节一致）；边界：字段 254/255/256/65535/65536 字节、截断、尾随字节各 1 例
2. `origin` 规范式：大写、尾斜杠、带路径、带查询、IDN、非 https 各 1 例（全部拒绝）；**缺端口必须接受**（省略 ≡ 443，与 `:443` 同语义）
3. 跨用途（0x01↔0x02）、跨 rpId、跨 credId、错 `generation`：必须失败
4. challenge 重放 / 过期 / 并发双提交：只成功一次
5. 备份：篡改 1B → INTEGRITY；iters=1/10^9 → 拒绝且不进 KDF；断电模拟 → 零部分写入；等量旧库 + 低 generation → 拒绝
6. 恢复即换钥：旧公钥在 RP 撤销后断言必须失败；撤销前并发授权必须串行化
7. 断网冷启动 0 请求；`file://` 仅 F1；镜像产物签名校验失败必须拒绝加载
8. **完整十六进制向量**：注册 `M`、登录 `M` 各给出全长 hex（含 5B `CKXK1`、`PROTO_VER=0x04`），两端逐字节比对
9. `origin` 拒绝集：前导零端口/IP 字面量(含 IPv6)/userinfo/尾点/非 https/带路径/大写 host，各 1 例；接受集：省略端口、显式 `:443`、非默认端口
10. 账号级唯一活动钥：已有 active 时用新 `credId` 首注必须被拒或改走换钥流程
