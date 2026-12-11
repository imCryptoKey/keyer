# CKX-K 接入避坑清单（现象 → 原因 → 修法）

> 面向：已按 `rp.md` 写完 RP、正在联调的第三方。
> 全部条目都来自本站 RP 的真实故障（v1.6.22 → v1.6.51），不是理论推演。
> 每条格式：**现象**（你会看到什么）→ **原因**（错在哪）→ **修法**（怎么改）。
> 自查工具：`/ckx/key/tools/ckxk-selftest.mjs`（`--vectors` 本地跑冻结向量，`--probe <url>` 探你的端点）。

---

## 1. `chal.createdAt` 必须是数字毫秒

- **现象**：挑战刚发出就 `CKXK_INVALID_CHALLENGE`，或者永远不过期。
- **原因**：把 `createdAt` 存成了 ISO 字符串（`new Date().toISOString()`），与 `Date.now()` 相减得到 `NaN`；`NaN > maxAge` 恒为 `false`（永不过期）或走错分支。
- **修法**：存 `Date.now()`（number，毫秒）。判定写 `if (!Number.isFinite(createdAt) || now - createdAt > maxAgeMs) reject()`——用**显式** `Number.isFinite`，别依赖比较运算的隐式 NaN 行为。

---

## 2. `expiresInSec`（KV/DB TTL）与 `maxAgeSec`（核销寿命）必须成对

- **现象**：二维码上还剩 7 分钟，用户扫完回传却 `invalid_challenge`（本站 v1.6.40 放宽 TTL 后真实踩到）。
- **原因**：只把存储 TTL 从 180s 改成 600s，核销时仍按 180s 判过期——「上一半改了，下一半没改」。
- **修法**：挑战记录里显式写 `maxAgeSec`，核销时**优先用它**，没有才回落到默认值；两个常量放在同一处定义，改动时一起改。气隙搬运场景建议都是 600s。

---

## 3. 一次性挑战必须**原子认领**（并发双提交两次都成功 = P0）

- **现象**：同一份 `login-resp` 提交两次都成功；或者两个并发请求都通过。
- **原因**：`get` → 验签 → `delete` 不是原子操作；KV 还没有 CAS。
- **修法**（按存储能力选一种）：
  - 有唯一约束的 DB：`INSERT INTO claimed(sid) VALUES(?)`，冲突即失败。
  - Redis：`SET claimed:<sid> 1 NX EX 600`，只有拿到才继续。
  - KV（无 CAS，本站用的是 Cloudflare KV）：**认领令牌 + 落定回读**——先写 `claimed:<sid>` 带随机令牌，回读确认令牌是自己写的，再验签核销；验签失败也要把记录置为已用（不给反复试签名的机会）。
- **验收**：写一个并发测试，两个 `Promise.all` 同时提交同一 `sid`，必须恰好 1 成功。

---

## 4. `sid` 绝不进签名信封（`login` / `revoke`）

- **现象**：Keyer 显示「信封验签失败」，或你自己签的 `envSig` 与 Keyer 算出来的不一致。
- **原因**：把 `sid` 也塞进登录/撤销的信封字节。只有**注册**（kind=0x01）的信封签 `sid`；登录/撤销的信封 `sid` 必须为空（长度前缀 0）。
- **修法**：`signEnvelope(priv, { kind: 0x02, origin, challenge, sid: new Uint8Array(0) })`。`sid` 只出现在**载荷 JSON** 与**回传 JSON**，用途是服务端一次性认领。
- **记忆点**：信封覆盖「版本 + 用途 + origin + challenge(+注册的 sid)」；`M` 覆盖「… + rpId + credId + generation」。

---

## 5. 单活动钥：换钥必须 `supersedes`，不能多开

- **现象**：用户换机后旧设备仍能登录；或者新钥注册成功但登录永远失败（账号指针还指旧钥）。
- **原因**：换钥时直接插入新行，没把旧行置 `revoked`；或登录只按 `user_id` 取「第一把」凭据。
- **修法**：
  - 数据库唯一索引：`UNIQUE(user_id) WHERE status='active'`。
  - 换钥在同一事务里 `revoke(old) → activate(new)`，`generation = old + 1`。
  - 登录按 `credId` 定位凭据，再校验 `cred.user_id` 与 `activeCredId` 指针一致。
- **验收**：换钥后立刻用旧 `credId` 请求登录 → 必须失败且**对外只有** 401 `CKXK_ASSERTION_INVALID`（细分原因「已被 supersede」只写服务端日志）。
  注意：不要回 403 `CKXK_CRED_REVOKED` —— 那等于告诉任何人「这个 credId 存在且被撤销了」，是账号凭据枚举口。

---

## 6. `enroll.generation` 的基准是**当前凭据**，不是账号围栏

- **现象**：第二次注册（换钥）永远 `CKXK_STALE_GENERATION` 或签名对不上（本站 v1.6.42 的根因）。
- **原因**：账号记录上有两个代次字段：`generation`（账号围栏/审计）与 `credGeneration`（当前凭据代次）。注册载荷要用**凭据代次 + 1**；用围栏代次就会给出一个偏大/偏小的期望值，Keyer 照它签名，服务端按凭据代次验签必然失败。老数据没有 `credGeneration` 时回落 `generation`。
- **修法**：`const base = credGeneration ?? generation ?? 0; const next = base + 1;`，并把 `next` 同时写进载荷与服务端挑战记录；验签用挑战记录里的值，不用客户端回传。
- **顺带**：`generation` 用 bigint/字符串传输，别用 JS number 传到 `2^53` 以上（u64 编码会失真）。
- **UI 文案（本站 v1.6.54 P1 修复）**：注册载荷不带 `generation`、或用户没先解绑就重新扫注册码时，Keyer 只会签 `generation=1`，
  服务端验签失败只能回统一 401（无签名 oracle，见第 8 条）。前端**不要**把它显示成「回执格式不对」，要给出后路：
  「该账号已有一把登录密钥：先在站点侧解绑，或让站点下发换钥二维码（代次 +1）」；未登录时指到「用密钥登录 / 恢复码换新钥匙」。

---

## 7. 撤销：先撤凭据、后清指针的顺序会踩并发

- **现象**：用户撤销后立刻换钥，新钥莫名其妙变成「已撤销」。
- **原因**：解绑流程「先 `cred=revoked`，再无条件 `acct.activeCredId=null`」。中间用户完成换钥，把 `activeCredId` 写成了新钥，随后那句无条件的清空把新指针抹掉。
- **修法**：所有指针清理都要**条件写**（`if (acct.activeCredId === revokingCredId) clear`），且用字段级更新（`mutateKV` 只改该字段），不要「读整对象 → 改一个字段 → 整对象写回」——后者会把并发写入的新值覆盖回旧快照。
- **KV 版口诀**：mutator 里一旦发现前置条件不成立，必须 **`return null` 中止写入**，绝不能 `return {...cur}`（那等于把旧快照写回去）。

---

## 8. 回传文本不要再做一次 base64

- **现象**：Keyer 回传的 `enroll-resp` 粘进页面，服务端解出来是乱码 / 长度不对。
- **原因**：站点把回传 JSON 当成「需要再 base64 一次」的二进制处理，或者对已经是字符串的 `sid` 又做了一次编码。
- **修法**：回传是**原文 JSON 字符串**，字段本身已是 base64url 无填充。整段可以直接 `JSON.parse`；若要塞进 URL，用 `encodeURIComponent`，**不要再 base64**。同理：二维码里放的也是 JSON 原文。

---

## 9. `file://` 只允许 F1，且**禁止放行 `null` origin**

- **现象**：离线单文件 Keyer 能打开，但点登录要么静默失败，要么「成功」了却无法核销。
- **原因**：`file://` 的 `Origin` 是 `null`；如果代码里写了「origin 为空就跳过校验」，等于把整个来源绑定废掉。
- **修法**：`file://` 场景必须带 `envSig`（RP 私钥签的 `CKXKE1` 信封），用独立配对得到的 RP 公钥验签；没有 `envSig` 一律拒绝。`http://` 一律不支持（相机扫码本身也要求 HTTPS）。

---

## 10. CORS 的 `Origin` 只作准入门槛，不能当身份

- **现象**：安全评估里被指出「跨站请求伪造登录」。
- **原因**：把 `Origin` 头当作「这个请求来自本站」的身份证明。
- **修法**：`Origin` 只用于准入（不在白名单就拒），身份只来自**签名校验 + 你自己的会话 cookie/token**。`sid` 与 `challenge` 在服务端生成并绑定账号，绝不接受客户端指定账号。

---

## 11. IDN 一律拒绝（`xn--`）

- **现象**：用户用国际化域名登录，Keyer 直接拒绝，报 `CKXK_IDN_UNSUPPORTED`。
- **原因**：假 A-label（伪造 punycode）无法与合法区分；v0.4/v0.5 明确不做 IDN。
- **修法**：接一个纯 ASCII 域名做登录域（如 `login.example.com`）。**不要**在服务端把 Unicode 域名「帮用户转成」punycode——那正是钓鱼面。

---

## 12. challenge / 签名 / 公钥 / `sid` 绝不写日志

- **现象**：审计发现日志里有完整签名或挑战，等于把重放窗口与关联信息交出去。
- **修法**：日志只记 `credId` 前 8 字符、结果码、时间、IP 前缀。错误上报（Sentry 等）要显式过滤请求体；`/ckxk/*` 路由整段不采请求体。

---

## 13. 注册 / 恢复失败要逐级回滚

- **现象**：用户点「取消」后账号进入半绑定状态：有 `credId` 但没公钥，或者「待撤销」永远挂着。
- **原因**：多步写入（生成挑战 → 写凭据 → 写指针 → 写审计）只做了前几步。
- **修法**：把「挑战 → 落库 → 指针」放在一个事务/一次 `Promise.all` 里，失败时按逆序补偿；撤销未确认时前端必须显示「待 RP 确认撤销」，**不得**标为可用。

---

## 14. 前端文案里的 Markdown 星号不会渲染

- **现象**：后台/页面出现字面量 `**重要**`。
- **原因**：React 里 `{text}` 是纯文本，不解析 Markdown。
- **修法**：文案里不要写 `**`；要强调就用完整句式或单独的强调元素。

---

## 15. 生产自检清单（联调前逐条打勾）

1. `buildM` 用冻结向量逐字节一致（`--vectors` 全 PASS）。
2. `origin` 选定一种写法（带/不带 `:443`）后，载荷、`M`、信封三处**逐字符相同**。
3. 挑战表有 `maxAgeSec` 且与 TTL 成对；`createdAt` 是数字毫秒。
4. 同一 `sid` 并发双提交恰好 1 次成功。
5. 同一账号唯一 active 凭据（唯一索引 + 换钥事务）。
6. 换钥后旧 `credId` 立即失效（对外统一 401 `CKXK_ASSERTION_INVALID`）。
7. 撤销后旧 `credId` 立即失效（同上 401），且未用挑战全失效。
8. 登录失败对外统一 `CKXK_ASSERTION_INVALID`，不区分原因。
9. `/ckxk/*` 不采请求体进日志/错误上报。
10. `file://` 场景缺 `envSig` 必须拒。
