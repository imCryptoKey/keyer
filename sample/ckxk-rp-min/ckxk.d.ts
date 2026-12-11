/**
 * @cryptokey/ckxk v0.1.0 —— CKX-K 协议 v0.4 参考实现（RP 侧 + Keyer 侧薄封装）
 *
 * 使用：
 *   import { buildM, verifyEnrollment } from 'https://cryptokey.im/ckx/key/sdk/ckxk.esm.js';
 *   // 或（已发布到 npm 时）import { ... } from '@cryptokey/ckxk';
 *
 * 本库只保证「字节一致」与「拒绝不合规输入」，不提供任何 UI / 存储 / 传输 / TOTP 兼容。
 */

export declare const PROTO_VER: 0x04;
export declare const MAGIC: 'CKXK1';
export declare const ENVELOPE_MAGIC: 'CKXKE1';
export declare const KIND: Readonly<{ enroll: 0x01; login: 0x02; revoke: 0x03 }>;

export type Kind = 0x01 | 0x02 | 0x03;
/** generation 接受 number 或 bigint；内部按 u64 处理（number 超过 2^53 会失真，请用 bigint）。 */
export type Generation = number | bigint;
export type Bytes = Uint8Array;

export interface MFields {
  kind: Kind;
  /** 小写 ASCII 域名，与 origin 的 host 严格一致 */
  rpId: string;
  /** 规范式：https://<ascii 小写 host>:<port>（必须显式端口） */
  origin: string;
  credId: Bytes;
  challenge: Bytes;
  generation: Generation;
}

export interface EnvelopeFields {
  kind: Kind;
  origin: string;
  challenge: Bytes;
  /** v4.1 起用于服务端一次性认领；**不参与签名消息**（传空 Uint8Array 亦可） */
  sid?: Bytes;
}

export interface ParsedM extends MFields {
  /** 解析出的版本号（当前恒为 4） */
  ver: number;
}

export declare function buildM(fields: MFields): Bytes;
export declare function parseM(m: Bytes): ParsedM;
/** 严格校验 origin 与 rpId 的对应关系；不合规直接抛 CkxkError。 */
export declare function assertOrigin(origin: string, rpId: string): void;
export declare function buildEnvelope(fields: EnvelopeFields): Bytes;

export declare function importPublicKey(raw32: Bytes): Promise<CryptoKey>;
/** PKCS#8 DER（Node 导出的 ed25519 私钥可直接用） */
export declare function importPrivateKeyPkcs8(pkcs8: Bytes): Promise<CryptoKey>;
export declare function signM(privateKey: CryptoKey, m: Bytes): Promise<Bytes>;
export declare function verifyM(publicKey: CryptoKey, m: Bytes, signature: Bytes): Promise<boolean>;

/** Keyer 侧（生成回传用；RP 一般不需要） */
export declare function signEnrollment(args: {
  privateKey: CryptoKey; credId: Bytes; rpId: string; origin: string; nonce: Bytes; generation?: Generation;
}): Promise<Bytes>;
export declare function signLogin(args: {
  privateKey: CryptoKey; credId: Bytes; rpId: string; origin: string; challenge: Bytes; generation?: Generation;
}): Promise<Bytes>;
export declare function signRevoke(args: {
  privateKey: CryptoKey; credId: Bytes; rpId: string; origin: string; challenge: Bytes; generation: Generation;
}): Promise<Bytes>;
export declare function signEnvelope(
  privateKey: CryptoKey, fields: EnvelopeFields,
): Promise<{ signature: Bytes; envelope: Bytes; /** @deprecated 兼容别名，等于 envelope */ e: Bytes }>;

/** RP 侧：校验 F1 信封（用你自己配对时公布的 RP 公钥） */
export declare function verifyEnvelope(
  publicKeyRaw: Bytes, fields: EnvelopeFields, signature: Bytes,
): Promise<{ ok: boolean; code?: string }>;

/** RP 侧：校验登录/撤销断言。challenge 的一次性、TTL、限速、账号状态由调用方负责。 */
export declare function verifyAssertion(args: {
  publicKeyRaw: Bytes; credId: Bytes; rpId: string; origin: string; challenge: Bytes;
  generation: Generation; signature: Bytes; expectKind?: Kind;
}): Promise<{ ok: boolean; code?: string }>;

/** RP 侧：校验注册回传（kind=0x01，challenge := nonce） */
export declare function verifyEnrollment(args: {
  publicKeyRaw: Bytes; credId: Bytes; rpId: string; origin: string; nonce: Bytes;
  generation?: Generation; signature: Bytes;
}): Promise<{ ok: boolean; code?: string }>;

export declare function base32(bytes: Bytes): string;
/** 公钥指纹：base32(SHA-256(pub))[0..8]，按 4-4 分组（如 K7QM-3XPD），仅供人工核对 */
export declare function publicKeyFingerprint(raw32: Bytes): Promise<string>;

export declare class CkxkError extends Error {
  code: string;
  constructor(code: string, message?: string);
}
