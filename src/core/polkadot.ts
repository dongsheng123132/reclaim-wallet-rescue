// Polkadot / Substrate 地址推导 —— 冷侧（只用本地密码学，绝不联网）。
//
// 关键事实（写在这里，免得以后被"地址对不上"坑）：
//   · Substrate 账户不只有一种密码学：sr25519（Polkadot.js / Talisman / SubWallet 默认）、
//     ed25519（Ledger 等）、ecdsa。**同一个助记词在这三种下是三个完全不同的地址**，
//     而且是三种不同的公开密钥，互相推不出来。
//   · 本模块先覆盖 sr25519（绝大多数人的 DOT 在这个下面）。
//   · 地址编码叫 SS58：同一把公钥，网络前缀不同 → 显示出来的地址不同，但控制权是同一把。
//       prefix 0  = Polkadot（主网，1 开头）
//       prefix 2  = Kusama（K/… 等字母开头）
//       prefix 42 = Substrate 通用（5 开头，开发链/很多交易所内部用它）
//   · 派生约定与 Polkadot.js 一致：助记词本身是"第 1 个账户"，再往后是 `//0`、`//1`……
//     （Polkadot.js「派生账户」用 `//N` 硬派生）。
//
// 已核对的公开向量（test/polkadot.test.ts 钉死）：
//   开发助记词 "bottom drive obey lake curtain smoke basket hold race lonely fit walk"
//   + "//Alice" → prefix 42 = 5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY

import { Keyring } from "@polkadot/keyring";
import { cryptoWaitReady, encodeAddress } from "@polkadot/util-crypto";

/** Polkadot 主网 SS58 前缀 */
export const POLKADOT_SS58 = 0;
/** Kusama SS58 前缀 */
export const KUSAMA_SS58 = 2;
/** Substrate 通用前缀（5 开头） */
export const SUBSTRATE_SS58 = 42;

let ready: Promise<void> | undefined;

/**
 * sr25519 要用 @polkadot 的 wasm 后端；第一次用之前必须 await 一次。
 * 幂等：重复调用只初始化一次。
 */
export function initPolkadot(): Promise<void> {
  if (!ready) ready = cryptoWaitReady().then(() => undefined);
  return ready;
}

export interface DotAccount {
  /** 账户序号；null = 助记词本身（Polkadot.js 的第一个账户） */
  index: number | null;
  /** 派生路径后缀，例如 ""（主账户）或 "//0" */
  path: string;
  /** Polkadot 主网地址（prefix 0，1 开头） */
  dot: string;
  /** Kusama 地址（prefix 2） */
  kusama: string;
  /** Substrate 通用地址（prefix 42，5 开头；Polkadot.js 里切到「Substrate」网络看到的就是它） */
  generic: string;
  /** 公钥十六进制（0x…），公开信息，可用于浏览器核对 */
  publicKeyHex: string;
}

function keyring(): Keyring {
  return new Keyring({ type: "sr25519", ss58Format: POLKADOT_SS58 });
}

/** 公钥 → 三种 SS58 编码 */
export function ss58Variants(publicKey: Uint8Array): { dot: string; kusama: string; generic: string } {
  return {
    dot: encodeAddress(publicKey, POLKADOT_SS58),
    kusama: encodeAddress(publicKey, KUSAMA_SS58),
    generic: encodeAddress(publicKey, SUBSTRATE_SS58),
  };
}

/**
 * 助记词 + 派生路径 → 账户。`derivation` 为空表示助记词本身。
 * 例：dotAccountFromPhrase(phrase, "//Alice") 可复现 Substrate 官方开发账号。
 */
export function dotAccountFromPhrase(
  mnemonic: string,
  derivation = "",
  index: number | null = null,
): DotAccount {
  const kr = keyring();
  const pair = kr.addFromUri(mnemonic.trim() + derivation);
  const publicKey = pair.publicKey;
  const v = ss58Variants(publicKey);
  return {
    index,
    path: derivation,
    ...v,
    publicKeyHex: "0x" + Buffer.from(publicKey).toString("hex"),
  };
}

/**
 * 助记词 → 前 count 个账户（与 Polkadot.js 的约定一致）：
 *   第 1 个 = 助记词本身；之后第 i 个 = 助记词 + `//(i-1)`。
 * count=1 时只出主账户。
 */
export function dotAccountsFromMnemonic(mnemonic: string, count = 1): DotAccount[] {
  const n = Math.max(1, Math.floor(count));
  const out: DotAccount[] = [dotAccountFromPhrase(mnemonic, "", null)];
  for (let i = 0; i < n - 1; i++) out.push(dotAccountFromPhrase(mnemonic, `//${i}`, i));
  return out;
}

/** 把 SS58 地址解回公钥（热侧查余额时要用公钥拼存储键） */
export function dotPublicKeyFromAddress(address: string): Uint8Array {
  const kr = keyring();
  return kr.decodeAddress(address.trim());
}

/**
 * 从 Polkadot.js 导出的 .json keystore 里取地址。
 *
 * 文件里的 `encoded` 是 scrypt + xsalsa20-poly1305 加密的私钥，没有密码解不开；
 * 但 `address` 字段是公开的——查余额、盯盘只需要它，不需要密码。
 * 解析不出就返回 null（调用方再按助记词/地址处理），绝不猜一个地址。
 */
export function addressFromPolkadotKeystore(jsonText: string): { address: string; encrypted: boolean } | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const rec = parsed as { address?: unknown; encoded?: unknown };
  if (typeof rec.address !== "string" || rec.address.trim() === "") return null;
  return {
    address: rec.address.trim(),
    encrypted: typeof rec.encoded === "string" && rec.encoded.length > 0,
  };
}

/** 1 DOT = 10^10 planck；把 planck 格式化成人类可读 */
export function formatDot(planck: bigint, decimals = 10): string {
  const base = 10n ** BigInt(decimals);
  const whole = planck / base;
  const frac = planck % base;
  if (frac === 0n) return whole.toString();
  const fracStr = frac.toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${whole}.${fracStr}`;
}
