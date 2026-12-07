// Dogecoin 地址推导 —— 冷侧（纯本地，不联网）。
//
// 为什么之前没有：项目只覆盖 ETH/BTC/SOL/COSMOS。实测 2026-12-01 用户的钱包里
// 真有 DOGE，工具却完全看不见——这类"漏掉一条链"的缺口比误报更危险。
//
// 约定：
//   · BIP44 币种号是 3（44'/3'/…），这是 Trust Wallet / Coinomi / Ledger 的通用路径；
//   · 地址是 P2PKH，版本字节 0x1e（主网，D 开头）；测试网是 0x71（n 开头）；
//   · 编码与 BTC 一样是 base58check（payload + 双 SHA-256 前 4 字节）。

import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { ripemd160 } from "@noble/hashes/ripemd160";
import { concatBytes } from "@noble/hashes/utils";
import { base58 } from "@scure/base";

/** DOGE 主网 P2PKH 版本字节 */
export const DOGE_VERSION = 0x1e;
/** DOGE 测试网 */
export const DOGE_TESTNET_VERSION = 0x71;
/** 1 DOGE = 10^8 koinu */
export const DOGE_DECIMALS = 8;

export function dogePath(index: number): string {
  return `m/44'/3'/0'/0/${index}`;
}

/** base58check：payload + 双 SHA-256 前 4 字节 */
function base58check(payload: Uint8Array): string {
  const checksum = sha256(sha256(payload)).slice(0, 4);
  return base58.encode(concatBytes(payload, checksum));
}

/** 压缩公钥 → DOGE 地址 */
export function dogeAddressFromPubCompressed(pubCompressed: Uint8Array, version = DOGE_VERSION): string {
  const hash = ripemd160(sha256(pubCompressed));
  return base58check(concatBytes(new Uint8Array([version]), hash));
}

/** secp256k1 私钥（32 字节）→ 压缩公钥 → DOGE 地址 */
export function dogeAddressFromPrivkey(privkey: Uint8Array, version = DOGE_VERSION): string {
  // 与 BTC 一样用压缩公钥（Trust Wallet / Ledger 的 DOGE 默认就是压缩）
  const pub = secp256k1.getPublicKey(privkey, true);
  return dogeAddressFromPubCompressed(pub, version);
}

/** 助记词 → DOGE 地址（默认 index 0，路径 m/44'/3'/0'/0/index） */
export function dogeAddressFromMnemonic(
  mnemonic: string,
  index = 0,
  passphrase = "",
  version = DOGE_VERSION,
): string {
  const seed = mnemonicToSeedSync(mnemonic.trim(), passphrase);
  const child = HDKey.fromMasterSeed(seed).derive(dogePath(index));
  if (!child.publicKey) throw new Error("DOGE 推导失败：拿不到公钥");
  return dogeAddressFromPubCompressed(child.publicKey, version);
}

/** 前 count 个账户地址 */
export function dogeAccountsFromMnemonic(
  mnemonic: string,
  count = 1,
  passphrase = "",
): { index: number; path: string; address: string }[] {
  const seed = mnemonicToSeedSync(mnemonic.trim(), passphrase);
  const root = HDKey.fromMasterSeed(seed);
  const n = Math.max(1, Math.floor(count));
  const out: { index: number; path: string; address: string }[] = [];
  for (let i = 0; i < n; i++) {
    const path = dogePath(i);
    const child = root.derive(path);
    if (!child.publicKey) throw new Error(`DOGE 推导失败：index=${i}`);
    out.push({ index: i, path, address: dogeAddressFromPubCompressed(child.publicKey) });
  }
  return out;
}
