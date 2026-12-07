// Sui 地址推导 —— 冷侧（纯本地）。
//
// Sui 用 ed25519，路径 m/44'/784'/0'/0'/<i>'（Sui 官方 CLI / Sui Wallet / Suiet 默认）。
// 地址不是公钥本身：address = blake2b_256( 0x00 || pubkey )，flag 0x00 表示 ed25519。
// 所以同一助记词在 Sui 上的地址和 BTC/ETH 完全无关，必须单独派生。

import { blake2b } from "@noble/hashes/blake2b";
import { ed25519 } from "@noble/curves/ed25519";
import { derivePath } from "ed25519-hd-key";
import { mnemonicToSeedSync } from "@scure/bip39";
import { bytesToHex } from "@noble/hashes/utils";

export function suiPath(index: number): string {
  return `m/44'/784'/0'/0'/${index}'`;
}

export function suiKeyFromMnemonic(mnemonic: string, path = suiPath(0)): Buffer {
  const seed = mnemonicToSeedSync(mnemonic.trim());
  try {
    return derivePath(path, bytesToHex(seed)).key;
  } finally {
    seed.fill(0);
  }
}

/** ed25519 公钥 → Sui 地址（0x + 64 hex） */
export function suiAddressFromPubkey(pubkey: Uint8Array): string {
  const flagged = new Uint8Array(pubkey.length + 1);
  flagged[0] = 0x00; // ed25519 flag
  flagged.set(pubkey, 1);
  return "0x" + bytesToHex(blake2b(flagged, { dkLen: 32 }));
}

export interface SuiAccount {
  index: number;
  path: string;
  address: string;
}

export function suiAccountsFromMnemonic(mnemonic: string, count = 1): SuiAccount[] {
  const seedHex = Buffer.from(mnemonicToSeedSync(mnemonic.trim())).toString("hex");
  const n = Math.max(1, Math.floor(count));
  const out: SuiAccount[] = [];
  for (let i = 0; i < n; i++) {
    const path = suiPath(i);
    const { key } = derivePath(path, seedHex);
    out.push({ index: i, path, address: suiAddressFromPubkey(ed25519.getPublicKey(key)) });
  }
  return out;
}

/** 单个地址 */
export function suiAddressFromMnemonic(mnemonic: string, index = 0): string {
  return suiAccountsFromMnemonic(mnemonic, index + 1)[index].address;
}

/** Sui 地址是否形如 0x + 64 hex */
export function isSuiAddress(s: string): boolean {
  return /^0x[0-9a-fA-F]{64}$/.test(s.trim());
}
