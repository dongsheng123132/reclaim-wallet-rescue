// Dogecoin 支持的单测 —— 全部离线。
//
// 钉住两件事：
//   ① 派生路径 m/44'/3'/0'/0/0 对官方 BIP39 测试助记词给出的地址（回归锚点）；
//   ② 地址结构：版本字节 0x1e（主网 D 开头）、base58check 校验和正确、测试网 0x71。

import { describe, expect, it } from "vitest";
import {
  DOGE_DECIMALS,
  DOGE_TESTNET_VERSION,
  DOGE_VERSION,
  dogeAccountsFromMnemonic,
  dogeAddressFromMnemonic,
  dogeAddressFromPubCompressed,
  dogePath,
} from "../src/core/doge.js";
import { hexPrivkeyToBytes, privkeyToAddresses } from "../src/core/derive.js";
import { base58 } from "@scure/base";
import { sha256 } from "@noble/hashes/sha256";
import { secp256k1 } from "@noble/curves/secp256k1";
import { bytesToHex } from "@noble/hashes/utils";

/** 官方 BIP39 测试向量助记词（PUBLIC TEST VECTOR — NEVER FUND） */
const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

function decodeBase58check(addr: string): Uint8Array {
  const raw = base58.decode(addr);
  const payload = raw.slice(0, -4);
  const checksum = raw.slice(-4);
  expect(bytesToHex(sha256(sha256(payload)).slice(0, 4))).toBe(bytesToHex(checksum));
  return payload;
}

describe("DOGE 派生", () => {
  it("路径固定为 m/44'/3'/0'/0/i", () => {
    expect(dogePath(0)).toBe("m/44'/3'/0'/0/0");
    expect(dogePath(7)).toBe("m/44'/3'/0'/0/7");
  });

  it("官方测试助记词 index 0 → DBus3ba…（回归锚点）", () => {
    expect(dogeAddressFromMnemonic(TEST_MNEMONIC, 0)).toBe("DBus3bamQjgJULBJtYXpEzDWQRwF5iwxgC");
  });

  it("多个 index 出多个不同地址，且与单条推导一致", () => {
    const rows = dogeAccountsFromMnemonic(TEST_MNEMONIC, 3);
    expect(rows.map((r) => r.index)).toEqual([0, 1, 2]);
    expect(new Set(rows.map((r) => r.address)).size).toBe(3);
    expect(rows[1].address).toBe(dogeAddressFromMnemonic(TEST_MNEMONIC, 1));
  });

  it("地址是主网 P2PKH：D 开头、34 位、版本字节 0x1e、校验和正确", () => {
    const addr = dogeAddressFromMnemonic(TEST_MNEMONIC, 0);
    expect(addr.startsWith("D")).toBe(true);
    expect(addr.length).toBe(34);
    const payload = decodeBase58check(addr);
    expect(payload.length).toBe(21);
    expect(payload[0]).toBe(DOGE_VERSION);
  });

  it("测试网版本字节给 n 开头地址，且与主网不是同一个字符串", () => {
    const main = dogeAddressFromMnemonic(TEST_MNEMONIC, 0);
    const test = dogeAddressFromMnemonic(TEST_MNEMONIC, 0, "", DOGE_TESTNET_VERSION);
    expect(test).not.toBe(main);
    expect(decodeBase58check(test)[0]).toBe(0x71);
  });

  it("同一个压缩公钥推出的地址稳定", () => {
    const priv = hexPrivkeyToBytes("0x0000000000000000000000000000000000000000000000000000000000000001");
    const pub = secp256k1.getPublicKey(priv, true);
    const a = dogeAddressFromPubCompressed(pub);
    expect(a).toBe(dogeAddressFromPubCompressed(pub));
    expect(decodeBase58check(a)[0]).toBe(DOGE_VERSION);
  });

  it("DOGE 与 BTC 是两条不同的链：同一私钥的地址不能混用", () => {
    const priv = hexPrivkeyToBytes("0x0000000000000000000000000000000000000000000000000000000000000001");
    const pub = secp256k1.getPublicKey(priv, true);
    const doge = dogeAddressFromPubCompressed(pub);
    const btc = privkeyToAddresses(priv).btcSegwit;
    expect(doge.startsWith("D")).toBe(true);
    expect(btc.startsWith("bc1")).toBe(true);
    expect(doge).not.toBe(btc);
  });

  it("精度常量：1 DOGE = 10^8 koinu", () => {
    expect(DOGE_DECIMALS).toBe(8);
  });
});
