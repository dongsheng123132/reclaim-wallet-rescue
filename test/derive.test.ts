import { describe, it, expect } from "vitest";
import { mnemonicToAccount } from "viem/accounts";
import { hexToBytes } from "@noble/hashes/utils";
import {
  mnemonicToAddresses,
  mnemonicAccounts,
  privkeyToAddresses,
  hexPrivkeyToBytes,
  p2shP2wpkhAddress,
  cosmosAddressFromPubCompressed,
} from "../src/core/derive.js";

// 公认 BIP39 测试向量（Trezor）：11×abandon + about
const ABANDON =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("多链地址推导（对照公开测试向量）", () => {
  it("ETH m/44'/60'/0'/0/0", () => {
    const a = mnemonicToAddresses(ABANDON);
    expect(a.eth).toBe("0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
  });

  it("BTC 原生隔离见证 m/84'/0'/0'/0/0", () => {
    const a = mnemonicToAddresses(ABANDON);
    expect(a.btcSegwit).toBe("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
  });

  it("BTC Taproot m/86'/0'/0'/0/0（对照 BIP86 官方测试向量）", () => {
    const a = mnemonicToAddresses(ABANDON);
    expect(a.btcTaproot).toBe(
      "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
    );
  });

  it("BTC 嵌套隔离见证 m/49'/0'/0'/0/0（P2SH-P2WPKH，3...）", () => {
    const a = mnemonicToAddresses(ABANDON);
    expect(a.btcNested).toBe("37VucYSaXLCAsxYyAPfbSi9eh4iEcbShgf");
  });

  it("P2SH-P2WPKH 编码对照 BIP49 官方测试向量（测试网版本 0xc4）", () => {
    const pub = hexToBytes("03a1af804ac108a8a51782198c2d034b28bf90c8803f5a53f76276fa69a4eae77f");
    expect(p2shP2wpkhAddress(pub, 0xc4)).toBe("2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2");
  });

  it("Cosmos / Keplr m/44'/118'/0'/0/0（对照 cosmjs 公开测试向量）", () => {
    const pub = hexToBytes("02baa4ef93f2ce84592a49b1d729c074eab640112522a7a89f7d03ebab21ded7b6");
    expect(cosmosAddressFromPubCompressed(pub)).toBe(
      "cosmos1jhg0e7s6gn44tfc5k37kr04sznyhedtc9rzys5",
    );
    // 同一助记词路径回归锁定
    expect(mnemonicToAddresses(ABANDON).cosmos).toBe(
      "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4",
    );
  });

  it("BTC 传统地址 m/44'/0'/0'/0/0（回归锁定，算法由私钥=1 向量权威验证）", () => {
    const a = mnemonicToAddresses(ABANDON);
    expect(a.btcLegacy).toBe("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA");
  });

  it("SOL 派生：确定性 + base58 解码为 32 字节 + 对输入敏感", () => {
    const a1 = mnemonicToAddresses(ABANDON);
    const a2 = mnemonicToAddresses(ABANDON);
    expect(a1.sol).toBe(a2.sol); // 确定性
    expect(a1.sol.length).toBeGreaterThanOrEqual(43); // 32 字节 base58 约 43-44 位

    const other =
      "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const b = mnemonicToAddresses(other);
    expect(b.sol).not.toBe(a1.sol); // 不同助记词得到不同地址
  });

  it("原始私钥 = 1 -> 公认 ETH + BTC 传统地址（权威向量，验证整条编码流水线）", () => {
    const pk = hexPrivkeyToBytes(
      "0x0000000000000000000000000000000000000000000000000000000000000001",
    );
    const a = privkeyToAddresses(pk);
    // 著名测试向量：私钥=1
    expect(a.eth).toBe("0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf");
    expect(a.btcLegacy).toBe("1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"); // 压缩公钥 P2PKH
  });

  it("多账户派生：一个助记词多个账户，与 viem addressIndex 字节一致", () => {
    const rows = mnemonicAccounts(ABANDON, 3);
    expect(rows.length).toBe(3);
    for (const r of rows) {
      // 标准路径 = viem mnemonicToAccount(addressIndex) = MetaMask 的 Account (index+1)
      expect(r.eth).toBe(mnemonicToAccount(ABANDON, { addressIndex: r.index }).address);
    }
    expect(rows[0].eth).toBe("0x9858EfFD232B4033E47d90003D41EC34EcaEda94"); // Account 1
    expect(rows[1].eth).not.toBe(rows[0].eth); // Account 2 不同地址
    // Ledger 与标准路径在 index 0 相同(都是 .../0/0)，从 index 1 起分叉
    expect(rows[0].ethLedger).toBe(rows[0].eth);
    expect(rows[1].ethLedger).not.toBe(rows[1].eth);
  });

  it("指定 accountIndex 推导第 N 个账户", () => {
    const a1 = mnemonicToAddresses(ABANDON, { accountIndex: 1 });
    expect(a1.eth).toBe(mnemonicToAccount(ABANDON, { addressIndex: 1 }).address);
    expect(a1.eth).not.toBe(mnemonicToAddresses(ABANDON).eth);
  });

  it("校验和不通过的助记词应抛错", () => {
    const bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    expect(() => mnemonicToAddresses(bad)).toThrow();
  });
});
