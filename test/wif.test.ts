// F3 回归：非压缩 WIF（5 开头）必须推 legacy 1... 地址，不能推成 bc1...
//
// 压缩标志在 base58check payload 里：version(1)+key(32)+[0x01]。wifToBytes 只回 32 字节，
// 标志在这里丢失，所以单独用 wifIsCompressed 判定。

import { describe, it, expect } from "vitest";
import { wifIsCompressed } from "../src/core/derive.js";
import { detectInText } from "../src/hygiene/detectInText.js";
import { linkSecretToAddresses } from "../src/hygiene/linkage.js";

// 私钥 = 1 的两种 WIF（公开测试向量）
const WIF_UNCOMPRESSED = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"; // 5 开头，51 位
const WIF_COMPRESSED = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"; // K/L 开头，52 位
const KEY1_LEGACY_UNCOMPRESSED = "1EHNa6Q4Jz2uvNExL497mE43ikXhwF6kZm";
const PK1 = "0".repeat(63) + "1";

function wifLink(wif: string) {
  const text = `私钥：${wif}`;
  const hit = detectInText(text).find((h) => h.kind === "privkey-wif");
  expect(hit).toBeDefined();
  const link = linkSecretToAddresses(text, hit!);
  expect(link).not.toBeNull();
  return link!;
}

describe("F3 WIF 压缩标志与地址选择", () => {
  it("wifIsCompressed：51 位非压缩=false，52 位压缩=true", () => {
    expect(wifIsCompressed(WIF_UNCOMPRESSED)).toBe(false);
    expect(wifIsCompressed(WIF_COMPRESSED)).toBe(true);
  });

  it("非压缩 WIF → btc 是 1... legacy 地址（用非压缩公钥推）", () => {
    const link = wifLink(WIF_UNCOMPRESSED);
    expect(link.addresses.btc).toMatch(/^1/);
    expect(link.addresses.btc).toBe(KEY1_LEGACY_UNCOMPRESSED);
  });

  it("压缩 WIF → btc 是 bc1... segwit 地址", () => {
    const link = wifLink(WIF_COMPRESSED);
    expect(link.addresses.btc).toMatch(/^bc1/);
  });

  it("hex 私钥同时给出 legacy 与 segwit，两者必须不同（防串）", () => {
    const text = `私钥：0x${PK1}`;
    const hit = detectInText(text).find((h) => h.kind === "privkey-hex");
    const link = linkSecretToAddresses(text, hit!)!;
    expect(link.addresses.btcLegacy).toMatch(/^1/);
    expect(link.addresses.btc).toMatch(/^bc1/);
    expect(link.addresses.btcLegacy).not.toBe(link.addresses.btc);
  });
});
