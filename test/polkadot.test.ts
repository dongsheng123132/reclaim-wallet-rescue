// Polkadot / Substrate 支持的单测 —— 全部离线。
//
// 这里钉死两类东西：
//   ① 公开已知常量（xxHash 的 twox128、Substrate 官方开发账号 Alice 的地址），
//      用来证明我们的实现和链上/官方一致，而不是"自己跟自己对"；
//   ② SCALE 解码的字段偏移（把合成字节解出来比对），防止 runtime 布局理解错位。

import { describe, expect, it } from "vitest";
import { twox128, xxhash64 } from "../src/core/xxhash.js";
import {
  addressFromPolkadotKeystore,
  dotAccountFromPhrase,
  dotAccountsFromMnemonic,
  dotPublicKeyFromAddress,
  formatDot,
  initPolkadot,
  ss58Variants,
} from "../src/core/polkadot.js";
import {
  decodeAccountInfo,
  decodeStakingLedger,
  mapStorageKey,
  stakingBondedKey,
  systemAccountKey,
} from "../src/scan/polkadot.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils";

/** Substrate 官方开发助记词（公开文档里的，不是任何人的真钱包） */
const DEV_PHRASE = "bottom drive obey lake curtain smoke basket hold race lonely fit walk";

describe("twox128（Substrate 存储键前缀）", () => {
  // 这三个值是 Polkadot 存储键里公开的常量，任何实现都必须复现
  it("System / Account / Staking 的 twox128 与链上公开常量一致", () => {
    expect(twox128("System")).toBe("26aa394eea5630e07c48ae0c9558cef7");
    expect(twox128("Account")).toBe("b99d880ec681799c0cf30e8886371da9");
    expect(twox128("Staking")).toBe("5f3e4907f716ac89b6347d15ececedca");
  });

  it("xxhash64 空输入等于官方空数据向量", () => {
    // xxHash64("") 的标准向量
    expect(xxhash64(new Uint8Array(0)).toString(16)).toBe("ef46db3751d8e999");
  });
});

describe("sr25519 地址推导（Polkadot / Kusama / Substrate）", () => {
  it("官方开发账号 //Alice：Substrate 通用编码必须是 5GrwvaEF…", async () => {
    await initPolkadot();
    const alice = dotAccountFromPhrase(DEV_PHRASE, "//Alice");
    // prefix 42（Substrate 通用）是官方文档里那个 5GrwvaEF…，
    // 这是独立于本实现的外部锚点。
    expect(alice.generic).toBe("5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY");
    // 同一把公钥：不同 SS58 前缀 = 不同字符串，前缀 0 是 Polkadot 主网形态
    expect(alice.dot).toBe("15oF4uVJwmo4TdGW7VfQxNLavjCXviqxT9S1MgbjMNHr6Sp5");
    expect(alice.publicKeyHex).toHaveLength(64 + 2);
  });

  it("助记词第一个账户 = 助记词本身，第二个 = //0（与 Polkadot.js 约定一致）", async () => {
    await initPolkadot();
    const rows = dotAccountsFromMnemonic(DEV_PHRASE, 2);
    expect(rows).toHaveLength(2);
    expect(rows[0].path).toBe("");
    expect(rows[0].index).toBeNull();
    expect(rows[1].path).toBe("//0");
    expect(rows[1].index).toBe(0);
    // 两个账户必须是两把不同的公钥
    expect(rows[0].publicKeyHex).not.toBe(rows[1].publicKeyHex);
  });

  it("地址能解回公钥，且三种编码互相自洽", async () => {
    await initPolkadot();
    const a = dotAccountFromPhrase(DEV_PHRASE, "//Alice");
    const pub = dotPublicKeyFromAddress(a.dot);
    expect(bytesToHex(pub)).toBe(a.publicKeyHex.slice(2));
    const v = ss58Variants(pub);
    expect(v.dot).toBe(a.dot);
    expect(v.kusama).toBe(a.kusama);
    expect(v.generic).toBe(a.generic);
  });

  it("非法地址要抛错，不能返回一个假地址", async () => {
    await initPolkadot();
    expect(() => dotPublicKeyFromAddress("这不是地址")).toThrow();
  });
});

describe("SCALE 解码（余额 / 质押账本）", () => {
  const u32 = (v: number) => {
    const b = new Uint8Array(4);
    new DataView(b.buffer).setUint32(0, v, true);
    return b;
  };
  const u128 = (v: bigint) => {
    const b = new Uint8Array(16);
    let x = v;
    for (let i = 0; i < 16; i++) {
      b[i] = Number(x & 0xffn);
      x >>= 8n;
    }
    return b;
  };
  const concat = (...arrs: Uint8Array[]) => {
    const out = new Uint8Array(arrs.reduce((n, a) => n + a.length, 0));
    let o = 0;
    for (const a of arrs) {
      out.set(a, o);
      o += a.length;
    }
    return out;
  };
  const DOT = 10n ** 10n;

  it("AccountInfo：nonce 与 free/reserved/frozen 解在正确的偏移上", () => {
    const bytes = concat(
      u32(7), // nonce
      u32(1), // consumers
      u32(1), // providers
      u32(0), // sufficients
      u128(1234n * DOT), // free
      u128(99n * DOT), // reserved
      u128(500n * DOT), // frozen
      u128(0n), // flags
    );
    const info = decodeAccountInfo(bytes);
    expect(info.nonce).toBe(7);
    expect(info.free).toBe(1234n * DOT);
    expect(info.reserved).toBe(99n * DOT);
    expect(info.frozen).toBe(500n * DOT);
  });

  it("AccountInfo：长度不对时必须报错，绝不猜", () => {
    expect(() => decodeAccountInfo(new Uint8Array(40))).toThrow(/长度异常/);
  });

  it("Staking.Ledger：stash/total/active 解在正确的偏移上", () => {
    const stash = new Uint8Array(32).fill(0xab);
    const bytes = concat(stash, u128(800n * DOT), u128(750n * DOT));
    const ledger = decodeStakingLedger(bytes);
    expect(bytesToHex(ledger.stash)).toBe(bytesToHex(stash));
    expect(ledger.total).toBe(800n * DOT);
    expect(ledger.active).toBe(750n * DOT);
  });
});

describe("存储键拼装", () => {
  it("System.Account 键 = 两个 twox128 前缀 + blake2b128 + 公钥，共 80 字节", () => {
    const pub = hexToBytes("00".repeat(32));
    const key = systemAccountKey(pub);
    // 16(prefix) + 16(item) + 16(hash) + 32(accountId32)
    expect(key.length).toBe(80);
    expect(bytesToHex(key.slice(0, 16))).toBe(twox128("System"));
    expect(bytesToHex(key.slice(16, 32))).toBe(twox128("Account"));
    expect(bytesToHex(key.slice(48))).toBe(bytesToHex(pub));
  });

  it("Staking.Bonded 与 System.Account 是不同前缀（不能张冠李戴）", () => {
    const pub = hexToBytes("11".repeat(32));
    expect(bytesToHex(stakingBondedKey(pub).slice(0, 32))).toBe(
      twox128("Staking") + twox128("Bonded"),
    );
    expect(mapStorageKey("Staking", "Bonded", pub)).toEqual(stakingBondedKey(pub));
  });
});

describe("金额格式化", () => {
  it("planck → DOT", () => {
    expect(formatDot(10n ** 10n)).toBe("1");
    expect(formatDot(0n)).toBe("0");
    expect(formatDot(12345678901234n)).toBe("1234.5678901234");
    expect(formatDot(15n * 10n ** 9n)).toBe("1.5");
  });
});

describe("Polkadot.js keystore 解析（地址公开、私钥加密）", () => {
  const addr = "5FRmfdXKjqD7G2dG62UWnvYtXwLLQ7tCLGfhWAHfUD96rhp9";

  it("能取到加密 keystore 的公开地址，并标记 encrypted=true", () => {
    const json = JSON.stringify({
      encoded: "QUFBQQ==",
      encoding: { content: ["pkcs8", "sr25519"], type: ["scrypt", "xsalsa20-poly1305"], version: "3" },
      address: addr,
      meta: {},
    });
    const r = addressFromPolkadotKeystore(json);
    expect(r).not.toBeNull();
    expect(r!.address).toBe(addr);
    expect(r!.encrypted).toBe(true);
  });

  it("没有 address 字段的 JSON 返回 null（绝不猜一个地址）", () => {
    expect(addressFromPolkadotKeystore(JSON.stringify({ foo: "bar" }))).toBeNull();
  });

  it("不是 JSON / 空地址都返回 null", () => {
    expect(addressFromPolkadotKeystore("not json")).toBeNull();
    expect(addressFromPolkadotKeystore(JSON.stringify({ address: "  " }))).toBeNull();
  });
});
