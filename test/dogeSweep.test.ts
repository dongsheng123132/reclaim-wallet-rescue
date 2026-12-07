// DOGE 归集（含 nonWitnessUtxo 完整校验 + 分页边界）+ Sui 派生的单测（全离线）。
import { describe, expect, it } from "vitest";
import { RawTx } from "@scure/btc-signer";
import { bytesToHex } from "@noble/hashes/utils";
import {
  buildDogeSweepTx,
  dogeAddressToScript,
  dogePrivkeyFromMnemonic,
  legacyTxidFromRaw,
  DOGE_DUST_KOINU,
} from "../src/sweep/dogeSigner.js";
import { fetchDogeUtxos, fetchDogeRawTx } from "../src/scan/dogechain.js";
import { dogeAddressFromMnemonic, DOGE_VERSION } from "../src/core/doge.js";
import { isSuiAddress, suiAccountsFromMnemonic, suiAddressFromMnemonic } from "../src/core/sui.js";

/** 官方 BIP39 测试助记词（PUBLIC TEST VECTOR — NEVER FUND） */
const M = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/** 构造一笔合法的离线前序 DOGE legacy 交易，返回 { txid, rawHex } */
function makePrevDogeTx(toAddress: string, amountKoinu: bigint, seedByte = 0x11): { txid: string; rawHex: string } {
  const { script } = dogeAddressToScript(toAddress);
  const prevHash = new Uint8Array(32).fill(seedByte);
  const raw = RawTx.encode({
    version: 1,
    inputs: [{ txid: prevHash, index: 0, finalScriptSig: new Uint8Array(0), sequence: 0xffffffff }],
    outputs: [{ amount: amountKoinu, script }],
    lockTime: 0,
  });
  return { txid: legacyTxidFromRaw(raw), rawHex: bytesToHex(raw) };
}

describe("DOGE 地址 → 脚本", () => {
  it("D 开头（P2PKH）→ 76a914…88ac", () => {
    const addr = dogeAddressFromMnemonic(M, 0);
    const { script, kind } = dogeAddressToScript(addr);
    expect(kind).toBe("p2pkh");
    const hex = Buffer.from(script).toString("hex");
    expect(hex.startsWith("76a914")).toBe(true);
    expect(hex.endsWith("88ac")).toBe(true);
    expect(hex.length).toBe(50); // 3 + 40 + 2 个 hex 字符 = 25 字节
  });

  it("A 开头（P2SH，交易所常用）→ a914…87", () => {
    const { script, kind } = dogeAddressToScript("A7zfz8RXm6ArsVVdZBDZKqqVw6qiNkiUia");
    expect(kind).toBe("p2sh");
    const hex = Buffer.from(script).toString("hex");
    expect(hex.startsWith("a914")).toBe(true);
    expect(hex.endsWith("87")).toBe(true);
  });

  it("校验和错的地址必须抛错", () => {
    expect(() => dogeAddressToScript("D6bMzWFKuFRg5TngaPZMk8nxeuQNPJwuEX")).toThrow();
  });
});

describe("DOGE 归集交易构造（强制 nonWitnessUtxo 校验）", () => {
  it("金额守恒：通过完整前序 rawTx 校验，发送 = 输入 − 手续费，且能签出 hex", () => {
    const src = dogeAddressFromMnemonic(M, 0);
    const priv = dogePrivkeyFromMnemonic(M, 0);
    const prev = makePrevDogeTx(src, 100_000_000n, 0xaa); // 1 DOGE
    const tx = buildDogeSweepTx({
      privkey: priv,
      utxos: [{ txid: prev.txid, vout: 0, rawTx: prev.rawHex, value: 100_000_000 }],
      sourceAddress: src,
      to: "A7zfz8RXm6ArsVVdZBDZKqqVw6qiNkiUia",
      feeRate: 1000,
    });
    expect(tx.totalIn).toBe(100_000_000);
    expect(tx.totalInKoinu).toBe(100_000_000n);
    expect(tx.sendAmount + tx.fee).toBe(tx.totalIn);
    expect(tx.sendAmountKoinu + tx.feeKoinu).toBe(tx.totalInKoinu);
    expect(tx.fee).toBeGreaterThanOrEqual(Math.ceil(tx.vsize * 1000));
    expect(tx.txid).toMatch(/^[0-9a-f]{64}$/);
    expect(tx.hex).toMatch(/^[0-9a-f]+$/);
  });

  it("对抗：API 谎报金额（rawTx 是 10,000 DOGE，API 报 100 DOGE）必须拒签，绝不把差额烧成矿工费", () => {
    const src = dogeAddressFromMnemonic(M, 0);
    const priv = dogePrivkeyFromMnemonic(M, 0);
    const prev = makePrevDogeTx(src, 1_000_000_000_000n, 0xbb); // 10,000 DOGE
    expect(() =>
      buildDogeSweepTx({
        privkey: priv,
        utxos: [{ txid: prev.txid, vout: 0, rawTx: prev.rawHex, value: 10_000_000_000 }], // API 少报
        sourceAddress: src,
        to: "A7zfz8RXm6ArsVVdZBDZKqqVw6qiNkiUia",
        feeRate: 1000,
      }),
    ).toThrow(/不一致/);
  });

  it("对抗：rawTx 哈希与 txid 不符必须拒签", () => {
    const src = dogeAddressFromMnemonic(M, 0);
    const priv = dogePrivkeyFromMnemonic(M, 0);
    const prev = makePrevDogeTx(src, 100_000_000n, 0xcc);
    expect(() =>
      buildDogeSweepTx({
        privkey: priv,
        utxos: [{ txid: "f".repeat(64), vout: 0, rawTx: prev.rawHex }],
        sourceAddress: src,
        to: "A7zfz8RXm6ArsVVdZBDZKqqVw6qiNkiUia",
        feeRate: 1000,
      }),
    ).toThrow(/哈希不匹配/);
  });

  it("对抗：前序输出脚本属于别的地址必须拒签", () => {
    const src0 = dogeAddressFromMnemonic(M, 0);
    const src1 = dogeAddressFromMnemonic(M, 1);
    const priv0 = dogePrivkeyFromMnemonic(M, 0);
    const prevForOther = makePrevDogeTx(src1, 100_000_000n, 0xdd);
    expect(() =>
      buildDogeSweepTx({
        privkey: priv0,
        utxos: [{ txid: prevForOther.txid, vout: 0, rawTx: prevForOther.rawHex }],
        sourceAddress: src0,
        to: "A7zfz8RXm6ArsVVdZBDZKqqVw6qiNkiUia",
        feeRate: 1000,
      }),
    ).toThrow(/不属于来源地址/);
  });

  it("对抗：私钥与 sourceAddress 不匹配必须拒签", () => {
    const src0 = dogeAddressFromMnemonic(M, 0);
    const priv1 = dogePrivkeyFromMnemonic(M, 1);
    const prev = makePrevDogeTx(src0, 100_000_000n, 0xee);
    expect(() =>
      buildDogeSweepTx({
        privkey: priv1,
        utxos: [{ txid: prev.txid, vout: 0, rawTx: prev.rawHex }],
        sourceAddress: src0,
        to: "A7zfz8RXm6ArsVVdZBDZKqqVw6qiNkiUia",
        feeRate: 1000,
      }),
    ).toThrow(/不匹配/);
  });

  it("对抗：重复 outpoint 必须拒签", () => {
    const src = dogeAddressFromMnemonic(M, 0);
    const priv = dogePrivkeyFromMnemonic(M, 0);
    const prev = makePrevDogeTx(src, 100_000_000n, 0x12);
    expect(() =>
      buildDogeSweepTx({
        privkey: priv,
        utxos: [
          { txid: prev.txid, vout: 0, rawTx: prev.rawHex },
          { txid: prev.txid, vout: 0, rawTx: prev.rawHex },
        ],
        sourceAddress: src,
        to: "A7zfz8RXm6ArsVVdZBDZKqqVw6qiNkiUia",
        feeRate: 1000,
      }),
    ).toThrow(/重复/);
  });

  it("余额不够手续费或扣费后低于 DOGE 灰尘线（0.01 DOGE）要报错", () => {
    const src = dogeAddressFromMnemonic(M, 0);
    const priv = dogePrivkeyFromMnemonic(M, 0);
    const tiny = makePrevDogeTx(src, DOGE_DUST_KOINU + 50_000n, 0x34);
    expect(() =>
      buildDogeSweepTx({
        privkey: priv,
        utxos: [{ txid: tiny.txid, vout: 0, rawTx: tiny.rawHex }],
        sourceAddress: src,
        to: "A7zfz8RXm6ArsVVdZBDZKqqVw6qiNkiUia",
        feeRate: 1000,
      }),
    ).toThrow(/灰尘线|不够付手续费/);
  });
});

describe("DOGE 分页与前序交易拉取（离线 mock）", () => {
  it("支持 hasMore + before 分页并去重，同时校验 unspentOnly=true", async () => {
    const calls: string[] = [];
    const fetchJson = async <T>(url: string): Promise<T> => {
      calls.push(url);
      if (calls.length === 1) {
        return {
          hasMore: true,
          txrefs: [
            { tx_hash: "a".repeat(64), tx_output_n: 0, tx_input_n: -1, value: 50_000_000, spent: false, block_height: 500 },
            { tx_hash: "b".repeat(64), tx_output_n: 1, tx_input_n: -1, value: 60_000_000, spent: true, block_height: 400 },
          ],
        } as T;
      }
      return {
        hasMore: false,
        txrefs: [
          { tx_hash: "a".repeat(64), tx_output_n: 0, tx_input_n: -1, value: 50_000_000, spent: false, block_height: 500 },
          { tx_hash: "c".repeat(64), tx_output_n: 0, tx_input_n: -1, value: 80_000_000, spent: false, block_height: 300 },
        ],
      } as T;
    };
    const res = await fetchDogeUtxos("DTestAddr", { fetchJson, pageDelayMs: 0 });
    expect(calls[0]).toContain("unspentOnly=true");
    expect(calls[1]).toContain("before=400");
    expect(res).toEqual([
      { txid: "a".repeat(64), vout: 0, value: 50_000_000 },
      { txid: "c".repeat(64), vout: 0, value: 80_000_000 },
    ]);
  });

  it("分页游标停滞或超过页数上限必须硬失败，绝不返回截断集合", async () => {
    const fetchJson = async <T>(): Promise<T> =>
      ({
        hasMore: true,
        txrefs: [{ tx_hash: "a".repeat(64), tx_output_n: 0, tx_input_n: -1, value: 50_000_000, spent: false, block_height: 500 }],
      }) as T;
    await expect(fetchDogeUtxos("DTestAddr", { fetchJson, pageDelayMs: 0, maxPages: 3 })).rejects.toThrow(/游标未前进|分页/);
  });

  it("fetchDogeRawTx 校验 sha256d 并对同 txid 去重缓存", async () => {
    const src = dogeAddressFromMnemonic(M, 0);
    const prev = makePrevDogeTx(src, 200_000_000n, 0x55);
    let hits = 0;
    const cache = new Map<string, string>();
    const fetchJson = async <T>(): Promise<T> => {
      hits++;
      return { hash: prev.txid, hex: prev.rawHex } as T;
    };
    const h1 = await fetchDogeRawTx(prev.txid, { cache, fetchJson });
    const h2 = await fetchDogeRawTx(prev.txid, { cache, fetchJson });
    expect(h1).toBe(prev.rawHex);
    expect(h2).toBe(prev.rawHex);
    expect(hits).toBe(1);
  });
});

describe("Sui 派生", () => {
  it("地址形如 0x + 64 hex，且稳定", () => {
    const a = suiAddressFromMnemonic(M, 0);
    expect(isSuiAddress(a)).toBe(true);
    expect(a).toBe(suiAddressFromMnemonic(M, 0));
  });

  it("不同 index 是不同地址", () => {
    const rows = suiAccountsFromMnemonic(M, 3);
    expect(rows.map((r) => r.index)).toEqual([0, 1, 2]);
    expect(new Set(rows.map((r) => r.address)).size).toBe(3);
    expect(rows[0].path).toBe("m/44'/784'/0'/0'/0'");
  });

  it("DOGE 版本常量没被改动", () => {
    expect(DOGE_VERSION).toBe(0x1e);
  });
});
