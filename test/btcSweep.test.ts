// BTC 归集的单测 —— 全部离线（不查链、不广播）。
//
// 关键：派生路径用 **BIP 官方测试向量**钉死，证明我们和 Sparrow/Ledger 派生的是同一批地址；
// 交易构造用合成 UTXO 验"签得出来、手续费按真实 vsize 收、金额守恒"。

import { describe, expect, it } from "vitest";
import { RawTx } from "@scure/btc-signer";
import { bytesToHex } from "@noble/hashes/utils";
import { btcPath, buildSweepTx, deriveBtcKey, inspectBtcRawTxMarkers } from "../src/sweep/btcSigner.js";
import {
  parseExcludeUtxos,
  parseNonNegativeInt,
  renderSweepBtc,
  validateBtcDestination,
} from "../src/sweep/btcSweep.js";

/** 官方 BIP39 测试向量助记词（PUBLIC TEST VECTOR — NEVER FUND） */
const M =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

describe("BTC 派生（BIP 官方向量）", () => {
  it("BIP84 segwit：m/84'/0'/0'/0/0 → bc1qcr8te4…（BIP84 规范里的第一个地址）", () => {
    const k = deriveBtcKey(M, "segwit", 0, "mainnet");
    expect(k.address).toBe("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
    expect(k.path).toBe("m/84'/0'/0'/0/0");
  });

  it("BIP86 taproot：m/86'/0'/0'/0/0 → bc1p5cyxnux…（BIP86 规范里的第一个地址）", () => {
    const k = deriveBtcKey(M, "taproot", 0, "mainnet");
    expect(k.address).toBe("bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr");
    expect(k.path).toBe("m/86'/0'/0'/0/0");
    expect(k.tapInternalKey).toBeDefined();
  });

  it("BIP49 nested：测试网 m/49'/1'/0'/0/0 → 2Mww8dCY…（BIP49 规范向量）", () => {
    const k = deriveBtcKey(M, "nested", 0, "testnet");
    expect(k.address).toBe("2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2");
    expect(k.path).toBe("m/49'/1'/0'/0/0");
  });

  it("同一条助记词的三种形态是三个不同地址（不能混用）", () => {
    const a = deriveBtcKey(M, "taproot", 0).address;
    const b = deriveBtcKey(M, "segwit", 0).address;
    const c = deriveBtcKey(M, "nested", 0).address;
    expect(new Set([a, b, c]).size).toBe(3);
  });

  it("路径随网络切换币种号（0' 主网 / 1' 测试网）", () => {
    expect(btcPath("segwit", 3, "mainnet")).toBe("m/84'/0'/0'/0/3");
    expect(btcPath("segwit", 3, "testnet")).toBe("m/84'/1'/0'/0/3");
  });
});

describe("归集交易构造（离线，合成 UTXO）", () => {
  const FAKE_TXID = "a".repeat(64);

  it("金额守恒：发送额 = 输入合计 − 手续费，且手续费 ≥ vsize × 费率", () => {
    const key = deriveBtcKey(M, "taproot", 0, "mainnet");
    const tx = buildSweepTx({
      key,
      utxos: [{ txid: FAKE_TXID, vout: 0, value: 100_000 }],
      to: key.address,
      feeRate: 2,
      network: "mainnet",
    });
    expect(tx.totalIn).toBe(100_000);
    expect(tx.sendAmount + tx.fee).toBe(tx.totalIn);
    expect(tx.fee).toBeGreaterThanOrEqual(Math.ceil(tx.vsize * 2));
    expect(tx.vsize).toBeGreaterThan(50);
    expect(tx.txid).toMatch(/^[0-9a-f]{64}$/);
    expect(tx.hex).toMatch(/^[0-9a-f]+$/);
    expect(tx.inputCount).toBe(1);
  });

  it("多输入时手续费随 vsize 一起涨（不是固定值）", () => {
    const key = deriveBtcKey(M, "segwit", 0, "mainnet");
    const one = buildSweepTx({
      key,
      utxos: [{ txid: FAKE_TXID, vout: 0, value: 50_000 }],
      to: key.address,
      feeRate: 5,
    });
    const three = buildSweepTx({
      key,
      utxos: [
        { txid: FAKE_TXID, vout: 0, value: 50_000 },
        { txid: "b".repeat(64), vout: 1, value: 30_000 },
        { txid: "c".repeat(64), vout: 2, value: 20_000 },
      ],
      to: key.address,
      feeRate: 5,
    });
    expect(three.vsize).toBeGreaterThan(one.vsize);
    expect(three.fee).toBeGreaterThan(one.fee);
    expect(three.totalIn).toBe(100_000);
  });

  it("nested（P2SH-P2WPKH）也能签：输入必须带 redeemScript（2026-12-01 真数据踩到）", () => {
    const key = deriveBtcKey(M, "nested", 0, "mainnet");
    expect(key.redeemScript).toBeDefined();
    const tx = buildSweepTx({
      key,
      utxos: [{ txid: FAKE_TXID, vout: 0, value: 100_000 }],
      to: key.address,
      feeRate: 3,
    });
    expect(tx.sendAmount + tx.fee).toBe(tx.totalIn);
    expect(tx.hex.length).toBeGreaterThan(100);
  });

  it("铭文邮资（546/330 sats）默认被保护，绝不拿去当手续费", () => {
    const key = deriveBtcKey(M, "taproot", 0, "mainnet");
    const tx = buildSweepTx({
      key,
      utxos: [
        { txid: FAKE_TXID, vout: 0, value: 50_000 },
        { txid: "b".repeat(64), vout: 1, value: 546 },   // 典型铭文邮资
        { txid: "c".repeat(64), vout: 2, value: 330 },   // 符文/BRC-20 常见邮资
      ],
      to: key.address,
      feeRate: 1,
    });
    expect(tx.protectedInputs).toBe(2);
    expect(tx.protectedSats).toBe(876);
    expect(tx.inputCount).toBe(1);
    expect(tx.totalIn).toBe(50_000);
  });

  it("可以把保护阈值调低（显式承担烧铭文的风险）", () => {
    const key = deriveBtcKey(M, "taproot", 0, "mainnet");
    const tx = buildSweepTx({
      key,
      utxos: [{ txid: FAKE_TXID, vout: 0, value: 50_000 }, { txid: "b".repeat(64), vout: 1, value: 546 }],
      to: key.address,
      feeRate: 1,
      protectBelowSats: 100,
    });
    expect(tx.protectedInputs).toBe(0);
    expect(tx.inputCount).toBe(2);
  });

  it("不值得花的输入会被跳过并报数，而不是硬塞进交易", () => {
    const key = deriveBtcKey(M, "taproot", 0, "mainnet");
    // 费率 10 sat/vB 时，一个 taproot 输入要占 ~580 sats；546 sats 的输入不值得花
    // 费率 25 sat/vB 时，一个 taproot 输入要占 ~1450 sats；
    // 1200 sats 的输入高于铭文保护线（1000）但不够付自己的成本 → 被"不值得花"跳过
    const tx = buildSweepTx({
      key,
      utxos: [
        { txid: FAKE_TXID, vout: 0, value: 50_000 },
        { txid: "b".repeat(64), vout: 1, value: 1_200 },
      ],
      to: key.address,
      feeRate: 25,
    });
    expect(tx.droppedInputs).toBe(1);
    expect(tx.droppedSats).toBe(1_200);
    expect(tx.protectedInputs).toBe(0);
    expect(tx.inputCount).toBe(1);
    expect(tx.totalIn).toBe(50_000);
  });

  it("余额不够付手续费时必须报错，不能构造出一笔负金额交易", () => {
    const key = deriveBtcKey(M, "segwit", 0, "mainnet");
    expect(() =>
      buildSweepTx({ key, utxos: [{ txid: FAKE_TXID, vout: 0, value: 1_000 }], to: key.address, feeRate: 50 }),
    ).toThrow();
  });

  it("没有 UTXO / 费率为 0 都要报错", () => {
    const key = deriveBtcKey(M, "segwit", 0, "mainnet");
    expect(() => buildSweepTx({ key, utxos: [], to: key.address, feeRate: 2 })).toThrow(/UTXO/);
    expect(() =>
      buildSweepTx({ key, utxos: [{ txid: FAKE_TXID, vout: 0, value: 10_000 }], to: key.address, feeRate: 0 }),
    ).toThrow(/fee-rate/);
  });
});

describe("目标地址校验", () => {
  it("主网地址通过", () => {
    expect(() => validateBtcDestination("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu", "mainnet")).not.toThrow();
  });

  it("测试网地址喂给主网必须拒绝（避免把真币发到无效地址）", () => {
    expect(() => validateBtcDestination("2Mww8dCYPUpKHofjgcXcBCEGmniw9CoaiD2", "mainnet")).toThrow();
  });

  it("写错的地址直接拒绝", () => {
    expect(() => validateBtcDestination("bc1qnotavalidaddress", "mainnet")).toThrow();
  });
});

describe("铭文 / 符文对抗保护与分仓参数回归（2026-12-02 联合审查）", () => {
  const FAKE_TXID = "a".repeat(64);

  it("本地 rawTx 检测能识别 Runestone (6a5d) 与 Ordinals reveal 信封 (0063036f7264)", () => {
    const runestoneRaw = RawTx.encode({
      version: 2,
      inputs: [{ txid: new Uint8Array(32).fill(1), index: 0, finalScriptSig: new Uint8Array(0), sequence: 0xffffffff }],
      outputs: [
        { amount: 0n, script: new Uint8Array([0x6a, 0x5d, 0x04, 0x00, 0x01, 0x02, 0x03]) },
        { amount: 10_000n, script: new Uint8Array([0x00, 0x14, ...new Uint8Array(20)]) },
      ],
      lockTime: 0,
    });
    const rm = inspectBtcRawTxMarkers(runestoneRaw);
    expect(rm.hasRunestone).toBe(true);
    expect(rm.hasOrdEnvelope).toBe(false);

    const ordRaw = RawTx.encode({
      version: 2,
      segwitFlag: true,
      inputs: [{ txid: new Uint8Array(32).fill(2), index: 0, finalScriptSig: new Uint8Array(0), sequence: 0xffffffff }],
      outputs: [{ amount: 10_000n, script: new Uint8Array([0x51, 0x20, ...new Uint8Array(32)]) }],
      witnesses: [[new Uint8Array([0x20, 0x00, 0x63, 0x03, 0x6f, 0x72, 0x64, 0x01, 0x01, 0x68])]],
      lockTime: 0,
    });
    const om = inspectBtcRawTxMarkers(ordRaw);
    expect(om.hasOrdEnvelope).toBe(true);
    expect(om.hasRunestone).toBe(false);
  });

  it("对抗：10,000 sats 带 Runestone 的 UTXO 即使 --protect-below 0 也必须冻结（不可绕过资产保护）", () => {
    const key = deriveBtcKey(M, "segwit", 0, "mainnet");
    const runestoneRaw = bytesToHex(
      RawTx.encode({
        version: 2,
        inputs: [{ txid: new Uint8Array(32).fill(3), index: 0, finalScriptSig: new Uint8Array(0), sequence: 0xffffffff }],
        outputs: [
          { amount: 0n, script: new Uint8Array([0x6a, 0x5d, 0x02, 0x00, 0x01]) },
          { amount: 10_000n, script: key.script },
        ],
        lockTime: 0,
      }),
    );
    const tx = buildSweepTx({
      key,
      utxos: [
        { txid: FAKE_TXID, vout: 0, value: 50_000 },
        { txid: "b".repeat(64), vout: 1, value: 10_000, rawTx: runestoneRaw },
      ],
      to: key.address,
      feeRate: 2,
      protectBelowSats: 0,
    });
    expect(tx.inputCount).toBe(1);
    expect(tx.protectedInputs).toBe(1);
    expect(tx.protectedSats).toBe(10_000);
    expect(tx.protectedOutpoints[0].state).toBe("protected");
  });

  it("对抗：--exclude-utxo 人工冻结名单在 protectBelowSats=0 时仍然生效", () => {
    const key = deriveBtcKey(M, "segwit", 0, "mainnet");
    const frozenId = `${"b".repeat(64)}:1`;
    const tx = buildSweepTx({
      key,
      utxos: [
        { txid: FAKE_TXID, vout: 0, value: 50_000 },
        { txid: "b".repeat(64), vout: 1, value: 20_000 },
      ],
      to: key.address,
      feeRate: 2,
      protectBelowSats: 0,
      excludeOutpoints: [frozenId],
    });
    expect(tx.inputCount).toBe(1);
    expect(tx.protectedInputs).toBe(1);
    expect(tx.protectedSats).toBe(20_000);
  });

  it("对抗：allowUnverifiedTaproot=false（fail-closed）冻结所有未验证 Taproot UTXO（即使 50,000 sats）", () => {
    const key = deriveBtcKey(M, "taproot", 0, "mainnet");
    expect(() =>
      buildSweepTx({
        key,
        utxos: [{ txid: FAKE_TXID, vout: 0, value: 50_000 }],
        to: key.address,
        feeRate: 2,
        protectBelowSats: 0,
        allowUnverifiedTaproot: false,
      }),
    ).toThrow(/保护|冻结/);
  });

  it("回归：parseNonNegativeInt 允许 0，parseExcludeUtxos 校验格式，feeRate < 1 拒绝", () => {
    expect(parseNonNegativeInt("protect-below", "0", 1000)).toBe(0);
    expect(() => parseNonNegativeInt("protect-below", "-1", 1000)).toThrow();
    expect(parseExcludeUtxos(`${"a".repeat(64)}:0, ${"b".repeat(64)}:2`)).toEqual([
      `${"a".repeat(64)}:0`,
      `${"b".repeat(64)}:2`,
    ]);
    expect(() => parseExcludeUtxos("bad-format")).toThrow();

    const key = deriveBtcKey(M, "segwit", 0, "mainnet");
    expect(() =>
      buildSweepTx({
        key,
        utxos: [{ txid: FAKE_TXID, vout: 0, value: 50_000 }],
        to: key.address,
        feeRate: 0.5,
      }),
    ).toThrow(/≥1/);
  });

  it("renderSweepBtc 输出隔离清单且推荐自托管安全钱包", () => {
    const text = renderSweepBtc({
      network: "mainnet",
      to: "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
      feeRate: 2,
      feeRateSource: "测试",
      protectBelowSats: 1000,
      allowUnverifiedTaproot: false,
      broadcast: false,
      plans: [],
      frozenOutpoints: [
        {
          mnemonicIndex: 1,
          type: "taproot",
          accountIndex: 0,
          address: "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
          txid: FAKE_TXID,
          vout: 0,
          value: 10_000,
          state: "unknown",
          reason: "Taproot 默认隔离",
        },
      ],
      broadcastTxs: [],
      invalidLines: 0,
    });
    expect(text).toContain("铭文 / 符文隔离清单");
    expect(text).toContain("UniSat / Xverse");
    expect(text).toContain("OKX Web3");
  });
});
