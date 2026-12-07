import { spawnSync } from "node:child_process";
import { linkSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  buildDefiStakeReport, buildSolStakeTargets, defiScanExitCode, defiStakeReportJson, renderDefiStakeReport,
  retrySolQuery, sanitizeRpcMessage, scanSolStakePositions,
  type DefiStakeRow, type SolStakeScanDeps,
} from "../src/campaign/defiPositions.js";
import { mnemonicAccounts } from "../src/core/derive.js";
import type { VaultWallet } from "../src/core/types.js";
import { writeVault } from "../src/core/vault.js";
import type { StakeAccountEntry } from "../src/sweep/solStake.js";

// 公开的 BIP39 测试向量，不是任何人的真钱包。
const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const walletA: VaultWallet = {
  id: "wallet-a", label: "旧钱包（abandon abandon…）", kind: "mnemonic", secret: mnemonic, addresses: {}, createdAt: "",
};
const privkeyWallet = (id: string, sol?: string): VaultWallet => ({
  id, label: `${id}-标签`, kind: "privkey", secret: `0x${"11".repeat(32)}`,
  addresses: sol ? { sol } : {}, createdAt: "",
});
const SOL = (lamports: bigint) => lamports;

const epochInfo = {
  absoluteSlot: 100, blockHeight: 90, epoch: 10, slotIndex: 5, slotsInEpoch: 432_000, transactionCount: 1,
};
const stakeEntry = (address: string, fields: Partial<StakeAccountEntry> = {}): StakeAccountEntry => ({
  address, staker: address, withdrawer: address, lamports: 275_000n,
  rentExemptReserve: 228_2880n, lockupEpoch: 0n, lockupTimestamp: 0n, delegation: null, ...fields,
});

const row = (fields: Partial<DefiStakeRow> = {}): DefiStakeRow => ({
  walletId: "wallet-a", label: "旧钱包（已隐藏）", index: 0, address: "So11111111111111111111111111111111111111112",
  balanceLamports: 0n, stakeLamports: 0n, delegatedLamports: 0n, accounts: [], ...fields,
});

describe("buildSolStakeTargets", () => {
  it("按 --accounts 派生助记词钱包的 SOL 地址，私钥钱包只用已存地址", () => {
    const accounts = mnemonicAccounts(mnemonic, 3);
    const { targets, notes } = buildSolStakeTargets([walletA, privkeyWallet("wallet-p", "FQjpFr1111111111111111111111111111111111111")], 3);
    expect(targets.slice(0, 3).map(target => [target.walletId, target.index, target.address]))
      .toEqual(accounts.map(account => ["wallet-a", account.index, account.sol]));
    // 私钥钱包推不出 SOL 派生路径：直接用金库里存的地址，index 固定 0。
    expect(targets[3]).toMatchObject({ walletId: "wallet-p", index: 0, address: "FQjpFr1111111111111111111111111111111111111" });
    expect(notes).toEqual([]);
  });

  it("同一地址只查一次（重复导入/撞地址不重复请求）", () => {
    const duplicate = { ...walletA, id: "wallet-a-副本" };
    const { targets } = buildSolStakeTargets([walletA, duplicate], 2);
    expect(targets).toHaveLength(2);
    expect(new Set(targets.map(target => target.address)).size).toBe(2);
    expect(targets.every(target => target.walletId === "wallet-a")).toBe(true);
  });

  it("没有已存 SOL 地址的私钥钱包跳过并记 note（note 只带 id，不带秘密）", () => {
    const priv = privkeyWallet("wallet-q");
    const { targets, notes } = buildSolStakeTargets([priv], 1);
    expect(targets).toEqual([]);
    expect(notes).toHaveLength(1);
    expect(notes[0]).toContain("wallet-q");
    expect(notes[0]).toContain("没有已存的 SOL 地址");
    expect(notes[0]).not.toContain(priv.secret);
  });

  it("非法/越界账户数直接抛错，不做静默回落", () => {
    expect(() => buildSolStakeTargets([walletA], 0)).toThrow("--accounts");
    expect(() => buildSolStakeTargets([walletA], 21)).toThrow("1..20");
    expect(() => buildSolStakeTargets([walletA], 1.5)).toThrow("整数");
    expect(buildSolStakeTargets([walletA], 1).targets).toHaveLength(1);
    const full = buildSolStakeTargets([walletA], 20).targets;
    expect(full).toHaveLength(20);
    expect(full.at(-1)?.index).toBe(19);
  });

  it("标签走 vaultInventory.publicLabel 脱敏，不把助记词片段带进结果", () => {
    const { targets } = buildSolStakeTargets([walletA], 1);
    expect(targets[0].label).toBe("旧钱包（已隐藏）");
    expect(JSON.stringify(targets)).not.toContain("abandon");
  });

  it("助记词校验不通过时跳过该条并记 note", () => {
    const broken: VaultWallet = { ...walletA, id: "wallet-broken", secret: "abandon abandon abandon" };
    const { targets, notes } = buildSolStakeTargets([broken], 1);
    expect(targets).toEqual([]);
    expect(notes[0]).toContain("wallet-broken");
  });
});

describe("网络查询（注入桩，不联网）", () => {
  const target = { walletId: "wallet-a", label: "旧钱包（已隐藏）", index: 0, address: "So11111111111111111111111111111111111111112" };

  it("把 stake account 与余额汇总成一行，并算出 epoch 相关字段", async () => {
    const deps: SolStakeScanDeps = {
      loadStake: async () => ({ entries: [
        stakeEntry("11111111111111111111111111111111", { withdrawer: target.address, delegation: {
          voter: "Vote111111111111111111111111111111111111111", stake: 200_000n, activationEpoch: 9n, deactivationEpoch: (1n << 64n) - 1n,
        } }),
      ], epochInfo }),
      loadBalance: async () => 1_000_000n,
      now: () => 0,
    };
    const report = await scanSolStakePositions([target], deps);
    expect(report.checked).toBe(1);
    expect(report.failures).toEqual([]);
    expect(report.rows[0]).toMatchObject({
      walletId: "wallet-a", index: 0, address: target.address,
      balanceLamports: 1_000_000n, stakeLamports: 275_000n, delegatedLamports: 200_000n,
    });
    expect(report.rows[0].accounts[0]).toMatchObject({ state: "delegated", remainingEpochs: "-", withdrawerIsSelf: true });
    expect(report.totalStakeLamports).toBe(SOL(275_000n));
    expect(report.totalIdleLamports).toBe(1_000_000n);
    expect(defiScanExitCode(report)).toBeUndefined();
  });

  it("余额查询失败进 failures，绝不当成 0 余额", async () => {
    const deps: SolStakeScanDeps = {
      loadStake: async () => ({ entries: [], epochInfo }),
      loadBalance: async () => { throw new Error("getBalance 失败"); },
      now: () => 0,
    };
    const report = await scanSolStakePositions([target], deps);
    expect(report.rows).toEqual([]);
    expect(report.failures).toHaveLength(1);
    expect(report.failures[0]).toMatchObject({ walletId: "wallet-a", index: 0, address: target.address });
    expect(report.failures[0].message).toContain("getBalance 失败");
    expect(report.failures[0].message).not.toContain("\n");
    // 行不存在 => 合计为 0，但 checked=1 且有 failure，所以退出码必须说「不完整」。
    expect(report.checked).toBe(1);
    expect(defiScanExitCode(report)).toBe(6);
  });

  it("429 会退避重试，成功后仍有数据", async () => {
    const sleep = vi.fn(async () => {});
    let calls = 0;
    const deps: SolStakeScanDeps = {
      loadStake: async () => {
        if (++calls < 3) throw new Error("SOL RPC … getProgramAccounts: 429 Too Many Requests");
        return { entries: [stakeEntry(target.address)], epochInfo };
      },
      loadBalance: async () => 0n,
      now: () => 0,
      sleep,
    };
    const report = await scanSolStakePositions([target], deps);
    expect(report.failures).toEqual([]);
    expect(report.rows[0].stakeLamports).toBe(275_000n);
    expect(sleep.mock.calls.map(([ms]) => ms)).toEqual([1500, 3000]);
  });

  it("不可重试的错误立即失败（不白等 4 次）", async () => {
    const sleep = vi.fn(async () => {});
    await expect(retrySolQuery(async () => { throw new Error("参数错误"); }, "x", { sleep })).rejects.toThrow("参数错误");
    expect(sleep).not.toHaveBeenCalled();
  });

  it("重试 4 次仍失败时抛错（带地址标签）", async () => {
    const sleep = vi.fn(async () => {});
    const run = vi.fn(async () => { throw new Error("fetch failed"); });
    await expect(retrySolQuery(run, "SOL1", { sleep })).rejects.toThrow("SOL1 重试 4 次仍失败");
    expect(run).toHaveBeenCalledTimes(4);
    expect(sleep.mock.calls.map(([ms]) => ms)).toEqual([1500, 3000, 4500]);
  });

  it("RPC 错误里的 endpoint / API key 会打码后再写进报告", async () => {
    expect(sanitizeRpcMessage("SOL RPC https://mainnet.example.com/v2/SECRETKEY · getBalance: 429"))
      .toBe("SOL RPC <rpc> · getBalance: 429");
    // withSolRpc 会把每个 endpoint 的错误拼成多行：压成一行，别把报告撑散。
    expect(sanitizeRpcMessage("Error: fetch failed\nError:  403 ")).toBe("Error: fetch failed；Error: 403");
    const report = await scanSolStakePositions([target], {
      loadStake: async () => { throw new Error("fetch failed：https://rpc.example.com/v2/SECRETKEY"); },
      loadBalance: async () => 0n,
      now: () => 0,
      sleep: async () => {},
    });
    expect(JSON.stringify(defiStakeReportJson(report))).not.toContain("SECRETKEY");
    expect(report.checked).toBe(1);
    expect(report.failures[0].message).toContain("<rpc>");
  });
});

describe("汇总与渲染", () => {
  const withStake = buildDefiStakeReport([
    row({
      stakeLamports: 27_500_000n, delegatedLamports: 27_500_000n,
      accounts: [{
        address: "11111111111111111111111111111111", state: "delegated", lamports: 27_500_000n,
        withdrawerIsSelf: true, remainingEpochs: "-", estimatedWithdrawAt: null,
      }],
    }),
    row({ walletId: "wallet-b", address: "FQjpFr1111111111111111111111111111111111111", balanceLamports: 5_000n }),
  ], [], 2);
  const empty = buildDefiStakeReport([row({ address: "empty-address" })], [], 1);
  const failed = buildDefiStakeReport(
    [row({ address: "ok-address" })],
    [{ walletId: "wallet-a", index: 0, address: "bad-address", message: "429 Too Many Requests" }],
    2,
  );

  it("有质押：逐 stake account 列出状态与 withdrawer，结尾给合计", () => {
    const text = renderDefiStakeReport(withStake);
    expect(text).toContain("查到 2 个 SOL 地址（失败 0 个）");
    expect(text).toContain("wallet-a#0  So11111111111111111111111111111111111111112");
    expect(text).toContain("质押合计 0.027500000 SOL · 委托中 0.027500000 · 钱包余额 0.000000000 SOL");
    expect(text).toContain("11111111111111111111111111111111  delegated  0.027500000 SOL  withdrawer=本人");
    expect(text).toContain("合计：stake account 里 0.027500000 SOL（1 个地址有质押）；钱包账面余额合计 0.000005000 SOL");
    expect(text).not.toContain("查询失败");
  });

  it("无质押：明确写「没有查到 stake account」，合计仍给 0", () => {
    const text = renderDefiStakeReport(empty);
    expect(text).toContain("没有查到 stake account（这些地址名下没有 Solana 原生质押）。");
    expect(text).toContain("合计：stake account 里 0.000000000 SOL（0 个地址有质押）");
    expect(text).not.toContain("查询失败");
  });

  it("有失败：显式列出「查询失败，结果不完整」，并说明不能当成没有", () => {
    const text = renderDefiStakeReport(failed);
    expect(text).toContain("查到 2 个 SOL 地址（失败 1 个）");
    expect(text).toContain("查询失败（结果不完整，不能当成「没有」）：");
    expect(text).toContain("- wallet-a#0 bad-address：429 Too Many Requests");
    // 一行都没查成时，也必须明确「不能当成没有质押」。
    const allFailed = renderDefiStakeReport(buildDefiStakeReport([], failed.failures, 1));
    expect(allFailed).toContain("没有查到 stake account —— 但有地址查询失败，结果不完整，不能当成「没有质押」。");
  });

  it("失败即退出码 6；一个地址都没查也是 6；全绿才不设", () => {
    expect(defiScanExitCode({ checked: 2, failures: failed.failures })).toBe(6);
    expect(defiScanExitCode({ checked: 0, failures: [] })).toBe(6);
    expect(defiScanExitCode({ checked: 1, failures: [] })).toBeUndefined();
  });

  it("JSON 输出把 bigint 转成字符串，并带上脱敏标签", () => {
    const json = defiStakeReportJson(withStake);
    expect(json.totalStakeLamports).toBe("27500000");
    expect(json.wallets[0].stakeLamports).toBe("27500000");
    expect(json.wallets[0].address).toBe("So11111111111111111111111111111111111111112");
    expect(json.wallets[0].label).toBe("旧钱包（已隐藏）");
    expect(() => JSON.stringify(json)).not.toThrow();
    expect(JSON.stringify(json)).not.toContain("abandon");
  });

  it("合计按质押金额降序排，保证一眼看到大头", () => {
    const rows = [row({ walletId: "small", stakeLamports: 1n }), row({ walletId: "big", stakeLamports: 9n })];
    expect(buildDefiStakeReport(rows, [], 2).rows.map(r => r.walletId)).toEqual(["big", "small"]);
  });
});

describe("vault defi-scan CLI（不联网的路径）", () => {
  // 只用空金库/不存在的文件：不会发起任何 RPC 请求。
  const cli = (args: string[]) => spawnSync(process.execPath, ["node_modules/tsx/dist/cli.mjs", "src/cli.ts", ...args], {
    encoding: "utf8", timeout: 20000,
    env: { ...process.env, BUTLER_PASSWORD: "test-vault-password", BUTLER_PROXY: "http://127.0.0.1:1" },
  });

  it("打不开金库：退出码 6 + 显式失败，不假装「没有仓位」", () => {
    const result = cli(["vault", "defi-scan", "missing-vault.json", "--json"]);
    expect(result.status).toBe(6);
    const json = JSON.parse(result.stdout);
    expect(json.checked).toBe(0);
    expect(json.failures).toHaveLength(1);
    expect(json.failures[0].message).toContain("无法打开金库");
  });

  it("空金库：没有可查地址也退出码 6，不写假「0 质押」结论", () => {
    const temp = mkdtempSync(join(tmpdir(), "reclaim-defi-test-"));
    try {
      const vault = join(temp, "vault.json");
      const output = join(temp, "defi-scan.json");
      writeVault(vault, { version: 1, wallets: [] }, "test-vault-password");
      const result = cli(["vault", "defi-scan", vault, "--json", "--out", output]);
      expect(result.status).toBe(6);
      expect(JSON.parse(result.stdout)).toMatchObject({ checked: 0, failures: [], wallets: [] });
      expect(JSON.parse(readFileSync(output, "utf8"))).toMatchObject({ checked: 0 });
    } finally {
      rmSync(temp, { recursive: true, force: true });
    }
  });

  it("--accounts 越界直接拒绝；--out 不能覆盖金库", () => {
    expect(cli(["vault", "defi-scan", "missing-vault.json", "--accounts", "21"]).status).toBe(1);
    const temp = mkdtempSync(join(tmpdir(), "reclaim-defi-test-"));
    try {
      const vault = join(temp, "vault.json");
      writeVault(vault, { version: 1, wallets: [] }, "test-vault-password");
      const original = readFileSync(vault);
      const alias = join(temp, "alias.json");
      linkSync(vault, alias);
      const protectedOutput = cli(["vault", "defi-scan", alias, "--out", vault]);
      expect(protectedOutput.status).toBe(1);
      expect(protectedOutput.stderr).toContain("不能覆盖");
      expect(readFileSync(vault)).toEqual(original);
    } finally {
      rmSync(temp, { recursive: true, force: true });
    }
  });
});
