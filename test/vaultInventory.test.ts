import { spawnSync } from "node:child_process";
import { linkSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { inventoryChains, scanVaultInventory } from "../src/campaign/vaultInventory.js";
import { mnemonicAccounts } from "../src/core/derive.js";
import type { ScanResult, VaultWallet } from "../src/core/types.js";
import { writeVault } from "../src/core/vault.js";
import * as http from "../src/net/http.js";
import * as evm from "../src/scan/evm.js";
import * as doge from "../src/scan/doge.js";
import * as solana from "../src/scan/solana.js";
import * as prices from "../src/valuation/prices.js";

const mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const wallet: VaultWallet = {
  id: "wallet-1", label: "旧钱包（abandon abandon…）", kind: "mnemonic", secret: mnemonic, addresses: {}, createdAt: "",
};
const mint = "So11111111111111111111111111111111111111112";
const result = (address: string, chain: ScanResult["chain"], balances: ScanResult["balances"] = [], error?: string): ScanResult =>
  ({ address, chain, balances, error, fetchedAt: "", source: "fixture" });

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("vault inventory", () => {
  it("expands the configured EVM group and validates explicit chain names", () => {
    expect(inventoryChains("evm,cosmos")).toHaveLength(14); // SELECTABLE_EVM_CHAINS 13 条 + cosmos
    expect(inventoryChains("bsc,sol,doge,bsc")).toEqual(["bsc", "sol", "doge"]);
    expect(inventoryChains("opbnb,iotex")).toEqual(["opbnb", "iotex"]);
    expect(() => inventoryChains("ethereum,og")).toThrow("--chains");
  });

  it("uses both paths, deduplicates the shared account zero, and keeps partial balances and errors", async () => {
    const scan = vi.spyOn(evm, "scanEvmChain").mockImplementation(async address =>
      result(address, "eth", [{ chain: "eth", symbol: "ETH", amount: 0.1, decimals: 18 }], "代币查询未完成"));
    vi.spyOn(prices, "getPrices").mockResolvedValue(new Map([["coingecko:ethereum", 1000]]));
    const progress = vi.fn();
    const report = await scanVaultInventory([wallet], 2, ["ethereum"], progress);
    const accounts = mnemonicAccounts(mnemonic, 2);
    expect(scan.mock.calls.map(([address]) => address)).toEqual([accounts[0].eth, accounts[1].eth, accounts[1].ethLedger]);
    expect(scan.mock.calls.every(([, , ms, errors, signal]) => ms === 8000 && errors && signal instanceof AbortSignal)).toBe(true);
    expect(report.inventory[0].assets.map(a => [a.index, a.variant, a.usd])).toEqual([
      [0, "standard", 100], [1, "standard", 100], [1, "ledger", 100],
    ]);
    expect(report.inventory[0].errors).toHaveLength(3);
    expect(progress).toHaveBeenCalledOnce();
    expect(report).toMatchObject({ scannedWallets: 1, totalUsd: 300, unknownUsd: 0 });
    expect(JSON.stringify(report)).not.toContain("abandon");
  });

  it("records SPL failures alongside native SOL and applies the DOGE dust cutoff", async () => {
    vi.spyOn(solana, "scanSol").mockImplementation(async address =>
      result(address, "sol", [{ chain: "sol", symbol: "SOL", amount: 1, decimals: 9 }]));
    vi.spyOn(solana, "scanSpl").mockImplementation(async (address, program) => program === solana.SPL_TOKEN_PROGRAM
      ? result(address, "sol", [{ chain: "sol", symbol: "SPL", contract: mint, amount: 2, decimals: 9 }])
      : result(address, "sol", [], "Token-2022 unavailable"));
    vi.spyOn(doge, "scanDoge").mockImplementation(async address =>
      result(address, "doge", [{ chain: "doge", symbol: "DOGE", amount: 0.099, decimals: 8 }]));
    vi.spyOn(prices, "getPrices").mockResolvedValue(new Map([["coingecko:solana", 100]]));
    const jupiter = vi.spyOn(http, "httpJson").mockResolvedValue({ [mint]: { usdPrice: 3 } });

    const report = await scanVaultInventory([wallet], 1, ["sol", "doge"]);
    expect(jupiter).toHaveBeenCalledWith(`https://lite-api.jup.ag/price/v3?ids=${mint}`, 8000);
    expect(report.inventory[0].assets).toMatchObject([{ symbol: "SOL", usd: 100 }, { mint, amount: 2, usd: 6 }]);
    expect(report.inventory[0].errors).toMatchObject([{ chain: "sol", query: "Token-2022" }]);
    expect(report.totalUsd).toBe(106);

    jupiter.mockRejectedValue(new Error("unavailable"));
    const withoutPrice = await scanVaultInventory([wallet], 1, ["sol"]);
    expect(withoutPrice.inventory[0].assets[1].usd).toBeUndefined();
    expect(withoutPrice.unknownUsd).toBe(1);
  });

  it("shares the worker limit across wallets and counts full failures", async () => {
    let active = 0;
    let peak = 0;
    vi.spyOn(evm, "scanEvmChain").mockImplementation(async address => {
      peak = Math.max(peak, ++active);
      await new Promise(resolve => setTimeout(resolve, 1));
      active--;
      return result(address, "eth", [], "provider error");
    });
    const report = await scanVaultInventory(Array(4).fill(wallet), 2, inventoryChains("evm"));
    expect(peak).toBe(14);
    expect(report.scannedWallets).toBe(0);
    // 每条 EVM 链 × 3 个派生地址（账户 0/1 的 standard + 账户 1 的 ledger），链数变了断言不再写死
    expect(report.inventory.map(entry => entry.errors.length)).toEqual(Array(4).fill(inventoryChains("evm").length * 3));
  });

  it("merges all token accounts for a mint while retaining frozen-account information", async () => {
    const account = (uiAmountString: string, state: string) =>
      ({ account: { data: { parsed: { info: { mint, state, tokenAmount: { uiAmountString, decimals: 9 } } } } } });
    vi.spyOn(http, "httpPostJson").mockResolvedValue({
      result: { value: [account("0.5", "initialized"), account("2", "frozen"), account("0", "initialized")] },
    });
    const report = await solana.scanSpl("public-owner", solana.SPL_TOKEN_PROGRAM, AbortSignal.timeout(8000));
    expect(report.error).toBeUndefined();
    expect(report.balances).toMatchObject([{ contract: mint, amount: 2.5, frozen: true }]);
  });

  it("uses SOL_PROXY and reports malformed token accounts as failed queries", async () => {
    vi.stubEnv("SOL_PROXY", "http://localhost:7897");
    const request = vi.spyOn(http, "httpPostJson").mockResolvedValue({ result: { value: [{}] } });
    const report = await solana.scanSpl("public-owner", solana.SPL_TOKEN_PROGRAM, AbortSignal.timeout(8000));
    expect(request.mock.calls[0][1]).toMatchObject({ method: "getTokenAccountsByOwner" });
    expect(request.mock.calls[0][3]).toBe("http://localhost:7897");
    expect(report).toMatchObject({ balances: [], error: expect.stringContaining("查询失败") });
  });
});

describe("vault inventory CLI", () => {
  const cli = (args: string[]) => spawnSync(process.execPath, ["node_modules/tsx/dist/cli.mjs", "src/cli.ts", ...args], {
    encoding: "utf8", timeout: 10000, env: { ...process.env, BUTLER_PASSWORD: "test-vault-password" },
  });

  it("rejects invalid counts, missing inventory, and invalid USD thresholds with exit 1", () => {
    expect(cli(["vault", "scan", "missing.json", "--accounts", "21"]).status).toBe(1);
    expect(cli(["vault", "sweep-plan", "vault.json", "--inventory", "missing-inventory.json"]).status).toBe(1);
    const invalid = cli(["vault", "sweep-plan", "vault.json", "--inventory", "missing-inventory.json", "--min-usd", "Infinity"]);
    expect(invalid.status).toBe(1);
    expect(invalid.stderr).toContain("--min-usd");
  });

  it("uses exit 6 and pure JSON for missing and empty vaults, and protects vault files from output", () => {
    const temp = mkdtempSync(join(tmpdir(), "reclaim-vault-test-"));
    try {
      const vault = join(temp, "vault.json");
      const output = join(temp, "inventory.json");
      const base = ["vault", "scan", vault, "--json", "--out"];
      const missing = cli([...base, output]);
      expect(missing.status).toBe(6);
      expect(JSON.parse(missing.stdout)).toMatchObject({ inventory: [], error: expect.any(String) });

      writeVault(vault, { version: 1, wallets: [] }, "test-vault-password");
      const original = readFileSync(vault);
      const empty = cli([...base, output]);
      expect(empty.status).toBe(6);
      expect(JSON.parse(empty.stdout)).toEqual(JSON.parse(readFileSync(output, "utf8")));
      expect(empty.stderr).toBe("");

      const alias = join(temp, "alias.json");
      linkSync(vault, alias);
      const protectedOutput = cli([...base, alias]);
      expect(protectedOutput.status).toBe(1);
      expect(protectedOutput.stderr).toContain("不能覆盖");
      expect(readFileSync(vault)).toEqual(original);
    } finally {
      rmSync(temp, { recursive: true, force: true });
    }
  });
});
