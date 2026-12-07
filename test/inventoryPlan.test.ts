import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import type { PublicClient } from "viem";
import { buildSweepPlan, renderSweepPlan } from "../src/campaign/inventoryPlan.js";
import type { WalletInventory } from "../src/campaign/vaultInventory.js";
import { writeVault } from "../src/core/vault.js";
import * as evm from "../src/scan/evm.js";
import { sweepWallet } from "../src/sweep/index.js";
import { planSweep } from "../src/sweep/planner.js";

// 公开测试夹具：全部可从公开测试向量 / 标准文档复现，刻意不含任何个人收款地址。
const destinations = {
  evm: "0x000000000000000000000000000000000000dEaD", // 公认的燃烧地址
  atom: "cosmos1qypqxpq9qcrsszg2pvxq6rs0zqg3yyc5lzv7xu", // 20 字节测试数据(0x01..0x14)的 bech32 编码
  sol: "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin", // Solana 公开程序地址（Serum DEX v3）
  doge: "D8V94zixKqdN3PmbTGRdVGa2L7WAihwAJN",
};
const contract = "0x1d17CBcF0D6D143135aE902365D2E5e2A16538D4";
const mint = "So11111111111111111111111111111111111111112";

const wallet: WalletInventory = {
  label: '旧钱包 "$x"',
  id: "wallet-1",
  accounts: [],
  assets: [
    { chain: "zksync", symbol: "ETH", amount: 0.1, usd: 30, index: 2, variant: "ledger" },
    { chain: "zksync", symbol: "USDC", amount: 6, usd: 6, contract, index: 2, variant: "ledger" },
    { chain: "cosmos", symbol: "ATOM", amount: 4, usd: 8, index: 3 },
    { chain: "sol", symbol: "SOL", amount: 0.1, usd: 9, index: 1 },
    { chain: "sol", symbol: "SPL", amount: 2, usd: 2, mint, index: 1 },
    { chain: "doge", symbol: "DOGE", amount: 8, usd: 0.5, index: 4 },
    { chain: "doge", symbol: "DOGE", amount: 0.4, usd: 2 },
    { chain: "bsc", symbol: "BNB", amount: 0.01, usd: 0.49 },
    { chain: "bsc", symbol: "UNKNOWN", amount: 1, contract },
    { chain: "btc", symbol: "BTC", amount: 0.1, usd: 90 },
    { chain: "sol", symbol: "T22", amount: 3, usd: 1, mint, token2022: true },
  ],
  errors: [{ chain: "sol", query: "SPL", message: "timeout" }],
};

describe("sweep inventory plan", () => {
  it("produces one scoped command per eligible asset and orders tokens before native", () => {
    const plan = buildSweepPlan([wallet], destinations, 0.5);
    expect(plan.commands.map(step => step.symbol)).toEqual(["USDC", "SPL", "ETH", "ATOM", "SOL", "DOGE"]);
    const commands = plan.commands.map(step => step.command);
    expect(commands[0]).toContain(`--chain "zksync" --index 2 --variant ledger --only-token "${contract}" --token-only`);
    expect(commands[1]).toContain(`butler sweep-spl --mint "${mint}" --index 1 --to "${destinations.sol}"`);
    expect(commands[2]).toContain('--chain "zksync" --index 2 --variant ledger --native-only');
    expect(commands[3]).toContain(`butler sweep-cosmos --index 3 --to "${destinations.atom}"`);
    expect(commands[4]).toContain(`butler sweep-sol --index 1 --to "${destinations.sol}"`);
    expect(commands[5]).toContain(`butler sweep-doge --account 4 --to "${destinations.doge}"`);
    expect(commands.every(command => command.endsWith('--secret-file "$seed_file" --broadcast'))).toBe(true);
    expect(plan.commands[0].seedCommand).toContain('scripts/seedfile.ts "旧钱包 \\"\\$x\\"" --exact --id "wallet-1"');
    expect(plan).toMatchObject({ skippedDust: 2, totalUsd: 55.5, errors: [{ query: "SPL" }] });
    expect(plan.manual.map(asset => [asset.symbol, asset.reason])).toEqual([
      ["UNKNOWN", "USD 未知"], ["BTC", "未配置此链的归集命令或收款地址"], ["T22", "sweep-spl 仅支持标准 SPL Token Program"],
    ]);
    expect(renderSweepPlan(plan)).toContain("共 6 条命令 / 预计回收 $55.50 / 跳过 2 条尘量");
  });

  it("places individually unsupported destinations in manual review and deduplicates addresses", () => {
    const eth = { ...wallet.assets[0], address: destinations.evm };
    const doge = wallet.assets[5];
    const plan = buildSweepPlan([{ ...wallet, assets: [eth, eth, doge] }], { ...destinations, doge: undefined }, 0);
    expect(plan.commands).toEqual([]);
    expect(plan.manual.map(asset => asset.reason)).toEqual(["收款地址与源地址相同", "未配置收款地址"]);
  });

  it("keeps native gas in a token-only EVM sweep", () => {
    const balances = [
      { symbol: "ETH", raw: 1000000n, decimals: 18 },
      { contract, symbol: "USDC", raw: 5000000n, decimals: 6 },
    ];
    const plan = planSweep(balances, 1n, {}, 0n, new Set(), undefined, new Set([contract]), destinations.evm, true);
    expect(plan.steps.map(step => step.kind)).toEqual(["erc20"]);
    expect(plan).toMatchObject({ nativeSweepWei: 0n, gasReserveWei: 65000n, needsGasTopUp: false });
  });

  it("loads only the selected EVM balance and keeps the signed preview asset-scoped", async () => {
    const readContract = vi.fn(({ functionName }) => {
      if (functionName === "balanceOf") return Promise.resolve(5000000n);
      if (functionName === "decimals") return Promise.resolve(6);
      return Promise.resolve("USDC");
    });
    const client = {
      getBalance: async () => 1000000n,
      getTransactionCount: async () => 0,
      getGasPrice: async () => 1n,
      readContract,
    } as unknown as PublicClient;
    const makeClient = vi.spyOn(evm, "makeClient").mockReturnValue(client);
    try {
      const options = { secret: "a".repeat(64), destination: destinations.evm, chainKey: "ethereum" };
      const native = await sweepWallet({ ...options, nativeOnly: true });
      expect(native.txs.map(tx => tx.step.kind)).toEqual(["native"]);
      expect(readContract).not.toHaveBeenCalled();

      const token = await sweepWallet({ ...options, tokenOnly: true, onlyTokens: [contract] });
      expect(token.txs.map(tx => tx.step.kind)).toEqual(["erc20"]);
      expect(readContract.mock.calls.map(([call]) => call)).toEqual([
        expect.objectContaining({ address: contract.toLowerCase(), functionName: "balanceOf" }),
        expect.objectContaining({ address: contract.toLowerCase(), functionName: "decimals" }),
        expect.objectContaining({ address: contract.toLowerCase(), functionName: "symbol" }),
      ]);
    } finally {
      makeClient.mockRestore();
    }
  });

  it("writes Markdown, emits pure JSON, and resolves the specified vault ID despite a redacted label", () => {
    const root = mkdtempSync(join(tmpdir(), "reclaim-plan-test-"));
    let seedPath: string | undefined;
    try {
      const inventory = join(root, "inventory.json");
      const output = join(root, "output.md");
      const vault = join(root, 'vault "$x".json');
      const testSecret = "a".repeat(64);
      writeVault(vault, { version: 1, wallets: [
        { id: "wallet-2", label: wallet.label, secret: "b".repeat(64), kind: "privkey", addresses: {}, createdAt: "" },
        { id: "wallet-1", label: "original", secret: testSecret, kind: "privkey", addresses: {}, createdAt: "" },
      ] }, "test-password");
      writeFileSync(inventory, JSON.stringify({ inventory: [{ ...wallet, assets: [wallet.assets[0]] }] }));
      const args = ["node_modules/tsx/dist/cli.mjs", "src/cli.ts", "vault", "sweep-plan", vault, "--inventory", inventory, "--out", output, "--json"];
      const env = { ...process.env, EVM_TO: destinations.evm, ATOM_TO: destinations.atom, SOL_TO: destinations.sol, DOGE_TO: "" };
      const cli = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 10000, env });
      expect(cli.stderr).toBe("");
      expect(cli.status).toBe(0);
      const plan = JSON.parse(cli.stdout);
      expect(plan.totalUsd).toBe(30);
      expect(readFileSync(output, "utf8")).toBe(renderSweepPlan(plan));
      const seed = spawnSync("bash", ["-c", plan.commands[0].seedCommand], {
        env: { ...env, PATH: `${process.execPath.slice(0, process.execPath.lastIndexOf("/"))}:${process.env.PATH}`, BUTLER_PASSWORD: "test-password" },
        encoding: "utf8", timeout: 10000,
      });
      expect(seed.stderr).toBe("");
      expect(seed.status).toBe(0);
      seedPath = seed.stdout.trim();
      expect(readFileSync(seedPath, "utf8")).toBe(testSecret + "\n");
    } finally {
      if (seedPath) rmSync(seedPath, { force: true });
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("fails instead of guessing a destination when no --*-to and no env var is given", () => {
    const root = mkdtempSync(join(tmpdir(), "reclaim-plan-no-dest-"));
    try {
      const inventory = join(root, "inventory.json");
      const output = join(root, "output.md");
      const vault = join(root, "vault.json");
      writeFileSync(inventory, JSON.stringify({ inventory: [wallet] }));
      const env = { ...process.env };
      for (const key of ["EVM_TO", "ATOM_TO", "SOL_TO", "DOGE_TO"]) delete env[key];
      const args = [
        "node_modules/tsx/dist/cli.mjs", "src/cli.ts", "vault", "sweep-plan", vault,
        "--inventory", inventory, "--out", output, "--json",
      ];
      const cli = spawnSync(process.execPath, args, { encoding: "utf8", timeout: 10000, env });

      // 开源版绝不能有内置默认收款地址：一个都没给就必须失败，而不是静默指过去。
      expect(cli.status).not.toBe(0);
      expect(cli.stderr).toContain("缺少收款地址");
      expect(cli.stdout).toBe("");
      expect(existsSync(output)).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
