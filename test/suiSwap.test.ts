import { spawnSync } from "node:child_process";
import type { SuiGrpcClient } from "@mysten/sui/grpc";
import { Transaction } from "@mysten/sui/transactions";
import { normalizeStructTag } from "@mysten/sui/utils";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseSuiSwapOptions, planSuiSwapAmount, prepareSuiSwap, suiSwapMinOut } from "../src/sweep/suiSwap.js";

const { findRouters, routerSwap } = vi.hoisted(() => ({ findRouters: vi.fn(), routerSwap: vi.fn() }));
vi.mock("@cetusprotocol/aggregator-sdk", () => ({
  AggregatorClient: class { findRouters = findRouters; routerSwap = routerSwap; },
  parseAggregatorContractError: vi.fn(),
}));

const address = "0x" + "12".repeat(32);
const destination = "0x" + "ab".repeat(32);
const from = "0xabc::coin::USDC";
const sui = normalizeStructTag("0x2::sui::SUI");

afterEach(() => {
  vi.resetAllMocks();
  vi.restoreAllMocks();
});

describe("Sui 换币金额和验证", () => {
  it("整数换算精确，支持 all、拒绝过量和超精度金额", () => {
    expect(planSuiSwapAmount(99_000_000n, 6, "1.234567", false).amount).toBe(1_234_567n);
    expect(planSuiSwapAmount(99n, 6, "all", false).amount).toBe(99n);
    expect(() => planSuiSwapAmount(1n, 6, "0.0000001", false)).toThrow("最多 6 位小数");
    expect(() => planSuiSwapAmount(1n, 6, "2", false)).toThrow("余额不足");
    expect(() => planSuiSwapAmount(0n, 6, "all", false)).toThrow("余额为 0");
    expect(() => planSuiSwapAmount(1n << 64n, 6, "all", false)).toThrow("u64");
  });

  it("原生全额换出保留 gas，原生余额过小直接提示", () => {
    expect(planSuiSwapAmount(100_000_000n, 9, "all", true)).toEqual({ amount: 90_000_000n, gasReserve: 10_000_000n });
    expect(() => planSuiSwapAmount(10_000_000n, 9, "all", true)).toThrow("支付 gas");
  });

  it("基点下限以最小单位向下取整，拒绝零保护", () => {
    expect(suiSwapMinOut(987_654_321_098_765_432n, 100)).toBe(977_777_777_887_777_777n);
    expect(suiSwapMinOut(101n, 100)).toBe(99n);
    expect(suiSwapMinOut(101n, 0)).toBe(101n);
    expect(() => suiSwapMinOut(1n, 1)).toThrow("最低到手为 0");
  });

  it("收款地址校验与规范化，省略时使用源地址", () => {
    expect(parseSuiSwapOptions({ from, target: "sui", to: "0x" + "AB".repeat(32) }))
      .toMatchObject({ target: sui, destination, amount: "all", slippageBps: 100 });
    expect(parseSuiSwapOptions({ from, target: "sui" }).destination).toBeUndefined();
    expect(() => parseSuiSwapOptions({ from, target: "sui", to: "0x12" })).toThrow("--to");
    expect(() => parseSuiSwapOptions({ from: sui, target: "sui" })).toThrow("必须不同");
  });
});

describe("离线模拟换币路径", () => {
  function fakeClient(options?: { balance?: string; gasBalance?: string; recipient?: string }) {
    const simulateTransaction = vi.fn().mockResolvedValue({
      $kind: "Transaction", gasPaymentMocked: false,
      Transaction: {
        effects: { gasUsed: { computationCost: "100", storageCost: "50", storageRebate: "20" } },
        balanceChanges: [{ coinType: sui, address: options?.recipient ?? address, amount: "19870" }],
      },
    });
    const executeTransaction = vi.fn();
    const client = {
      core: {
        getBalance: vi.fn().mockImplementation(async ({ coinType }) => ({
          balance: { balance: coinType === sui ? options?.gasBalance ?? "100000000" : options?.balance ?? "1000000" },
        })),
        getCoinMetadata: vi.fn().mockResolvedValue({ coinMetadata: { symbol: "USDC", decimals: 6 } }),
      },
      simulateTransaction, executeTransaction,
    };
    return { client: client as unknown as SuiGrpcClient, simulateTransaction, executeTransaction };
  }

  it("使用精确输入报价和真实交易模拟，区分换回自身时的 gas 扣款", async () => {
    findRouters.mockResolvedValue({ amountIn: "1000000", amountOut: "20000", paths: [{}], byAmountIn: true });
    routerSwap.mockImplementation(({ txb }) => txb.object(destination));
    const build = vi.spyOn(Transaction.prototype, "build").mockResolvedValue(new Uint8Array([1]));
    const { client, simulateTransaction, executeTransaction } = fakeClient();
    const result = await prepareSuiSwap(client, address, parseSuiSwapOptions({ from, target: "sui" }));
    expect(result.preview).toMatchObject({
      destination: address, amountIn: "1", quotedOut: "0.00002", minOut: "0.0000198", simulatedOut: "0.00002",
      gasEstimateSui: "0.00000013",
    });
    expect(findRouters).toHaveBeenCalledWith(expect.objectContaining({ byAmountIn: true, amount: "1000000" }));
    expect(build).toHaveBeenCalledOnce();
    expect(simulateTransaction).toHaveBeenCalledOnce();
    expect(executeTransaction).not.toHaveBeenCalled();
  });

  it("引用同一笔 PTB 把输出币转给指定地址，模拟金额不加源钱包 gas", async () => {
    findRouters.mockResolvedValue({ amountIn: "1000000", amountOut: "20000", paths: [{}], byAmountIn: true });
    routerSwap.mockImplementation(({ txb }) => txb.object(address));
    vi.spyOn(Transaction.prototype, "build").mockImplementation(async function (this: Transaction) {
      const data = this.getData();
      const transfer = data.commands.at(-1)?.TransferObjects;
      expect(transfer?.address.$kind).toBe("Input");
      expect(transfer?.objects).toHaveLength(1);
      return new Uint8Array([1]);
    });
    const { client } = fakeClient({ recipient: destination });
    const result = await prepareSuiSwap(client, address, parseSuiSwapOptions({ from, target: "sui", to: destination }));
    expect(result.preview).toMatchObject({ destination, simulatedOut: "0.00001987" });
  });

  it("用人话报告零余额、缺 gas、无路由", async () => {
    const options = parseSuiSwapOptions({ from, target: "sui" });
    await expect(prepareSuiSwap(fakeClient({ balance: "0" }).client, address, options)).rejects.toThrow("余额为 0");
    await expect(prepareSuiSwap(fakeClient({ gasBalance: "0" }).client, address, options)).rejects.toThrow("支付 gas");
    findRouters.mockResolvedValue(null);
    await expect(prepareSuiSwap(fakeClient().client, address, options)).rejects.toThrow("找不到可用路由");
  });
});

it.each([
  [["--amount", "1e-6"], "--amount"],
  [["--slippage-bps", "10000"], "--slippage-bps"],
  [["--to"], "--to"],
  [["--broadcast"], "管道里输入 YES"],
  [[], "--secret-file"],
])("CLI 在读取助记词或联网之前拒绝非法参数 %j", (args, error) => {
  const run = spawnSync(process.execPath, [
    "node_modules/tsx/dist/cli.mjs", "src/cli.ts", "sui-swap", "--from-coin-type", from, "--to-coin", "sui", ...args,
  ], { encoding: "utf8", timeout: 15_000, env: { ...process.env, SUI_GRPC_URL: "http://127.0.0.1:1" } });
  expect(run.status).toBe(1);
  expect(run.stderr).toContain(error);
  expect(run.stdout).toBe("");
});
