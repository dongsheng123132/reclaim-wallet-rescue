import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { suiAddressFromMnemonic } from "../src/core/sui.js";
import { suiAccountFromMnemonic } from "../src/sweep/suiSweep.js";
import {
  parseSuiAddress, parseSuiAmount, parseSuiCoinType, planSuiTokenSweep,
} from "../src/sweep/suiTokenSweep.js";
import { prepareScallopRedeem, prepareScallopRepay, selectScallopObligation } from "../src/sweep/suiDeFi.js";
import { planFlashUnwind } from "../src/sweep/flashUnwindPlan.js";

const fakeScallop = vi.hoisted(() => ({ createScallopClient: vi.fn() }));
vi.mock("@scallop-io/sui-scallop-sdk", () => ({
  Scallop: class {
    createScallopClient = fakeScallop.createScallopClient;
  },
}));

const DESTINATION = "0x" + "ab".repeat(32);
const OBLIGATION = "0x" + "cd".repeat(32);
const COIN_TYPE = "0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC";
const DEBT_TYPE = "0xc060006111016b8a020ad5b33834984a437aaa7d3c74c18e09a95d48aceab08c::coin::COIN";

describe("Scallop flash unwind planning", () => {
  const input = {
    requiredRepay: 202_597_000n, flashFeeRate: 0.001, supply: 272_386_414n,
    slippageBps: 100, usdcPerUsdt: 1, bufferRatio: 0.002,
  };

  it("rounds the loan, protocol fee and required swap input in smallest units", () => {
    expect(planFlashUnwind(input)).toEqual({
      flashAmount: 203_002_194n, flashFee: 203_003n, flashRepay: 203_205_197n,
      targetOut: 205_257_775n, swapIn: 205_257_775n, swapOut: 205_257_775n,
      minOut: 203_205_197n, remainingUsdc: 67_128_639n,
    });
  });

  it("accounts for an exact fee product and a non-parity quote", () => {
    expect(planFlashUnwind({
      ...input, requiredRepay: 10_000n, bufferRatio: 0, slippageBps: 0, usdcPerUsdt: 0.975,
    })).toMatchObject({ flashAmount: 10_000n, flashFee: 11n, swapIn: 9_761n, minOut: 10_011n });
  });

  it("uses the live fixed-input quote and rejects an output below the repayment after slippage", () => {
    const amountIn = 205_200_000n;
    const amountOut = 205_257_775n;
    expect(planFlashUnwind({ ...input, quote: { amountIn, amountOut } }))
      .toMatchObject({ swapIn: amountIn, minOut: 203_205_197n, remainingUsdc: 67_186_414n });
    expect(() => planFlashUnwind({ ...input, quote: { amountIn, amountOut: amountOut - 1n } }))
      .toThrow("小于闪电贷应还");
  });

  it("rejects a swap that exceeds collateral", () => {
    expect(() => planFlashUnwind({ ...input, supply: 205_257_774n })).toThrow("抵押供给不足");
  });

  it.each([-1, 10_000, 1.5, NaN])("rejects invalid slippage %s", slippageBps => {
    expect(() => planFlashUnwind({ ...input, slippageBps })).toThrow("--slippage-bps");
  });
});

describe("Sui token sweep planning", () => {
  it("validates and normalizes the coin type and address", () => {
    expect(parseSuiCoinType(COIN_TYPE)).toBe(COIN_TYPE);
    expect(parseSuiCoinType("0x2::sui::SUI")).toBe(`0x${"2".padStart(64, "0")}::sui::SUI`);
    expect(parseSuiAddress(DESTINATION)).toBe(DESTINATION);
    expect(() => parseSuiCoinType("0xz::coin::USDC")).toThrow("--coin-type");
    expect(() => parseSuiCoinType("0x2::coin")).toThrow("--coin-type");
    expect(() => parseSuiAddress("0x123")).toThrow("合法的 Sui 地址");
    expect(() => parseSuiAddress("0x" + "z".repeat(64))).toThrow("合法的 Sui 地址");
  });

  it("parses exact positive amounts and rejects excess precision", () => {
    expect(parseSuiAmount("0.000001", 6)).toBe(1n);
    expect(() => parseSuiAmount("0.0000001", 6)).toThrow("最多 6 位小数");
    expect(() => parseSuiAmount("abc")).toThrow("--amount 需要正数");
    expect(() => parseSuiAmount("0")).toThrow("--amount 需要正数");
  });

  it("adds all coin objects, including balances above JavaScript's safe integer range", () => {
    const coins = [{ objectId: "0x1", balance: "9007199254740993" }, { objectId: "0x2", balance: 250_001n }];
    const balanceRaw = 9_007_199_254_990_994n;
    expect(planSuiTokenSweep({ coins, decimals: 6 })).toEqual({ balanceRaw, amountRaw: balanceRaw });
    expect(planSuiTokenSweep({ coins, decimals: 6, requestedAmount: "1.25" })).toEqual({ balanceRaw, amountRaw: 1_250_000n });
    expect(() => planSuiTokenSweep({ coins, decimals: 6, requestedAmount: "9007199254.990995" })).toThrow("余额不足");
    expect(planSuiTokenSweep({ coins: [], decimals: 6 })).toEqual({ balanceRaw: 0n, amountRaw: 0n });
  });

  it("reuses the default address derivation and retains the signing key after wiping the seed buffer", async () => {
    // Public BIP39 test vector.
    const mnemonic = "abandon ".repeat(11) + "about";
    const { address, keypair } = suiAccountFromMnemonic(mnemonic);
    expect(address).toBe(suiAddressFromMnemonic(mnemonic));
    const message = new Uint8Array([1, 2, 3]);
    const signature = await keypair.sign(message);
    await expect(keypair.getPublicKey().verify(message, signature)).resolves.toBe(true);
  });
});

describe("Scallop redeem planning", () => {
  const obligation = { id: OBLIGATION, keyId: DESTINATION, locked: false };

  function mockPosition(debts: { amount: string }[] = []) {
    const query = {
      getObligations: vi.fn().mockResolvedValue([obligation]),
      queryObligation: vi.fn().mockResolvedValue({ collaterals: [{ type: COIN_TYPE, amount: "1000000" }], debts }),
      utils: {
        parseCoinNameFromType: () => "usdc", parseCoinType: () => COIN_TYPE,
        parseSymbol: () => "USDC", getCoinDecimal: () => 6,
      },
    };
    const withdrawCollateral = vi.fn().mockResolvedValue({ build: vi.fn().mockResolvedValue(new Uint8Array([1])) });
    fakeScallop.createScallopClient.mockResolvedValue({ query, withdrawCollateral });
    const simulateTransaction = vi.fn().mockResolvedValue({
      $kind: "Transaction",
      Transaction: { effects: { gasUsed: { computationCost: "1000", storageCost: "500", storageRebate: "100" } } },
    });
    const client = { simulateTransaction } as unknown as Parameters<typeof prepareScallopRedeem>[0];
    return { client, withdrawCollateral, simulateTransaction };
  }

  it("requires an explicit owned obligation when there is more than one", () => {
    const others = [obligation, { ...obligation, id: DESTINATION }];
    expect(() => selectScallopObligation([], OBLIGATION)).toThrow("找不到 Scallop 仓位");
    expect(() => selectScallopObligation(others)).toThrow("--obligation");
    expect(selectScallopObligation(others, OBLIGATION)).toBe(obligation);
    expect(() => selectScallopObligation([obligation], DESTINATION)).toThrow("找不到该钱包拥有");
  });

  it("blocks repayment-required positions before building or simulating", async () => {
    const { client, withdrawCollateral, simulateTransaction } = mockPosition([{ amount: "1" }]);
    await expect(prepareScallopRedeem(client, { address: DESTINATION, coin: "USDC", amount: "all" }))
      .rejects.toThrow("仓位里还有借贷，请先还清");
    expect(withdrawCollateral).not.toHaveBeenCalled();
    expect(simulateTransaction).not.toHaveBeenCalled();
  });

  it("tries the full amount unsigned and retries once at 99% after a failed simulation", async () => {
    const { client, withdrawCollateral, simulateTransaction } = mockPosition();
    simulateTransaction.mockResolvedValueOnce({
      $kind: "FailedTransaction", FailedTransaction: { status: { error: { message: "Move abort" } } },
    });
    const result = await prepareScallopRedeem(client, { address: DESTINATION, coin: "USDC", amount: "all" });
    expect(result).toMatchObject({ supply: "1", amount: "0.99", reduced: true, transaction: { gasMist: 1400n } });
    expect(withdrawCollateral.mock.calls).toEqual([
      ["usdc", 1_000_000, false, OBLIGATION, DESTINATION, DESTINATION],
      ["usdc", 990_000, false, OBLIGATION, DESTINATION, DESTINATION],
    ]);
    expect(simulateTransaction).toHaveBeenCalledTimes(2);
  });

  it("preserves simulation errors for an explicitly requested amount", async () => {
    const { client, withdrawCollateral, simulateTransaction } = mockPosition();
    simulateTransaction.mockRejectedValueOnce(new Error("RPC rejected test transaction"));
    await expect(prepareScallopRedeem(client, { address: DESTINATION, coin: "USDC", amount: "0.1" }))
      .rejects.toThrow("RPC rejected test transaction");
    expect(withdrawCollateral).toHaveBeenCalledTimes(1);
  });
});

describe("Scallop repayment planning", () => {
  const options = { address: DESTINATION, coin: "USDT", amount: "all", obligationId: OBLIGATION };

  function mockDebt(balance: string, extraDebt = false) {
    const debts = [{ type: DEBT_TYPE, amount: "200000000", borrowIndex: "1000" }];
    if (extraDebt) debts.push({ type: COIN_TYPE, amount: "1", borrowIndex: "1000" });
    const query = {
      getObligations: vi.fn().mockResolvedValue([{ id: OBLIGATION, keyId: DESTINATION, locked: false }]),
      queryObligation: vi.fn().mockResolvedValue({ debts, collaterals: [{ type: COIN_TYPE, amount: "272386414" }] }),
      getMarketPools: vi.fn().mockResolvedValue({ pools: { wusdt: { borrowIndex: 1013 } } }),
      utils: {
        parseCoinNameFromType: (type: string) => type === DEBT_TYPE ? "wusdt" : "usdc",
        parseCoinType: (name: string) => name === "wusdt" ? DEBT_TYPE : COIN_TYPE,
        parseSymbol: () => "USDC", getCoinDecimal: () => 6,
      },
    };
    const repay = vi.fn().mockResolvedValue({ build: vi.fn().mockResolvedValue(new Uint8Array([1])) });
    fakeScallop.createScallopClient.mockResolvedValue({ query, repay });
    const getBalance = vi.fn().mockResolvedValue({ balance: { balance } });
    const simulateTransaction = vi.fn().mockResolvedValue({
      $kind: "Transaction",
      Transaction: { effects: { gasUsed: { computationCost: "1000", storageCost: "500", storageRebate: "100" } } },
    });
    const client = { core: { getBalance }, simulateTransaction } as unknown as Parameters<typeof prepareScallopRepay>[0];
    return { client, repay, getBalance, simulateTransaction };
  }

  it.each([["300000000", 203_613_000], ["203000000", 203_000_000]])(
    "adds interest and a buffer capped at the wallet balance %s", async (balance, raw) => {
      const { client, repay, getBalance } = mockDebt(balance);
      const plan = await prepareScallopRepay(client, options);
      expect(plan).toMatchObject({ debt: "202.6", symbol: "USDT.e", shortfall: null, transaction: { gasMist: 1400n } });
      expect(getBalance).toHaveBeenCalledWith({ owner: DESTINATION, coinType: DEBT_TYPE });
      expect(repay).toHaveBeenCalledWith("wusdt", raw, false, OBLIGATION, DESTINATION, DESTINATION);
    },
  );

  it("uses the explicit amount in smallest units", async () => {
    const { client, repay } = mockDebt("1000000");
    await expect(prepareScallopRepay(client, { ...options, amount: "0.123456" }))
      .resolves.toMatchObject({ amount: "0.123456", shortfall: null });
    expect(repay).toHaveBeenCalledWith("wusdt", 123_456, false, OBLIGATION, DESTINATION, DESTINATION);
  });

  it("reports shortfall and the projected withdrawal without preparing a transaction", async () => {
    const { client, repay, simulateTransaction } = mockDebt("0");
    await expect(prepareScallopRepay(client, { ...options, redeemCoin: "USDC" })).resolves.toMatchObject({
      debt: "202.6", balance: "0", amount: "0", shortfall: "202.6", transaction: null,
      redeem: { coin: "usdc", amount: "272.386414" },
    });
    expect(repay).not.toHaveBeenCalled();
    expect(simulateTransaction).not.toHaveBeenCalled();
  });

  it("blocks unwind with another outstanding debt before preparing repayment", async () => {
    const { client, repay } = mockDebt("300000000", true);
    await expect(prepareScallopRepay(client, { ...options, redeemCoin: "USDC" })).rejects.toThrow("其他币种的债务");
    expect(repay).not.toHaveBeenCalled();
  });
});

describe("Sui CLI validation before RPC", () => {
  const tsx = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
  const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const sweep = ["sweep-sui-token", "--coin-type", COIN_TYPE, "--to", DESTINATION];
  const redeem = ["sui-defi", "redeem", "--coin", "USDC"];
  const repay = ["sui-defi", "repay", "--coin", "USDT"];
  const unwind = ["sui-defi", "unwind", "--repay-coin", "USDT", "--redeem-coin", "USDC"];
  const flashUnwind = ["sui-defi", "flash-unwind", "--repay-coin", "USDT", "--redeem-coin", "USDC", "--to", DESTINATION];

  it.each([
    [["sweep-sui-token", "--coin-type", "USDC", "--to", DESTINATION], "--coin-type"],
    [["sweep-sui-token", "--coin-type", COIN_TYPE, "--to", "0x00"], "合法的 Sui 地址"],
    [[...sweep, "--amount", "abc"], "--amount 需要正数"],
    [[...sweep, "--amount"], "--amount 需要一个值"],
    [[...sweep, "--broadcast"], "需要终端输入 YES"],
    [sweep, "未提供 Sui 助记词"],
    [["sui-defi", "list", "--address", "0x00"], "合法的 Sui 地址"],
    [["sui-defi", "list", "--broadcast"], "不接受 --broadcast"],
    [[...redeem, "--amount", "not-a-number"], "--amount 需要正数"],
    [[...redeem, "--obligation", "0x00"], "合法的 Sui 地址"],
    [[...redeem, "--broadcast"], "需要终端输入 YES"],
    [["sui-defi", "repay"], "--coin 需要"],
    [[...repay, "--amount", "-1"], "--amount 需要正数"],
    [[...repay, "--amount", "0"], "--amount 需要正数"],
    [[...repay, "--amount"], "--amount 需要一个值"],
    [[...repay, "--broadcast"], "需要终端输入 YES"],
    [["sui-defi", "unwind", "--redeem-coin", "USDC"], "--repay-coin 需要"],
    [["sui-defi", "unwind", "--repay-coin", "USDT"], "--redeem-coin 需要"],
    [[...unwind, "--broadcast"], "需要终端输入 YES"],
    [[...unwind, "--amount", "1"], "不接受 --amount"],
    [flashUnwind, "未提供 Sui 助记词，请使用 --secret-file"],
    [[...flashUnwind, "--slippage-bps", "10000"], "--slippage-bps 需要 0–9999 的整数"],
    [[...flashUnwind, "--slippage-bps", "1.5"], "--slippage-bps 需要 0–9999 的整数"],
    [[...flashUnwind, "--broadcast"], "自动化请加 --yes 并在管道里输入 YES"],
  ] as const)("rejects %j", (args, message) => {
    const result = spawnSync(process.execPath, [tsx, cli, ...args], { encoding: "utf8", timeout: 30_000 });
    if (result.error) throw result.error;
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(message);
    expect(result.stdout).toBe("");
  }, 30_000);
});
