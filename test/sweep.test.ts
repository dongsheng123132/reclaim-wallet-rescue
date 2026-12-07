import { afterEach, describe, it, expect, vi } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { recoverTransactionAddress, parseTransaction, type Address, type PublicClient } from "viem";
import { planSweep, type RawBalance, type SweepStep } from "../src/sweep/planner.js";
import { applyGasMargin, buildSweep, estimateSweepGasProfile, resolveSweepFees, sweepWallet } from "../src/sweep/index.js";
import { accountFromSecret } from "../src/sweep/signer.js";
import { EVM_CHAINS } from "../src/scan/evm.js";
import * as evm from "../src/scan/evm.js";
import { SELECTABLE_EVM_CHAINS } from "../src/scan/index.js";
import { inventoryChains } from "../src/campaign/vaultInventory.js";
import { ALCHEMY_NET } from "../src/scan/tokens.js";

const ABANDON =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const GWEI30 = 30_000_000_000n;
const DESTINATION = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const GAS_WALLET = "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const GAS_AMOUNT = 500_000_000_000_000n;
const native = (raw: bigint): RawBalance => ({ symbol: "ETH", raw, decimals: 18 });
const erc20 = (symbol: string, raw: bigint, dec = 18, risk?: "danger"): RawBalance => ({
  symbol, contract: "0x" + symbol.padEnd(40, "0"), raw, decimals: dec, riskLevel: risk,
});
const USDC = { ...erc20("USDC", 1_000_000n, 6), contract: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48" };
const gas = { wallet: GAS_WALLET, amountWei: GAS_AMOUNT };

describe("归集规划器 planSweep", () => {
  it("zkSync 式高 gas 画像：原生币预留按 gasNative 覆盖，不会再按 21000 少算", () => {
    const p = planSweep([native(10n ** 18n)], GWEI30, { gasNative: 220000n });
    expect(p.gasReserveWei).toBe(220000n * GWEI30);
    expect(p.steps[0].gasUnits).toBe(220000);
  });

  it("原生币充足 + 2 个 ERC20 -> 3 步(2 转币 + 最后转原生)，正确预留 gas", () => {
    const p = planSweep([native(10n ** 18n), erc20("USDC", 1_000_000n, 6), erc20("DAI", 10n ** 18n)], GWEI30);
    expect(p.needsGasTopUp).toBe(false);
    expect(p.steps.length).toBe(3);
    expect(p.steps[2].kind).toBe("native"); // 原生币最后转
    const reserve = (2n * 65000n + 21000n) * GWEI30;
    expect(p.gasReserveWei).toBe(reserve);
    expect(p.nativeSweepWei).toBe(10n ** 18n - reserve);
  });

  it("原生币不足付 gas -> 需补 gas，不产出可执行步骤", () => {
    const p = planSweep([native(1000n), erc20("USDC", 1_000_000n, 6)], GWEI30);
    expect(p.needsGasTopUp).toBe(true);
    expect(p.steps.length).toBe(0);
    expect(p.warnings.join()).toContain("补充");
  });

  it("危险代币被隔离，不进归集", () => {
    const p = planSweep([native(10n ** 18n), erc20("SCAM", 999n, 18, "danger")], GWEI30);
    expect(p.skipped.some((s) => s.symbol === "SCAM")).toBe(true);
    expect(p.steps.some((s) => s.symbol === "SCAM")).toBe(false);
  });

  it("--skip-token 显式排除的代币不构造交易，并写进 skipped（典型：空投垃圾币）", () => {
    const zat = erc20("ZAT", 10n ** 24n);
    const p = planSweep(
      [native(10n ** 18n), erc20("USDC", 1_000_000n, 6), zat],
      GWEI30,
      {},
      0n,
      new Set([zat.contract!.toLowerCase()]),
    );
    expect(p.steps.filter((s) => s.kind === "erc20").map((s) => s.symbol)).toEqual(["USDC"]);
    expect(p.steps.some((s) => s.symbol === "ZAT")).toBe(false);
    expect(p.skipped.find((s) => s.symbol === "ZAT")?.reason).toContain("skip-token");
  });

  it("原生币够付 ERC20 gas 但不够再转原生 -> 只归集代币，原生留作 gas", () => {
    const justEnough = 65000n * GWEI30 + 1n; // 够 1 笔 ERC20，不够再加原生转账
    const p = planSweep([native(justEnough), erc20("USDC", 1_000_000n, 6)], GWEI30);
    expect(p.needsGasTopUp).toBe(false);
    expect(p.steps.length).toBe(1);
    expect(p.steps[0].kind).toBe("erc20");
    expect(p.nativeSweepWei).toBe(0n);
  });

  it("先转 ERC20，再转两笔原生币，并计入链级 gas 和保留的本币", () => {
    const balance = 10n ** 18n;
    const keepNative = 10n ** 16n;
    const profile = { gasErc20: 200000n, gasNative: 220000n };
    const reserve = (profile.gasErc20 + 2n * profile.gasNative) * GWEI30;
    const p = planSweep([native(balance), USDC], GWEI30, profile, keepNative, undefined, gas, undefined, DESTINATION);
    expect(p.gasReserveWei).toBe(reserve);
    expect(p.steps).toMatchObject([
      { kind: "erc20", symbol: "USDC" },
      { kind: "native", to: GAS_WALLET, amountRaw: GAS_AMOUNT },
      { kind: "native", to: DESTINATION, amountRaw: p.nativeSweepWei },
    ]);
    expect(p.steps[1].amountRaw + p.steps[2].amountRaw).toBe(balance - keepNative - reserve);
    expect(p.warnings).toEqual([]);
  });

  it("扣除两笔 gas 和应急金额后正好为零，跳过应急转账并保留常规计划", () => {
    const keepNative = 100n;
    const balance = keepNative + (65000n + 2n * 21000n) * GWEI30 + GAS_AMOUNT;
    const balances = [native(balance), USDC];
    const p = planSweep(balances, GWEI30, {}, keepNative, undefined, gas, undefined, DESTINATION);
    const regular = planSweep(balances, GWEI30, {}, keepNative);
    expect(p.steps).toEqual(regular.steps);
    expect(p.gasReserveWei).toBe(regular.gasReserveWei);
    expect(p.warnings).toEqual(["原生币不足，未抽取应急 gas（需要 0.003710000000000101，现有 0.0037100000000001）"]);
  });

  it("应急 gas 钱包和终点仅大小写不同也拒绝", () => {
    const sameAddress = `0x${DESTINATION.slice(2).toUpperCase()}`;
    expect(() => planSweep([native(10n ** 18n)], GWEI30, {}, 0n, undefined, { ...gas, wallet: sameAddress }, undefined, DESTINATION))
      .toThrow("应急 gas 钱包地址不能与归集终点相同");
  });
});

describe("归集构建 buildSweep（离线签名，可自证）", () => {
  it("先签 ERC20 后签原生，nonce 递增，每笔签名者正确、目的地正确", async () => {
    const acct = accountFromSecret(ABANDON);
    const dest = "0x1111111111111111111111111111111111111111" as Address;
    const usdc = "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
    const balances: RawBalance[] = [native(10n ** 18n), { symbol: "USDC", contract: usdc, raw: 5_000_000n, decimals: 6 }];
    const { plan, txs } = await buildSweep(acct, balances, { chainId: 1, nonce: 7, gasPriceWei: GWEI30 }, dest);

    expect(plan.steps.length).toBe(2);
    expect(txs.length).toBe(2);
    expect(txs[0].nonce).toBe(7);
    expect(txs[1].nonce).toBe(8);

    // 第 1 笔：ERC20 transfer 到代币合约，签名者是本账户
    const from0 = await recoverTransactionAddress({ serializedTransaction: txs[0].serialized });
    expect(from0.toLowerCase()).toBe(acct.address.toLowerCase());
    expect(parseTransaction(txs[0].serialized).to?.toLowerCase()).toBe(usdc.toLowerCase());

    // 第 2 笔：原生币转到目标地址
    const p1 = parseTransaction(txs[1].serialized);
    expect(p1.to?.toLowerCase()).toBe(dest.toLowerCase());
    expect(p1.value).toBe(plan.nativeSweepWei);
  });

  it("签出的两笔原生币交易分别发给应急 gas 钱包和终点", async () => {
    const acct = accountFromSecret(ABANDON);
    const { plan, txs } = await buildSweep(acct, [native(10n ** 18n), USDC], { chainId: 1, nonce: 7, gasPriceWei: GWEI30 }, DESTINATION, undefined, gas);
    expect(txs.map((t) => t.nonce)).toEqual([7, 8, 9]);
    expect(parseTransaction(txs[1].serialized)).toMatchObject({ to: GAS_WALLET, value: GAS_AMOUNT, nonce: 8 });
    expect(parseTransaction(txs[2].serialized)).toMatchObject({ to: DESTINATION, value: plan.nativeSweepWei, nonce: 9 });
  });

  it("白名单只签 USDC 和原生币转账，ZAT 记入 skipped", async () => {
    const acct = accountFromSecret(ABANDON);
    const balances = [native(10n ** 18n), USDC, erc20("ZAT", 10n ** 24n)];
    const { plan, txs } = await buildSweep(acct, balances, { chainId: 1, nonce: 7, gasPriceWei: GWEI30 }, DESTINATION, undefined, undefined, new Set([USDC.contract]));
    expect(txs.map((t) => t.step.symbol)).toEqual(["USDC", "ETH"]);
    expect(parseTransaction(txs[0].serialized).to).toBe(USDC.contract.toLowerCase());
    expect(parseTransaction(txs[1].serialized).to).toBe(DESTINATION);
    expect(plan.gasReserveWei).toBe((65000n + 21000n) * GWEI30);
    expect(plan.skipped).toEqual([{ symbol: "ZAT", reason: "不在 --only-token 白名单，跳过" }]);
  });
});

describe("sweep CLI 参数", () => {
  it("--skip-token 与 --only-token 同时提供时退出 1", () => {
    const tsx = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
    const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
    const r = spawnSync(process.execPath, [tsx, cli, "sweep", "--to", DESTINATION,
      "--skip-token", USDC.contract, "--only-token", USDC.contract], { encoding: "utf8", timeout: 5000 });
    if (r.error) throw r.error;
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--skip-token 与 --only-token 不能同时使用");
  });
});

describe("zkSync 代币发现回归（2026-12-02 收尾踩坑）", () => {
  it("Alchemy 必须覆盖 zksync，否则 USDC.e 永远发现不了（归集会漏钱）", () => {
    expect(ALCHEMY_NET.zksync).toBe("zksync-mainnet");
  });

  it("zkSync 链配置里有 USDC.e 兜底，且地址是 bridged USDC", () => {
    const zksync = EVM_CHAINS.find((c) => c.key === "zksync");
    expect(zksync).toBeTruthy();
    const usdce = zksync!.tokens.find((t) => t.symbol === "USDC.e");
    expect(usdce?.address.toLowerCase()).toBe("0x3355df6d4c9c3035724fd0e3914de96a5a83aaf4");
  });
});

// ---------- 2026-12-04：Arbitrum 广播失败回归（固定 gas + gasPrice 直接当 maxFee） ----------

const PRIVKEY = "a".repeat(64);

interface FakeClientOptions {
  balance: bigint;
  gasPrice: bigint;
  baseFee?: bigint | null;
  /** 模拟 eth_estimateGas；抛错即模拟估算失败 */
  estimate?: (args: { value?: bigint }) => bigint | Promise<bigint>;
}

/** 只实现 sweepWallet 原生币路径用到的方法；网络调用一律假数据 */
function fakeSweepClient(opts: FakeClientOptions) {
  const estimateGas = vi.fn(async (args: { account: Address; to: Address; value?: bigint; data?: string }) => {
    if (opts.estimate) return opts.estimate(args);
    return 21_000n;
  });
  return {
    estimateGas,
    getBalance: async () => opts.balance,
    getTransactionCount: async () => 0,
    getGasPrice: async () => opts.gasPrice,
    getBlock: async () => ({ baseFeePerGas: opts.baseFee ?? null }),
  };
}

function mockSweepClient(client: ReturnType<typeof fakeSweepClient>) {
  return vi.spyOn(evm, "makeClient").mockReturnValue(client as unknown as PublicClient);
}

describe("归集费率与 gas 估算（Arbitrum 广播失败回归）", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("baseFee 高于建议 gasPrice 时 maxFee = max(gasPrice, 2*baseFee+tip)，不会正好等于 baseFee", () => {
    const { gasPriceWei, maxFeePerGas, maxPriorityFeePerGas, baseFeePerGas } = resolveSweepFees(1_000_000_000n, 3_000_000_000n);
    expect(gasPriceWei).toBe(1_000_000_000n);
    expect(baseFeePerGas).toBe(3_000_000_000n);
    expect(maxFeePerGas).toBe(7_000_000_000n); // max(1, 2×3+1)
    expect(maxFeePerGas).toBeGreaterThan(baseFeePerGas!); // 等于 baseFee 会被 RPC 拒
    expect(maxPriorityFeePerGas).toBe(1_000_000_000n);
  });

  it("没有 EIP-1559 baseFee 时沿用 gasPrice；链强制最低 tip（Polygon）不会被压掉且 tip ≤ maxFee", () => {
    expect(resolveSweepFees(30_000_000_000n).maxFeePerGas).toBe(30_000_000_000n);
    expect(resolveSweepFees(30_000_000_000n, null).maxPriorityFeePerGas).toBe(1_000_000_000n);
    const polygon = resolveSweepFees(100_000_000_000n, undefined, 30_000_000_000n);
    expect(polygon.maxFeePerGas).toBe(100_000_000_000n);
    expect(polygon.maxPriorityFeePerGas).toBe(30_000_000_000n);
    expect(polygon.maxPriorityFeePerGas).toBeLessThanOrEqual(polygon.maxFeePerGas);
  });

  it("baseFee 远低于 gasPrice 的正常链（Ethereum/BSC）maxFee 仍取 gasPrice，与改动前一致", () => {
    const normal = resolveSweepFees(12_000_000_000n, 1_000_000_000n);
    expect(normal.maxFeePerGas).toBe(12_000_000_000n); // max(12, 2×1+1) = 12
    expect(normal.maxPriorityFeePerGas).toBe(1_000_000_000n);
  });

  it("gas 估算加 1.2 余量、向上取整，且不低于 21000", () => {
    expect(applyGasMargin(30_000n)).toBe(36_000n);
    expect(applyGasMargin(21_001n)).toBe(25_202n); // 21001×1.2=25201.2 向上取整
    expect(applyGasMargin(1_000n)).toBe(21_000n); // 低于 intrinsic gas 用下限
  });

  it("逐笔估算取每类交易的最大值 ×1.2；单笔失败回退链配置画像而不是 21000", async () => {
    const steps: SweepStep[] = [
      { kind: "native", symbol: "ETH", amountRaw: 10n, gasUnits: 21_000 },
      { kind: "erc20", symbol: "USDC", token: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", amountRaw: 1n, gasUnits: 65_000 },
    ];
    const client = {
      estimateGas: vi.fn(async (args: { to: string; data?: string }) => {
        if (args.to.toLowerCase() === "0x00000000000000000000000000000000000000ff") throw new Error("模拟失败");
        return args.data ? 60_000n : 25_000n;
      }),
    };
    const ok = await estimateSweepGasProfile(client, DESTINATION as Address, steps, DESTINATION as Address, { gasNative: 220_000n, gasErc20: 500_000n });
    expect(ok.gasProfile.gasNative).toBe(30_000n); // 25000×1.2
    expect(ok.gasProfile.gasErc20).toBe(72_000n); // 60000×1.2
    expect(ok.warnings).toEqual([]);

    // 一笔代币估算失败：该类回退到链配置画像（500000），不能退成默认 65000
    const badSteps: SweepStep[] = [...steps, { kind: "erc20", symbol: "BAD", token: "0x00000000000000000000000000000000000000ff", amountRaw: 1n, gasUnits: 65_000 }];
    const bad = await estimateSweepGasProfile(client, DESTINATION as Address, badSteps, DESTINATION as Address, { gasNative: 220_000n, gasErc20: 500_000n });
    expect(bad.gasProfile.gasErc20).toBe(500_000n);
    expect(bad.warnings.join()).toContain("BAD");
    expect(bad.warnings.join()).toContain("500000");
  });

  it("baseFee > gasPrice 时签名用 maxFee、gas 用实测值，按 maxFee 预留后不会超支", async () => {
    const balance = 10n ** 18n;
    const gasPrice = 1_000_000_000n; // 1 gwei（正好等于 baseFee 的链会被拒）
    const baseFee = 3_000_000_000n; // 3 gwei
    const client = fakeSweepClient({ balance, gasPrice, baseFee, estimate: () => 30_000n });
    mockSweepClient(client);
    const preview = await sweepWallet({ secret: PRIVKEY, destination: DESTINATION, chainKey: "arbitrum", nativeOnly: true });
    const tx = parseTransaction(preview.txs[0].serialized);
    expect(tx.maxFeePerGas).toBe(7_000_000_000n); // max(1, 2×3+1) gwei
    expect(tx.maxPriorityFeePerGas).toBe(1_000_000_000n);
    expect(tx.maxFeePerGas! > baseFee).toBe(true);
    expect(tx.gas).toBe(36_000n); // 30000×1.2，Arbitrum 的 L1 数据费不再被 21000 卡住
    expect(preview.plan.gasReserveWei).toBe(36_000n * 7_000_000_000n);
    expect(tx.value! + tx.gas! * tx.maxFeePerGas!).toBe(balance); // 预留刚好，不存在 have X want X+ε
  });

  it("余额刚好等于 value+gas 时先去掉 value 重估一次，转出金额按实测 gas×maxFee 预留", async () => {
    const gasPrice = 30_000_000_000n;
    const balance = 1_000_000n + 25_200n * gasPrice; // 余额 = 目标转出 + 25200×gas
    const client = fakeSweepClient({
      balance,
      gasPrice,
      baseFee: null, // 普通 EVM 链（无 baseFee 波动）行为不变
      estimate: ({ value }) => {
        // 模拟节点按「value + gas×price」校验余额：带 value 估不出来，去掉 value 才行
        if ((value ?? 0n) > 0n) throw new Error("insufficient funds for gas * price + value");
        return 21_000n;
      },
    });
    mockSweepClient(client);
    const preview = await sweepWallet({ secret: PRIVKEY, destination: DESTINATION, chainKey: "ethereum", nativeOnly: true });
    const tx = parseTransaction(preview.txs[0].serialized);
    expect(client.estimateGas.mock.calls.map(([args]) => args.value)).toEqual([balance - 21_000n * gasPrice, 0n]);
    expect(tx.gas).toBe(25_200n);
    expect(tx.maxFeePerGas).toBe(gasPrice);
    expect(tx.value).toBe(1_000_000n);
    expect(tx.value! + tx.gas! * tx.maxFeePerGas!).toBe(balance);
    expect(preview.plan.warnings).toEqual([]); // 重试成功就不该报「估算失败」
  });

  it("两次估算都失败时回退链配置 gasNative（zkSync 220000），不退成 21000", async () => {
    const gasPrice = 1_000_000_000n;
    const client = fakeSweepClient({ balance: 10n ** 18n, gasPrice, baseFee: gasPrice, estimate: () => { throw new Error("method eth_estimateGas not supported"); } });
    mockSweepClient(client);
    const preview = await sweepWallet({ secret: PRIVKEY, destination: DESTINATION, chainKey: "zksync", nativeOnly: true });
    const tx = parseTransaction(preview.txs[0].serialized);
    expect(tx.gas).toBe(220_000n); // zkSync 链配置画像，不能退成 21000 再报 intrinsic gas too low
    expect(client.estimateGas).toHaveBeenCalledTimes(2); // 带 value 一次 + 去掉 value 一次
    expect(preview.plan.warnings.join()).toContain("gas 估算失败");
    expect(preview.plan.warnings.join()).toContain("220000");
  });

  it("代币交易同样逐笔估算 gas（不再固定 65000），签出的 calldata 是 transfer", async () => {
    const gasPrice = 30_000_000_000n;
    const client = {
      getBalance: async () => 10n ** 18n,
      getTransactionCount: async () => 0,
      getGasPrice: async () => gasPrice,
      getBlock: async () => ({ baseFeePerGas: null }),
      readContract: async ({ functionName }: { functionName: string }) => {
        if (functionName === "balanceOf") return 5_000_000n;
        if (functionName === "decimals") return 6;
        return "USDC";
      },
      estimateGas: vi.fn(async (args: { to: string; data?: string }) => {
        expect(args.to.toLowerCase()).toBe(USDC.contract!.toLowerCase());
        expect(args.data?.startsWith("0xa9059cbb")).toBe(true); // transfer(address,uint256)
        return 52_000n;
      }),
    };
    mockSweepClient(client as unknown as ReturnType<typeof fakeSweepClient>);
    const preview = await sweepWallet({ secret: PRIVKEY, destination: DESTINATION, chainKey: "ethereum", tokenOnly: true, onlyTokens: [USDC.contract!] });
    const tx = parseTransaction(preview.txs[0].serialized);
    expect(tx.to?.toLowerCase()).toBe(USDC.contract!.toLowerCase());
    expect(tx.gas).toBe(62_400n); // 52000×1.2
  });
});

describe("新增 EVM 链配置（opBNB/Fantom/Gnosis/IoTeX，2026-12-04）", () => {
  const NEW_CHAINS = [
    { key: "opbnb", id: 204, symbol: "BNB", rpc: "https://opbnb-mainnet-rpc.bnbchain.org" },
    { key: "fantom", id: 250, symbol: "FTM", rpc: "https://fantom-rpc.publicnode.com" },
    { key: "gnosis", id: 100, symbol: "XDAI", rpc: "https://gnosis-rpc.publicnode.com" },
    { key: "iotex", id: 4689, symbol: "IOTX", rpc: "https://babel-api.mainnet.iotex.io" },
  ] as const;

  it.each(NEW_CHAINS)("$key：chainId/本币/RPC 齐全，且能通过 --chains 允许列表", ({ key, id, symbol, rpc }) => {
    const cfg = EVM_CHAINS.find((c) => c.key === key);
    expect(cfg).toBeTruthy();
    expect((cfg!.chain as { id: number }).id).toBe(id);
    expect(cfg!.nativeSymbol).toBe(symbol);
    expect(cfg!.nativeDecimals).toBe(18);
    expect(cfg!.defaultRpc).toBe(rpc);
    expect(SELECTABLE_EVM_CHAINS).toContain(key);
    expect(inventoryChains(key)).toEqual([key]);
    // Alchemy 没有这四条链：别塞进 ALCHEMY_NET，否则代币发现会打到不存在的子域
    expect(ALCHEMY_NET[key]).toBeUndefined();
  });
});
