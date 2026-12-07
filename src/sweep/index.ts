// 归集执行器 —— 把规划器 + 本地签名器 + 链上读取 串起来
//
// 默认【预演/dry-run】：只本地签名、列出每笔交易，绝不广播。
// 只有显式 broadcast=true 才真广播（发到用户选择的 RPC）。签名与广播分离。

import { encodeFunctionData, erc20Abi, parseUnits, type Address, type Hex } from "viem";
import { chainCfg, makeClient } from "../scan/evm.js";
import { discoverRawErc20 } from "../scan/tokens.js";
import { accountFromSecret, signErc20Transfer, signNativeTransfer, type EvmAccount } from "./signer.js";
import { planSweep, type GasAllocation, type GasProfile, type RawBalance, type SweepPlan, type SweepStep } from "./planner.js";

/** 普通 ETH 转账的 intrinsic gas —— 估算值的下限，低于它的交易节点会以 intrinsic gas too low 拒绝 */
const GAS_FLOOR = 21_000n;
/** 估算余量 1.2：L1 数据费/calldata 字节的小幅波动不该让交易在广播时失败 */
const GAS_MARGIN_NUM = 12n;
const GAS_MARGIN_DEN = 10n;
/** priority fee 上限 1 gwei；便宜 L2 的 gasPrice 可能远低于它 */
const TIP_CAP_WEI = 1_000_000_000n;

export interface ChainState {
  chainId: number;
  nonce: number;
  gasPriceWei: bigint;
  /** 签名用的 maxFeePerGas；不填 = gasPriceWei。baseFee 高于建议 gasPrice 的链（Arbitrum 等）
   *  必须按 maxFee 预留和签名，否则最后一笔会变成「have X want X+ε」 */
  maxFeePerGasWei?: bigint;
  maxPriorityFeePerGasWei?: bigint;
  /** 单笔 gas 用量画像（zkSync Era 等链的账户校验开销远高于默认值） */
  gasProfile?: GasProfile;
  /** 链强制的最低 priority fee（Polygon ≥25 gwei） */
  minPriorityFeeWei?: bigint;
  /** 归集后要留在钱包里的本币（wei），用于后续迁移的 gas */
  keepNativeWei?: bigint;
}

export interface SweepFees {
  gasPriceWei: bigint;
  /** 读不到 EIP-1559 字段时为空 —— 不能当成 0，否则会把 maxFee 算低 */
  baseFeePerGas?: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

/**
 * 算签名用的 EIP-1559 费用（纯函数，可离线单测）。
 *
 * 为什么不能直接用 gasPrice：Arbitrum 等 L2 上 RPC 返回的 gasPrice 可能正好等于当前 baseFee，
 * 签出的 maxFeePerGas == baseFee 会被节点以 "max fee per gas less than block base fee" 拒绝。
 * 取 max(gasPrice, 2*baseFee + tip)：覆盖两个区块的 baseFee 波动（Uniswap 的经典算法）；
 * Ethereum/BSC 这类 baseFee 通常低于 gasPrice 的链 max 仍取到 gasPrice，行为与改动前一致。
 */
export function resolveSweepFees(gasPriceWei: bigint, baseFeePerGas?: bigint | null, minPriorityFeeWei?: bigint): SweepFees {
  const baseFee = baseFeePerGas ?? undefined; // null（非 EIP-1559 块）与读不到一样处理
  const tipCap = gasPriceWei < TIP_CAP_WEI ? gasPriceWei : TIP_CAP_WEI;
  const tip = minPriorityFeeWei ?? tipCap;
  const maxFeePerGas = baseFee === undefined
    ? gasPriceWei
    : baseFee * 2n + tip > gasPriceWei ? baseFee * 2n + tip : gasPriceWei;
  // EIP-1559 要求 tip ≤ maxFee；链强制最低 tip 高于 maxFee 时以 maxFee 封顶，签出合法交易
  const maxPriorityFeePerGas = tip > maxFeePerGas ? maxFeePerGas : tip;
  return { gasPriceWei, baseFeePerGas: baseFee, maxFeePerGas, maxPriorityFeePerGas };
}

/** 给估算出的 gas 加 1.2 余量，并保证不低于 intrinsic gas 下限 */
export function applyGasMargin(estimated: bigint): bigint {
  const withMargin = (estimated * GAS_MARGIN_NUM + GAS_MARGIN_DEN - 1n) / GAS_MARGIN_DEN;
  return withMargin > GAS_FLOOR ? withMargin : GAS_FLOOR;
}

/** 估算只需要一个方法的最小客户端接口，单测传假对象即可覆盖各分支 */
export interface SweepEstimateClient {
  estimateGas(args: { account: Address; to: Address; value?: bigint; data?: Hex }): Promise<bigint>;
}

export interface SweepGasEstimate {
  gasProfile: { gasNative: bigint; gasErc20: bigint };
  warnings: string[];
}

/** 估一笔交易的 gas；原生币转账在余额卡边界时会去掉 value 再估一次（金额只影响少量 calldata 字节） */
async function estimateStepGas(
  client: SweepEstimateClient,
  from: Address,
  step: SweepStep,
  destination: Address,
): Promise<bigint> {
  const to = (step.kind === "erc20" ? step.token : step.to ?? destination) as Address | undefined;
  if (!to) throw new Error("缺少收款地址，无法估算 gas");
  if (step.kind !== "native") {
    const data = encodeFunctionData({ abi: erc20Abi, functionName: "transfer", args: [destination, step.amountRaw] });
    return client.estimateGas({ account: from, to, value: 0n, data });
  }
  try {
    return await client.estimateGas({ account: from, to, value: step.amountRaw });
  } catch (first) {
    // 余额刚好等于「转出金额 + gas」时，节点可能按估算上限校验余额而报 insufficient funds。
    // 去掉 value 再估一次：value 只影响几个 calldata 字节的 L1 数据费，1.2 余量足够覆盖这点差异。
    try {
      return await client.estimateGas({ account: from, to, value: 0n });
    } catch {
      throw first; // 两次都失败：抛出第一次的原因，交给上层回退链配置画像
    }
  }
}

/**
 * 为一组归集步骤逐笔 `eth_estimateGas`，把每类交易里最大的用量 ×1.2 作为 gas 预留画像。
 *
 * 为什么必须逐笔算：Arbitrum 的 L1 数据费会计入 gas，固定 21000 会报 intrinsic gas too low。
 * 估算失败（RPC 不支持 / 余额不足以模拟）时回退到链配置画像（如 zkSync 的 220000），
 * 不能退成 21000，否则又会把 gas 少算。
 */
export async function estimateSweepGasProfile(
  client: SweepEstimateClient,
  from: Address,
  steps: SweepStep[],
  destination: Address,
  fallback: GasProfile = {},
): Promise<SweepGasEstimate> {
  const fallbackNative = fallback.gasNative ?? 21_000n;
  const fallbackErc20 = fallback.gasErc20 ?? 65_000n;
  let gasNative = 0n;
  let gasErc20 = 0n;
  const warnings: string[] = [];
  const reason = (e: unknown) => (e instanceof Error ? e.message : String(e));
  for (const step of steps) {
    const floor = step.kind === "native" ? fallbackNative : fallbackErc20;
    let units: bigint;
    try {
      units = applyGasMargin(await estimateStepGas(client, from, step, destination));
    } catch (e) {
      warnings.push(`${step.symbol} 的 gas 估算失败，按链配置 ${floor} 预留（${reason(e)}）`);
      units = floor;
    }
    if (step.kind === "native") {
      if (units > gasNative) gasNative = units;
    } else if (units > gasErc20) {
      gasErc20 = units;
    }
  }
  // 某类交易一笔都没有时给出链配置画像：planSweep 只在用到时才乘数量，不会凭空多留
  return { gasProfile: { gasNative: gasNative > 0n ? gasNative : fallbackNative, gasErc20: gasErc20 > 0n ? gasErc20 : fallbackErc20 }, warnings };
}

export interface SignedSweepTx {
  step: SweepStep;
  nonce: number;
  serialized: Hex;
}

export interface SweepResult {
  address: string;
  chainKey: string;
  destination: string;
  plan: SweepPlan;
  txs: SignedSweepTx[];
  broadcast: boolean;
  hashes?: string[];
  error?: string;
}

/**
 * 离线构建 + 本地签名归集交易（不联网、可单测）。
 * 依次用递增 nonce 签名：先所有 ERC20 转账，最后原生币转账。
 */
export async function buildSweep(
  account: EvmAccount,
  balances: RawBalance[],
  state: ChainState,
  destination: Address,
  skipTokens: ReadonlySet<string> = new Set(),
  gas?: GasAllocation,
  onlyTokens?: ReadonlySet<string>,
  tokenOnly = false,
): Promise<{ plan: SweepPlan; txs: SignedSweepTx[] }> {
  // 预留和签名都用同一个 maxFee 基数：Arbitrum 上 baseFee 可能高于建议 gasPrice，
  // 按 gasPrice 预留会让最后一笔变成「have X want X+ε」。
  const feeBasis = state.maxFeePerGasWei ?? state.gasPriceWei;
  const plan = planSweep(balances, feeBasis, state.gasProfile, state.keepNativeWei, skipTokens, gas, onlyTokens, destination, tokenOnly);
  const txs: SignedSweepTx[] = [];
  let nonce = state.nonce;
  // maxPriorityFeePerGas 必须 <= maxFeePerGas；便宜 L2 上 gasPrice 可能 <1gwei
  const defaultTip = feeBasis < TIP_CAP_WEI ? feeBasis : TIP_CAP_WEI;
  const rawTip = state.maxPriorityFeePerGasWei ?? defaultTip;
  const maxPriorityFeePerGas = rawTip > feeBasis ? feeBasis : rawTip;

  for (const step of plan.steps) {
    const params = {
      chainId: state.chainId,
      nonce,
      gas: BigInt(step.gasUnits),
      maxFeePerGas: feeBasis,
      maxPriorityFeePerGas,
    };
    const serialized =
      step.kind === "erc20"
        ? await signErc20Transfer(account, step.token as Address, destination, step.amountRaw, params)
        : await signNativeTransfer(account, (step.to ?? destination) as Address, step.amountRaw, params);
    txs.push({ step, nonce, serialized });
    nonce++;
  }
  return { plan, txs };
}

export interface SweepOptions {
  secret: string;
  destination: string;
  chainKey: string;
  broadcast?: boolean;
  timeoutMs?: number;
  /** 账户序号（同一助记词的第几个钱包，默认 0） */
  accountIndex?: number;
  /** 保留的本币数量（人类可读，如 "0.0005"） */
  keepNative?: string;
  /** EVM 派生路径变体 standard/ledger */
  variant?: import("../core/derive.js").EvmVariant;
  /** 显式跳过的代币合约（小写或大写均可），用于排除空投垃圾币；不构造它们的转账 */
  skipTokens?: string[];
  onlyTokens?: string[];
  nativeOnly?: boolean;
  tokenOnly?: boolean;
  gasWallet?: { address: string; amount: string };
}

export function parseGasWallet(address: unknown, amount: unknown, destination: string): NonNullable<SweepOptions["gasWallet"]> {
  const wallet = typeof address === "string" ? address.trim() : "";
  if (!/^0x[0-9a-fA-F]{40}$/.test(wallet)) throw new Error("--gas-wallet 必须是合法的 EVM 地址（0x 加 40 位十六进制）");
  if (wallet.toLowerCase() === destination.trim().toLowerCase()) throw new Error("应急 gas 钱包地址不能与归集终点相同");
  const value = typeof amount === "string" ? amount.trim() : "";
  if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(value) || !/[1-9]/.test(value)) {
    throw new Error("--gas-amount 必须是大于 0 的十进制数");
  }
  return { address: wallet, amount: value };
}

/**
 * 归集一个钱包在某链上的资产到目标地址。
 * 默认预演（不广播）。读取链上状态用网络；签名在本地；只有 broadcast=true 才发出。
 */
export async function sweepWallet(opts: SweepOptions): Promise<SweepResult> {
  const { secret, chainKey, broadcast = false, timeoutMs = 8000, accountIndex = 0, variant = "standard", keepNative, skipTokens, onlyTokens, gasWallet, nativeOnly, tokenOnly } = opts;
  const destination = opts.destination.trim();
  let tokenDiscoveryError: string | undefined;
  const cfg = chainCfg(chainKey);
  if (!cfg) throw new Error(`暂不支持链 ${chainKey}`);
  if (!/^0x[0-9a-fA-F]{40}$/.test(destination)) throw new Error("目标地址不是合法的 EVM 地址");

  let gas: GasAllocation | undefined;
  if (gasWallet) {
    const { address: wallet, amount } = parseGasWallet(gasWallet.address, gasWallet.amount, destination);
    if ((amount.split(".")[1]?.replace(/0+$/, "").length ?? 0) > cfg.nativeDecimals) {
      throw new Error(`--gas-amount 最多支持 ${cfg.nativeDecimals} 位有效小数`);
    }
    gas = { wallet, amountWei: parseUnits(amount, cfg.nativeDecimals) };
  }

  const account = accountFromSecret(secret, { index: accountIndex, variant });
  const client = makeClient(cfg, timeoutMs);
  const addr = account.address as Address;

  // 读链上状态（keyless，只读）
  // baseFee 只用来算 maxFee：读不到就退回 gasPrice，不能让一次读块失败打断整次归集
  const latestBlock = (async () => {
    try {
      return await client.getBlock({ blockTag: "latest" });
    } catch {
      return undefined;
    }
  })();
  const [nativeRaw, nonce, gasPriceWei, block] = await Promise.all([
    client.getBalance({ address: addr }),
    // pending：有在途交易时用 latest 会拿到旧 nonce，导致撞车（agy 2026-12-02）
    client.getTransactionCount({ address: addr, blockTag: "pending" }),
    client.getGasPrice(),
    latestBlock,
  ]);
  // 签名费：先刷新 baseFee，再按 max(gasPrice, 2*baseFee+tip) 预留（见 resolveSweepFees 的理由）
  const fees = resolveSweepFees(gasPriceWei, block?.baseFeePerGas ?? undefined, cfg.minPriorityFeeWei);

  const balances: RawBalance[] = [
    { symbol: cfg.nativeSymbol, raw: nativeRaw, decimals: cfg.nativeDecimals },
  ];
  if (tokenOnly) {
    if (!onlyTokens?.length) throw new Error("tokenOnly 需要指定合约");
    for (const contract of new Set(onlyTokens.map(token => token.toLowerCase() as Address))) {
      const raw = await client.readContract({ address: contract, abi: erc20Abi, functionName: "balanceOf", args: [addr] });
      if (raw === 0n) continue;
      const decimals = await client.readContract({ address: contract, abi: erc20Abi, functionName: "decimals" });
      const symbol = await client.readContract({ address: contract, abi: erc20Abi, functionName: "symbol" }).catch(() => contract);
      balances.push({ contract, symbol, decimals, raw });
    }
  } else if (!nativeOnly) {
    // 有 Alchemy key 则全量发现 ERC20 原始余额
    try {
      const tokens = await discoverRawErc20(client, cfg.key, addr, timeoutMs);
      if (tokens) for (const t of tokens) balances.push({ symbol: t.symbol, contract: t.contract, raw: t.raw, decimals: t.decimals });
    } catch (e) {
      // 不能静默（codex 2026-12-02）：代币发现失败时仍会归集原生币，
      // 用户可能以为"全都搬完了"，而且原生币被搬空后剩下的代币连 gas 都没了。
      tokenDiscoveryError = e instanceof Error ? e.message : String(e);
    }

    // 链配置里的常用代币兜底（Alchemy 不覆盖的链，如 Gnosis 的 GNO）
    const seenTok = new Set(balances.filter((b) => b.contract).map((b) => b.contract!.toLowerCase()));
    for (const t of cfg.tokens) {
      if (seenTok.has(t.address.toLowerCase())) continue;
      try {
        const raw = await client.readContract({ address: t.address, abi: erc20Abi, functionName: "balanceOf", args: [addr] });
        if (raw > 0n) balances.push({ symbol: t.symbol, contract: t.address, raw, decimals: t.decimals });
      } catch { /* 单个代币失败不影响其它 */ }
    }
  }

  const keepNativeWei = keepNative ? parseUnits(keepNative, cfg.nativeDecimals) : 0n;
  const skipSet = new Set((skipTokens ?? []).map((t) => t.trim().toLowerCase()).filter(Boolean));
  const onlySet = new Set(onlyTokens);
  const fallbackProfile: GasProfile = { gasErc20: cfg.gasErc20, gasNative: cfg.gasNative };

  // 先按链配置画像预排一遍，才知道「要估哪几笔」；估完再用实测 gas 重排，
  // 这样转出金额是按实测 gas × maxFee 预留后算的，余额卡边界也不会出现 have X want X+ε。
  const provisional = planSweep(balances, fees.maxFeePerGas, fallbackProfile, keepNativeWei, skipSet, gas, onlySet, destination as Address, tokenOnly);
  let gasProfile: GasProfile = fallbackProfile;
  let gasWarnings: string[] = [];
  if (provisional.steps.length > 0) {
    const estimate = await estimateSweepGasProfile(client, addr, provisional.steps, destination as Address, fallbackProfile);
    gasProfile = estimate.gasProfile;
    gasWarnings = estimate.warnings;
  }

  const { plan, txs } = await buildSweep(
    account,
    balances,
    {
      chainId: Number((cfg.chain as { id: number }).id),
      nonce,
      gasPriceWei,
      maxFeePerGasWei: fees.maxFeePerGas,
      maxPriorityFeePerGasWei: fees.maxPriorityFeePerGas,
      gasProfile,
      keepNativeWei,
    },
    destination as Address,
    skipSet,
    gas,
    onlySet,
    tokenOnly,
  );

  if (gasWarnings.length > 0) plan.warnings.unshift(...gasWarnings);
  if (tokenDiscoveryError) plan.warnings.push(`ERC20 代币发现失败（本次只搬原生币，剩余代币可能失去 gas）：${tokenDiscoveryError}`);
  const base: SweepResult = { address: addr, chainKey, destination, plan, txs, broadcast };
  if (!broadcast) return base; // 预演：签好但不发

  // 真广播：按 nonce 顺序依次发出
  const hashes: string[] = [];
  for (const t of txs) {
    const h = await client.sendRawTransaction({ serializedTransaction: t.serialized });
    hashes.push(h);
  }
  return { ...base, hashes };
}

export interface BroadcastAttempt {
  nonce: number;
  hash?: string;
  error?: string;
}

/**
 * 广播**预演阶段已经签好**的交易（不重新查链、不重新签名）。
 * 为什么要这个：codex 2026-12-02 指出，预演后再调用一次 sweepWallet 会重新读
 * nonce/gas/余额，用户确认的内容和实际发出的可能不是同一笔。
 * 这里逐笔 try/catch，任何一笔失败都保留前面已发成功的 txid，不丢结果。
 */
export async function broadcastSignedSweep(txs: SignedSweepTx[], chainKey: string, timeoutMs = 8000): Promise<BroadcastAttempt[]> {
  const cfg = chainCfg(chainKey);
  if (!cfg) throw new Error(`暂不支持链 ${chainKey}`);
  const client = makeClient(cfg, timeoutMs);
  const out: BroadcastAttempt[] = [];
  for (const t of txs) {
    try {
      const hash = await client.sendRawTransaction({ serializedTransaction: t.serialized });
      out.push({ nonce: t.nonce, hash });
    } catch (e) {
      out.push({ nonce: t.nonce, error: e instanceof Error ? e.message : String(e) });
      // 一旦某笔失败，后面的 nonce 会造成 gap，继续发只会把后续交易一起卡死。
      for (const rest of txs.slice(out.length)) {
        out.push({ nonce: rest.nonce, error: "未发送（前序 nonce 失败，避免 nonce gap）" });
      }
      break;
    }
  }
  return out;
}
