// 扫描编排器 —— 地址 -> 多链扫描 -> 查价 -> 算净回收，产出一份报告
// 热侧：只吃地址，不碰私钥。

import type { NetRecovery, ScanResult, TokenBalance } from "../core/types.js";
import { detectAddressChain } from "./address.js";
import { EVM_CHAINS, scanEvmChain, getGasGwei, type EvmChainCfg } from "./evm.js";
import { scanBtc } from "./bitcoin.js";
import { scanSol } from "./solana.js";
import { scanTron } from "./tron.js";
import { scanSui } from "./sui.js";
import { scanCosmos } from "./cosmos.js";
import { getPrices, nativeLlamaId, erc20LlamaId } from "../valuation/prices.js";
import { computeNetRecovery, computeNetRecoverySimple } from "../valuation/netRecovery.js";
import { checkTokens, type TokenRisk } from "../risk/goplus.js";
import { scanApprovals, type ApprovalInfo } from "../risk/approvals.js";
import { discoverNfts, type NftSummary } from "./nft.js";
import { hasAlchemy } from "./tokens.js";
import { generateCleanupPlan, type CleanupPlan } from "../plan/cleanup.js";
import { suggestStatusFromScan, statusLabel, type LifecycleStatus } from "../core/lifecycle.js";
import { proxyUrl } from "../net/http.js";

export const SELECTABLE_EVM_CHAINS = [
  "ethereum", "bsc", "zksync", "polygon", "arbitrum", "optimism", "base", "avalanche", "linea",
  // 2026-12-04 新增：opBNB / Fantom / Gnosis / IoTeX —— 必须在这里登记，
  // 否则 `butler vault scan --chains opbnb` 会被 inventoryChains 的允许列表拒掉。
  "opbnb", "fantom", "gnosis", "iotex",
];
const SELECTABLE_CHAINS = new Set([...SELECTABLE_EVM_CHAINS, "btc", "sol", "cosmos"]);

export function validScanChains(chains: unknown): chains is string[] {
  return Array.isArray(chains) && chains.length > 0 &&
    chains.every(chain => typeof chain === "string" && SELECTABLE_CHAINS.has(chain));
}

export interface WalletChainReport {
  address: string;
  chainKey: string;
  chainName: string;
  balances: TokenBalance[];
  totalValueUsd: number;
  netRecovery: NetRecovery;
  suggestedStatus: LifecycleStatus;
  statusLabel: string;
  approvals?: ApprovalInfo[];
  approvalNote?: string;
  nfts?: NftSummary;
  plan?: CleanupPlan;
  error?: string;
}

export interface ScanReport {
  reports: WalletChainReport[];
  totalValueUsd: number;
  totalNetUsd: number;
  scannedAt: string;
  proxyUsed: boolean;
  unknownAddresses: string[];
}

interface EvmTask {
  address: string;
  cfg: EvmChainCfg;
}

export type ScanScheduler = <T>(task: () => Promise<T>) => Promise<T>;

export async function scanAndValue(
  addresses: string[],
  mainWallet?: string,
  timeoutMs = 8000,
  { schedule, includeCosmos, chains }: { schedule?: ScanScheduler; includeCosmos?: boolean; chains?: string[] } = {},
): Promise<ScanReport> {
  const run = schedule ?? ((task) => task());
  const selected = chains && new Set(chains);
  const enabled = (key: string) => !selected || selected.has(key);
  const evmChains = EVM_CHAINS.filter(cfg => enabled(cfg.key));
  const scan = (address: string, chain: ScanResult["chain"], task: () => Promise<ScanResult>) =>
    run(async () => {
      if (!schedule) return task();
      try {
        return await task();
      } catch {
        return { address, chain, balances: [], fetchedAt: new Date().toISOString(), source: "", error: "链查询失败" };
      }
    });
  const clean = [...new Set(addresses.map((a) => a.trim()).filter(Boolean))];
  const unknownAddresses: string[] = [];
  const evmTasks: EvmTask[] = [];
  const btcAddrs: string[] = [];
  const solAddrs: string[] = [];
  const tronAddrs: string[] = [];
  const suiAddrs: string[] = [];
  const cosmosAddrs: string[] = [];

  for (const a of clean) {
    const chain = detectAddressChain(a);
    if (chain === "eth") {
      for (const cfg of evmChains) evmTasks.push({ address: a, cfg });
    } else if (chain === "btc") {
      if (enabled(chain)) btcAddrs.push(a);
    } else if (chain === "sol") {
      if (enabled(chain)) solAddrs.push(a);
    } else if (chain === "tron") {
      if (enabled(chain)) tronAddrs.push(a);
    } else if (chain === "sui") {
      if (enabled(chain)) suiAddrs.push(a);
    } else if ((includeCosmos || selected) && /^cosmos1[0-9a-z]{38}$/.test(a)) {
      if (enabled("cosmos")) cosmosAddrs.push(a);
    } else {
      unknownAddresses.push(a);
    }
  }

  // 1) 并发扫描（各任务互相隔离）
  const [evmResults, btcResults, solResults, tronResults, suiResults, cosmosResults] = await Promise.all([
    Promise.all(evmTasks.map((t) => scan(t.address, "eth", () => scanEvmChain(t.address, t.cfg, timeoutMs, Boolean(schedule))).then((r) => ({ t, r })))),
    Promise.all(btcAddrs.map((a) => scan(a, "btc", () => scanBtc(a, timeoutMs)))),
    Promise.all(solAddrs.map((a) => scan(a, "sol", () => scanSol(a, timeoutMs)))),
    Promise.all(tronAddrs.map((a) => scan(a, "tron", () => scanTron(a, timeoutMs)))),
    Promise.all(suiAddrs.map((a) => scan(a, "sui", () => scanSui(a, timeoutMs)))),
    Promise.all(cosmosAddrs.map((a) => scan(a, "cosmos", () => scanCosmos(a, timeoutMs)))),
  ]);

  // 2) 收集需要查价的 llama id
  const priceIds = new Set<string>();
  const addNative = (sym: string) => {
    const id = nativeLlamaId(sym);
    if (id) priceIds.add(id);
  };
  for (const { r } of evmResults)
    for (const b of r.balances) {
      if (b.contract) {
        const id = erc20LlamaId(evmChainKeyOf(evmResults, r), b.contract);
        if (id) priceIds.add(id);
      } else addNative(b.symbol);
    }
  for (const r of [...btcResults, ...solResults, ...tronResults, ...suiResults, ...cosmosResults]) for (const b of r.balances) addNative(b.symbol);

  const prices = priceIds.size > 0 ? await safe(() => run(() => getPrices([...priceIds], timeoutMs))) : new Map<string, number>();

  // 3) 给余额贴价格
  const priceOfNative = (sym: string) => prices?.get(nativeLlamaId(sym) ?? "") ?? undefined;
  const attach = (balances: TokenBalance[], chainKey: string): TokenBalance[] =>
    balances.map((b) => {
      const priceUsd = b.contract ? prices?.get(erc20LlamaId(chainKey, b.contract) ?? "") : priceOfNative(b.symbol);
      const valueUsd = priceUsd != null ? b.amount * priceUsd : undefined;
      return { ...b, priceUsd, valueUsd };
    });

  // 4) 需要 gas 的 EVM 链（有非零余额的）——每条链只查一次
  const evmChainsWithValue = new Set<string>();
  for (const { t, r } of evmResults) if (r.balances.some((b) => b.amount > 0)) evmChainsWithValue.add(t.cfg.key);
  const gasEntries = await Promise.all(
    [...evmChainsWithValue].map(async (key) => {
      const cfg = EVM_CHAINS.find((c) => c.key === key)!;
      return [key, (await run(() => getGasGwei(cfg, timeoutMs))) ?? 15] as const; // 拿不到给个保守默认
    }),
  );
  const gasMap = new Map<string, number>(gasEntries);

  // 4.5) GoPlus 风险标记：按链收集有余额的 ERC20 合约，并发查询
  const contractsByChain = new Map<string, string[]>();
  for (const { t, r } of evmResults)
    for (const b of r.balances)
      if (b.contract && b.amount > 0) {
        const arr = contractsByChain.get(t.cfg.key) ?? [];
        arr.push(b.contract);
        contractsByChain.set(t.cfg.key, arr);
      }
  const riskEntries = await Promise.all(
    [...contractsByChain].map(async ([key, contracts]) => [key, await run(() => checkTokens(key, contracts, timeoutMs))] as const),
  );
  const riskByChain = new Map<string, Map<string, TokenRisk>>(riskEntries);

  // 4.6) 授权扫描（仅在配置了 ETHERSCAN_API_KEY 时跑；空钱包也要查，危险授权照样存在）
  const doApprovals = !!process.env.ETHERSCAN_API_KEY?.trim();
  const apprEntries = doApprovals
    ? await Promise.all(
        evmResults.map(async ({ t }) => [`${t.address}:${t.cfg.key}`, await run(() => scanApprovals(t.cfg.key, t.address, timeoutMs))] as const),
      )
    : [];
  const apprMap = new Map(apprEntries);

  // 4.7) NFT 持仓发现（仅在配置了 ALCHEMY_API_KEY 时跑）
  const doNfts = hasAlchemy();
  const nftEntries = doNfts
    ? await Promise.all(
        evmResults.map(async ({ t }) => [`${t.address}:${t.cfg.key}`, await run(() => discoverNfts(t.cfg.key, t.address, timeoutMs))] as const),
      )
    : [];
  const nftMap = new Map(nftEntries);

  // 5) 生成每个(地址,链)的报告
  const reports: WalletChainReport[] = [];

  for (const { t, r } of evmResults) {
    const riskMap = riskByChain.get(t.cfg.key);
    const appr = apprMap.get(`${t.address}:${t.cfg.key}`);
    const hasApprovals = (appr?.approvals.length ?? 0) > 0;
    const nft = nftMap.get(`${t.address}:${t.cfg.key}`) ?? null;
    const hasNft = (nft?.total ?? 0) > 0;
    const balances = attach(r.balances, t.cfg.key).map((b) => {
      if (b.contract && riskMap) {
        const risk = riskMap.get(b.contract.toLowerCase());
        if (risk) return { ...b, riskLevel: risk.level, riskFlags: risk.flags };
      }
      return b;
    });
    const hasValue = balances.some((b) => b.amount > 0);
    if (!hasValue && !r.error && !hasApprovals && !hasNft) continue; // 空链且无授权/NFT 不展示，减少噪音
    const nativePrice = priceOfNative(t.cfg.nativeSymbol) ?? 0;
    // 危险币不计入净回收（危险隔离，只展示不回收）
    const safeBalances = balances.filter((b) => b.riskLevel !== "danger");
    const nr = computeNetRecovery(safeBalances, {
      gasPriceGwei: gasMap.get(t.cfg.key) ?? 15,
      nativePriceUsd: nativePrice,
    });
    if (balances.some((b) => b.riskLevel === "danger"))
      nr.reasons.push("含危险代币，已隔离不计入回收");
    const rep = mkReport(r, t.cfg.key, t.cfg.name, balances, nr);
    rep.approvals = appr?.approvals;
    rep.approvalNote = appr?.note;
    if (hasNft && nft) rep.nfts = nft;
    rep.plan = generateCleanupPlan(t.address, balances, nr, {
      chainKey: t.cfg.key,
      chainName: t.cfg.name,
      nativeSymbol: t.cfg.nativeSymbol,
      nativePriceUsd: nativePrice,
      gasPriceGwei: gasMap.get(t.cfg.key) ?? 15,
      isEvm: true,
      mainWallet,
      approvals: appr?.approvals,
    });
    reports.push(rep);
  }

  for (const r of btcResults) {
    const balances = attach(r.balances, "btc");
    const gross = sumValue(balances);
    const btcPrice = priceOfNative("BTC") ?? 0;
    const feeUsd = (1100 / 1e8) * btcPrice; // ~110vB × 10 sat/vB 的整合估算
    const nr = computeNetRecoverySimple(gross, feeUsd);
    const rep = mkReport(r, "btc", "Bitcoin", balances, nr);
    rep.plan = planFor(r.address, balances, nr, "btc", "Bitcoin", "BTC", btcPrice, mainWallet);
    reports.push(rep);
  }

  for (const r of solResults) {
    const balances = attach(r.balances, "sol");
    const gross = sumValue(balances);
    const solPrice = priceOfNative("SOL") ?? 0;
    const feeUsd = (5000 / 1e9) * solPrice; // 单笔 ~5000 lamports
    const nr = computeNetRecoverySimple(gross, feeUsd);
    const rep = mkReport(r, "sol", "Solana", balances, nr);
    rep.plan = planFor(r.address, balances, nr, "sol", "Solana", "SOL", solPrice, mainWallet);
    reports.push(rep);
  }

  for (const r of tronResults) {
    const trxPrice = priceOfNative("TRX") ?? 0;
    // 已知 TRC20 均为稳定币(USDT/USDC)，直接按 $1；原生 TRX 用行情价
    const balances = r.balances.map((b) => {
      const px = b.contract ? (b.symbol === "USDT" || b.symbol === "USDC" ? 1 : undefined) : trxPrice;
      return { ...b, priceUsd: px, valueUsd: px != null ? b.amount * px : undefined };
    });
    const gross = sumValue(balances);
    const nr = computeNetRecoverySimple(gross, 1.5); // Tron 能量/带宽整合估算
    const rep = mkReport(r, "tron", "Tron", balances, nr);
    rep.plan = planFor(r.address, balances, nr, "tron", "Tron", "TRX", trxPrice, mainWallet);
    reports.push(rep);
  }

  for (const r of suiResults) {
    const balances = attach(r.balances, "sui");
    const gross = sumValue(balances);
    const suiPrice = priceOfNative("SUI") ?? 0;
    const nr = computeNetRecoverySimple(gross, suiPrice * 0.002);
    const rep = mkReport(r, "sui", "Sui", balances, nr);
    rep.plan = planFor(r.address, balances, nr, "sui", "Sui", "SUI", suiPrice, mainWallet);
    reports.push(rep);
  }

  for (const r of cosmosResults) {
    const balances = attach(r.balances, "cosmos");
    const atomPrice = priceOfNative("ATOM") ?? 0;
    const nr = computeNetRecoverySimple(sumValue(balances), 0.006 * atomPrice);
    reports.push(mkReport(r, "cosmos", "Cosmos Hub", balances, nr));
  }

  const totalValueUsd = round2(reports.reduce((s, x) => s + x.totalValueUsd, 0));
  const totalNetUsd = round2(reports.reduce((s, x) => s + Math.max(0, x.netRecovery.netUsd), 0));

  return {
    reports,
    totalValueUsd,
    totalNetUsd,
    scannedAt: new Date().toISOString(),
    proxyUsed: !!proxyUrl(),
    unknownAddresses,
  };
}

function mkReport(
  r: ScanResult,
  chainKey: string,
  chainName: string,
  balances: TokenBalance[],
  nr: NetRecovery,
): WalletChainReport {
  const hasValue = balances.some((b) => b.riskLevel !== "danger" && (b.valueUsd ?? 0) > 0);
  const hasRisk = balances.some((b) => b.riskLevel === "danger") || nr.recommendation === "risk-isolate";
  const suggestedStatus = suggestStatusFromScan(hasValue, hasRisk, nr.recommendation);
  return {
    address: r.address,
    chainKey,
    chainName,
    balances,
    totalValueUsd: sumValue(balances),
    netRecovery: nr,
    suggestedStatus,
    statusLabel: statusLabel(suggestedStatus),
    error: r.error,
  };
}

function planFor(
  address: string,
  balances: TokenBalance[],
  nr: NetRecovery,
  chainKey: string,
  chainName: string,
  nativeSymbol: string,
  nativePriceUsd: number,
  mainWallet?: string,
): CleanupPlan {
  return generateCleanupPlan(address, balances, nr, {
    chainKey,
    chainName,
    nativeSymbol,
    nativePriceUsd,
    gasPriceGwei: 0,
    isEvm: false,
    mainWallet,
  });
}

function sumValue(balances: TokenBalance[]): number {
  // 危险币不计入总价值（危险隔离）
  return round2(balances.reduce((s, b) => s + (b.riskLevel === "danger" ? 0 : b.valueUsd ?? 0), 0));
}
function round2(n: number): number {
  return Math.round(n * 100) / 100;
}
async function safe<T>(fn: () => Promise<T>): Promise<T | undefined> {
  try {
    return await fn();
  } catch {
    return undefined;
  }
}
// evmResults 里的 r 对应哪条链：从配对的 task 找（r 与 t 一一对应，这里用引用匹配）
function evmChainKeyOf(pairs: { t: EvmTask; r: ScanResult }[], r: ScanResult): string {
  return pairs.find((p) => p.r === r)?.t.cfg.key ?? "ethereum";
}
