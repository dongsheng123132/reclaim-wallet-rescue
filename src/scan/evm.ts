// EVM 多链只读扫描 —— 热侧，只吃地址，不碰私钥
//
// 用 viem 只读接口：getBalance 查原生币，multicall 批量查 ERC20。
// RPC 默认用公共节点（可用环境变量覆盖成自己的 Alchemy key，见 rpcFromEnv）。
// 所有调用带超时；单条链失败不影响其他链（错误写进 ScanResult.error）。

import { createPublicClient, http, formatUnits, erc20Abi, type Address, type PublicClient } from "viem";
import {
  mainnet, arbitrum, optimism, base, polygon, bsc, avalanche, linea, scroll, blast,
  gnosis, celo, mantle, fantom, sonic, moonbeam, cronos, metis, sei, opBNB, mode, zora, taiko, unichain, berachain,
  iotex, zksync,
} from "viem/chains";
import { proxyDispatcher } from "../net/http.js";
import type { ScanResult, TokenBalance } from "../core/types.js";
import { discoverTokenBalances, hasAlchemy } from "./tokens.js";

export interface EvmChainCfg {
  key: string; // 展示用短名
  name: string;
  chain: Parameters<typeof createPublicClient>[0]["chain"];
  nativeSymbol: string;
  nativeDecimals: number;
  /** 该链上要顺带查的 ERC20（可留空） */
  tokens: { symbol: string; address: Address; decimals: number }[];
  /** 环境变量名：若设置了则用它做 RPC（换成自己的 Alchemy 更稳更快） */
  rpcEnv: string;
  /** 默认公共 RPC（可选；不填则用 viem 内置默认 RPC）。主流链显式指定 publicnode 更稳 */
  defaultRpc?: string;
  /** 单笔 gas 用量画像（部分链如 zkSync Era 的账户校验/pubdata 开销远高于 21000/65000） */
  gasErc20?: bigint;
  gasNative?: bigint;
  /** 链强制的最低 priority fee（Polygon 现要求 ≥25 gwei，低于会被 RPC 拒绝） */
  minPriorityFeeWei?: bigint;
}

export const EVM_CHAINS: EvmChainCfg[] = [
  {
    key: "ethereum",
    name: "Ethereum",
    chain: mainnet,
    nativeSymbol: "ETH",
    nativeDecimals: 18,
    rpcEnv: "ETH_RPC_URL",
    defaultRpc: "https://ethereum-rpc.publicnode.com",
    tokens: [
      { symbol: "USDT", address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", decimals: 6 },
      { symbol: "USDC", address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", decimals: 6 },
    ],
  },
  { key: "arbitrum", name: "Arbitrum", chain: arbitrum, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "ARB_RPC_URL", defaultRpc: "https://arbitrum-one-rpc.publicnode.com", tokens: [] },
  { key: "optimism", name: "Optimism", chain: optimism, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "OP_RPC_URL", defaultRpc: "https://optimism-rpc.publicnode.com", tokens: [] },
  { key: "base", name: "Base", chain: base, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "BASE_RPC_URL", defaultRpc: "https://base-rpc.publicnode.com", tokens: [] },
  { key: "polygon", name: "Polygon", chain: polygon, nativeSymbol: "POL", nativeDecimals: 18, rpcEnv: "POLYGON_RPC_URL", defaultRpc: "https://polygon-bor-rpc.publicnode.com", tokens: [], minPriorityFeeWei: 30_000_000_000n },
  { key: "bsc", name: "BNB Chain", chain: bsc, nativeSymbol: "BNB", nativeDecimals: 18, rpcEnv: "BSC_RPC_URL", defaultRpc: "https://bsc-rpc.publicnode.com", tokens: [] },
  { key: "avalanche", name: "Avalanche", chain: avalanche, nativeSymbol: "AVAX", nativeDecimals: 18, rpcEnv: "AVAX_RPC_URL", defaultRpc: "https://avalanche-c-chain-rpc.publicnode.com", tokens: [] },
  { key: "linea", name: "Linea", chain: linea, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "LINEA_RPC_URL", defaultRpc: "https://linea-rpc.publicnode.com", tokens: [] },
  { key: "scroll", name: "Scroll", chain: scroll, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "SCROLL_RPC_URL", defaultRpc: "https://scroll-rpc.publicnode.com", tokens: [] },
  { key: "blast", name: "Blast", chain: blast, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "BLAST_RPC_URL", defaultRpc: "https://blast-rpc.publicnode.com", tokens: [] },
  { key: "zksync", name: "zkSync Era", chain: zksync, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "ZKSYNC_RPC_URL", defaultRpc: "https://mainnet.era.zksync.io", tokens: [
    // 链上常见币兜底（Alchemy 不可用/限流时也能发现；zkSync 上 USDC 分原生与 bridged 两种）
    { symbol: "USDC.e", address: "0x3355df6d4c9c3035724fd0e3914de96a5a83aaf4", decimals: 6 },
    { symbol: "USDC", address: "0x1d17CBcF0D6D143135aE902365D2E5e2A16538D4", decimals: 6 },
    { symbol: "USDT", address: "0x493257fD37EDB34451f62EDf8D2a0C418852bA4C", decimals: 6 },
    { symbol: "WETH", address: "0x5AEa5775959fBC2557Cc8789bF3bE5eA67f4cC71", decimals: 18 },
  ], gasNative: 220000n, gasErc20: 500000n },
  // 以下用 viem 内置默认 RPC 兜底（可用 <KEY>_RPC_URL 覆盖）
  { key: "gnosis", name: "Gnosis", chain: gnosis, nativeSymbol: "XDAI", nativeDecimals: 18, rpcEnv: "GNOSIS_RPC_URL", defaultRpc: "https://gnosis-rpc.publicnode.com", tokens: [
    { symbol: "GNO", address: "0x9C58BAcC331c9aa871AFD802DB6379a98e80CEdb", decimals: 18 },
    { symbol: "USDC", address: "0xDDAfbb505ad214D7b80b1f830fcCc89B60fb7A83", decimals: 6 },
    { symbol: "USDT", address: "0x4ECaBa5870353805a9F068101A40E0f32ed605C6", decimals: 6 },
    { symbol: "WXDAI", address: "0xe91D153E0b41518A2Ce8Dd3D7944Fa863463a97d", decimals: 18 },
  ] },
  { key: "celo", name: "Celo", chain: celo, nativeSymbol: "CELO", nativeDecimals: 18, rpcEnv: "CELO_RPC_URL", defaultRpc: "https://celo-rpc.publicnode.com", tokens: [] },
  { key: "mantle", name: "Mantle", chain: mantle, nativeSymbol: "MNT", nativeDecimals: 18, rpcEnv: "MANTLE_RPC_URL", defaultRpc: "https://mantle-rpc.publicnode.com", tokens: [] },
  { key: "fantom", name: "Fantom", chain: fantom, nativeSymbol: "FTM", nativeDecimals: 18, rpcEnv: "FANTOM_RPC_URL", defaultRpc: "https://fantom-rpc.publicnode.com", tokens: [] },
  { key: "sonic", name: "Sonic", chain: sonic, nativeSymbol: "S", nativeDecimals: 18, rpcEnv: "SONIC_RPC_URL", defaultRpc: "https://sonic-rpc.publicnode.com", tokens: [] },
  { key: "moonbeam", name: "Moonbeam", chain: moonbeam, nativeSymbol: "GLMR", nativeDecimals: 18, rpcEnv: "MOONBEAM_RPC_URL", defaultRpc: "https://moonbeam-rpc.publicnode.com", tokens: [] },
  { key: "cronos", name: "Cronos", chain: cronos, nativeSymbol: "CRO", nativeDecimals: 18, rpcEnv: "CRONOS_RPC_URL", defaultRpc: "https://cronos-evm-rpc.publicnode.com", tokens: [] },
  { key: "metis", name: "Metis", chain: metis, nativeSymbol: "METIS", nativeDecimals: 18, rpcEnv: "METIS_RPC_URL", defaultRpc: "https://metis.drpc.org", tokens: [] },
  { key: "sei", name: "Sei", chain: sei, nativeSymbol: "SEI", nativeDecimals: 18, rpcEnv: "SEI_RPC_URL", defaultRpc: "https://sei-evm-rpc.publicnode.com", tokens: [] },
  { key: "opbnb", name: "opBNB", chain: opBNB, nativeSymbol: "BNB", nativeDecimals: 18, rpcEnv: "OPBNB_RPC_URL", defaultRpc: "https://opbnb-mainnet-rpc.bnbchain.org", tokens: [] },
  { key: "mode", name: "Mode", chain: mode, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "MODE_RPC_URL", tokens: [] },
  { key: "zora", name: "Zora", chain: zora, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "ZORA_RPC_URL", tokens: [] },
  { key: "taiko", name: "Taiko", chain: taiko, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "TAIKO_RPC_URL", tokens: [] },
  { key: "unichain", name: "Unichain", chain: unichain, nativeSymbol: "ETH", nativeDecimals: 18, rpcEnv: "UNICHAIN_RPC_URL", tokens: [] },
  { key: "berachain", name: "Berachain", chain: berachain, nativeSymbol: "BERA", nativeDecimals: 18, rpcEnv: "BERACHAIN_RPC_URL", tokens: [] },
  // IoTeX（chainId 4689）：viem/chains 已内置（含官方 RPC），无需 defineChain；Alchemy 没有这条链，不进 ALCHEMY_NET
  { key: "iotex", name: "IoTeX", chain: iotex, nativeSymbol: "IOTX", nativeDecimals: 18, rpcEnv: "IOTEX_RPC_URL", defaultRpc: "https://babel-api.mainnet.iotex.io", tokens: [] },
];

function rpcFor(cfg: EvmChainCfg): string | undefined {
  const v = process.env[cfg.rpcEnv];
  if (v && v.trim()) return v.trim();
  return cfg.defaultRpc; // 为空则 http() 用 viem 内置默认 RPC
}

/** 构造 viem transport：带超时、不重试（避免卡死），可选走代理 */
function makeTransport(cfg: EvmChainCfg, timeoutMs: number, signal?: AbortSignal) {
  const fetchOptions = { signal, dispatcher: proxyDispatcher() } as RequestInit;
  return http(rpcFor(cfg), { timeout: timeoutMs, retryCount: 0, fetchOptions });
}

/** 建一个只读 client（供授权扫描等复用同一代理/超时策略） */
export function makeClient(cfg: EvmChainCfg, timeoutMs = 8000): PublicClient {
  return createPublicClient({ chain: cfg.chain, transport: makeTransport(cfg, timeoutMs) });
}

function withTimeout<T>(p: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  const deadline = new Promise<T>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} 超时(${ms}ms)`)), ms);
  });
  return Promise.race([p, deadline]).finally(() => clearTimeout(timer));
}

/** 扫描一个地址在某条 EVM 链上的原生币 + 配置的 ERC20 */
export async function scanEvmChain(
  address: string,
  cfg: EvmChainCfg,
  timeoutMs = 10000,
  reportTokenErrors = false,
  signal?: AbortSignal,
): Promise<ScanResult> {
  const client = createPublicClient({ chain: cfg.chain, transport: makeTransport(cfg, timeoutMs, signal) });
  const balances: TokenBalance[] = [];
  const fetchedAt = new Date().toISOString();
  try {
    const native = await withTimeout(
      client.getBalance({ address: address as Address }),
      timeoutMs,
      `${cfg.key} getBalance`,
    );
    balances.push({
      chain: "eth",
      symbol: cfg.nativeSymbol,
      amount: Number(formatUnits(native, cfg.nativeDecimals)),
      decimals: cfg.nativeDecimals,
    });

    let tokenError: string | undefined;
    // ERC20：有 Alchemy key 则全量发现，否则查固定主流币列表。失败不影响原生币。
    try {
      signal?.throwIfAborted();
      if (hasAlchemy()) {
        const discovered = await withTimeout(
          discoverTokenBalances(client, cfg.key, address, signal ?? timeoutMs, 60,
            signal ? message => { tokenError = message; } : undefined),
          timeoutMs * 2,
          `${cfg.key} 代币发现`,
        );
        if (discovered) balances.push(...discovered);
      } else if (cfg.tokens.length > 0) {
        const res = await withTimeout(
          client.multicall({
            contracts: cfg.tokens.map((t) => ({
              address: t.address,
              abi: erc20Abi,
              functionName: "balanceOf" as const,
              args: [address as Address],
            })),
          }),
          timeoutMs,
          `${cfg.key} multicall`,
        );
        res.forEach((r, i) => {
          const t = cfg.tokens[i];
          if (r.status === "success") {
            const amt = Number(formatUnits(r.result as bigint, t.decimals));
            if (amt > 0) balances.push({ chain: "eth", symbol: t.symbol, contract: t.address, amount: amt, decimals: t.decimals });
          } else if (reportTokenErrors) tokenError = "部分配置代币查询失败";
        });
      }
      if (signal && !hasAlchemy()) tokenError = "未设置 ALCHEMY_API_KEY，仅查询链配置中的代币";
    } catch {
      if (reportTokenErrors) tokenError = "代币查询未完成";
      /* 代币扫描失败保留原生币结果 */
    }

    return { address, chain: "eth", balances, fetchedAt, source: `${cfg.name} RPC`, ...(tokenError ? { error: tokenError } : {}) };
  } catch (e) {
    return {
      address,
      chain: "eth",
      balances,
      fetchedAt,
      source: `${cfg.name} RPC`,
      error: e instanceof Error ? e.message : String(e),
    };
  }
}

/** 扫描一个地址在所有配置的 EVM 链上（并发，互相隔离） */
export async function scanEvmAllChains(address: string, timeoutMs = 10000): Promise<ScanResult[]> {
  return Promise.all(EVM_CHAINS.map((c) => scanEvmChain(address, c, timeoutMs)));
}

/** 取某条链当前 gas 价格（Gwei），失败返回 undefined */
export async function getGasGwei(cfg: EvmChainCfg, timeoutMs = 8000): Promise<number | undefined> {
  const client = createPublicClient({ chain: cfg.chain, transport: makeTransport(cfg, timeoutMs) });
  try {
    const gp = await withTimeout(client.getGasPrice(), timeoutMs, `${cfg.key} gasPrice`);
    return Number(gp) / 1e9;
  } catch {
    return undefined;
  }
}

export function chainCfg(key: string): EvmChainCfg | undefined {
  return EVM_CHAINS.find((c) => c.key === key);
}
