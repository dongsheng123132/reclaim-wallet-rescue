// Sui 只读扫描（GraphQL）。
//
// 2026-12-01 实测：Sui 官方公共 fullnode 已下线 JSON-RPC，改走 GraphQL：
//   https://graphql.mainnet.sui.io/graphql（SUI_RPC_URL 可覆盖）
//
// 2026-12-02 联合审查（codex-sol 实测 introspection）：
//   Address 上没有 stakedSuis 字段，MoveObjectConnection 没有 totalCount 字段。
//   正确口径：
//     - balances(first: 50)                                              → 全部币种自由余额（含 SUI 与其他 Coin）
//     - objects(first: 50, filter: { type: "0x3::staking_pool::StakedSui" })         → 原生质押本金（不含未结算奖励）
//     - objects(first: 50, filter: { type: "0x3::staking_pool::FungibleStakedSui" }) → 可替代质押份额（池份额，不能当 MIST 加总）
//     - objects(first: 50)                                               → 自有对象存在性探测（分页未完报"至少 N 个"）
//   重要边界：Scallop / NAVI / Suilend 等借贷仓位可能挂在共享对象上，自有对象为 0 也不能排除 DeFi 仓位，
//   禁止据此建议丢弃助记词。

import { httpPostJson } from "../net/http.js";
import type { ScanResult, TokenBalance } from "../core/types.js";

/** 1 SUI = 10^9 MIST */
export const SUI_DECIMALS = 9;

const SUI_COIN_RE = /^0x0*2::sui::SUI$/;
const DEFAULT_MAX_PAGES = 5;

function graphqlUrl(): string {
  return process.env.SUI_RPC_URL?.trim() || "https://graphql.mainnet.sui.io/graphql";
}

interface PageInfo {
  hasNextPage?: boolean;
  endCursor?: string | null;
}

interface BalanceNode {
  coinType?: { repr?: string } | null;
  totalBalance?: string | null;
}

interface ObjectNode {
  address?: string | null;
  contents?: { json?: Record<string, unknown> | null } | null;
}

interface SuiGqlAddr {
  balances?: { nodes?: BalanceNode[]; pageInfo?: PageInfo } | null;
  stakes?: { nodes?: ObjectNode[]; pageInfo?: PageInfo } | null;
  fungibleStakes?: { nodes?: ObjectNode[]; pageInfo?: PageInfo } | null;
  objects?: { nodes?: { address?: string | null }[]; pageInfo?: PageInfo } | null;
}

interface GqlResp {
  data?: { address?: SuiGqlAddr | null };
  errors?: { message: string }[];
}

export interface SuiStakeEntry {
  objectId: string;
  principalMist: bigint;
  poolId?: string;
  activationEpoch?: string;
}

export interface SuiFungibleStakeEntry {
  objectId: string;
  /** 池份额（非直接 MIST，不可直接加进 SUI 余额） */
  value: string;
  poolId?: string;
}

export interface SuiCoinBalance {
  coinType: string;
  totalBalance: string;
}

export interface SuiAccountDetail {
  address: string;
  suiMist: bigint;
  suiAmount: number;
  otherCoins: SuiCoinBalance[];
  balancesTruncated: boolean;
  stakes: SuiStakeEntry[];
  stakedPrincipalMist: bigint;
  stakesTruncated: boolean;
  fungibleStakes: SuiFungibleStakeEntry[];
  fungibleStakesTruncated: boolean;
  ownedObjectCount: number;
  ownedObjectsTruncated: boolean;
  /** 任一覆盖维度检测到余额/质押/对象，禁止标成"空钱包" */
  hasAnyDetectedPosition: boolean;
  fetchedAt: string;
  source: string;
  error?: string;
}

export interface ScanSuiOptions {
  timeoutMs?: number;
  maxPages?: number;
  /** 依赖注入：测试用 */
  postJson?: <T>(url: string, body: unknown, timeoutMs: number) => Promise<T>;
}

function parseMistStrict(raw: unknown, label: string): bigint {
  const s = String(raw ?? "").trim();
  if (!/^\d+$/.test(s)) throw new Error(`Sui ${label} 不是合法非负整数：「${s}」`);
  return BigInt(s);
}

function extractStringField(obj: Record<string, unknown> | null | undefined, key: string): string | undefined {
  if (!obj) return undefined;
  const v = obj[key];
  if (typeof v === "string" || typeof v === "number") return String(v);
  return undefined;
}

/**
 * 完整查询一个 Sui 地址：自由余额（含其他 Coin）+ StakedSui + FungibleStakedSui + 自有对象探测。
 * 严格区分"合法 0 / 空地址"与"缺失响应 / 查询失败"，绝不用 ?? "0" 掩盖错误。
 */
export async function scanSuiDetailed(
  address: string,
  opts: ScanSuiOptions = {},
): Promise<SuiAccountDetail> {
  const fetchedAt = new Date().toISOString();
  const timeoutMs = opts.timeoutMs ?? 15000;
  const maxPages = opts.maxPages ?? DEFAULT_MAX_PAGES;
  const postJson = opts.postJson ?? httpPostJson;
  const addr = address.trim();

  const emptyError = (error: string): SuiAccountDetail => ({
    address: addr,
    suiMist: 0n,
    suiAmount: 0,
    otherCoins: [],
    balancesTruncated: false,
    stakes: [],
    stakedPrincipalMist: 0n,
    stakesTruncated: false,
    fungibleStakes: [],
    fungibleStakesTruncated: false,
    ownedObjectCount: 0,
    ownedObjectsTruncated: false,
    hasAnyDetectedPosition: false,
    fetchedAt,
    source: "Sui GraphQL",
    error,
  });

  if (!/^0x[0-9a-fA-F]{64}$/.test(addr)) {
    return emptyError("不是合法的 Sui 地址（0x + 64 hex）");
  }

  const url = graphqlUrl();

  const runQuery = async (query: string, variables: Record<string, unknown>): Promise<SuiGqlAddr | null> => {
    const resp = await postJson<GqlResp>(url, { query, variables }, timeoutMs);
    if (resp.errors && resp.errors.length > 0) {
      throw new Error(resp.errors.map((e) => e.message).join("; "));
    }
    if (!resp.data || !("address" in resp.data)) {
      throw new Error("Sui GraphQL 响应缺少 data.address 字段");
    }
    return resp.data.address ?? null;
  };

  try {
    // 首页一次拉取 balances + stakes + fungibleStakes + objects
    const firstQuery = `query ($addr: SuiAddress!) {
      address(address: $addr) {
        balances(first: 50) {
          nodes { coinType { repr } totalBalance }
          pageInfo { hasNextPage endCursor }
        }
        stakes: objects(first: 50, filter: { type: "0x3::staking_pool::StakedSui" }) {
          nodes { address contents { json } }
          pageInfo { hasNextPage endCursor }
        }
        fungibleStakes: objects(first: 50, filter: { type: "0x3::staking_pool::FungibleStakedSui" }) {
          nodes { address contents { json } }
          pageInfo { hasNextPage endCursor }
        }
        objects(first: 50) {
          nodes { address }
          pageInfo { hasNextPage endCursor }
        }
      }
    }`;

    const first = await runQuery(firstQuery, { addr });
    if (first === null) {
      // 地址从未在链上出现过：合法空结果
      return {
        address: addr,
        suiMist: 0n,
        suiAmount: 0,
        otherCoins: [],
        balancesTruncated: false,
        stakes: [],
        stakedPrincipalMist: 0n,
        stakesTruncated: false,
        fungibleStakes: [],
        fungibleStakesTruncated: false,
        ownedObjectCount: 0,
        ownedObjectsTruncated: false,
        hasAnyDetectedPosition: false,
        fetchedAt,
        source: "Sui GraphQL",
      };
    }

    if (!first.balances || !first.stakes || !first.fungibleStakes || !first.objects) {
      throw new Error("Sui GraphQL 响应不完整（缺少 balances/stakes/fungibleStakes/objects 字段）");
    }

    let suiMist = 0n;
    const otherCoins: SuiCoinBalance[] = [];
    const collectBalances = (nodes: BalanceNode[] | undefined) => {
      for (const n of nodes ?? []) {
        const repr = n.coinType?.repr?.trim();
        if (!repr) throw new Error("Sui balance 节点缺少 coinType.repr");
        const bal = parseMistStrict(n.totalBalance, `balance(${repr})`);
        if (SUI_COIN_RE.test(repr)) {
          suiMist += bal;
        } else if (bal > 0n) {
          otherCoins.push({ coinType: repr, totalBalance: bal.toString() });
        }
      }
    };
    collectBalances(first.balances.nodes);

    let balHasNext = Boolean(first.balances.pageInfo?.hasNextPage);
    let balCursor = first.balances.pageInfo?.endCursor ?? null;
    for (let page = 1; balHasNext && balCursor && page < maxPages; page++) {
      const next = await runQuery(
        `query ($addr: SuiAddress!, $after: String) {
          address(address: $addr) {
            balances(first: 50, after: $after) {
              nodes { coinType { repr } totalBalance }
              pageInfo { hasNextPage endCursor }
            }
          }
        }`,
        { addr, after: balCursor },
      );
      collectBalances(next?.balances?.nodes);
      balHasNext = Boolean(next?.balances?.pageInfo?.hasNextPage);
      balCursor = next?.balances?.pageInfo?.endCursor ?? null;
    }

    const stakes: SuiStakeEntry[] = [];
    let stakedPrincipalMist = 0n;
    const collectStakes = (nodes: ObjectNode[] | undefined) => {
      for (const n of nodes ?? []) {
        const objectId = n.address?.trim() ?? "";
        const json = n.contents?.json;
        const principal = parseMistStrict(json?.principal, `StakedSui(${objectId}).principal`);
        stakedPrincipalMist += principal;
        stakes.push({
          objectId,
          principalMist: principal,
          poolId: extractStringField(json, "pool_id"),
          activationEpoch: extractStringField(json, "stake_activation_epoch"),
        });
      }
    };
    collectStakes(first.stakes.nodes);

    let stakeHasNext = Boolean(first.stakes.pageInfo?.hasNextPage);
    let stakeCursor = first.stakes.pageInfo?.endCursor ?? null;
    for (let page = 1; stakeHasNext && stakeCursor && page < maxPages; page++) {
      const next = await runQuery(
        `query ($addr: SuiAddress!, $after: String) {
          address(address: $addr) {
            stakes: objects(first: 50, after: $after, filter: { type: "0x3::staking_pool::StakedSui" }) {
              nodes { address contents { json } }
              pageInfo { hasNextPage endCursor }
            }
          }
        }`,
        { addr, after: stakeCursor },
      );
      collectStakes(next?.stakes?.nodes);
      stakeHasNext = Boolean(next?.stakes?.pageInfo?.hasNextPage);
      stakeCursor = next?.stakes?.pageInfo?.endCursor ?? null;
    }

    const fungibleStakes: SuiFungibleStakeEntry[] = [];
    const collectFungibleStakes = (nodes: ObjectNode[] | undefined) => {
      for (const n of nodes ?? []) {
        const objectId = n.address?.trim() ?? "";
        const json = n.contents?.json;
        const val = extractStringField(json, "value") ?? "?";
        fungibleStakes.push({
          objectId,
          value: val,
          poolId: extractStringField(json, "pool_id"),
        });
      }
    };
    collectFungibleStakes(first.fungibleStakes.nodes);

    let fStakeHasNext = Boolean(first.fungibleStakes.pageInfo?.hasNextPage);
    let fStakeCursor = first.fungibleStakes.pageInfo?.endCursor ?? null;
    for (let page = 1; fStakeHasNext && fStakeCursor && page < maxPages; page++) {
      const next = await runQuery(
        `query ($addr: SuiAddress!, $after: String) {
          address(address: $addr) {
            fungibleStakes: objects(first: 50, after: $after, filter: { type: "0x3::staking_pool::FungibleStakedSui" }) {
              nodes { address contents { json } }
              pageInfo { hasNextPage endCursor }
            }
          }
        }`,
        { addr, after: fStakeCursor },
      );
      collectFungibleStakes(next?.fungibleStakes?.nodes);
      fStakeHasNext = Boolean(next?.fungibleStakes?.pageInfo?.hasNextPage);
      fStakeCursor = next?.fungibleStakes?.pageInfo?.endCursor ?? null;
    }

    const ownedObjectCount = first.objects.nodes?.length ?? 0;
    const ownedObjectsTruncated = Boolean(first.objects.pageInfo?.hasNextPage);

    const suiAmount = Number(suiMist) / 10 ** SUI_DECIMALS;
    const hasAnyDetectedPosition =
      suiMist > 0n ||
      otherCoins.length > 0 ||
      stakes.length > 0 ||
      fungibleStakes.length > 0 ||
      ownedObjectCount > 0;

    return {
      address: addr,
      suiMist,
      suiAmount,
      otherCoins,
      balancesTruncated: balHasNext,
      stakes,
      stakedPrincipalMist,
      stakesTruncated: stakeHasNext,
      fungibleStakes,
      fungibleStakesTruncated: fStakeHasNext,
      ownedObjectCount,
      ownedObjectsTruncated,
      hasAnyDetectedPosition,
      fetchedAt,
      source: "Sui GraphQL",
    };
  } catch (e) {
    return emptyError(e instanceof Error ? e.message : String(e));
  }
}

/** 通用 ScanResult 适配器（兼容 scan/index.ts 调用口径） */
export async function scanSui(address: string, timeoutMs = 15000): Promise<ScanResult> {
  const detail = await scanSuiDetailed(address, { timeoutMs });
  if (detail.error) {
    return {
      address: detail.address,
      chain: "sui",
      balances: [],
      fetchedAt: detail.fetchedAt,
      source: detail.source,
      error: detail.error,
    };
  }
  const balances: TokenBalance[] = [
    { chain: "sui", symbol: "SUI", amount: detail.suiAmount, decimals: SUI_DECIMALS },
  ];
  if (detail.stakedPrincipalMist > 0n) {
    balances.push({
      chain: "sui",
      symbol: "StakedSUI(本金)",
      amount: Number(detail.stakedPrincipalMist) / 10 ** SUI_DECIMALS,
      decimals: SUI_DECIMALS,
    });
  }
  return {
    address: detail.address,
    chain: "sui",
    balances,
    fetchedAt: detail.fetchedAt,
    source: detail.source,
  };
}
