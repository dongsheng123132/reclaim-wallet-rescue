// 授权安全扫描 —— 思路借鉴 revoke.cash(MIT)
//
// 全历史 ERC20 Approval 事件需要服务端全范围 getLogs：公共 RPC 限 5 万区块不行，
// 走 Etherscan V2 logs API（一个 key 覆盖 50+ 链，免费）。取到历史授权后，
// 用 viem 实时查 allowance() 拿当前额度，只保留 >0 的活跃授权，标记无限额度。
//
// 未设 ETHERSCAN_API_KEY 时优雅降级：返回 supported=false + 提示，不阻断其他功能。

import { keccak_256 } from "@noble/hashes/sha3";
import { utf8ToBytes, bytesToHex } from "@noble/hashes/utils";
import { erc20Abi, type Address, type PublicClient } from "viem";
import { httpJson } from "../net/http.js";
import { chainCfg, makeClient } from "../scan/evm.js";

export interface ApprovalInfo {
  kind: "erc20" | "nft";
  token: string;
  tokenSymbol?: string;
  spender: string;
  allowanceRaw: string; // ERC20 为十进制额度；NFT 为 "all"
  unlimited: boolean;
  riskLevel: "ok" | "warn" | "danger";
  note: string;
}

// isApprovedForAll(owner, operator) -> bool
const NFT_ABI = [
  {
    type: "function",
    name: "isApprovedForAll",
    stateMutability: "view",
    inputs: [
      { name: "owner", type: "address" },
      { name: "operator", type: "address" },
    ],
    outputs: [{ type: "bool" }],
  },
] as const;

export interface ApprovalScan {
  supported: boolean;
  approvals: ApprovalInfo[];
  note?: string;
}

// Etherscan V2：chainKey -> chainid
const ES_CHAIN_ID: Record<string, number> = {
  ethereum: 1,
  bsc: 56,
  arbitrum: 42161,
  optimism: 10,
  base: 8453,
  polygon: 137,
  avalanche: 43114,
  linea: 59144,
  scroll: 534352,
  blast: 81457,
  gnosis: 100,
  celo: 42220,
  mantle: 5000,
  fantom: 250,
  sonic: 146,
  moonbeam: 1284,
  cronos: 25,
  metis: 1088,
  sei: 1329,
  opbnb: 204,
  mode: 34443,
  taiko: 167000,
  unichain: 130,
};

const UNLIMITED_THRESHOLD = 2n ** 255n;

/** keccak256("Approval(address,address,uint256)") 事件 topic0 */
export function approvalTopic0(): string {
  return "0x" + bytesToHex(keccak_256(utf8ToBytes("Approval(address,address,uint256)")));
}

/** keccak256("ApprovalForAll(address,address,bool)") —— NFT 全合集授权 */
export function approvalForAllTopic0(): string {
  return "0x" + bytesToHex(keccak_256(utf8ToBytes("ApprovalForAll(address,address,bool)")));
}

/** 地址 -> 32 字节 topic（左补零） */
export function padTopicAddress(addr: string): string {
  const a = addr.toLowerCase().replace(/^0x/, "");
  return "0x" + "0".repeat(64 - a.length) + a;
}

/** topic(32字节) -> 地址 */
export function topicToAddress(topic: string): string {
  const t = topic.toLowerCase().replace(/^0x/, "");
  return "0x" + t.slice(-40);
}

interface EsLog {
  address: string;
  topics: string[];
  data: string;
  blockNumber: string;
}

interface EsResp {
  status: string;
  message: string;
  result: EsLog[] | string;
}

/** 从 Approval 日志里提取去重后的 (token, spender)：同一对取最新一条 */
export function dedupApprovalPairs(logs: EsLog[]): { token: string; spender: string }[] {
  const latest = new Map<string, { token: string; spender: string; block: number }>();
  for (const log of logs) {
    if (!log.topics || log.topics.length < 3) continue;
    const token = log.address.toLowerCase();
    const spender = topicToAddress(log.topics[2]);
    const key = `${token}:${spender}`;
    const block = parseInt(log.blockNumber, 16) || 0;
    const prev = latest.get(key);
    if (!prev || block >= prev.block) latest.set(key, { token, spender, block });
  }
  return [...latest.values()].map(({ token, spender }) => ({ token, spender }));
}

export function isUnlimited(allowance: bigint): boolean {
  return allowance >= UNLIMITED_THRESHOLD;
}

export function classifyApproval(allowance: bigint): { riskLevel: ApprovalInfo["riskLevel"]; note: string } {
  if (isUnlimited(allowance)) return { riskLevel: "warn", note: "无限额度授权，建议撤销" };
  return { riskLevel: "ok", note: "有限额度授权" };
}

/** 扫描一个地址在某条链上的活跃 ERC20 授权 */
export async function scanApprovals(chainKey: string, owner: string, timeoutMs = 12000): Promise<ApprovalScan> {
  const chainId = ES_CHAIN_ID[chainKey];
  const cfg = chainCfg(chainKey);
  if (!chainId || !cfg) return { supported: false, approvals: [], note: `暂不支持链 ${chainKey}` };

  const apikey = process.env.ETHERSCAN_API_KEY?.trim();
  if (!apikey) {
    return { supported: false, approvals: [], note: "设置 ETHERSCAN_API_KEY(免费) 后可全量扫描历史授权" };
  }

  // 1) 取全历史 Approval 事件（Etherscan 服务端全范围）
  const url =
    `https://api.etherscan.io/v2/api?chainid=${chainId}` +
    `&module=logs&action=getLogs&fromBlock=0&toBlock=latest` +
    `&topic0=${approvalTopic0()}&topic0_1_opr=and&topic1=${padTopicAddress(owner)}` +
    `&apikey=${apikey}`;

  let logs: EsLog[];
  try {
    const data = await httpJson<EsResp>(url, timeoutMs);
    if (!Array.isArray(data.result)) {
      return { supported: true, approvals: [], note: `Etherscan: ${data.message}${typeof data.result === "string" ? " " + data.result : ""}` };
    }
    logs = data.result;
  } catch (e) {
    return { supported: true, approvals: [], note: `授权日志获取失败: ${e instanceof Error ? e.message : String(e)}` };
  }

  const client = makeClient(cfg, timeoutMs);
  const approvals: ApprovalInfo[] = [];

  // 2) ERC20：实时查当前 allowance + symbol
  const pairs = dedupApprovalPairs(logs);
  if (pairs.length > 0) {
    const contracts = pairs.flatMap((p) => [
      { address: p.token as Address, abi: erc20Abi, functionName: "allowance" as const, args: [owner as Address, p.spender as Address] },
      { address: p.token as Address, abi: erc20Abi, functionName: "symbol" as const },
    ]);
    try {
      const results = await client.multicall({ contracts, allowFailure: true });
      for (let i = 0; i < pairs.length; i++) {
        const allowanceRes = results[i * 2];
        const symbolRes = results[i * 2 + 1];
        if (allowanceRes?.status !== "success") continue;
        const allowance = allowanceRes.result as bigint;
        if (allowance <= 0n) continue; // 只保留活跃授权
        const { riskLevel, note } = classifyApproval(allowance);
        approvals.push({
          kind: "erc20",
          token: pairs[i].token,
          tokenSymbol: symbolRes?.status === "success" ? String(symbolRes.result) : undefined,
          spender: pairs[i].spender,
          allowanceRaw: allowance.toString(),
          unlimited: isUnlimited(allowance),
          riskLevel,
          note,
        });
      }
    } catch {
      /* ERC20 allowance 查询失败，跳过 */
    }
  }

  // 3) NFT：ApprovalForAll（全合集授权，最危险）+ 实时 isApprovedForAll
  try {
    const nft = await fetchNftApprovals(chainId, owner, apikey, client, timeoutMs);
    approvals.push(...nft);
  } catch {
    /* NFT 授权查询失败，跳过 */
  }

  // 危险 > warn > ok；同级无限额度优先
  approvals.sort((a, b) => rankApproval(b) - rankApproval(a));
  return { supported: true, approvals };
}

function rankApproval(a: ApprovalInfo): number {
  const risk = a.riskLevel === "danger" ? 2 : a.riskLevel === "warn" ? 1 : 0;
  return risk * 2 + (a.unlimited ? 1 : 0);
}

/** 扫描 NFT 全合集授权(ApprovalForAll)，只保留当前仍生效的 */
async function fetchNftApprovals(
  chainId: number,
  owner: string,
  apikey: string,
  client: PublicClient,
  timeoutMs: number,
): Promise<ApprovalInfo[]> {
  const url =
    `https://api.etherscan.io/v2/api?chainid=${chainId}` +
    `&module=logs&action=getLogs&fromBlock=0&toBlock=latest` +
    `&topic0=${approvalForAllTopic0()}&topic0_1_opr=and&topic1=${padTopicAddress(owner)}` +
    `&apikey=${apikey}`;
  const data = await httpJson<EsResp>(url, timeoutMs);
  if (!Array.isArray(data.result)) return [];

  const latest = new Map<string, { collection: string; operator: string; block: number }>();
  for (const log of data.result) {
    if (!log.topics || log.topics.length < 3) continue;
    const collection = log.address.toLowerCase();
    const operator = topicToAddress(log.topics[2]);
    const key = `${collection}:${operator}`;
    const block = parseInt(log.blockNumber, 16) || 0;
    const prev = latest.get(key);
    if (!prev || block >= prev.block) latest.set(key, { collection, operator, block });
  }
  const pairs = [...latest.values()];
  if (pairs.length === 0) return [];

  const calls = pairs.map((p) => ({
    address: p.collection as Address,
    abi: NFT_ABI,
    functionName: "isApprovedForAll" as const,
    args: [owner as Address, p.operator as Address],
  }));
  const results = await client.multicall({ contracts: calls, allowFailure: true });
  const out: ApprovalInfo[] = [];
  for (let i = 0; i < pairs.length; i++) {
    const r = results[i];
    if (r?.status !== "success" || r.result !== true) continue; // 仅当前仍授权
    out.push({
      kind: "nft",
      token: pairs[i].collection,
      spender: pairs[i].operator,
      allowanceRaw: "all",
      unlimited: true,
      riskLevel: "danger",
      note: "已授权对方管理你在该合集的全部 NFT，强烈建议撤销",
    });
  }
  return out;
}
