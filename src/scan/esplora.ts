// BTC 链上交互 —— 热侧（只发地址/交易，不碰助记词）。
//
// 数据源用 Esplora（blockstream.info）：免 key、支持 UTXO 查询与广播。
// 2026-12-01 实测：mempool.space 对本机 429 限速，blockstream 稳定。
//
// 注意：本模块只做"查 UTXO / 查费率 / 广播"三件事，交易构造与签名在 btcSigner.ts（冷侧）。
// 这样冷热边界是硬的：签名代码永远不会 import 本文件。

import { httpJson } from "../net/http.js";

export type BtcNetwork = "mainnet" | "testnet";

/**
 * 多个 Esplora 镜像。实测 2026-12-01：
 *   · mempool.space 对本机直接 429（页面级限流）；
 *   · blockstream.info 单 IP 打 144 个请求也会 429，需要退避；
 *   · mempool.emzy.de 是社区镜像，作为第二兜底。
 * 顺序即优先级。
 */
export function esploraBases(network: BtcNetwork): string[] {
  if (network === "testnet") {
    return ["https://blockstream.info/testnet/api", "https://mempool.space/testnet/api"];
  }
  return [
    "https://blockstream.info/api",
    "https://mempool.emzy.de/api",
    "https://mempool.space/api",
  ];
}

/** 兼容旧调用：取第一优先级的 base */
export function esploraBase(network: BtcNetwork): string {
  return esploraBases(network)[0];
}

/** 全局节流：同一进程内两次请求至少间隔 250ms，别把自己打成 429 */
let lastCallAt = 0;
async function throttle(minGapMs = 250): Promise<void> {
  const now = Date.now();
  const wait = lastCallAt + minGapMs - now;
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  lastCallAt = Date.now();
}

/** 带退避的单地址请求：429/5xx 时等一会再试，仍失败就换镜像 */
async function withMirrors<T>(
  network: BtcNetwork,
  fn: (base: string) => Promise<T>,
): Promise<T> {
  const bases = esploraBases(network);
  const errors: string[] = [];
  for (const base of bases) {
    for (let attempt = 0; attempt < 3; attempt++) {
      await throttle(attempt === 0 ? 250 : 1200);
      if (attempt > 0) await new Promise((r) => setTimeout(r, 1200 * attempt));
      try {
        return await fn(base);
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        errors.push(`${base}: ${msg}`);
        if (msg.includes("404")) break; // 404 换镜像也没用
      }
    }
  }
  throw new Error(`所有 Esplora 镜像都失败：\n  ${errors.slice(-4).join("\n  ")}`);
}

export interface EsploraUtxo {
  txid: string;
  vout: number;
  /** sats */
  value: number;
  status?: { confirmed?: boolean; block_height?: number };
}

/** 查一个地址的未花费输出 */
export async function fetchUtxos(address: string, network: BtcNetwork = "mainnet", timeoutMs = 20000): Promise<EsploraUtxo[]> {
  const list = await withMirrors(network, (base) =>
    httpJson<EsploraUtxo[]>(`${base}/address/${encodeURIComponent(address)}/utxo`, timeoutMs),
  );
  if (!Array.isArray(list)) throw new Error("Esplora 返回格式异常（utxo 不是数组）");
  return list.map((u) => ({ txid: u.txid, vout: u.vout, value: Number(u.value), status: u.status }));
}

/** 查当前费率估计（sat/vB）：返回 { 1: x, 2: y, ... }，取不到就用默认值 */
export async function fetchFeeEstimates(
  network: BtcNetwork = "mainnet",
  timeoutMs = 15000,
): Promise<Record<string, number>> {
  try {
    const est = await withMirrors(network, (base) =>
      httpJson<Record<string, number>>(`${base}/fee-estimates`, timeoutMs),
    );
    return est ?? {};
  } catch {
    return {};
  }
}

/**
 * 按目标确认速度取费率（sat/vB）。
 * 保守起见返回**向上取整**的值，并夹在 [1, 200] 之间，避免费率 0 或离谱高。
 */
export async function suggestedFeeRate(
  network: BtcNetwork = "mainnet",
  targetBlocks = 6,
): Promise<{ rate: number; source: string }> {
  const est = await fetchFeeEstimates(network);
  const keys = Object.keys(est)
    .map(Number)
    .filter((n) => Number.isFinite(n) && n > 0)
    .sort((a, b) => a - b);
  if (keys.length > 0) {
    // 找 >= targetBlocks 的最小键（Esplora 的键是"目标区块数"）
    const key = keys.find((k) => k >= targetBlocks) ?? keys[keys.length - 1];
    const rate = Math.ceil(est[String(key)]);
    if (Number.isFinite(rate) && rate > 0) {
      return { rate: Math.min(200, Math.max(1, rate)), source: `Esplora fee-estimates（${key} 区块目标）` };
    }
  }
  return { rate: 2, source: "默认值（取不到费率估计）" };
}

/** 查一笔前序交易的原始 hex（用于本地检测 ord / Runestone 标记，同 txid 内存去重） */
export async function fetchRawTxHex(
  txid: string,
  network: BtcNetwork = "mainnet",
  timeoutMs = 15000,
  cache?: Map<string, string>,
): Promise<string> {
  const norm = txid.trim().toLowerCase();
  const cached = cache?.get(norm);
  if (cached) return cached;
  const hex = await withMirrors(network, async (base) => {
    const res = await fetch(`${base}/tx/${encodeURIComponent(norm)}/hex`, {
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = (await res.text()).trim();
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${text.slice(0, 120)}`);
    if (!text || text.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(text)) {
      throw new Error(`Esplora 返回非法交易 hex`);
    }
    return text.toLowerCase();
  });
  cache?.set(norm, hex);
  return hex;
}

/** 广播原始交易，返回 txid。失败时按镜像顺序回退，并识别 already in mempool / block chain */
export async function broadcastTx(hex: string, network: BtcNetwork = "mainnet", timeoutMs = 30000): Promise<string> {
  const bases = esploraBases(network);
  const errors: string[] = [];
  for (const base of bases) {
    const url = `${base}/tx`;
    await throttle(250);
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "text/plain" },
        body: hex,
        signal: AbortSignal.timeout(timeoutMs),
      });
      const text = await res.text();
      if (res.ok) {
        const txid = text.trim();
        if (!/^[0-9a-f]{64}$/i.test(txid)) throw new Error(`广播返回异常: ${txid.slice(0, 120)}`);
        return txid;
      }
      if (/already in (block chain|mempool)|txn-already-known/i.test(text)) {
        throw new Error(`交易已在 mempool 或链上（${base}）：${text.slice(0, 160)}`);
      }
      errors.push(`${base} HTTP ${res.status}: ${text.slice(0, 160)}`);
      // 明确被节点按共识/策略拒收的（如 dust/bad-txns/missing inputs）换镜像多半同样拒收，但 429/5xx 继续换镜像
      if (res.status < 500 && res.status !== 429) break;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg.includes("交易已在 mempool 或链上")) throw e;
      errors.push(`${base}: ${msg}`);
    }
  }
  throw new Error(`广播失败：${errors.join(" | ")}`);
}

/** 查一笔交易是否已进 mempool/链（用于广播后自证） */
export async function txStatus(
  txid: string,
  network: BtcNetwork = "mainnet",
  timeoutMs = 15000,
): Promise<{ found: boolean; confirmed: boolean }> {
  try {
    const st = await httpJson<{ confirmed?: boolean }>(`${esploraBase(network)}/tx/${txid}/status`, timeoutMs);
    return { found: true, confirmed: Boolean(st?.confirmed) };
  } catch {
    return { found: false, confirmed: false };
  }
}
