// Dogecoin 链上交互 —— 热侧（只发地址/交易）。
//
// 数据源与广播都用 BlockCypher（免 key，免费档限速 3 req/s、100 req/hr）：
//   GET  /v1/doge/main/addrs/{addr}?unspentOnly=true&limit=200  → 分页拉取完整未花费输出
//   GET  /v1/doge/main/txs/{txid}?includeHex=true               → 拉取前序原始交易做 nonWitnessUtxo 校验
//   POST /v1/doge/main/txs/push  {tx: hex}                      → 广播，返回 {hash}
//
// 纪律（agy + codex-sol 2026-12-02 审查）：
//   1. UTXO 必须显式 unspentOnly=true 并按 hasMore + before 分页拉完；分页未拉完/游标不前进必须硬失败，绝不拿截断集合构造交易；
//   2. 拉取的前序 rawTx 立即校验 sha256d === txid，同一 txid 内存去重只查一次以节省每小时 100 次限额。

import { hexToBytes } from "@noble/hashes/utils";
import { httpJson } from "../net/http.js";
import { legacyTxidFromRaw } from "../sweep/dogeSigner.js";

const BASE = "https://api.blockcypher.com/v1/doge/main";
const PAGE_LIMIT = 200;
const MAX_PAGES = 20;

export interface DogeTxRef {
  tx_hash: string;
  tx_output_n: number;
  /** 输出在交易里的序号；-1 表示这条记录是"输入"而不是输出 */
  tx_input_n?: number;
  value: number;
  /** 关键字段：BlockCypher 的 txrefs 可能含已花费输出，仍显式过滤 */
  spent?: boolean;
  confirmations?: number;
  block_height?: number;
}

export interface DogeAddrResp {
  balance?: number;
  unconfirmed_balance?: number;
  txrefs?: DogeTxRef[];
  unconfirmed_txrefs?: DogeTxRef[];
  hasMore?: boolean;
}

export interface DogeUtxoRef {
  txid: string;
  vout: number;
  /** koinu（1 DOGE = 10^8） */
  value: number;
}

export type DogeUtxoList = DogeUtxoRef[];

export interface DogeFetchOptions {
  timeoutMs?: number;
  /** 依赖注入：测试可替换底层 JSON 请求 */
  fetchJson?: <T>(url: string, timeoutMs: number) => Promise<T>;
  /** 分页/请求间隔（ms），默认 400ms，避免撞 BlockCypher 3 req/s */
  pageDelayMs?: number;
  /** 最大分页数，默认 20 */
  maxPages?: number;
}

function tokenQuery(): string {
  const token = process.env.BLOCKCYPHER_TOKEN?.trim();
  return token ? `&token=${encodeURIComponent(token)}` : "";
}

/**
 * 查一个 DOGE 地址的完整未花费输出（含 0 确认，支持 hasMore + before 分页）。
 * 分页被截断或游标不前进会直接抛错，绝不静默返回不完整集合。
 */
export async function fetchDogeUtxos(
  address: string,
  timeoutOrOpts: number | DogeFetchOptions = 20000,
): Promise<DogeUtxoList> {
  const opts: DogeFetchOptions =
    typeof timeoutOrOpts === "number" ? { timeoutMs: timeoutOrOpts } : timeoutOrOpts;
  const timeoutMs = opts.timeoutMs ?? 20000;
  const getJson = opts.fetchJson ?? httpJson;
  const pageDelayMs = opts.pageDelayMs ?? 400;
  const maxPages = opts.maxPages ?? MAX_PAGES;

  const out: DogeUtxoList = [];
  const seen = new Set<string>();
  let beforeHeight: number | undefined;

  for (let page = 0; page < maxPages; page++) {
    if (page > 0 && pageDelayMs > 0) {
      await new Promise((r) => setTimeout(r, pageDelayMs));
    }
    const beforePart = beforeHeight !== undefined ? `&before=${beforeHeight}` : "";
    const url = `${BASE}/addrs/${encodeURIComponent(address)}?unspentOnly=true&limit=${PAGE_LIMIT}${beforePart}${tokenQuery()}`;
    const data = await getJson<DogeAddrResp>(url, timeoutMs);

    const confirmed = data.txrefs ?? [];
    const unconfirmed = page === 0 ? (data.unconfirmed_txrefs ?? []) : [];
    const list = [...confirmed, ...unconfirmed];

    let addedOnPage = 0;
    for (const t of list) {
      if (
        !Number.isInteger(t.tx_output_n) ||
        t.tx_output_n < 0 ||
        !t.tx_hash ||
        t.spent === true ||
        (t.tx_input_n !== undefined && t.tx_input_n !== -1)
      ) {
        continue;
      }
      if (!Number.isSafeInteger(t.value) || t.value < 0) {
        throw new Error(`DOGE UTXO 金额超出安全整数范围或非法：${t.tx_hash}:${t.tx_output_n} value=${String(t.value)}`);
      }
      const key = `${t.tx_hash.toLowerCase()}:${t.tx_output_n}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ txid: t.tx_hash.toLowerCase(), vout: t.tx_output_n, value: t.value });
      addedOnPage++;
    }

    if (!data.hasMore) return out;

    // 下一页游标：取本页 confirmed txrefs 中最小的合法 block_height
    const heights = confirmed
      .map((t) => t.block_height)
      .filter((h): h is number => typeof h === "number" && Number.isInteger(h) && h > 0);
    if (heights.length === 0) {
      throw new Error(`DOGE UTXO 分页中断（hasMore=true 但缺少 block_height 游标），拒绝使用不完整集合`);
    }
    const minHeight = Math.min(...heights);
    if (beforeHeight !== undefined && minHeight >= beforeHeight) {
      throw new Error(`DOGE UTXO 分页游标未前进（before=${beforeHeight} → ${minHeight}），拒绝使用不完整集合`);
    }
    if (addedOnPage === 0 && confirmed.length === 0) {
      throw new Error(`DOGE UTXO 分页返回空页但 hasMore=true，拒绝使用不完整集合`);
    }
    beforeHeight = minHeight;
  }

  throw new Error(`DOGE UTXO 超过最大分页上限（${maxPages} 页），仍有未拉取记录，拒绝使用不完整集合`);
}

interface DogeRawTxResp {
  hash?: string;
  hex?: string;
}

/**
 * 拉取前序 DOGE 原始交易 hex，并立即校验 reverse(sha256d(raw)) === txid。
 * 同一 txid 在同一批次内通过 cache 去重，避免重复消耗 BlockCypher 100 req/hr 限额。
 */
export async function fetchDogeRawTx(
  txid: string,
  opts: {
    timeoutMs?: number;
    cache?: Map<string, string>;
    fetchJson?: <T>(url: string, timeoutMs: number) => Promise<T>;
  } = {},
): Promise<string> {
  const norm = txid.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(norm)) throw new Error(`DOGE txid 格式非法：${txid}`);
  const cached = opts.cache?.get(norm);
  if (cached) return cached;

  const timeoutMs = opts.timeoutMs ?? 20000;
  const getJson = opts.fetchJson ?? httpJson;
  const url = `${BASE}/txs/${norm}?includeHex=true${tokenQuery()}`;
  const data = await getJson<DogeRawTxResp>(url, timeoutMs);
  const hex = String(data?.hex ?? "").trim().toLowerCase();
  if (!hex || hex.length % 2 !== 0 || !/^[0-9a-f]+$/.test(hex)) {
    throw new Error(`数据源未返回前序交易 ${norm.slice(0, 12)}… 的合法原始 hex`);
  }
  const actual = legacyTxidFromRaw(hexToBytes(hex));
  if (actual !== norm) {
    throw new Error(`前序交易 ${norm} 校验失败：原始 hex 双哈希为 ${actual}`);
  }
  opts.cache?.set(norm, hex);
  return hex;
}

/**
 * 广播原始交易，返回 txid。
 * BlockCypher 的 push 对已在 mempool 的交易会返回 400 + "already exists"——这不算失败，
 * 但调用方必须看到原文，所以这里把响应体一起抛出来。
 */
export async function broadcastDoge(hex: string, timeoutMs = 30000): Promise<string> {
  const token = process.env.BLOCKCYPHER_TOKEN?.trim();
  const url = token ? `${BASE}/txs/push?token=${encodeURIComponent(token)}` : `${BASE}/txs/push`;
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ tx: hex }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`DOGE 广播失败 HTTP ${res.status}: ${text.slice(0, 240)}`);
  let txid = "";
  try {
    txid = String((JSON.parse(text) as { hash?: string }).hash ?? "");
  } catch {
    txid = text.trim();
  }
  if (!/^[0-9a-f]{64}$/i.test(txid)) throw new Error(`DOGE 广播返回异常: ${text.slice(0, 160)}`);
  return txid;
}
