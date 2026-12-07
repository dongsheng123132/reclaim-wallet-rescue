// 退休钱包空投观察清单（Watch-List）—— 冷侧，永不联网
//
// 从「已在内存中解密」的金库提取一份**无密钥**的公开观察清单：
//   - 输出类型（WatchListEntry）里根本没有 secret 字段；
//   - 落盘前再做一次敏感键断言，宁可不写也不把密钥写出去；
//   - 唯一额外的信息是地址补全，只做纯本地推导（derive.ts），不碰任何网络。
//
// 这份清单是给空投查询站 / 浏览器只读使用的：里面只有标签、状态、公开地址与备注。

import { renameSync, writeFileSync } from "node:fs";
import {
  hexPrivkeyToBytes,
  mnemonicToAddresses,
  normalizeMnemonic,
  privkeyToAddresses,
  wifIsCompressed,
  wifToBytes,
} from "./derive.js";
import type {
  VaultData,
  VaultSubAccount,
  VaultWallet,
  WalletStatus,
  WatchListEntry,
  WatchListFile,
  WatchListSubAccount,
} from "./types.js";

const STATUSES: readonly WalletStatus[] = ["active", "retired-exposed", "gas-station"];

/** 助记词能本地推导出的全部链键（与 DerivedAddresses 一致） */
const MNEMONIC_CHAINS = [
  "eth",
  "btcSegwit",
  "btcNested",
  "btcTaproot",
  "btcLegacy",
  "sol",
  "cosmos",
] as const;
/** 私钥只能推导 secp256k1 系地址（无 SOL） */
const PRIVKEY_CHAINS = ["eth", "btcSegwit", "btcNested", "btcTaproot", "btcLegacy", "cosmos"] as const;

function normalizeStatus(value: unknown, fallback: WalletStatus = "active"): WalletStatus {
  return typeof value === "string" && (STATUSES as readonly string[]).includes(value)
    ? (value as WalletStatus)
    : fallback;
}

/** EVM 地址（0x + 40 hex）大小写不敏感；其余链（base58/bech32）本身大小写敏感 */
function isEvmAddress(value: string): boolean {
  return /^0x[0-9a-fA-F]{40}$/.test(value.trim());
}

/** 去重 / 比对用的地址键 */
function addressKey(value: string): string {
  const v = value.trim();
  return isEvmAddress(v) ? v.toLowerCase() : v;
}

function copyAddresses(input: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!input || typeof input !== "object") return out;
  for (const [chain, value] of Object.entries(input as Record<string, unknown>)) {
    if (!chain || typeof value !== "string") continue;
    const address = value.trim();
    // 地址不该含空白；空值与畸形的值直接丢弃（观察清单宁缺毋滥）
    if (!address || /\s/.test(address)) continue;
    out[chain] = address;
  }
  return out;
}

function copySubAccounts(input: unknown): WatchListSubAccount[] {
  if (!Array.isArray(input)) return [];
  const out: WatchListSubAccount[] = [];
  for (const item of input as VaultSubAccount[]) {
    if (!item || typeof item !== "object") continue;
    const chain = typeof item.chain === "string" ? item.chain.trim() : "";
    const address = typeof item.address === "string" ? item.address.trim() : "";
    if (!chain || !address || /\s/.test(address)) continue;
    if (!Number.isInteger(item.index) || item.index < 0) continue;
    const sub: { chain: string; index: number; address: string; note?: string } = {
      chain,
      index: item.index,
      address,
    };
    if (typeof item.note === "string" && item.note.length > 0) sub.note = item.note;
    out.push(sub);
  }
  return out;
}

/**
 * 纯本地推导地址（只为补全缺失的链；绝无网络）。
 * 金库里的 secret 可能是不合法的历史脏数据：失败就当没有，不抛错。
 */
function deriveAddressesLocally(wallet: VaultWallet): Record<string, string> {
  const secret = typeof wallet.secret === "string" ? wallet.secret.trim() : "";
  if (!secret) return {};
  try {
    if (wallet.kind === "mnemonic") {
      const derived = mnemonicToAddresses(normalizeMnemonic(secret));
      const out: Record<string, string> = {};
      for (const chain of MNEMONIC_CHAINS) out[chain] = derived[chain];
      return out;
    }
    if (wallet.kind === "privkey") {
      const isHex = /^(?:0x)?[0-9a-fA-F]{64}$/.test(secret);
      const bytes = isHex ? hexPrivkeyToBytes(secret) : wifToBytes(secret);
      try {
        // 非压缩 WIF 的传统地址必须用非压缩公钥推导，否则推出来不是钱所在的那个地址
        const derived = privkeyToAddresses(bytes, {
          uncompressed: !isHex && !wifIsCompressed(secret),
        });
        const out: Record<string, string> = {};
        for (const chain of PRIVKEY_CHAINS) out[chain] = derived[chain];
        return out;
      } finally {
        bytes.fill(0);
      }
    }
  } catch {
    // 校验和不过 / 格式不对 —— 观察清单不需要它
  }
  return {};
}

/**
 * 补全缺失的链地址。
 *
 * 只在两种情况下采用推导结果：
 *   1. 金库记录里一个地址都没有 —— 推导是唯一线索；
 *   2. 已记录的地址与本钱包的推导结果**对得上** —— 说明记录的就是这个账户，
 *      这时补上同一账户的其它链是安全的。
 * 若记录的是第 N 个账户（N>0），默认路径（index 0）推出来的地址对不上，
 * 宁可留空也不把别的账户地址写进观察清单（否则空投查询会误判）。
 */
function supplementAddresses(wallet: VaultWallet, existing: Record<string, string>): Record<string, string> {
  const recorded = Object.keys(existing);
  if (recorded.length === 0) return deriveAddressesLocally(wallet);

  // 已记录链是否已经齐全？齐全就不必付出 PBKDF2 的推导代价
  const candidates = wallet.kind === "mnemonic" ? MNEMONIC_CHAINS : PRIVKEY_CHAINS;
  if (candidates.every((chain) => typeof existing[chain] === "string")) return existing;

  const derived = deriveAddressesLocally(wallet);
  if (Object.keys(derived).length === 0) return existing;

  const overlap = recorded.filter((chain) => typeof derived[chain] === "string");
  if (overlap.length === 0) return existing;
  // 任一已记录地址与推导不符 => 记录的不是这个默认账户，放弃补全
  if (!overlap.every((chain) => addressKey(existing[chain]) === addressKey(derived[chain]))) return existing;

  // 已记录的地址优先，推导只填空缺
  return { ...derived, ...existing };
}

function entryFromWallet(wallet: VaultWallet, fallbackIndex: number): WatchListEntry {
  const id =
    typeof wallet.id === "string" && wallet.id.trim().length > 0 ? wallet.id.trim() : `wallet-${fallbackIndex + 1}`;
  const label =
    typeof wallet.label === "string" && wallet.label.trim().length > 0 ? wallet.label.trim() : id;

  // 旧记录只有 gasStation: true，没有 status —— 保持语义兼容
  const statusFallback: WalletStatus = wallet.gasStation === true ? "gas-station" : "active";
  const status = normalizeStatus(wallet.status, statusFallback);

  const addresses = supplementAddresses(wallet, copyAddresses(wallet.addresses));
  const activeSubAccounts = copySubAccounts(wallet.activeSubAccounts);
  const hasSourceTag = typeof wallet.sourceTag === "string" && wallet.sourceTag.trim().length > 0;
  const hasNotes = typeof wallet.notes === "string";

  return {
    id,
    label,
    status,
    airdropWatch: typeof wallet.airdropWatch === "boolean" ? wallet.airdropWatch : true,
    ...(hasSourceTag ? { sourceTag: wallet.sourceTag!.trim() } : {}),
    addresses,
    ...(activeSubAccounts.length > 0 ? { activeSubAccounts } : {}),
    ...(hasNotes ? { notes: wallet.notes } : {}),
    createdAt: typeof wallet.createdAt === "string" ? wallet.createdAt : "",
  };
}

/** 外部观察条目：按与金库条目相同的规则消毒并补齐默认值 */
function normalizeExtraEntry(raw: WatchListEntry, fallbackIndex: number): WatchListEntry | null {
  if (!raw || typeof raw !== "object") return null;
  const addresses = copyAddresses(raw.addresses);
  if (Object.keys(addresses).length === 0) return null; // 没有地址的观察条目无从查询

  const id =
    typeof raw.id === "string" && raw.id.trim().length > 0 ? raw.id.trim() : `external-${fallbackIndex + 1}`;
  const label =
    typeof raw.label === "string" && raw.label.trim().length > 0 ? raw.label.trim() : id;
  const activeSubAccounts = copySubAccounts(raw.activeSubAccounts);
  const hasSourceTag = typeof raw.sourceTag === "string" && raw.sourceTag.trim().length > 0;
  const hasNotes = typeof raw.notes === "string";

  return {
    id,
    label,
    status: normalizeStatus(raw.status),
    airdropWatch: typeof raw.airdropWatch === "boolean" ? raw.airdropWatch : true,
    ...(hasSourceTag ? { sourceTag: raw.sourceTag!.trim() } : {}),
    addresses,
    ...(activeSubAccounts.length > 0 ? { activeSubAccounts } : {}),
    ...(hasNotes ? { notes: raw.notes } : {}),
    createdAt: typeof raw.createdAt === "string" ? raw.createdAt : "",
  };
}

function registerAddresses(entry: WatchListEntry, into: Set<string>): void {
  for (const address of Object.values(entry.addresses)) into.add(addressKey(address));
  for (const sub of entry.activeSubAccounts ?? []) into.add(addressKey(sub.address));
}

/**
 * 从内存金库构建观察清单。
 *
 * @param vault 已解密的金库对象（只读，不会被修改）
 * @param extra 额外的外部观察条目；与已有条目地址重复的会被跳过（按地址去重）
 */
export function buildWatchList(vault: VaultData, extra?: readonly WatchListEntry[]): WatchListFile {
  const wallets = Array.isArray(vault?.wallets) ? vault.wallets : [];
  const entries: WatchListEntry[] = wallets.map((wallet, i) => entryFromWallet(wallet, i));

  const known = new Set<string>();
  for (const entry of entries) registerAddresses(entry, known);

  for (const raw of extra ?? []) {
    const normalized = normalizeExtraEntry(raw, entries.length);
    if (!normalized) continue;
    const addresses = Object.values(normalized.addresses);
    if (addresses.some((address) => known.has(addressKey(address)))) continue;
    entries.push(normalized);
    registerAddresses(normalized, known);
  }

  return { version: 1, generatedAt: new Date().toISOString(), entries };
}

/**
 * 按地址反查观察条目（同时检索 addresses 与 activeSubAccounts）。
 * EVM 地址大小写不敏感；其它链精确匹配（trim 后）。
 */
export function findWatchEntryByAddress(
  list: WatchListFile,
  address: string,
): { entry: WatchListEntry; matchedField: string } | null {
  const raw = typeof address === "string" ? address.trim() : "";
  if (!raw) return null;
  const evm = isEvmAddress(raw) ? raw.toLowerCase() : null;

  const matches = (value: string): boolean => {
    const v = value.trim();
    if (evm && isEvmAddress(v)) return v.toLowerCase() === evm;
    return v === raw;
  };

  for (const entry of list?.entries ?? []) {
    for (const [chain, value] of Object.entries(entry.addresses)) {
      if (matches(value)) return { entry, matchedField: `addresses.${chain}` };
    }
    const subs = entry.activeSubAccounts ?? [];
    for (let i = 0; i < subs.length; i++) {
      if (matches(subs[i].address)) return { entry, matchedField: `activeSubAccounts[${i}].address` };
    }
  }
  return null;
}

/** CSV 单元格：始终加引号、双引号翻倍，并挡住公式注入（= + - @ 开头会被 Excel 执行） */
function csvCell(value: string | number): string {
  let text = String(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}

const CSV_HEADER = ["label", "status", "sourceTag", "chain", "index", "address", "note"] as const;

/**
 * 导出供空投查询站使用的只读 CSV。
 * 每条地址一行；子账户的 index 为账户序号，顶层地址的 index 为空。
 * 注意：这里不做 airdropWatch 过滤（调用方按需自己筛），JSON 才是完整事实源。
 */
export function renderWatchListCsv(list: WatchListFile): string {
  const lines: string[] = [CSV_HEADER.join(",")];

  for (const entry of list?.entries ?? []) {
    for (const chain of Object.keys(entry.addresses).sort()) {
      lines.push(
        [
          csvCell(entry.label),
          csvCell(entry.status),
          csvCell(entry.sourceTag ?? ""),
          csvCell(chain),
          csvCell(""),
          csvCell(entry.addresses[chain]),
          csvCell(entry.notes ?? ""),
        ].join(","),
      );
    }
    for (const sub of entry.activeSubAccounts ?? []) {
      lines.push(
        [
          csvCell(entry.label),
          csvCell(entry.status),
          csvCell(entry.sourceTag ?? ""),
          csvCell(sub.chain),
          csvCell(sub.index),
          csvCell(sub.address),
          csvCell(sub.note ?? entry.notes ?? ""),
        ].join(","),
      );
    }
  }

  return `${lines.join("\n")}\n`;
}

/** 绝不允许出现在观察清单键名里的敏感词（小写比较） */
const FORBIDDEN_KEYS = new Set([
  "secret",
  "secrets",
  "mnemonic",
  "mnemonics",
  "privkey",
  "privkeys",
  "privatekey",
  "private_key",
  "privatekeys",
  "seed",
  "seedphrase",
  "seed_phrase",
]);

const FORBIDDEN_TEXT = /"(?:secret|secrets|mnemonic|privkey|privatekey|private_key|seed|seedphrase|seed_phrase)"\s*:/i;

function assertNoSecretFields(value: unknown, path = "$"): void {
  if (Array.isArray(value)) {
    value.forEach((item, i) => assertNoSecretFields(item, `${path}[${i}]`));
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_KEYS.has(key.toLowerCase())) {
      throw new Error(`拒绝写入观察清单：${path}.${key} 是敏感字段（观察清单只能含公开地址）`);
    }
    assertNoSecretFields(child, `${path}.${key}`);
  }
}

/**
 * 原子写入观察清单（先写 .tmp，mode 0o600，再 rename）。
 * 写盘前双重断言：对象里没有敏感键，序列化文本里也没有 `"secret":` 一类键。
 */
export function saveWatchListFile(filePath: string, list: WatchListFile): void {
  assertNoSecretFields(list);
  const text = JSON.stringify(list, null, 2);
  if (FORBIDDEN_TEXT.test(text)) {
    throw new Error("拒绝写入观察清单：序列化结果里出现了敏感字段，已中止");
  }
  const tmp = `${filePath}.tmp`;
  writeFileSync(tmp, text, { encoding: "utf8", mode: 0o600 });
  renameSync(tmp, filePath);
}
