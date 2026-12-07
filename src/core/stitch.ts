// 分段助记词拼接 / 乱序还原 —— 面向"一半记在这、一半记在那里"的老钱包。
//
// 真实场景（2026-12 用户案例）：撸毛时代的助记词被拆成 6+6 词存在不同笔记里，
// 还有整体倒序、前后半段对调、截断旋转等人工混淆。BIP39 自带校验和：
// 12 个词任意排列只有约 1/16 能通过校验，再叠加**已知地址反查**就能唯一确定原文。
//
// 本模块的输入是若干段文本（每段可以夹杂编号、地址、说明），输出通过校验的组合；
// 给出 expect 地址时，按 ETH/BTC(segwit/nested/taproot/legacy)/SOL/COSMOS 派生比对，
// 命中即返回（通常唯一）。全程离线、不写盘；调用方负责决定是否展示/保存明文。
//
// 覆盖范围（诚实说明）：
//   - 分段顺序：所有排列（≤6 段，6! = 720）；
//   - 段内顺序：整体倒序、前后半段对调、截断旋转、相邻两两交换（复用 recover 的变换）；
//   - 不覆盖：段内任意乱序（479M 级排列，不做暴力搜索——这不是助记词暴力查找器）。

import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { mnemonicToAddresses } from "./derive.js";
import { buildWordTransforms } from "./recover.js";
import type { DerivedAddresses } from "./types.js";

const WORD_SET = new Set<string>(wordlist);
const VALID_LENGTHS = new Set([12, 15, 18, 21, 24]);

/** 派生地址字段的固定顺序，保证报告稳定 */
export const ADDRESS_KINDS = [
  "eth",
  "btcSegwit",
  "btcNested",
  "btcTaproot",
  "btcLegacy",
  "sol",
  "cosmos",
] as const;

export type AddressKind = (typeof ADDRESS_KINDS)[number];

/** bech32 / hex 地址大小写不敏感；base58 地址大小写敏感 */
const CASE_INSENSITIVE_KINDS = new Set<AddressKind>(["eth", "btcSegwit", "btcTaproot", "cosmos"]);

export interface StitchPart {
  /** 展示用标签（文件名 / 分段序号） */
  label: string;
  /** 原始文本（可以夹杂地址、编号、说明） */
  text: string;
}

export interface StitchMatch {
  addressKind: AddressKind;
  address: string;
  accountIndex: number;
}

export interface StitchCandidate {
  /** 分段排列，例如 "A → B" */
  order: string;
  /** 词序变换标签 */
  transform: string;
  mnemonic: string;
  match?: StitchMatch;
}

export interface StitchOptions {
  /** 已知地址：用派生地址反查唯一组合（支持 ETH/BTC 各类型/SOL/COSMOS） */
  expect?: string;
  passphrase?: string;
  /** 最高账户序号（含），默认 0；Keplr 的第 N 个账户对应 index N-1 */
  maxAccountIndex?: number;
  /** 最多允许几段，默认 6（720 种排列） */
  maxParts?: number;
  /** 是否尝试段内旋转/对调等变换，默认 true */
  includeTransforms?: boolean;
  /** 报告里最多列多少个未匹配候选，默认 20 */
  maxCandidatesReported?: number;
}

export interface StitchResult {
  parts: { label: string; wordCount: number }[];
  totalWords: number;
  /** 通过 BIP39 校验的总数（不受报告截断影响） */
  validCount: number;
  candidates: StitchCandidate[];
  matches: StitchCandidate[];
  /** 派生地址比对次数（性能/预算可观测） */
  derivations: number;
  truncated: boolean;
}

/** 从任意文本里提取 BIP39 词（保留顺序，过滤地址/编号/说明） */
export function extractBip39Words(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/[^a-z]+/g, " ")
    .split(" ")
    .filter((w) => WORD_SET.has(w));
}

/** 用已知地址校验一个助记词；返回命中的地址与账户序号，未命中返回 null */
export function matchExpectedAddress(
  mnemonic: string,
  expected: string,
  opts: { maxAccountIndex?: number; passphrase?: string } = {},
): StitchMatch | null {
  const exp = expected.trim();
  const expLower = exp.toLowerCase();
  const maxIndex = Math.max(0, opts.maxAccountIndex ?? 0);
  for (let i = 0; i <= maxIndex; i++) {
    const addrs = mnemonicToAddresses(mnemonic, { accountIndex: i, passphrase: opts.passphrase });
    for (const kind of ADDRESS_KINDS) {
      const value = addrs[kind as keyof DerivedAddresses];
      const hit = CASE_INSENSITIVE_KINDS.has(kind)
        ? value.toLowerCase() === expLower
        : value === exp;
      if (hit) return { addressKind: kind, address: value, accountIndex: i };
    }
  }
  return null;
}

function permutations<T>(items: T[]): T[][] {
  if (items.length <= 1) return [items.slice()];
  const out: T[][] = [];
  const used = new Array(items.length).fill(false) as boolean[];
  const cur: T[] = [];
  const walk = () => {
    if (cur.length === items.length) {
      out.push(cur.slice());
      return;
    }
    for (let i = 0; i < items.length; i++) {
      if (used[i]) continue;
      used[i] = true;
      cur.push(items[i]);
      walk();
      cur.pop();
      used[i] = false;
    }
  };
  walk();
  return out;
}

/**
 * 拼接分段并还原乱序，返回通过 BIP39 校验的组合。
 * 传了 expect 时命中地址即停止（通常 1 个组合），并把命中放在 matches。
 */
export function stitchMnemonics(parts: StitchPart[], opts: StitchOptions = {}): StitchResult {
  const maxParts = opts.maxParts ?? 6;
  const includeTransforms = opts.includeTransforms ?? true;
  const maxReported = opts.maxCandidatesReported ?? 20;
  const maxIndex = Math.max(0, opts.maxAccountIndex ?? 0);

  if (parts.length === 0) throw new Error("至少需要一段助记词文本");
  if (parts.length > maxParts) {
    throw new Error(
      `分段太多（${parts.length} 段），最多 ${maxParts} 段；请先合并明显属于同一段的文本（最多 ${maxParts}! = ${Array.from({ length: maxParts }, (_, i) => i + 1).reduce((a, b) => a * b, 1)} 种排列）`,
    );
  }

  const cleaned = parts.map((p) => ({ label: p.label, words: extractBip39Words(p.text) }));
  for (const p of cleaned) {
    if (p.words.length === 0) throw new Error(`分段「${p.label}」里没有 BIP39 词`);
    if (p.words.length > 24) {
      throw new Error(`分段「${p.label}」提取到 ${p.words.length} 个 BIP39 词（超过 24），请先删掉说明文字`);
    }
  }
  const totalWords = cleaned.reduce((sum, p) => sum + p.words.length, 0);
  if (!VALID_LENGTHS.has(totalWords)) {
    throw new Error(
      `所有分段共 ${totalWords} 个 BIP39 词，合法助记词长度应为 12/15/18/21/24；可能还有一段没找到，或说明文字里混入了 BIP39 单词`,
    );
  }

  const expected = opts.expect?.trim();
  const expectedLower = expected?.toLowerCase();
  const candidates: StitchCandidate[] = [];
  const matches: StitchCandidate[] = [];
  const seen = new Set<string>();
  let validCount = 0;
  let derivations = 0;
  let truncated = false;

  const consider = (words: string[], order: string, transform: string) => {
    if (matches.length > 0) return;
    const mnemonic = words.join(" ");
    if (seen.has(mnemonic)) return;
    if (!validateMnemonic(mnemonic, wordlist)) return;
    seen.add(mnemonic);
    validCount++;
    const cand: StitchCandidate = { order, transform, mnemonic };
    if (expected && expectedLower) {
      const match = matchExpectedAddress(mnemonic, expected, {
        maxAccountIndex: maxIndex,
        passphrase: opts.passphrase,
      });
      derivations += maxIndex + 1;
      if (match) {
        cand.match = match;
        matches.push(cand);
        return;
      }
    }
    if (candidates.length < maxReported) candidates.push(cand);
    else truncated = true;
  };

  // 1) 分段顺序的所有排列；每段内部顺序保持不变
  for (const order of permutations(cleaned)) {
    if (matches.length > 0) break;
    const words = order.flatMap((p) => p.words);
    const label = order.map((p) => p.label).join(" → ");
    consider(words, label, "as-is");
    consider([...words].reverse(), label, "reversed（整体倒序）");
    if (words.length % 2 === 0) {
      consider(
        [...words.slice(words.length / 2), ...words.slice(0, words.length / 2)],
        label,
        "swap-halves（前后半段对调）",
      );
    }
  }

  // 2) 按用户给的原始顺序，再尝试旋转/两两交换等常见人工变换
  if (includeTransforms && matches.length === 0) {
    const natural = cleaned.flatMap((p) => p.words);
    const label = cleaned.map((p) => p.label).join(" → ");
    for (const t of buildWordTransforms(totalWords, { extended: false })) {
      if (matches.length > 0) break;
      consider(t.apply(natural), label, t.label);
    }
  }

  return {
    parts: cleaned.map((p) => ({ label: p.label, wordCount: p.words.length })),
    totalWords,
    validCount,
    candidates,
    matches,
    derivations,
    truncated,
  };
}
