// 钱包笔记解析与跨笔记配对 —— 面向 Keplr/OKX 那种「一条笔记记一半」的截图/文本。
//
// 用户真实场景（2026-12）：一张截图里按账户排着
//   20  cosmos1...  flavor someone alpha clock stone air pigeon
//   21  cosmos1...  review duck try innocent same build grunt
// 每行只有 12 词助记词的一半；另一半在别的截图/笔记里。
//
// 本模块不做任何"猜测式"还原：
//   1. 把每份笔记按地址切成片段，片段内提取 BIP39 词（编号/说明自动忽略）；
//   2. 跨笔记两两组合片段，跑 stitch（排列 + 倒序/对调）；
//   3. 只报告能被笔记里**真实地址**派生命中的组合 —— 地址对不上的一律不猜。
// 全程离线、不写盘；明文只交给调用方决定是否显示。

import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import {
  extractBip39Words,
  matchExpectedAddress,
  stitchMnemonics,
  type StitchMatch,
} from "./stitch.js";

const VALID_LENGTHS = new Set([12, 15, 18, 21, 24]);

// 0x EVM / bc1 bech32 / cosmos 系 bech32（cosmos1、osmo1、juno1…）；大小写都认
const ADDRESS_RE = /(0x[0-9a-fA-F]{40}|bc1[02-9ac-hj-np-z]{11,87}|[a-z]{3,12}1[02-9ac-hj-np-z]{25,60})/g;

export interface NoteInput {
  /** 展示用标签（文件名 / 截图名） */
  label: string;
  text: string;
}

export interface NoteFragment {
  noteLabel: string;
  /** 同一份笔记内的片段序号（从 0 开始） */
  index: number;
  words: string[];
}

export interface NoteAddress {
  address: string;
  noteLabel: string;
}

export interface NoteMatch {
  mnemonic: string;
  match: StitchMatch;
  /** 组合来源：哪两份笔记的哪两段 */
  parts: { noteLabel: string; index: number; wordCount: number }[];
}

export interface StitchNotesOptions {
  maxAccountIndex?: number;
  passphrase?: string;
  /** 片段至少多少个词才参与配对，默认 3（过滤 "atom" 这类单词噪声） */
  minWords?: number;
  /** 最多尝试多少组片段配对，默认 2000 */
  maxPairs?: number;
}

export interface StitchNotesResult {
  fragments: NoteFragment[];
  addresses: NoteAddress[];
  pairsTried: number;
  /** 是否因 maxPairs 提前停止（真值时必须告诉用户，不能假装搜完了） */
  truncated: boolean;
  matches: NoteMatch[];
}

function normalizeAddress(a: string): string {
  return a.toLowerCase();
}

/** 提取笔记里的钱包地址（去重，保留首次出现的写法） */
export function extractAddresses(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const m of text.matchAll(ADDRESS_RE)) {
    const value = m[1];
    const key = normalizeAddress(value);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(value);
  }
  return out;
}

/**
 * 把一份笔记切成词片段：地址是主分隔符；每段再按行切一层。
 *
 * 为什么要按行再切：另一半笔记常常没有地址，只是每行 6 个词排着。
 * 只按地址切会把 3 行粘成 18 词，和 6 词片段凑不出 12 词助记词。
 * 段级片段也保留 —— 助记词在一行里折行时，靠段级片段仍能拼回。
 */
export function extractWordFragments(text: string, minWords = 3): string[][] {
  const segments: string[] = [];
  let last = 0;
  for (const m of text.matchAll(ADDRESS_RE)) {
    segments.push(text.slice(last, m.index));
    last = (m.index ?? 0) + m[0].length;
  }
  segments.push(text.slice(last));

  const out: string[][] = [];
  const seen = new Set<string>();
  const push = (words: string[]) => {
    if (words.length < minWords) return;
    const key = words.join(" ");
    if (seen.has(key)) return;
    seen.add(key);
    out.push(words);
  };

  for (const seg of segments) {
    const lines = seg.split(/\r?\n/);
    for (const line of lines) push(extractBip39Words(line));
    if (lines.length > 1) push(extractBip39Words(seg));
  }
  return out;
}

/**
 * 跨笔记配对：片段两两组合 → BIP39 校验 → 用笔记里的地址反查。
 * 只返回地址命中的组合；没有地址或地址对不上时返回空 matches（诚实为空）。
 */
export function stitchNoteTexts(notes: NoteInput[], opts: StitchNotesOptions = {}): StitchNotesResult {
  const minWords = Math.max(1, opts.minWords ?? 3);
  const maxPairs = Math.max(1, opts.maxPairs ?? 2000);
  const maxIndex = Math.max(0, opts.maxAccountIndex ?? 0);

  const fragments: NoteFragment[] = [];
  for (const note of notes) {
    extractWordFragments(note.text, minWords).forEach((words, index) => {
      fragments.push({ noteLabel: note.label, index, words });
    });
  }

  const addresses: NoteAddress[] = [];
  const addressSeen = new Set<string>();
  for (const note of notes) {
    for (const a of extractAddresses(note.text)) {
      const key = normalizeAddress(a).toLowerCase();
      if (addressSeen.has(key)) continue;
      addressSeen.add(key);
      addresses.push({ address: a, noteLabel: note.label });
    }
  }

  if (fragments.length === 0) {
    throw new Error("笔记里没提取到 BIP39 词片段；确认截图 OCR 成功、或文本里确实是英文助记词");
  }
  if (addresses.length === 0) {
    throw new Error("笔记里没找到钱包地址；至少要有一份笔记带着地址，才能用它反查唯一组合");
  }

  const matches: NoteMatch[] = [];
  const matchSeen = new Set<string>();
  let pairsTried = 0;
  let truncated = false;

  const tryMnemonic = (mnemonic: string, parts: NoteFragment[]) => {
    for (const a of addresses) {
      const hit = matchExpectedAddress(mnemonic, a.address, {
        maxAccountIndex: maxIndex,
        passphrase: opts.passphrase,
      });
      if (!hit) continue;
      const key = `${mnemonic}|${normalizeAddress(hit.address)}|${hit.accountIndex}`;
      if (matchSeen.has(key)) continue;
      matchSeen.add(key);
      matches.push({
        mnemonic,
        match: hit,
        parts: parts.map((p) => ({ noteLabel: p.noteLabel, index: p.index, wordCount: p.words.length })),
      });
    }
  };

  // 0) 单段就是完整助记词（12/15/18/21/24 词）的情况
  for (const f of fragments) {
    if (!VALID_LENGTHS.has(f.words.length)) continue;
    const mnemonic = f.words.join(" ");
    if (!validateMnemonic(mnemonic, wordlist)) continue;
    tryMnemonic(mnemonic, [f]);
  }

  // 1) 两段组合（同一份笔记内的两段也允许：OCR 可能把两半放在一张图里）
  outer: for (let i = 0; i < fragments.length; i++) {
    for (let j = i + 1; j < fragments.length; j++) {
      const a = fragments[i];
      const b = fragments[j];
      const total = a.words.length + b.words.length;
      if (!VALID_LENGTHS.has(total) || total > 24) continue;

      if (pairsTried >= maxPairs) {
        truncated = true;
        break outer;
      }
      pairsTried++;

      const res = stitchMnemonics(
        [
          { label: `${a.noteLabel}#${a.index}`, text: a.words.join(" ") },
          { label: `${b.noteLabel}#${b.index}`, text: b.words.join(" ") },
        ],
        { maxCandidatesReported: 40 },
      );
      for (const c of res.candidates) tryMnemonic(c.mnemonic, [a, b]);
    }
  }

  return { fragments, addresses, pairsTried, truncated, matches };
}
