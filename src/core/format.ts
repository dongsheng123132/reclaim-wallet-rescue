// 输入格式识别 —— 把用户粘进来的乱七八糟文本分流到正确处理器
// 全程离线，不联网。

import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { normalizeMnemonic } from "./derive.js";
import { allWordsInList } from "./recover.js";

export type DetectedKind =
  | "mnemonic-valid" // 合法助记词，可直接推导
  | "mnemonic-scrambled" // 词都在表内但校验不过（可能倒序/乱序，走 recover）
  | "privkey-hex" // 64 位 16 进制私钥
  | "privkey-wif" // Bitcoin WIF 私钥
  | "unknown";

export interface Detection {
  kind: DetectedKind;
  wordCount?: number;
  note: string;
}

const BIP39_WORDS = new Set(wordlist);

/**
 * 从"一行里混着中文标注"的笔记里切出助记词。
 *
 * 真实场景（2026-12-01）：用户把 12 个英文词和一句中文备注写在同一行，例如
 * `walnut slide … g 这是 OKX 的钱包，先别动`。整行丢给 normalizeMnemonic 会多出词、
 * 校验和不过，于是被误判成"残缺助记词"。
 *
 * 做法：只留 ASCII 字母词 → 按 BIP39 词表过滤 → 从长到短试 24/21/18/15/12 词前缀，
 * 第一个通过校验和的就是它。都不通过返回 null（不猜、不硬凑）。
 */
export function extractMnemonicFromText(text: string): string | null {
  const tokens = text.toLowerCase().match(/[a-z]+/g);
  if (!tokens) return null;
  const words = tokens.filter((w) => BIP39_WORDS.has(w));
  if (words.length < 12) return null;
  for (const len of [24, 21, 18, 15, 12]) {
    if (words.length < len) continue;
    const phrase = words.slice(0, len).join(" ");
    if (validateMnemonic(phrase, wordlist)) return phrase;
  }
  return null;
}

export function detect(input: string): Detection {
  const raw = input.trim();
  if (!raw) return { kind: "unknown", note: "空输入" };

  // 16 进制私钥
  if (/^(0x)?[0-9a-fA-F]{64}$/.test(raw)) {
    return { kind: "privkey-hex", note: "64 位 16 进制私钥" };
  }

  // WIF：主网压缩私钥以 K/L 开头(52 位)，非压缩以 5 开头(51 位)，base58 字符集
  if (/^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(raw)) {
    return { kind: "privkey-wif", note: "疑似 Bitcoin WIF 私钥" };
  }

  // 助记词
  const norm = normalizeMnemonic(raw);
  const words = norm.split(" ").filter(Boolean);
  const wc = words.length;
  if ([12, 15, 18, 21, 24].includes(wc)) {
    if (validateMnemonic(norm, wordlist)) {
      return { kind: "mnemonic-valid", wordCount: wc, note: `合法 BIP39 助记词（${wc} 词）` };
    }
    if (allWordsInList(norm)) {
      return {
        kind: "mnemonic-scrambled",
        wordCount: wc,
        note: `词都在 BIP39 表内但校验不过（${wc} 词）——顺序可能被打乱，可尝试 recover 还原`,
      };
    }
    return {
      kind: "unknown",
      wordCount: wc,
      note: `${wc} 个词，但有词不在 BIP39 表内（可能拼写错误或不是英文助记词）`,
    };
  }

  return { kind: "unknown", note: "无法识别（既不像助记词，也不像 16 进制/WIF 私钥）" };
}


/**
 * 从整篇笔记里解析出**所有**助记词。
 *
 * 真实笔记长这样（2026-12-01 用户的原文件）：
 *   congress enjoy … ocean
 *   ==这个是钱的，有 5 个子账号，33VaAjt5…           ← 助记词后面跟中文标注
 *   1.cup  2.casino  3.clutch … 12.parade            ← 每行一个"编号.词"，顺序被打乱
 *
 * 所以两条路都要走：
 *   ① 逐行切（自动去掉尾部中文/英文注释）；
 *   ② 收集 "编号.词" 行，按编号重排后校验（这就是"打乱的助记词"）。
 * 解析不出来就返回空数组——不猜、不补词。
 */
export function extractMnemonicsFromNote(text: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const push = (m: string | null | undefined) => {
    if (!m) return;
    if (seen.has(m)) return;
    seen.add(m);
    out.push(m);
  };

  /** 只接受"恰好 12/15/18/21/24 个 BIP39 词"的序列并校验。
   *  不用滑动窗口：那样会把两条相邻助记词的头尾拼在一起，
   *  偶然通过校验和（1/4096）× 多窗口 ≈ 必然出假助记词（2026-12-01 测试逮到）。*/
  const acceptExact = (words: string[]) => {
    if (![12, 15, 18, 21, 24].includes(words.length)) return null;
    const phrase = words.join(" ");
    return validateMnemonic(phrase, wordlist) ? phrase : null;
  };

  const bip39Words = (t: string) => (t.toLowerCase().match(/[a-z]+/g) ?? []).filter((w) => BIP39_WORDS.has(w));
  const lines = text.split(/\r?\n/);

  // ① 逐行：整行恰好 N 个 BIP39 词（注释里的中英文字符会被过滤掉，不影响计数）
  for (const line of lines) push(acceptExact(bip39Words(line)));

  // ② 段落：助记词被拆成两三行写时，整段的词数恰好是 N
  for (const para of text.split(/\r?\n\s*\r?\n/)) push(acceptExact(bip39Words(para)));

  // ③ 编号块：按段收集（同一篇里可能有好几段；段内按编号重排）
  const blocks: Map<number, string>[] = [];
  let cur = new Map<number, string>();
  for (const line of lines) {
    const mm = line.trim().match(/^(\d{1,2})\s*[.、)]\s*([a-zA-Z]{3,8})$/);
    if (!mm) continue;
    const n = Number(mm[1]);
    if (cur.has(n) || (n === 1 && cur.size >= 12)) {
      blocks.push(cur);
      cur = new Map<number, string>();
    }
    cur.set(n, mm[2].toLowerCase());
  }
  if (cur.size > 0) blocks.push(cur);

  for (const block of blocks) {
    if (block.size < 12) continue;
    const sorted = [...block.entries()].sort((a, b) => a[0] - b[0]).map((e) => e[1]);
    for (const len of [24, 21, 18, 15, 12]) {
      if (sorted.length < len) continue;
      const phrase = acceptExact(sorted.slice(0, len));
      if (phrase) {
        push(phrase);
        break;
      }
    }
  }

  return out;
}
