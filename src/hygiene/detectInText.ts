// 文本内的密钥检测 —— 在"一段文本"里找助记词 / 私钥，且只回指纹，不回明文。
//
// 与 core/format.ts 的分工：
//   format.detect()  判断"用户粘进来的整段内容"是什么；
//   detectInText()   在一大段任意文本里**定位**可能的密钥（比如某个 .txt 的第 40 行）。
//
// 三个要点（多模型会审 R2/R7）：
//   1. 只回指纹（sha256 前 12 位），报告里永不出现明文，连首尾字符都不给；
//   2. 助记词用"连续 BIP39 词"滑窗，先算连续长度再校验，避免对全文逐词暴力校验；
//   3. 只报校验通过的助记词（mnemonic-valid）；"词都在表内但校验不过"默认不报，
//      否则一段正常英文文案会刷出一堆噪音（需要时显式开启）。
// 全程离线。

import { createHash } from "node:crypto";
import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";

export type SecretKind =
  | "mnemonic-valid"
  | "mnemonic-scrambled"
  | "privkey-hex"
  | "privkey-wif"
  | "xprv"
  | "keystore-json";

export interface SecretHit {
  kind: SecretKind;
  /** sha256(kind:明文) 前 12 位；可用于跨文件比对"是不是同一份密钥"，且不泄露明文 */
  fingerprint: string;
  /** 在传入文本中的字符偏移 */
  offset: number;
  /** 人类可读说明（不含明文） */
  detail: string;
  /**
   * 置信度。文件扫描最大的敌人是误报（sha256 / base64 / base58 ID 遍地都是），
   * 所以 64hex 与 WIF 必须有上下文佐证才算 high；助记词/xprv/keystore 自身特征强，直接 high。
   */
  confidence: Confidence;
}

export type Confidence = "high" | "low";

export interface DetectInTextOptions {
  /** 是否报告"词都在 BIP39 表内但校验不过"的疑似乱序助记词，默认 false */
  includeScrambled?: boolean;
}

const WORD_SET = new Set(wordlist);
const MNEMONIC_LENGTHS = [12, 15, 18, 21, 24] as const;

// 64 位 16 进制（允许 0x 前缀）
const HEX64_RE = /(?<![0-9a-fA-F])([0-9a-fA-F]{64})(?![0-9a-fA-F])/g;
// Bitcoin WIF：K/L 开头 52 位，或 5 开头 51 位
const WIF_RE = /(?<![1-9A-HJ-NP-Za-km-z])[5KL][1-9A-HJ-NP-Za-km-z]{50,51}(?![1-9A-HJ-NP-Za-km-z])/g;
// 扩展私钥
const XPRV_RE = /(?:xprv|yprv|zprv|tprv)[1-9A-HJ-NP-Za-km-z]{50,120}/g;

/**
 * keystore JSON 的字段结构（不是关键词出现）：
 *   "ciphertext": "<≥32 位十六进制密文>" 且 "kdf": "scrypt" | "pbkdf2"
 * 真实 Ethereum keystore v3 一定满足；源码/文档里引用这两个词不满足。
 */
const KEYSTORE_CIPHERTEXT_RE = /["']ciphertext["']\s*:\s*["'][0-9a-fA-F]{32,}["']/;
const KEYSTORE_KDF_RE = /["']kdf["']\s*:\s*["'](?:scrypt|pbkdf2)["']/i;
// 英文单词（助记词只能是 ASCII 字母）
const WORD_RE = /[A-Za-z]+/g;

/** 高置信上下文词：附近出现这些，说明这段 hex 很可能真的是密钥 */
const HIGH_CONTEXT = [
  "private key", "privatekey", "private_key", "privkey", "priv_key", "prvkey",
  "secret key", "secretkey", "secret_key", "secret", "mnemonic", "seed phrase",
  "seedphrase", "seed_phrase", "recovery phrase", "wallet key", "walletkey",
  "keystore", "passphrase", "私钥", "助记词", "密钥", "密匙", "钱包", "恢复短语",
];
/** 降置信上下文词：附近出现这些，说明大概率是哈希/编码数据，不是密钥 */
const LOW_CONTEXT = [
  "sha256", "sha1", "sha512", "md5", "digest", "checksum", "integrity", "hash",
  "base64", "woff2", "data:font", "txid", "blockhash", "block hash", "merkle",
  "bloom", "etag", "md5sum", "fingerprint", "signature",
];

/** 取命中位置前后的上下文，用于判断置信度 */
function contextOf(text: string, offset: number, span: number, radius = 120): string {
  const from = Math.max(0, offset - radius);
  const to = Math.min(text.length, offset + span + radius);
  return text.slice(from, to).toLowerCase();
}

function hasAny(haystack: string, needles: string[]): boolean {
  return needles.some((n) => haystack.includes(n));
}

/**
 * 裸 hex / WIF 的置信度判定。三档：
 *   - 附近有 sha256/md5/hash 一类词 → **low**（几乎肯定是哈希）
 *   - 附近有 private key/私钥 一类词 → **high**
 *   - **两者都没有 → high**
 *
 * 第三档曾经判 low，实测证明是错的：用户存私钥最典型的形态就是
 * "一个 txt 里孤零零一串 hex，什么都不写"（`0x0000…0001`）。
 * 判 low 会被默认隐藏 → 直接漏掉最该报的东西。
 * 而真正的哈希文件（如 package-lock、manifest）几乎总带着 sha256/integrity 字样，
 * 仍然会被正确降级。**漏报比噪音危险得多**，所以这里的默认值取"报"。
 */
function gradeByContext(context: string): Confidence {
  if (hasAny(context, LOW_CONTEXT)) return "low";
  return "high";
}

/** 指纹：只暴露 hash，不暴露任何明文字符 */
export function fingerprintOf(kind: string, plain: string): string {
  return createHash("sha256").update(`${kind}:${plain}`).digest("hex").slice(0, 12);
}

interface Token {
  word: string;
  offset: number;
  /** 与上一个词之间的原文片段。真助记词这里只有空白；代码里的 ["top","bottom"] 会有引号逗号 */
  gap: string;
}

function tokenize(text: string): Token[] {
  const out: Token[] = [];
  WORD_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  let prevEnd = 0;
  while ((m = WORD_RE.exec(text)) !== null) {
    out.push({
      word: m[0].toLowerCase(),
      offset: m.index,
      gap: text.slice(prevEnd, m.index),
    });
    prevEnd = m.index + m[0].length;
  }
  return out;
}

/** 找出文本里所有"连续 n 个 BIP39 词且校验通过"的窗口 */
function findMnemonics(text: string, includeScrambled: boolean): SecretHit[] {
  const tokens = tokenize(text);
  if (tokens.length < 12) return [];

  // runLen[i] = 从 i 开始连续多少个"词表内 + 与前词之间只有空白"的词。
  // gap 纯净这一条是关键：代码里的 ["top", "bottom"] 只夹标点，不该算连续助记词；
  // 真助记词/OCR 结果之间只有空格或换行。
  // 允许空白与"标签类"标点（冒号/等号/点/顿号/短横），但引号、逗号、分号、括号一律视为断裂：
  //   真文本  "助记词：legal winner ..."        -> 冒号，算连续
  //   代码里  ["top", "bottom", "left", ...]     -> 引号+逗号，算断裂（就是这类误报）
  const gapPure = tokens.map((t) => /^[\s:=：\-—.、\/]*$/.test(t.gap));

  // runLen[i] = 从第 i 个词开始，向后连续多少个词既在词表内、彼此之间 gap 又纯净。
  //
  // 关键：**起点词自己前面的 gap 不参与判定**。
  // 否则 JSON/带引号的场景全部漏报 —— 实测 `"mnemonic": "abandon abandon … about"`：
  // 前面那个 mnemonic 词与 abandon 之间隔着 `": "`（含引号），旧逻辑把这个引号算到
  // abandon 头上，整串 12 个词直接作废。而"助记词存在 JSON 字段里"恰恰是常见形态。
  const runLen = new Array<number>(tokens.length).fill(0);
  for (let i = tokens.length - 1; i >= 0; i--) {
    if (!WORD_SET.has(tokens[i].word)) {
      runLen[i] = 0;
      continue;
    }
    const next = i + 1;
    const nextOk = next < tokens.length && WORD_SET.has(tokens[next].word) && gapPure[next];
    runLen[i] = 1 + (nextOk ? (runLen[next] ?? 0) : 0);
  }

  const hits: SecretHit[] = [];
  let i = 0;
  while (i < tokens.length) {
    let matched = 0;
    for (const len of MNEMONIC_LENGTHS) {
      if ((runLen[i] ?? 0) < len) continue;
      const words = tokens.slice(i, i + len).map((t) => t.word);
      const candidate = words.join(" ");
      if (validateMnemonic(candidate, wordlist)) {
        hits.push({
          kind: "mnemonic-valid",
          fingerprint: fingerprintOf("mnemonic-valid", candidate),
          offset: tokens[i].offset,
          detail: `合法 BIP39 助记词（${len} 词）`,
          confidence: "high",
        });
        matched = len;
        break;
      }
      if (includeScrambled && len === 12) {
        // 只有 12 词恰好在表内、校验失败时才提一句；更长长度不重复报，避免同一位置刷屏
        hits.push({
          kind: "mnemonic-scrambled",
          fingerprint: fingerprintOf("mnemonic-scrambled", candidate),
          offset: tokens[i].offset,
          detail: "12 个词都在 BIP39 表内但校验不过（可能乱序/倒序）",
          confidence: "high",
        });
        matched = len;
        break;
      }
    }
    i += matched > 0 ? matched : 1;
  }
  return hits;
}

/**
 * 在一段文本里找出所有疑似密钥。
 * 返回结果按 offset 升序；同一份密钥（同指纹）只回一次。
 */
export function detectInText(text: string, opts: DetectInTextOptions = {}): SecretHit[] {
  if (!text) return [];
  const hits: SecretHit[] = [];

  HEX64_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = HEX64_RE.exec(text)) !== null) {
    hits.push({
      kind: "privkey-hex",
      fingerprint: fingerprintOf("privkey-hex", m[1].toLowerCase()),
      offset: m.index,
      detail: "64 位 16 进制私钥",
      confidence: gradeByContext(contextOf(text, m.index, m[0].length)),
    });
  }

  WIF_RE.lastIndex = 0;
  while ((m = WIF_RE.exec(text)) !== null) {
    hits.push({
      kind: "privkey-wif",
      fingerprint: fingerprintOf("privkey-wif", m[0]),
      offset: m.index,
      detail: "疑似 Bitcoin WIF 私钥",
      confidence: gradeByContext(contextOf(text, m.index, m[0].length)),
    });
  }

  XPRV_RE.lastIndex = 0;
  while ((m = XPRV_RE.exec(text)) !== null) {
    hits.push({
      kind: "xprv",
      fingerprint: fingerprintOf("xprv", m[0]),
      offset: m.index,
      detail: "扩展私钥（xprv/yprv/zprv/tprv）",
      confidence: "high",
    });
  }

  // keystore JSON：必须是真的字段结构，而不是"文本里同时出现过这两个词"。
  // 只看 includes("ciphertext") && includes("kdf") 会被检测器源码/文档引用误报：
  // AI 会话里贴一段 `text.includes("ciphertext")` 就会凭空多出一条 keystore 命中。
  // 真实 keystore 的 ciphertext 是长十六进制密文，kdf 只会是 scrypt / pbkdf2。
  const ciphertextMatch = KEYSTORE_CIPHERTEXT_RE.exec(text);
  if (ciphertextMatch && KEYSTORE_KDF_RE.test(text)) {
    const at = text.indexOf("ciphertext", ciphertextMatch.index);
    const atSafe = at >= 0 ? at : ciphertextMatch.index;
    hits.push({
      kind: "keystore-json",
      fingerprint: fingerprintOf("keystore-json", text.slice(Math.max(0, atSafe - 64), atSafe + 128)),
      offset: Math.max(0, atSafe),
      detail: "疑似 keystore JSON（含 ciphertext + kdf）",
      confidence: "high",
    });
  }

  hits.push(...findMnemonics(text, opts.includeScrambled ?? false));

  // 同指纹去重，并按位置排序
  const seen = new Set<string>();
  const unique = hits
    .sort((a, b) => a.offset - b.offset)
    .filter((h) => {
      const key = `${h.kind}:${h.fingerprint}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
  return unique;
}
