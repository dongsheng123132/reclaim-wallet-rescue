import { createHash } from "node:crypto";
import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { detect } from "./format.js";
import {
  hexPrivkeyToBytes,
  mnemonicToAddresses,
  normalizeMnemonic,
  privkeyToAddresses,
  wifToBytes,
} from "./derive.js";
import { recoverMnemonic } from "./recover.js";
import type { VaultWallet } from "./types.js";

const bip39Words = new Set(wordlist);
const keyPattern = /[0-9a-fA-F]{64}|[5KL][1-9A-HJ-NP-Za-km-z]{50,51}/;
const keyLengths = new Set([51, 52, 64, 66]);
const mnemonicLabel = /^(?:mnemonic(?: phrase)?|seed(?: phrase)?|recovery phrase|助记词|恢复短语)\s*[:：]\s*/i;
const mnemonicHeading = /^(?:mnemonic(?: phrase)?|seed(?: phrase)?|recovery phrase)(?: backup)?\s*[:：]?$/i;
const numberedWord = /(?:^|\s+)(\d{1,2})(?:\s*[.|、):\-]\s*|\s+)([a-z]{3,8})(?=\s|$)/gi;
const numberOnly = /^(\d{1,2})\s*[.|、):\-]?$/;
const plainWords = /^[a-z]{3,8}(?:\s+[a-z]{3,8})*$/i;
const phraseLengths = [24, 21, 18, 15, 12];
const maxWords = phraseLengths[0];
const maxLinePrefix = 512;

export type IngestCandidate = Pick<VaultWallet, "secret" | "kind" | "addresses" | "recoveredBy"> & {
  format: "mnemonic-valid" | "privkey-hex" | "privkey-wif";
  fingerprint: string;
  wordCount?: number;
};

export type WebIngestCandidate = Omit<IngestCandidate, "format"> & {
  format: IngestCandidate["format"] | "mnemonic-scrambled" | "mnemonic-fragment";
};

type CandidateResult<T> = { candidate: T } | IngestFailure;
type IngestFailure = { error: "需要人工确认" | "无法校验或派生地址"; fingerprint: string };

export type IngestResult = CandidateResult<IngestCandidate>;

export function ingestFingerprint(secret: string): string {
  return createHash("sha256").update(secret).digest("hex").slice(0, 8);
}

export function prepareIngestFragment(input: string): WebIngestCandidate | undefined {
  const secret = normalizeMnemonic(input);
  if (!plainWords.test(secret)) return;
  const words = secret.split(" ");
  if (words.length >= maxWords || phraseLengths.includes(words.length) ||
      !words.every(word => bip39Words.has(word))) return;
  return { secret, kind: "mnemonic", format: "mnemonic-fragment",
    fingerprint: ingestFingerprint(secret), addresses: {}, wordCount: words.length };
}

export function prepareIngestCandidate(input: string, keepScrambled?: false): IngestResult | undefined;
export function prepareIngestCandidate(input: string, keepScrambled: boolean): CandidateResult<WebIngestCandidate> | undefined;
export function prepareIngestCandidate(input: string, keepScrambled = false): CandidateResult<WebIngestCandidate> | undefined {
  input = input.trim();
  const detection = detect(input);
  if (detection.kind === "unknown") return;
  try {
    if (detection.kind === "privkey-hex" || detection.kind === "privkey-wif") {
      const isWif = detection.kind === "privkey-wif";
      const bytes = isWif ? wifToBytes(input) : hexPrivkeyToBytes(input);
      try {
        return { candidate: {
          secret: input,
          kind: "privkey",
          format: detection.kind,
          fingerprint: ingestFingerprint(input),
          addresses: privkeyToAddresses(bytes, { uncompressed: isWif && input.startsWith("5") }),
        } };
      } finally {
        bytes.fill(0);
      }
    }
    let secret = normalizeMnemonic(input);
    let recoveredBy: string | undefined;
    if (detection.kind === "mnemonic-scrambled") {
      if (keepScrambled) return { candidate: {
        secret,
        kind: "mnemonic",
        format: detection.kind,
        fingerprint: ingestFingerprint(secret),
        addresses: {},
        wordCount: detection.wordCount,
      } };
      const matches = recoverMnemonic(secret, { deriveAddress: false });
      if (matches.length !== 1) return { error: "需要人工确认", fingerprint: ingestFingerprint(input) };
      ({ mnemonic: secret, label: recoveredBy } = matches[0]);
    }
    return { candidate: {
      secret,
      kind: "mnemonic",
      format: "mnemonic-valid",
      fingerprint: ingestFingerprint(secret),
      addresses: mnemonicToAddresses(secret),
      wordCount: detection.wordCount,
      recoveredBy,
    } };
  } catch {
    return { error: "无法校验或派生地址", fingerprint: ingestFingerprint(input) };
  }
}

/** 跨块只保留未闭合的短 token、有限词表词与编号，不聚合文件明文。 */
interface IngestParser {
  write(text: string): void;
  finish(): void;
}
export function createIngestParser(emit: (result: IngestResult) => void): IngestParser;
export function createIngestParser(emit: (result: CandidateResult<WebIngestCandidate>) => void, options: { keepScrambled: true; keepFragments?: true }): IngestParser;
export function createIngestParser(
  emit: ((result: IngestResult) => void) | ((result: CandidateResult<WebIngestCandidate>) => void),
  options?: { keepScrambled: true; keepFragments?: true },
): IngestParser {
  const emitResult = emit as (result: CandidateResult<WebIngestCandidate>) => void;
  function prepare(input: string): boolean {
    const result = prepareIngestCandidate(input, options?.keepScrambled ?? false);
    // The overloads only permit broader results when keepScrambled is set.
    if (result) emitResult(result);
    return result !== undefined;
  }
  let paragraph: string[] = [];
  let paragraphIsPlain = true;
  let lineWords: string[] = [];
  let lineStart = "";
  let lineHasContent = false;
  let tokenTail = "";
  let oversizedToken = false;
  const numbered = new Map<number, string>();
  const repeated = new Map<number, string>();
  let pendingNumber = 0;
  let numberedWordCount = 0;
  let firstNumberedPosition = 0;

  function phrase(words: string[]): boolean {
    return phraseLengths.includes(words.length) && prepare(words.join(" "));
  }

  function sortedNumberedWords(entries = numbered) {
    if (!phraseLengths.includes(entries.size)) return;
    const words = Array.from({ length: entries.size }, (_, i) => entries.get(i + 1));
    return words.every((word): word is string => word !== undefined) ? words : undefined;
  }

  function finishParagraph() {
    const words = paragraph;
    const plain = paragraphIsPlain;
    const prefixLength = firstNumberedPosition;
    const hasNumberedWords = numberedWordCount > 0;
    const onlyNumbered = hasNumberedWords && words.length === numberedWordCount;
    const sorted = sortedNumberedWords();
    paragraph = [];
    paragraphIsPlain = true;
    numbered.clear();
    repeated.clear();
    numberedWordCount = 0;
    firstNumberedPosition = 0;
    pendingNumber = 0;
    if (sorted) {
      if (prefixLength >= 12) emitUnnumbered(words.slice(0, prefixLength), false);
      phrase(sorted);
      return;
    }
    if (onlyNumbered || !words.length) return;
    // Mixed OCR blocks can contain a checksum-valid subwindow in the wrong column order.
    if (hasNumberedWords && options?.keepScrambled && phrase(words)) return;
    emitUnnumbered(words, plain);
  }

  function emitUnnumbered(words: string[], plain: boolean) {
    if (options?.keepFragments && plain) {
      const fragment = prepareIngestFragment(words.join(" "));
      if (fragment) emitResult({ candidate: fragment });
    }
    for (const length of phraseLengths) {
      for (let start = 0; start + length <= words.length; start++) {
        const window = words.slice(start, start + length);
        // A partial match must pass checksum before it can displace the full phrase.
        if (validateMnemonic(window.join(" "), wordlist) && phrase(window)) return;
      }
    }
    phrase(words); // Keep exact-length scrambled phrases available for recovery.
  }

  function appendNumbered(entries: Array<[number, string]>) {
    if (numbered.size === 0) firstNumberedPosition = paragraph.length;
    paragraphIsPlain = false;
    for (const [n, word] of entries) {
      if (numbered.has(n)) {
        // A complete second run can start on the next line without a separator.
        if ((repeated.size || sortedNumberedWords()) && !repeated.has(n)) repeated.set(n, word);
        if (sortedNumberedWords(repeated)) {
          const next = [...repeated];
          finishParagraph();
          appendNumbered(next);
        }
        continue;
      }
      repeated.clear();
      numbered.set(n, word);
      if (paragraph.length < maxWords + 1) {
        paragraph.push(word);
        numberedWordCount++;
      }
    }
  }

  function finishToken() {
    if (!oversizedToken && tokenTail) {
      if (!(keyLengths.has(tokenTail.length) && prepare(tokenTail))) {
        for (const word of tokenTail.toLowerCase().match(/[a-z]+/g) ?? []) {
          if (lineWords.length < maxWords + 3 && bip39Words.has(word)) lineWords.push(word);
        }
      }
    }
    tokenTail = "";
    oversizedToken = false;
  }

  function segment(part: string) {
    // Enough raw text to recognize a numbered-word line, independent of file size.
    if (lineStart.length <= maxLinePrefix) lineStart += part.slice(0, maxLinePrefix + 1 - lineStart.length);
    lineHasContent ||= /\S/.test(part);
    for (const match of part.matchAll(/[a-zA-Z0-9]+|[^a-zA-Z0-9]+/g)) {
      const [run] = match;
      if (!/^[a-zA-Z0-9]/.test(run)) finishToken();
      else if (tokenTail.length + run.length > 66) oversizedToken = true;
      else if (!oversizedToken) tokenTail += run;
    }
  }

  function finishLine() {
    finishToken();
    const start = lineStart.trim();
    const shortLine = lineStart.length <= maxLinePrefix;
    const marker = shortLine ? Number(numberOnly.exec(start)?.[1]) : NaN;
    const previousNumber = pendingNumber;
    pendingNumber = 0;
    const entries = shortLine && start ? [...start.matchAll(numberedWord)] : [];
    const entireLineNumbered = entries.length > 0 && entries.map(([match]) => match).join("") === start &&
      entries.every(([, n, word]) => Number(n) >= 1 && Number(n) <= maxWords && bip39Words.has(word.toLowerCase()));
    if (marker >= 1 && marker <= maxWords) {
      pendingNumber = marker;
    } else if (previousNumber && shortLine && plainWords.test(start) && !/\s/.test(start) && lineWords.length === 1) {
      appendNumbered([[previousNumber, lineWords[0]]]);
    } else if (entireLineNumbered) {
      appendNumbered(entries.map(([, n, word]) => [Number(n), word.toLowerCase()]));
    } else {
      const label = mnemonicLabel.exec(start)?.[0];
      const text = label ? start.slice(label.length) : start;
      if (label) {
        const labelCount = (label.toLowerCase().match(/[a-z]+/g) ?? []).filter((word) => bip39Words.has(word)).length;
        lineWords = lineWords.slice(labelCount);
      }
      const plain = shortLine && plainWords.test(text) && lineWords.length === text.split(/\s+/).length;
      if (numbered.size && (!plain || label || phraseLengths.includes(lineWords.length))) finishParagraph();
      if (!lineHasContent || mnemonicHeading.test(start) || phrase(lineWords)) finishParagraph();
      else {
        for (const word of lineWords) {
          if (paragraph.length === maxWords + 1) finishParagraph();
          paragraphIsPlain &&= plain;
          paragraph.push(word);
        }
        paragraphIsPlain &&= plain;
      }
    }
    lineWords = [];
    lineStart = "";
    lineHasContent = false;
  }

  return {
    write(text: string) {
      let start = 0;
      for (let end = text.indexOf("\n"); end !== -1; end = text.indexOf("\n", start)) {
        segment(text.slice(start, end));
        finishLine();
        start = end + 1;
      }
      segment(text.slice(start));
    },
    finish() {
      finishLine();
      finishParagraph();
    },
  };
}

export function findIngestDuplicate(
  candidate: Pick<VaultWallet, "secret" | "addresses">,
  wallets: readonly VaultWallet[],
): VaultWallet | undefined {
  return wallets.find((wallet) => candidate.secret === wallet.secret) ?? wallets.find((wallet) => {
    const { eth, sol, cosmos } = candidate.addresses;
    return Boolean(
      (eth && eth.toLowerCase() === wallet.addresses.eth?.toLowerCase()) ||
      (sol && sol === wallet.addresses.sol) ||
      (cosmos && cosmos.toLowerCase() === wallet.addresses.cosmos?.toLowerCase()),
    );
  });
}

export function ingestLabel(prefix: string | undefined, sequence: number, date: Date): string {
  return `${prefix ?? `import-${date.toISOString().slice(0, 10).replaceAll("-", "")}`}-${sequence}`;
}

export interface IngestSummary {
  written: number;
  skipped: number;
  failed: number;
  previewed: number;
  filesRead: number;
  shredded: number;
}

export function summarizeIngest(summary: IngestSummary): string {
  const { written, skipped, failed, previewed, filesRead, shredded } = summary;
  return `写入 ${written} 条，跳过 ${skipped} 条，失败 ${failed} 条，预览 ${previewed} 条，读取 ${filesRead} 个文件，擦除 ${shredded} 个文件`;
}

/** 来源文件名和历史标签也可能含密钥或终端控制字符。 */
export function safeIngestDisplay(value: string): string {
  const words = (value.toLowerCase().match(/[a-z]+/g) ?? []).filter((word) => bip39Words.has(word));
  if (keyPattern.test(value) || words.length >= 12) return "已隐藏";
  return value.replace(/[\p{C}\u2028\u2029]/gu, "�");
}
