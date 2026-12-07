// 倒序 / 乱序助记词自动还原 —— 差异化杀手锏
//
// 原理：BIP39 助记词自带校验和。12 词里随便打乱顺序，只有约 1/16 能通过校验。
// 所以把常见"人为混淆变换"逐个套上去，哪个能通过校验和，哪个极可能就是原文。
// 全程离线；对每个候选顺便推导 ETH 地址，方便用户一眼认出哪个是自己的。

import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { mnemonicToAddresses, normalizeMnemonic } from "./derive.js";
import type { Transform } from "./types.js";

/** 一组可逆变换：输入词数组 -> 变换后词数组 */
export type WordTransform = { label: string; apply: (w: string[]) => string[] };

/** 常见人工混淆变换。拼接大量片段时可只用基础变换。 */
export function buildWordTransforms(n: number, { extended = true } = {}): WordTransform[] {
  const list: WordTransform[] = [];
  list.push({ label: "as-is（原样）", apply: (w) => w.slice() });
  list.push({ label: "reversed（整体倒序）", apply: (w) => w.slice().reverse() });

  // 旋转（把开头 k 个词移到末尾）——有人把助记词"截断拼接"
  for (let k = 1; k < n; k++) {
    list.push({ label: `rotate+${k}（左旋 ${k}）`, apply: (w) => [...w.slice(k), ...w.slice(0, k)] });
  }
  // 倒序 + 旋转
  for (let k = 1; k < n; k++) {
    list.push({
      label: `reversed+rotate+${k}（倒序后左旋 ${k}）`,
      apply: (w) => {
        const r = w.slice().reverse();
        return [...r.slice(k), ...r.slice(0, k)];
      },
    });
  }
  // 相邻两两交换（0<->1, 2<->3 ...）
  list.push({
    label: "swap-pairs（相邻两两交换）",
    apply: (w) => {
      const out = w.slice();
      for (let i = 0; i + 1 < out.length; i += 2) {
        [out[i], out[i + 1]] = [out[i + 1], out[i]];
      }
      return out;
    },
  });
  // 前后两半对调
  if (n % 2 === 0) {
    list.push({
      label: "swap-halves（前后半段对调）",
      apply: (w) => [...w.slice(n / 2), ...w.slice(0, n / 2)],
    });
  }
  for (const [columns, label] of [[2, "两栏"], [3, "三栏"], [4, "四栏"]] as const) {
    if (n % columns !== 0) continue;
    const rows = n / columns;
    list.push({
      label: `interleave(${columns})（${label}列优先→行优先）`,
      apply: (w) => w.map((_, i) => w[(i % columns) * rows + Math.floor(i / columns)]),
    }, {
      label: `deinterleave(${columns})（${label}行优先→列优先）`,
      apply: (w) => w.map((_, i) => w[(i % rows) * columns + Math.floor(i / rows)]),
    });
  }
  if (!extended) return list;
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      list.push({
        label: `swap(${i + 1},${j + 1})`,
        apply: (w) => {
          const out = w.slice();
          [out[i], out[j]] = [out[j], out[i]];
          return out;
        },
      });
    }
  }
  for (let i = 0; i < n; i++) {
    for (let j = 0; j < n; j++) {
      if (i === j) continue;
      list.push({
        label: `move(${i + 1}→${j + 1})`,
        apply: (w) => {
          const out = w.slice();
          const [word] = out.splice(i, 1);
          out.splice(j, 0, word);
          return out;
        },
      });
    }
  }
  for (let i = 0; i < n; i++) {
    for (let j = i + 1; j < n; j++) {
      for (let k = j + 1; k < n; k++) {
        // Cyclic relabeling gives the same transform, so fix the first position.
        for (const [b, c] of [[j, k], [k, j]]) {
          list.push({
            label: `cycle(${i + 1},${b + 1},${c + 1})`,
            apply: (w) => {
              const out = w.slice();
              [out[b], out[c], out[i]] = [w[i], w[b], w[c]];
              return out;
            },
          });
        }
      }
    }
  }
  return list;
}

export interface RecoverOptions {
  /** 是否推导 ETH 地址（默认 true）；关掉更快 */
  deriveAddress?: boolean;
  passphrase?: string;
}

/**
 * 对可能被人为混淆的词序，尝试还原出通过 BIP39 校验的助记词。
 * 返回所有通过校验的候选，保留每种词序首次命中的变换。
 */
export function recoverMnemonic(scrambled: string, opts: RecoverOptions = {}): Transform[] {
  const words = normalizeMnemonic(scrambled).split(" ").filter(Boolean);
  const n = words.length;
  if (![12, 15, 18, 21, 24].includes(n)) {
    throw new Error(`词数 ${n} 不是合法的助记词长度（应为 12/15/18/21/24）`);
  }
  if (!words.every((word) => bip39Words.has(word))) return [];

  const transforms = buildWordTransforms(n);
  const results: Transform[] = [];
  const seen = new Set<string>();

  for (const t of transforms) {
    const candidate = t.apply(words).join(" ");
    if (seen.has(candidate)) continue; // 去重（不同变换可能得到同一结果）
    seen.add(candidate);

    const valid = validateMnemonic(candidate, wordlist);
    if (!valid) continue;

    let ethAddress = "";
    if (opts.deriveAddress !== false) {
      try {
        ethAddress = mnemonicToAddresses(candidate, { passphrase: opts.passphrase }).eth;
      } catch {
        ethAddress = "";
      }
    }
    results.push({ label: t.label, valid: true, mnemonic: candidate, ethAddress });
  }

  return results;
}

/** 是否所有词都在 BIP39 词表内（用于判断"是助记词但顺序错了" vs "根本不是助记词"） */
const bip39Words = new Set(wordlist);

export function allWordsInList(input: string): boolean {
  const words = normalizeMnemonic(input).split(" ").filter(Boolean);
  return words.length > 0 && words.every((w) => bip39Words.has(w));
}
