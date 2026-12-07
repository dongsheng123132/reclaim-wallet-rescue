import { describe, it, expect } from "vitest";
import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { buildWordTransforms, recoverMnemonic } from "../src/core/recover.js";
import { mnemonicToAddresses } from "../src/core/derive.js";

// 公认 BIP39 测试向量，词较分散，适合测还原
const ORIG =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";

describe("倒序/乱序助记词自动还原", () => {
  it("前提：ORIG 本身是合法助记词", () => {
    expect(validateMnemonic(ORIG, wordlist)).toBe(true);
  });

  it("整体倒序后能还原出原文，并给出正确 ETH 地址", () => {
    const scrambled = ORIG.split(" ").reverse().join(" ");
    const results = recoverMnemonic(scrambled);
    const hit = results.find((r) => r.mnemonic === ORIG);
    expect(hit).toBeTruthy();
    expect(hit!.ethAddress).toBe(mnemonicToAddresses(ORIG).eth);
  });

  it("左旋（截断拼接）后能还原出原文", () => {
    const w = ORIG.split(" ");
    const rotated = [...w.slice(3), ...w.slice(0, 3)].join(" "); // 把前 3 个挪到末尾
    const results = recoverMnemonic(rotated);
    expect(results.some((r) => r.mnemonic === ORIG)).toBe(true);
  });

  it("原样合法时，as-is 会作为候选出现", () => {
    const results = recoverMnemonic(ORIG);
    expect(results.some((r) => r.mnemonic === ORIG)).toBe(true);
  });

  it.each([12, 24])("对 %i 词的两栏、三栏和四栏布局往返重排", (length) => {
    const words = wordlist.slice(0, length);
    const transforms = buildWordTransforms(length, { extended: false });
    for (const columns of [2, 3, 4]) {
      const columnOrder = Array.from({ length: columns }, (_, col) => words.filter((_, i) => i % columns === col)).flat();
      const interleave = transforms.find(t => t.label.startsWith(`interleave(${columns})`))!;
      const deinterleave = transforms.find(t => t.label.startsWith(`deinterleave(${columns})`))!;
      expect(interleave.apply(columnOrder)).toEqual(words);
      expect(deinterleave.apply(words)).toEqual(columnOrder);
    }
  });

  it.each([[1, 2], [0, 5]])("还原单次对调（索引 %i、%i）并保留首个标签", (i, j) => {
    const words = ORIG.split(" ");
    [words[i], words[j]] = [words[j], words[i]];
    const hits = recoverMnemonic(words.join(" "), { deriveAddress: false }).filter(r => r.mnemonic === ORIG);
    expect(hits.map(r => r.label)).toEqual([`swap(${i + 1},${j + 1})`]);
  });

  it("还原单词移动", () => {
    const words = ORIG.split(" ");
    const [word] = words.splice(5, 1);
    words.splice(2, 0, word);
    const hit = recoverMnemonic(words.join(" "), { deriveAddress: false }).find(r => r.mnemonic === ORIG);
    expect(hit?.label).toBe("move(3→6)");
  });

  it.each([[4, 10], [10, 4]])("还原三词轮换（索引 0、%i、%i）", (j, k) => {
    const words = ORIG.split(" ");
    [words[0], words[j], words[k]] = [words[j], words[k], words[0]];
    const hit = recoverMnemonic(words.join(" "), { deriveAddress: false }).find(r => r.mnemonic === ORIG);
    expect(hit?.label).toBe(`cycle(1,${j + 1},${k + 1})`);
  });

  it("词表内但没有任何可校验词序时返回空", () => {
    expect(recoverMnemonic(Array(12).fill("abandon").join(" "))).toEqual([]);
  });

  it("非法词数应抛错", () => {
    expect(() => recoverMnemonic("abandon abandon abandon")).toThrow();
  });

  it("全是不在词表内的词 -> 无候选", () => {
    const gibberish = Array(12).fill("zzzzz").join(" ");
    const results = recoverMnemonic(gibberish);
    expect(results.length).toBe(0);
  });
});
