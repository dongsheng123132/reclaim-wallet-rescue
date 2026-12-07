import { describe, it, expect } from "vitest";
import {
  extractAddresses,
  extractWordFragments,
  stitchNoteTexts,
} from "../src/core/notes.js";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { mnemonicToAddresses } from "../src/core/derive.js";

// 测试用助记词由固定熵现场生成（不写死任何人的真实助记词）
const MNEMONICS = [0x11, 0x22, 0x33].map((b) =>
  entropyToMnemonic(new Uint8Array(16).fill(b), wordlist),
);

const firstHalf = (m: string) => m.split(" ").slice(0, 6).join(" ");
const secondHalf = (m: string) => m.split(" ").slice(6).join(" ");

describe("笔记配对：地址反查 + 分段拼接", () => {
  it("Keplr 式笔记：每行一个 cosmos 地址 + 半段词，另一半在无地址笔记里", () => {
    const noteA = MNEMONICS.map((m, i) => {
      const addr = mnemonicToAddresses(m, { accountIndex: i }).cosmos;
      return `${20 + i} ${addr} ${firstHalf(m)}`;
    }).join("\n");
    const noteB = MNEMONICS.map((m) => secondHalf(m)).join("\n");

    const res = stitchNoteTexts(
      [
        { label: "keplr笔记.png", text: noteA },
        { label: "另一半.txt", text: noteB },
      ],
      { maxAccountIndex: 2 },
    );

    expect(res.matches).toHaveLength(3);
    MNEMONICS.forEach((m, i) => {
      const hit = res.matches.find((r) => r.mnemonic === m);
      expect(hit, `应还原第 ${i} 条助记词`).toBeTruthy();
      expect(hit!.match.addressKind).toBe("cosmos");
      expect(hit!.match.accountIndex).toBe(i);
    });
  });

  it("一条笔记里同时有完整助记词和地址：直接命中", () => {
    const m = MNEMONICS[0];
    const addr = mnemonicToAddresses(m).cosmos;
    const res = stitchNoteTexts([{ label: "note.txt", text: `钱包A\n${m}\n${addr}` }]);
    expect(res.matches).toHaveLength(1);
    expect(res.matches[0].match.address).toBe(addr);
  });

  it("笔记里没有地址时明确报错，不瞎猜", () => {
    expect(() => stitchNoteTexts([{ label: "x.txt", text: MNEMONICS[0] }])).toThrow(/没找到钱包地址/);
  });

  it("地址对不上时返回 0 命中（不把「通过校验」当成「找到了」）", () => {
    const m = MNEMONICS[0];
    const wrong = mnemonicToAddresses(MNEMONICS[1]).cosmos;
    const res = stitchNoteTexts([
      { label: "a.txt", text: `${wrong}\n${firstHalf(m)}` },
      { label: "b.txt", text: secondHalf(m) },
    ]);
    expect(res.matches).toHaveLength(0);
  });

  it("按地址切段：编号和地址不会混进词里", () => {
    const addr = mnemonicToAddresses(MNEMONICS[0]).cosmos;
    const text = `20-30#keplr atom\n20 ${addr} ${firstHalf(MNEMONICS[0])}\n21 ${addr} ${firstHalf(MNEMONICS[1])}`;
    expect(extractAddresses(text)).toEqual([addr]);
    const frags = extractWordFragments(text);
    expect(frags).toContainEqual(firstHalf(MNEMONICS[0]).split(" "));
    expect(frags).toContainEqual(firstHalf(MNEMONICS[1]).split(" "));
  });
});
