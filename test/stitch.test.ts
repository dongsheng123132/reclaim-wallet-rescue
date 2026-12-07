import { describe, it, expect } from "vitest";
import { stitchMnemonics, extractBip39Words, matchExpectedAddress } from "../src/core/stitch.js";
import { mnemonicToAddresses } from "../src/core/derive.js";

// 公认 BIP39 测试向量（Trezor）：11×abandon + about
const ABANDON = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const WORDS = ABANDON.split(" ");

describe("stitch：分段拼接 + 地址反查", () => {
  it("6+6 分段按任意顺序给出，用 ETH 地址反查出唯一原文", () => {
    const eth = mnemonicToAddresses(ABANDON).eth;
    const a = WORDS.slice(0, 6).join(" ");
    const b = WORDS.slice(6).join(" ");

    const r1 = stitchMnemonics(
      [
        { label: "前半", text: a },
        { label: "后半", text: b },
      ],
      { expect: eth },
    );
    expect(r1.matches).toHaveLength(1);
    expect(r1.matches[0].mnemonic).toBe(ABANDON);
    expect(r1.matches[0].match?.addressKind).toBe("eth");

    // 分段给反了也照样能拼回来（排列覆盖）
    const r2 = stitchMnemonics(
      [
        { label: "后半", text: b },
        { label: "前半", text: a },
      ],
      { expect: eth },
    );
    expect(r2.matches[0].mnemonic).toBe(ABANDON);
  });

  it("整体倒序保存的助记词，用地址反查还原", () => {
    const eth = mnemonicToAddresses(ABANDON).eth;
    const reversed = [...WORDS].reverse().join(" ");
    const r = stitchMnemonics([{ label: "倒序", text: reversed }], { expect: eth });
    expect(r.matches).toHaveLength(1);
    expect(r.matches[0].transform).toContain("reversed");
    expect(r.matches[0].mnemonic).toBe(ABANDON);
  });

  it("Keplr 第 N 个账户：用 cosmos 地址 + --max-index 定位账户序号", () => {
    const cosmosAt2 = mnemonicToAddresses(ABANDON, { accountIndex: 2 }).cosmos;
    const r = stitchMnemonics([{ label: "全段", text: ABANDON }], {
      expect: cosmosAt2,
      maxAccountIndex: 2,
    });
    expect(r.matches).toHaveLength(1);
    expect(r.matches[0].match?.addressKind).toBe("cosmos");
    expect(r.matches[0].match?.accountIndex).toBe(2);
  });

  it("文本里混入编号/地址/说明时不干扰词提取", () => {
    const noisy = `20 #\ncosmos1abcdefghijklmnopqrstuvwxyz0123456789\n备份：${WORDS.slice(0, 6).join(" ")}`;
    expect(extractBip39Words(noisy)).toEqual(WORDS.slice(0, 6));
  });

  it("不传地址时列出通过校验的组合（可能不唯一）", () => {
    const r = stitchMnemonics([{ label: "全段", text: ABANDON }]);
    expect(r.validCount).toBeGreaterThanOrEqual(1);
    expect(r.candidates.some((c) => c.mnemonic === ABANDON)).toBe(true);
  });

  it("地址对不上时诚实返回 0 命中，不瞎猜", () => {
    const wrong = "0x0000000000000000000000000000000000000001";
    const r = stitchMnemonics([{ label: "全段", text: ABANDON }], { expect: wrong });
    expect(r.matches).toHaveLength(0);
    expect(r.validCount).toBeGreaterThanOrEqual(1);
  });

  it("词数不合法 / 分段过多时硬失败", () => {
    expect(() => stitchMnemonics([{ label: "半段", text: WORDS.slice(0, 6).join(" ") }])).toThrow(
      /合法助记词长度/,
    );
    const tooMany = Array.from({ length: 7 }, (_, i) => ({ label: `p${i}`, text: "abandon" }));
    expect(() => stitchMnemonics(tooMany)).toThrow(/分段太多/);
  });

  it("matchExpectedAddress 对 BTC taproot 地址大小写不敏感", () => {
    const addr = mnemonicToAddresses(ABANDON).btcTaproot;
    const m = matchExpectedAddress(ABANDON, addr.toUpperCase());
    expect(m?.addressKind).toBe("btcTaproot");
  });
});
