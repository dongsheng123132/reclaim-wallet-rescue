// 笔记解析的回归测试 —— 这是"钱能不能被找到"的第一道关口，必须有测试。
//
// 真实笔记（2026-12-01 用户原件）的三种形态：
//   ① 助记词后面直接跟中文备注（同一行）；
//   ② "1.cup 2.casino …" 编号词，顺序被打乱；
//   ③ 同一篇里有两段编号词，其中一段还少一个词。

import { describe, expect, it } from "vitest";
import { extractMnemonicFromText, extractMnemonicsFromNote } from "../src/core/format.js";

/** 官方 BIP39 测试向量（PUBLIC TEST VECTOR — NEVER FUND） */
const A = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const B = "legal winner thank year wave sausage worth useful legal winner thank yellow";

/** 把助记词写成 1.词 的编号行；reverse=true 时只把"行的先后"倒过来，编号仍对应原词 */
function numbered(m: string, reverse = false): string {
  const lines = m.split(" ").map((w, i) => `${i + 1}.${w}`);
  return (reverse ? lines.reverse() : lines).join("\n");
}

describe("extractMnemonicFromText（单行、尾部带中文标注）", () => {
  it("助记词 + 中文说明在同一行也能切出来", () => {
    expect(extractMnemonicFromText(`${A} 这个是我的旧钱包，里面有钱，别动`)).toBe(A);
  });

  it("助记词 + 英文备注（含 okx/btc 这类词）也能切出来", () => {
    expect(extractMnemonicFromText(`${B} okx btc wallet keep this`)).toBe(B);
  });

  it("纯中文/纯地址/短句切不出东西（不能瞎猜）", () => {
    expect(extractMnemonicFromText("这个是钱的，有 5 个子账号")).toBeNull();
    expect(extractMnemonicFromText("bc1qwa5pczxu3jashknlk0zknza5hzrjv9fsjuaetq2dh32q0rrrkdgq59n9n5")).toBeNull();
    expect(extractMnemonicFromText("")).toBeNull();
  });
});

describe("extractMnemonicsFromNote（整篇笔记）", () => {
  it("逐行提取，且自动去掉中文标注", () => {
    const note = `${A} 第一个钱包\n\n${B}\n这里有 doge，汇集下转移到交易所\n`;
    const got = extractMnemonicsFromNote(note);
    expect(got).toEqual([A, B]);
  });

  it("编号词按编号重排后能还原（顺序被打乱）", () => {
    // 故意把行的先后倒过来：12 号在前、1 号在后（编号本身仍对应原词）
    const note = `==这个是钱的，卡住了，有 5 个子账号\n${numbered(A, true)}\n`;
    expect(extractMnemonicsFromNote(note)).toEqual([A]);
  });

  it("同一篇里两段编号词：只取校验通过的那段（第二段少一个词不能被硬凑）", () => {
    const broken = numbered(B).split("\n").slice(0, 11).join("\n"); // 少一个词
    const note = `${numbered(A)}\n中间隔点别的东西\n${broken}\n`;
    const got = extractMnemonicsFromNote(note);
    expect(got).toEqual([A]);
  });

  it("重复出现的同一助记词只返回一次", () => {
    const note = `${A}\n${A}\n${B}\n`;
    expect(extractMnemonicsFromNote(note)).toEqual([A, B]);
  });

  it("全是中文和地址的笔记返回空数组", () => {
    expect(extractMnemonicsFromNote("这里有doge\nbc1qwa5pczxu3jashknlk0zknza5hzrjv9fsjuaetq2dh32q0rrrkdgq59n9n5")).toEqual([]);
  });
});
