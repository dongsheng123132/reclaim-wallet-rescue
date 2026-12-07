import { describe, it, expect } from "vitest";
import { detect } from "../src/core/format.js";

const VALID =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";

describe("输入格式识别", () => {
  it("合法助记词", () => {
    expect(detect(VALID).kind).toBe("mnemonic-valid");
  });

  it("倒序助记词 -> 识别为顺序被打乱", () => {
    const scrambled = VALID.split(" ").reverse().join(" ");
    expect(detect(scrambled).kind).toBe("mnemonic-scrambled");
  });

  it("16 进制私钥", () => {
    expect(detect("0x" + "1".repeat(64)).kind).toBe("privkey-hex");
    expect(detect("a".repeat(64)).kind).toBe("privkey-hex");
  });

  it("大小写空格容错后仍识别为合法助记词", () => {
    const messy = "  LEGAL   winner  thank year wave sausage worth useful legal winner thank YELLOW ";
    expect(detect(messy).kind).toBe("mnemonic-valid");
  });

  it("乱七八糟文本 -> unknown", () => {
    expect(detect("hello world this is not a wallet").kind).toBe("unknown");
  });
});
