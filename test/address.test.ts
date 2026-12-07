import { describe, it, expect } from "vitest";
import { detectAddressChain } from "../src/scan/address.js";

describe("地址链路识别", () => {
  it("EVM 地址", () => {
    expect(detectAddressChain("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045")).toBe("eth");
  });
  it("BTC 原生隔离见证 bc1", () => {
    expect(detectAddressChain("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu")).toBe("btc");
  });
  it("BTC 传统地址", () => {
    expect(detectAddressChain("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA")).toBe("btc");
  });
  it("Solana 地址", () => {
    expect(detectAddressChain("HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk")).toBe("sol");
  });
  it("乱输入 -> unknown", () => {
    expect(detectAddressChain("not-an-address")).toBe("unknown");
    expect(detectAddressChain("0x123")).toBe("unknown");
  });
});
