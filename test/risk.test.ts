import { describe, it, expect } from "vitest";
import {
  approvalTopic0,
  approvalForAllTopic0,
  padTopicAddress,
  topicToAddress,
  dedupApprovalPairs,
  isUnlimited,
  classifyApproval,
} from "../src/risk/approvals.js";
import { classify } from "../src/risk/goplus.js";

describe("授权扫描 · 纯逻辑（离线可验证）", () => {
  it("Approval 事件 topic0 与链上一致", () => {
    // 公认值：keccak256("Approval(address,address,uint256)")
    expect(approvalTopic0()).toBe("0x8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925");
  });

  it("ApprovalForAll(NFT) 事件 topic0 与链上一致", () => {
    // 公认值：keccak256("ApprovalForAll(address,address,bool)")
    expect(approvalForAllTopic0()).toBe("0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31");
  });

  it("地址 <-> topic 补零/还原", () => {
    const addr = "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045";
    const topic = padTopicAddress(addr);
    expect(topic).toBe("0x000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045");
    expect(topicToAddress(topic)).toBe(addr.toLowerCase());
  });

  it("同一(token,spender)多条事件只保留最新一条", () => {
    const mk = (block: string, spender: string) => ({
      address: "0xToKeN",
      topics: ["0xtopic0", padTopicAddress("0xowner00000000000000000000000000000000dead"), padTopicAddress(spender)],
      data: "0x",
      blockNumber: block,
    });
    const logs = [
      mk("0x10", "0x00000000000000000000000000000000000000aa"),
      mk("0x20", "0x00000000000000000000000000000000000000aa"),
      mk("0x15", "0x00000000000000000000000000000000000000bb"),
    ];
    const pairs = dedupApprovalPairs(logs);
    expect(pairs.length).toBe(2); // 两个不同 spender
  });

  it("无限额度判定", () => {
    expect(isUnlimited(2n ** 256n - 1n)).toBe(true);
    expect(isUnlimited(1000n)).toBe(false);
    expect(classifyApproval(2n ** 256n - 1n).riskLevel).toBe("warn");
    expect(classifyApproval(1000n).riskLevel).toBe("ok");
  });
});

describe("GoPlus 风险分级（保守，不误伤主流币）", () => {
  it("貔貅盘 -> danger", () => {
    expect(classify({ is_honeypot: "1" }).level).toBe("danger");
  });
  it("无法全部卖出 / 无 DEX 流动性 -> danger", () => {
    expect(classify({ cannot_sell_all: "1" }).level).toBe("danger");
    expect(classify({ is_in_dex: "0" }).level).toBe("danger");
  });
  it("极高卖出税 -> danger；中等税 -> warn", () => {
    expect(classify({ sell_tax: "0.6" }).level).toBe("danger");
    expect(classify({ sell_tax: "0.15" }).level).toBe("warn");
  });
  it("USDT 式（可增发/可暂停/黑名单/在DEX）-> ok，不误伤主流稳定币", () => {
    const r = classify({
      token_name: "Tether USD",
      is_open_source: "1",
      is_blacklisted: "1",
      is_mintable: "1",
      transfer_pausable: "1",
      is_in_dex: "1",
      buy_tax: "0",
      sell_tax: "0",
    });
    expect(r.level).toBe("ok");
    expect(r.flags).toContain("含黑名单功能"); // 仅提示，不定级
    expect(r.flags).toContain("可增发");
  });
  it("未开源 -> warn", () => {
    expect(classify({ is_open_source: "0" }).level).toBe("warn");
  });
});
