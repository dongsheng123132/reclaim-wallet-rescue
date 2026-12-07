// F2 图片/截图 OCR 扫描测试
//
// OCR 依赖本机编译的 Vision 二进制（不随仓库分发）：
//   有 → 跑真实端到端；没有 → 只验证"优雅降级"路径，不让测试变红。

import { describe, it, expect } from "vitest";
import { join } from "node:path";
import { ocrAvailability } from "../src/hygiene/ocr/index.js";
import { scanImageSecrets, IMAGE_EXTENSIONS } from "../src/hygiene/scanImages.js";

const FIXTURES = join(process.cwd(), "test", "fixtures");
const avail = ocrAvailability();

describe("F2 截图 OCR 扫描", () => {
  it("图片扩展名覆盖常见截图格式", () => {
    for (const ext of [".png", ".jpg", ".jpeg", ".heic", ".webp"]) {
      expect(IMAGE_EXTENSIONS.has(ext)).toBe(true);
    }
  });

  it("OCR 不可用时给出可操作的提示（不静默失败）", async () => {
    if (avail.available) {
      expect(avail.binaryPath).toBeTruthy();
      return;
    }
    const res = await scanImageSecrets({ roots: [FIXTURES] });
    expect(res.ocrAvailable).toBe(false);
    expect(res.ocrHint).toBeTruthy();
  });

  // 超时给足：这条要起 OCR 子进程，而 vitest 会并行跑 20 个测试文件，
  // 子进程调度被大量文件 IO 争抢时实测可从 0.25s 拖到 10s+（曾因此偶发超时）。
  it.skipIf(!avail.available)("端到端：截图里的 12 词助记词被识别（跨行拼接）", async () => {
    const res = await scanImageSecrets({ roots: [FIXTURES] });
    expect(res.ocrAvailable).toBe(true);
    const mnemonic = res.findings.find((f) => f.kind === "mnemonic-valid");
    expect(mnemonic).toBeDefined();
    expect(mnemonic!.source).toBe("ocr");
    expect(mnemonic!.fingerprint).toHaveLength(12);
    // 报告里不得出现明文
    const dumped = JSON.stringify(res);
    expect(dumped).not.toContain("legal");
    expect(dumped).not.toContain("sausage");
  }, 90_000);
});
