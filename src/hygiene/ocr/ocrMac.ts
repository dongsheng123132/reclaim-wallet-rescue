// macOS OCR 桥（Node 侧）—— 调用本地编译的 Vision 二进制。
//
// 边界与纪律（会审 R4）：
//   - 只用**本地** OCR；任何云端 OCR 一律不接（把截图传出去本身就是二次泄露）；
//   - 二进制不在仓库里（src/hygiene/ocr/bin/ 已 gitignore），由 build-vision.sh 现场编译；
//   - 找不到二进制时优雅降级：明确报错并给出编译命令，不静默跳过。
//
// Windows 走 ocrWindows.ts（Windows.Media.Ocr）；平台分发在 ocr/index.ts。
// 未编译 / 不支持的平台返回 available=false，由上层给出可读提示，绝不假装"扫过了"。

import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { OcrAvailability, OcrFileResult, OcrLine, OcrOptions } from "./types.js";

// 兼容旧导入路径：类型从 types.ts 统一出口，这里原样再导出
export type { OcrAvailability, OcrFileResult, OcrLine, OcrOptions } from "./types.js";

/** 找出 OCR 二进制的可能位置（源码跑 / 编译后跑 两种情况） */
function candidateBinaries(): string[] {
  const envBin = process.env.RECLAIM_OCR_BIN;
  if (envBin) return [envBin];

  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [join(here, "bin", "ocr-vision")];
  // 编译后在 dist/hygiene/ocr/，二进制却在 src/hygiene/ocr/bin/
  candidates.push(resolve(here, "..", "..", "..", "src", "hygiene", "ocr", "bin", "ocr-vision"));
  return candidates;
}

export function ocrAvailability(): OcrAvailability {
  if (process.platform !== "darwin") {
    return {
      available: false,
      reason: `当前平台 ${process.platform} 不走 macOS Vision`,
      hint: "macOS 用 Vision；Windows 用系统自带 OCR（ocrWindows.ts，分发见 ocr/index.ts）",
    };
  }
  const found = candidateBinaries().find((p) => existsSync(p));
  if (!found) {
    return {
      available: false,
      reason: "还没编译本地 OCR 桥",
      hint: "运行: bash src/hygiene/ocr/build-vision.sh",
    };
  }
  return { available: true, binaryPath: found };
}

/**
 * 对一批图片做本地 OCR。
 * 失败不抛异常，按文件返回 error，便于逐张报告。
 */
export async function ocrImages(paths: string[], opts: OcrOptions = {}): Promise<OcrFileResult[]> {
  const avail = ocrAvailability();
  if (!avail.available || !avail.binaryPath) {
    throw new Error(`${avail.reason ?? "OCR 不可用"}${avail.hint ? `\n${avail.hint}` : ""}`);
  }
  const batchSize = opts.batchSize ?? 8;
  const timeoutMs = opts.timeoutMs ?? 120_000;
  const bin = avail.binaryPath;

  const results: OcrFileResult[] = [];
  for (let i = 0; i < paths.length; i += batchSize) {
    const batch = paths.slice(i, i + batchSize);
    try {
      const { stdout } = await new Promise<{ stdout: string; stderr: string }>((res, rej) => {
        execFile(bin, batch, { timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024 }, (err, stdout, stderr) => {
          if (err) rej(err);
          else res({ stdout, stderr });
        });
      });
      const parsed = JSON.parse(stdout) as OcrFileResult[];
      results.push(...parsed);
    } catch (e) {
      // 整批失败：逐张标记，保证报告完整
      for (const p of batch) {
        results.push({ path: p, lines: [], error: e instanceof Error ? e.message : String(e) });
      }
    }
  }
  return results;
}
