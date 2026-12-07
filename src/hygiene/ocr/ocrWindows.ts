// Windows OCR 桥（Node 侧）—— 调用系统自带的 Windows.Media.Ocr（PowerShell + WinRT）。
//
// 边界与纪律（与 macOS Vision 桥一致）：
//   - 只用**本地** OCR；任何云端 OCR 一律不接（把截图传出去本身就是二次泄露）；
//   - 不依赖第三方安装包：Windows 10/11 自带 OCR 引擎，脚本在本仓库内；
//   - 找不到脚本 / 没有 OCR 语言包时优雅降级：available=false 或按文件返回 error，
//     绝不静默跳过（"没扫"不能伪装成"没发现"）。

import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { OcrAvailability, OcrFileResult, OcrOptions } from "./types.js";

/** 找出 OCR 脚本的可能位置（源码跑 / 编译后跑 两种情况） */
function candidateScripts(): string[] {
  const envScript = process.env.RECLAIM_OCR_PS1;
  if (envScript) return [envScript];

  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [join(here, "windows-ocr.ps1")];
  // 编译后在 dist/hygiene/ocr/，脚本仍在 src/hygiene/ocr/
  candidates.push(resolve(here, "..", "..", "..", "src", "hygiene", "ocr", "windows-ocr.ps1"));
  return candidates;
}

export function ocrAvailability(): OcrAvailability {
  if (process.platform !== "win32") {
    return {
      available: false,
      reason: `当前平台 ${process.platform} 不走 Windows OCR`,
      hint: "macOS 用 Vision；Windows 用 Windows.Media.Ocr",
    };
  }
  const found = candidateScripts().find((p) => existsSync(p));
  if (!found) {
    return {
      available: false,
      reason: "找不到 Windows OCR 脚本（windows-ocr.ps1）",
      hint: "确认仓库完整：src/hygiene/ocr/windows-ocr.ps1，或设 RECLAIM_OCR_PS1 指向脚本",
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
  const script = avail.binaryPath;

  const results: OcrFileResult[] = [];
  for (let i = 0; i < paths.length; i += batchSize) {
    const batch = paths.slice(i, i + batchSize);
    try {
      const { stdout } = await new Promise<{ stdout: string; stderr: string }>((res, rej) => {
        execFile(
          "powershell.exe",
          ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, ...batch],
          { timeout: timeoutMs, maxBuffer: 32 * 1024 * 1024, windowsHide: true },
          (err, stdout, stderr) => {
            if (err) rej(err);
            else res({ stdout, stderr });
          },
        );
      });
      const parsed = JSON.parse(stdout.trim()) as OcrFileResult | OcrFileResult[];
      results.push(...(Array.isArray(parsed) ? parsed : [parsed]));
    } catch (e) {
      // 整批失败：逐张标记，保证报告完整（不吞掉"没扫到"）
      for (const p of batch) {
        results.push({ path: p, lines: [], error: e instanceof Error ? e.message : String(e) });
      }
    }
  }
  return results;
}
