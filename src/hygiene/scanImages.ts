// 图片/截图密钥扫描编排（F2）—— OCR 后走同一套检测。
//
// 为什么必须单独做这一层：散户事故里最高频的不是"txt 里写了助记词"，
// 而是"截图存了一份助记词"。而这恰恰是文件扫描会跳过的东西（二进制）。
//
// 关键设计：
//   - 整张图的所有 OCR 文本**拼起来再检测**，因为截图里的 12 个词常常分 3–4 行；
//   - 同时也按行检测，用于把命中位置定位到"第几行文字"；
//   - 默认只报高置信（与 scan-files 同一套阈值）；
//   - 图片不出本机（本地 OCR：macOS Vision / Windows.Media.Ocr，无云调用）。
// 只读：不修改、不移动、不删除任何图片。

import { extname } from "node:path";
import { walkFiles, computeScanState, type ScanState } from "./paths.js";
import { detectInText } from "./detectInText.js";
import { ocrAvailability, ocrImages, type OcrFileResult, type OcrOptions } from "./ocr/index.js";
import type { ScanStats, SecretFinding } from "./report.js";

/** 参与 OCR 的图片扩展名（PDF 需要先转图，暂不支持） */
export const IMAGE_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".heif", ".tiff", ".tif", ".bmp",
]);

export interface ScanImagesOptions {
  roots: string[];
  maxFileBytes?: number;
  includeLowConfidence?: boolean;
  includeScrambled?: boolean;
  onProgress?: (done: number, total: number) => void;
  ocr?: OcrOptions;
}

export interface ScanImagesResult {
  findings: SecretFinding[];
  stats: ScanStats;
  skipped: { path: string; reason: string }[];
  ocrFailures: { path: string; error: string }[];
  ocrAvailable: boolean;
  ocrHint?: string;
  /**
   * 三态口径与 scan-files/scan-linked 一致：OCR 跑不起来、或路径全不可访问时，
   * 绝不能让上层输出"没有发现"——那正是我们要消灭的假阴性。
   */
  scanState: ScanState;
}

/** 把 OCR 结果拼成一段文本，并记录每行在拼接文本里的起始偏移，用于把命中映射回行号 */
function joinLines(lines: { text: string }[]): { text: string; starts: number[] } {
  const starts: number[] = [];
  let text = "";
  for (const l of lines) {
    starts.push(text.length);
    text += l.text + " ";
  }
  return { text, starts };
}

/** 命中偏移 -> 第几行（1-based） */
function lineOfOffset(starts: number[], offset: number): number {
  let line = 1;
  for (let i = 0; i < starts.length; i++) {
    if (starts[i] <= offset) line = i + 1;
    else break;
  }
  return line;
}

export async function scanImageSecrets(opts: ScanImagesOptions): Promise<ScanImagesResult> {
  const started = Date.now();
  const maxFileBytes = opts.maxFileBytes ?? 20 * 1024 * 1024;

  const walk = walkFiles(opts.roots, { maxFileBytes });
  const skipped = [...walk.skipped];
  const images = walk.files.filter((f) => IMAGE_EXTENSIONS.has(extname(f.realPath).toLowerCase()));
  const imageBytes = images.reduce((a, f) => a + f.size, 0);

  const avail = ocrAvailability();
  const findings: SecretFinding[] = [];
  const ocrFailures: { path: string; error: string }[] = [];
  let lowConfidenceSkipped = 0;

  if (!avail.available) {
    // OCR 桥缺失 = 没有任何观测能力。此时即使目录里有图，也**不能**说"扫完了"：
    // filesAttempted 要如实传图片张数，让状态落到 nothing-to-scan（上层会 exit 1 说明原因）。
    const scanStateUnavail: ScanState = computeScanState({
      walk,
      filesScanned: 0,
      filesAttempted: images.length,
    });
    return {
      findings,
      stats: {
        filesScanned: 0,
        filesSkipped: skipped.length,
        bytesRead: 0,
        truncatedFiles: 0,
        binarySkipped: 0,
        durationMs: Date.now() - started,
        lowConfidenceSkipped: 0,
        cacheHits: 0,
        filesRead: 0,
        scanState: scanStateUnavail,
        rootCount: walk.rootCount,
        validRootCount: walk.validRootCount,
      },
      skipped,
      ocrFailures: [],
      ocrAvailable: false,
      ocrHint: avail.hint,
      scanState: scanStateUnavail,
    };
  }

  const results: OcrFileResult[] = await ocrImages(
    images.map((i) => i.realPath),
    opts.ocr,
  );

  let done = 0;
  for (const res of results) {
    done++;
    opts.onProgress?.(done, results.length);
    if (res.error) {
      ocrFailures.push({ path: res.path, error: res.error });
      continue;
    }
    const { text, starts } = joinLines(res.lines);
    if (!text.trim()) continue;

    const hits = detectInText(text, { includeScrambled: opts.includeScrambled });
    for (const hit of hits) {
      if (hit.confidence === "low" && opts.includeLowConfidence !== true) {
        lowConfidenceSkipped++;
        continue;
      }
      findings.push({
        path: res.path,
        line: lineOfOffset(starts, hit.offset),
        kind: hit.kind,
        fingerprint: hit.fingerprint,
        detail: `${hit.detail}（截图 OCR）`,
        confidence: hit.confidence,
        source: "ocr",
      });
    }
  }

  // 关键：此时才算状态。filesScanned 必须是「成功 OCR 的图片数」，
  // 不能拿 images.length 冒充 —— 否则所有图 OCR 都失败时会输出「没有发现」+ exit 0，
  // 正是我们要消灭的假阴性。
  const ocrOk = results.filter((r) => !r.error).length;
  const scanState: ScanState = computeScanState({
    walk,
    filesScanned: ocrOk,
    filesAttempted: images.length,
  });

  return {
    findings,
    stats: {
      // 与 scanState 同口径：只数真正读成的图，失败的不算"扫过"
      filesScanned: ocrOk,
      filesSkipped: skipped.length,
      bytesRead: imageBytes,
      truncatedFiles: 0,
      binarySkipped: 0,
      durationMs: Date.now() - started,
      lowConfidenceSkipped,
      cacheHits: 0,
      filesRead: results.length,
      scanState,
      rootCount: walk.rootCount,
      validRootCount: walk.validRootCount,
    },
    skipped,
    ocrFailures,
    ocrAvailable: true,
    scanState,
  };
}
