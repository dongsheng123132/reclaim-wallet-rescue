// 本地 OCR 平台分发：macOS 走 Vision 二进制，Windows 走系统自带 Windows.Media.Ocr。
//
// 上层（scanImages / photos）只 import 这里；平台差异留在本文件内。
// 不支持平台返回 available=false 并给出可读原因，绝不假装"扫过了"。

import type { OcrAvailability, OcrFileResult, OcrOptions } from "./types.js";
import { ocrAvailability as macAvailability, ocrImages as macOcrImages } from "./ocrMac.js";
import { ocrAvailability as winAvailability, ocrImages as winOcrImages } from "./ocrWindows.js";

export type { OcrAvailability, OcrFileResult, OcrLine, OcrOptions } from "./types.js";

export function ocrAvailability(): OcrAvailability {
  if (process.platform === "win32") return winAvailability();
  if (process.platform === "darwin") return macAvailability();
  return {
    available: false,
    reason: `当前平台 ${process.platform} 暂无本地 OCR 桥`,
    hint: "macOS 用 Vision（build-vision.sh 编译）；Windows 用系统自带 Windows.Media.Ocr",
  };
}

export async function ocrImages(paths: string[], opts: OcrOptions = {}): Promise<OcrFileResult[]> {
  if (process.platform === "win32") return winOcrImages(paths, opts);
  if (process.platform === "darwin") return macOcrImages(paths, opts);
  throw new Error(`当前平台 ${process.platform} 暂无本地 OCR 桥（macOS: Vision / Windows: Windows.Media.Ocr）`);
}
