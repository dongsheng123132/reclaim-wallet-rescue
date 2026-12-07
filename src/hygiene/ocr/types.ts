// 本地 OCR 的共享类型（macOS Vision / Windows.Media.Ocr 共用）。

export interface OcrLine {
  text: string;
  /** 识别置信度；Windows.Media.Ocr 不暴露该值，此时为 null（不编造） */
  confidence: number | null;
}

export interface OcrFileResult {
  path: string;
  lines: OcrLine[];
  error?: string | null;
}

export interface OcrAvailability {
  available: boolean;
  binaryPath?: string;
  reason?: string;
  hint?: string;
}

export interface OcrOptions {
  /** 单批最多几张图（避免命令行过长），默认 8 */
  batchSize?: number;
  /** 单批超时毫秒，默认 120s */
  timeoutMs?: number;
}
