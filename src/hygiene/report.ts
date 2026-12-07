// 扫描报告 —— 只出位置与指纹，永远不出明文。
//
// 纪律（会审 R2）：这份报告会被存成文件、被贴到聊天里、被同步到云笔记，
// 所以它必须是"就算全公开也不损失任何东西"的形态：只有路径、行号、类型、hash 指纹。

import type { Confidence, SecretKind } from "./detectInText.js";
import type { ScanState } from "./paths.js";

export interface SecretFinding {
  /** 文件真实路径 */
  path: string;
  /** 1-based 行号 */
  line: number;
  kind: SecretKind;
  /** sha256 前 12 位，同一份密钥 fingerprint 相同 */
  fingerprint: string;
  detail: string;
  /** high = 有上下文佐证；low = 裸 hex / 无佐证，默认不展示 */
  confidence: Confidence;
  /** 命中来源：text = 文本文件；ocr = 截图 OCR */
  source?: "text" | "ocr";
}

export interface ScanStats {
  filesScanned: number;
  filesSkipped: number;
  bytesRead: number;
  truncatedFiles: number;
  binarySkipped: number;
  durationMs: number;
  /** 被判为低置信而没展示的命中数 */
  lowConfidenceSkipped: number;
  /** 疑似乱序助记词：检测到了但本次按选项不展示（文件仍算"有命中"，不进干净缓存） */
  scrambledSkipped?: number;
  /** 增量缓存命中的文件数（没重新读） */
  cacheHits?: number;
  /** 本次真正读了内容的文件数 */
  filesRead?: number;
  /**
   * 进入读取队列的候选文件数（含读取失败）。
   * 必须单列：`filesRead` 只在成功时递增，用它与 filesScanned 比较永远推不出"失败了几个"。
   */
  filesAttempted?: number;
  /**
   * 本次扫描的可观测性状态（scanned / partial / nothing-to-scan）。
   * 可选是因为 scan-images 等旧链路还没有这个口径；缺省按 scanned 处理，行为不变。
   */
  scanState?: ScanState;
  /** 用户传入的 root 总数 */
  rootCount?: number;
  /** 其中可访问的真实根数 */
  validRootCount?: number;
  /**
   * --since 时间窗下界（毫秒时间戳）；undefined = 没有启用时间窗（全量扫描）。
   * 有值时报告必须显式声明"只看了这段时间之后改过的文件"，否则会把范围问题读成干净。
   */
  sinceCutoffMs?: number;
  /** 因早于时间窗而未读取的文件数 */
  sinceSkipped?: number;
}

export interface SkippedSummary {
  reason: string;
  count: number;
  samples: string[];
}

export const KIND_LABEL: Record<SecretKind, string> = {
  "mnemonic-valid": "助记词",
  "mnemonic-scrambled": "疑似乱序助记词",
  "privkey-hex": "私钥(hex)",
  "privkey-wif": "私钥(WIF)",
  xprv: "私钥(xprv)",
  "keystore-json": "keystore 文件",
};

/** 把若干 skipped 条目按原因合并成摘要，避免刷屏 */
export function summarizeSkipped(
  skipped: { path: string; reason: string }[],
  sampleLimit = 2,
): SkippedSummary[] {
  const map = new Map<string, { count: number; samples: string[] }>();
  for (const s of skipped) {
    const cur = map.get(s.reason) ?? { count: 0, samples: [] };
    cur.count++;
    if (cur.samples.length < sampleLimit) cur.samples.push(s.path);
    map.set(s.reason, cur);
  }
  return [...map.entries()]
    .map(([reason, v]) => ({ reason, count: v.count, samples: v.samples }))
    .sort((a, b) => b.count - a.count);
}

export function humanBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

/**
 * 「无法观测」报告的首行。
 *
 * 纪律：一个文件都没读到的时候，绝不能输出「✅ 没有发现」——
 * 那是把"没看见"说成"看过了，干净"。这是本项目第 4 例安全假阴性。
 */
export function nothingToScanHeadline(stats: ScanStats): string {
  if ((stats.validRootCount ?? 0) === 0) {
    return `❌ 无法扫描：给定的 ${stats.rootCount ?? 0} 个路径都不可访问，没有读取任何文件。`;
  }
  return "❌ 无法扫描：路径可访问，但一个文件都没能读取（权限/IO 错误），没有观测到任何内容。";
}

/**
 * partial 时的说明行；非 partial 返回 null。放在 skipped 汇总之前。
 *
 * partial 有三种成因，**都必须说清**，否则读者会把"扫了一部分"当成"扫完了没问题"：
 *   ① 有 root 打不开（路径不可用）
 *   ② 读到了文件但有一部分没读成（权限/IO）
 *   ③ 触及文件数上限被截断
 * 早期实现只处理了①，②③ 会静默返回 null —— 那时报告仍打 ✅ 却没有不全提示。
 */
export function partialUnavailableLine(stats: ScanStats): string | null {
  if (stats.scanState !== "partial") return null;
  const reasons: string[] = [];

  const unavailable = (stats.rootCount ?? 0) - (stats.validRootCount ?? 0);
  if (unavailable > 0) reasons.push(`${unavailable} 个路径不可用`);

  const attempted = stats.filesAttempted ?? 0;
  const read = stats.filesScanned ?? 0;
  if (attempted > 0 && read < attempted) {
    reasons.push(`${attempted - read} 个文件未能读取`);
  }

  if (reasons.length === 0) {
    // 走到这里通常是 maxFiles 截断（skipped 里已有专门条目）
    return "⚠️ 本次扫描不完整（部分内容未覆盖），结论仅供参考";
  }
  return `⚠️ 本次扫描不完整：${reasons.join("、")}（其余已扫，结论仅供参考）`;
}

/** 空目录是真扫描：必须明说"扫了 0 个文件"，不能让读者自行推断 */
export const ZERO_FILES_NOTE =
  "本次扫了 0 个文件：路径可访问，但里面没有可读取的文件 —— 这是真实的扫描结果，不是无法观测。";

/**
 * 时间窗快扫的范围声明；未启用 --since 返回 null。
 *
 * 纪律：`scan-files --since 7d` 只看了最近 7 天改过的文件。
 * 这时打一句裸的「✅ 没有发现」，读者会理解成「整台机器干净」——
 * 与「无法观测」同源的假阴性，只是范围从"全都没看"缩小到"只看了角落"。
 * 所以范围声明必须排在结论之前，且说清"更早的文件没扫"。
 */
export function sinceWindowLine(stats: ScanStats): string | null {
  if (stats.sinceCutoffMs === undefined) return null;
  const iso = new Date(stats.sinceCutoffMs).toISOString();
  const skipped = stats.sinceSkipped ?? 0;
  if (skipped === 0) {
    return `⏱️ 仅扫描 ${iso} 之后修改的文件（本次没有更早修改的文件被排除）`;
  }
  return `⏱️ 仅扫描 ${iso} 之后修改的文件（另有 ${skipped} 个更早修改的文件未扫，不代表历史文件干净）`;
}

/** 0 命中但确实有时间窗排除时的结论行；不属于这种情形返回 null */
export function sinceWindowConclusion(stats: ScanStats): string | null {
  const skipped = stats.sinceSkipped ?? 0;
  if (stats.sinceCutoffMs === undefined || skipped === 0) return null;
  return `⚠️ 在指定时间窗内的 ${stats.filesScanned} 个文件中未发现明文助记词/私钥（另有 ${skipped} 个更早文件未扫，不等于全盘干净）。`;
}

/** 「无法观测」时的第二行说明，scan-files / scan-linked 共用 */
export const NOTHING_TO_SCAN_DETAIL =
  "本次没有读取任何文件 —— 这不等于「扫过了、很干净」，任何『未发现』的结论都不成立。请确认路径存在且可读后重试。";

export interface RenderFindingsOptions {
  /** 覆盖首行标题（备份扫描用，默认是本地密钥扫描） */
  title?: string;
  /**
   * 插在统计行之后、结论（✅/🚨）之前的说明行。
   * 备份扫描用它把「有 N 个文件在云端未下载」放在「没有发现」之前 ——
   * 否则读者先看到 ✅，后面再解释也晚了。
   */
  preamble?: string[];
  /**
   * 命中为 0 时的结论行覆盖：
   *   undefined = 默认「✅ 没有发现」；
   *   string    = 用调用方给的更诚实措辞；
   *   null      = 完全不打印成功结论（调用方自己说明）。
   * 备份扫描只要还有 dataless 未读，就不能打「✅ 没有发现」。
   */
  emptyConclusion?: string | null;
}

export function renderFindings(
  findings: SecretFinding[],
  stats: ScanStats,
  skipped: SkippedSummary[] = [],
  opts: RenderFindingsOptions = {},
): string {
  const lines: string[] = [];
  const scanState: ScanState = stats.scanState ?? "scanned";

  if (scanState === "nothing-to-scan") {
    // 只报"没看见"，不报"没发现"：连统计行都不打（"扫描 0 个文件"会被读成扫干净了）
    lines.push(nothingToScanHeadline(stats));
    lines.push(`   ${NOTHING_TO_SCAN_DETAIL}`);
  } else {
    lines.push(opts.title ?? "🔎 本地密钥扫描（只读 · 不联网 · 报告不含明文）");
    lines.push(
      `扫描 ${stats.filesScanned} 个文件 · 读取 ${humanBytes(stats.bytesRead)} · 用时 ${(stats.durationMs / 1000).toFixed(1)}s`,
    );

    // --since 的范围声明紧跟统计行：必须在 ✅/🚨 之前，读完了再说范围就晚了
    const sinceLine = sinceWindowLine(stats);
    if (sinceLine) lines.push(sinceLine);

    if (stats.truncatedFiles > 0) {
      lines.push(`⚠️ ${stats.truncatedFiles} 个文件超过单文件上限，只扫了前面一段`);
    }
    if ((stats.cacheHits ?? 0) > 0) {
      lines.push(
        `⚡ 增量缓存命中 ${stats.cacheHits} 个未改动文件（跳过读取），本次实际读了 ${stats.filesRead ?? 0} 个`,
      );
    }
    if (stats.lowConfidenceSkipped > 0) {
      lines.push(
        `ℹ️ 另有 ${stats.lowConfidenceSkipped} 处低置信命中（裸 64 位 hex / 无上下文佐证，多半是哈希），已默认隐藏；需要看请加 --all`,
      );
    }
    if (stats.binarySkipped > 0) {
      lines.push(`ℹ️ 跳过 ${stats.binarySkipped} 个二进制文件（图片/压缩包等，需 scan-images 处理）`);
    }

    // 备份扫描：dataless 警示必须排在 ✅/🚨 之前
    if (opts.preamble && opts.preamble.length > 0) lines.push(...opts.preamble);

    // partial 警示同样必须排在结论之前：不能先让用户看到"没有发现"再在末尾补一句"不完整"
    const partial = partialUnavailableLine(stats);
    if (partial) lines.push(partial);

    lines.push("");
    if (findings.length === 0) {
      if (opts.emptyConclusion === null) {
        // 调用方自己给结论（备份扫描：有 dataless 未读时不说"没有发现"）
      } else if (typeof opts.emptyConclusion === "string") {
        lines.push(opts.emptyConclusion);
      } else {
        // 有时间窗排除时，结论必须自带范围限定：绝不能只留一句裸的「✅ 没有发现」
        const sinceConclusion = sinceWindowConclusion(stats);
        if (sinceConclusion) {
          lines.push(sinceConclusion);
        } else if (scanState === "partial") {
          lines.push("⚠️ 已检查部分没有发现明文助记词/私钥，但本次扫描不完整（仍有内容未覆盖，不能据此判断全盘干净）。");
        } else {
          lines.push("✅ 没有发现明文助记词/私钥。");
          lines.push("   注意：这不代表安全 —— 截图里的、云备份里的、别的设备上的都还没扫。");
        }
      }
      if (stats.filesScanned === 0 && scanState === "scanned" && sinceWindowConclusion(stats) === null) {
        lines.push(`   ${ZERO_FILES_NOTE}`);
      }
    } else {
      lines.push(`🚨 命中 ${findings.length} 处：`);
      const rows = findings.map((f) => ({
        kind: (KIND_LABEL[f.kind] ?? f.kind) + (f.confidence === "low" ? "(低置信)" : ""),
        fp: f.fingerprint,
        at: `${f.path}:${f.line}${f.source === "ocr" ? "（截图 OCR）" : ""}`,
        detail: f.detail,
      }));
      const kindW = Math.max(...rows.map((r) => r.kind.length), 4);
      for (const r of rows) {
        lines.push(`   ${r.kind.padEnd(kindW)}  ${r.fp}  ${r.at}`);
        lines.push(`   ${" ".repeat(kindW)}  ${" ".repeat(12)}  └ ${r.detail}`);
      }
      lines.push("");
      lines.push("处置建议（本工具不会自动执行）：");
      lines.push("   1) 确认这些密钥背后的地址是否还有资产 —— `butler scan <地址>`");
      lines.push("   2) 有资产：先归集到安全钱包（`butler sweep`），再处理文件");
      lines.push("   3) 文件本身：加密归档或安全删除；注意云备份/快照/回收站可能仍是明文");
    }
  }

  if (skipped.length > 0) {
    const total = skipped.reduce((a, s) => a + s.count, 0);
    lines.push("");
    lines.push(`⚠️ 有 ${total} 项没扫，原因如下（默认安全策略，不会静默跳过）：`);
    for (const s of skipped) {
      lines.push(`   ${s.reason} × ${s.count}`);
      for (const sample of s.samples) lines.push(`     例: ${sample}`);
    }
  }

  if (scanState !== "nothing-to-scan") {
    lines.push("");
    lines.push("提示：同一指纹 = 同一份密钥；可据此判断它散落在了几个地方。");
  }
  return lines.join("\n");
}

/**
 * 机器可读报告。`extra` 用于追加命令专属字段（如 scan-files 的 skippedOut），
 * 默认空 = 与旧输出逐字节一致。
 */
export function renderFindingsJson(
  findings: SecretFinding[],
  stats: ScanStats,
  skipped: SkippedSummary[] = [],
  extra: Record<string, unknown> = {},
): string {
  return JSON.stringify({ stats, findings, skipped, ...extra }, null, 2);
}
