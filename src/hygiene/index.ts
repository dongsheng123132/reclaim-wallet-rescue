// 本地密钥扫描编排 —— 遍历目录、流式读取、检测、汇总、增量缓存。
//
// 性能设计（借鉴 Everything 的"索引优先"，但适配"读内容"场景）：
//   1. 增量缓存：干净文件记 path+mtime+size，下次跳过读取（重复扫描从百秒级降到秒级）；
//      有命中的文件不进缓存，避免缓存本身变成"密钥藏匿地图"。
//   2. 并发读取：默认 8 路并发（串行时瓶颈是随机小文件 IO，并发能吃掉大部分等待）。
//   3. 预筛：扩展名黑名单 + 单文件上限，先砍掉不需要读的内容。
//
// 安全约束（会审结论）：
//   R2 禁止聚合明文：走 readKeyOnce 的流式接口，块处理完即清零；
//   R3 防越界：走 paths.walkFiles，越界 symlink 进 skipped 并说明原因；
//   R7 删除≠清除：报告里明确提示云备份/快照/回收站仍是明文。
// 全程只读：不修改、不删除、不改权限、不联网。

import { chmodSync, writeFileSync } from "node:fs";
import { dirname, extname } from "node:path";
import { walkFiles, computeScanState, type PathInfo, type ScanState } from "./paths.js";
import { readOnceStreaming } from "./readKeyOnce.js";
import { detectInText } from "./detectInText.js";
import { isCacheHit, markClean, markDirty, type ScanCache } from "./cache.js";
import type { ScanStats, SecretFinding } from "./report.js";

/** 这些扩展名不必读内容：图片/截图交给 scan-images（OCR），其余都是二进制 */
export const DEFAULT_SKIP_EXTENSIONS = new Set([
  // 图片全格式都必须跳过：scan-files 读它们毫无意义（会当二进制读），
  // 更糟的是会把它们 markClean 进**共享缓存**，导致 scan-photos 之后跳过 OCR —— 真漏扫。
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".heif", ".tiff", ".tif",
  ".bmp", ".ico", ".raw", ".cr2", ".cr3", ".nef", ".arw", ".dng", ".orf", ".rw2", ".pdf",
  ".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".m4a", ".flac",
  ".zip", ".7z", ".rar", ".gz", ".tar", ".xz", ".bz2", ".dmg", ".iso",
  ".exe", ".dll", ".so", ".dylib", ".bin", ".wasm", ".class", ".jar",
  ".ttf", ".otf", ".woff", ".woff2", ".db", ".sqlite", ".sqlite3",
]);

export interface ScanSecretsOptions {
  roots: string[];
  /** 单文件上限，默认 8MB */
  maxFileBytes?: number;
  /** 是否跟随 symlink（默认 false，安全） */
  followSymlinks?: boolean;
  /** 是否报告"疑似乱序助记词"（默认 false，减少噪音） */
  includeScrambled?: boolean;
  /** 是否包含低置信命中（裸 hex / 无上下文佐证，默认 false） */
  includeLowConfidence?: boolean;
  skipExtensions?: Set<string>;
  /** 并发读取数，默认 8 */
  concurrency?: number;
  /** 增量缓存；传 null 关闭 */
  cache?: ScanCache | null;
  /** 每扫一个文件回调一次，用于进度显示 */
  onFile?: (path: string, index: number, total: number) => void;
  /**
   * 时间窗下界（毫秒时间戳）：mtime 早于它的文件**不读**，计入 sinceSkipped。
   * 用于「刚把助记词粘到哪了」的应急快扫 —— 但绝不能因此宣称"全盘干净"，
   * 报告由 report.ts 的 sinceWindowLine 负责把范围说清楚。
   */
  sinceMs?: number;
}

export interface ScanSecretsResult {
  findings: SecretFinding[];
  stats: ScanStats;
  skipped: { path: string; reason: string; size?: number; mtimeMs?: number }[];
  /**
   * 本次扫描的可观测性：scanned / partial / nothing-to-scan。
   * nothing-to-scan 时 findings 为空**不代表**干净 —— CLI 必须退出非 0。
   */
  scanState: ScanState;
  /** 因 --since 时间窗而未读取的文件数（0 = 没启用时间窗，或没有更早的文件） */
  sinceSkipped: number;
}

function countNewlines(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
  return n;
}

export function isSkippedExt(p: string, skip: Set<string>): boolean {
  const ext = extname(p).toLowerCase();
  return ext.length > 0 && skip.has(ext);
}

// ---------- 时间窗快扫（--since） ----------

/** 相对时间窗的单位；大小写不敏感 */
const SINCE_UNIT_MS: Record<string, number> = {
  m: 60_000,
  h: 60 * 60_000,
  d: 24 * 60 * 60_000,
  w: 7 * 24 * 60 * 60_000,
};

const SINCE_HINT = "形如 30m / 24h / 7d / 4w，或 2026-11-01 / 2026-11-01T12:00:00Z";

const DATE_ONLY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_DATETIME_RE =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})?$/;

/**
 * 把 `--since` 参数解析成时间戳（毫秒）。非法输入一律抛中文错误，**绝不回落默认值** ——
 * 回落会让「--since 7d 打错了」变成一次静默的全盘扫描（或反过来，扫了个空窗口还报干净）。
 *
 * 支持两种形态：
 *   - 相对：`<正整数><m|h|d|w>`，如 30m、24h、7d、4w（单位大小写不敏感）；
 *   - 绝对：`YYYY-MM-DD`（按 UTC 00:00 解释）或完整 ISO-8601（如 2026-11-01T12:00:00Z；
 *     不带时区时按本地时间解释，与 Date.parse 一致）。
 *
 * 为什么绝对日期要自己校验日历：`Date.parse("2026-02-30")` 不报错，会静默滚到 3 月 2 日。
 * 用户以为筛的是 2 月底，实际筛的是 3 月初 —— 这类"差了两天"的窗口在应急快扫里会漏掉文件。
 *
 * @param nowMs 当前时间（测试注入用）；绝对时间晚于 nowMs + 60s 视为未来，直接拒绝。
 */
export function parseSinceSpec(raw: string, nowMs = Date.now()): number {
  const spec = String(raw ?? "").trim();
  if (spec.length === 0) throw new Error(`--since 不能为空：需要 ${SINCE_HINT}`);

  const rel = /^(\d+)\s*([mhdw])$/i.exec(spec);
  if (rel) {
    const n = Number(rel[1]);
    // 0d / 0h 会让窗口收缩成"此刻之后"，扫出一份空结果；负数（-5h）上面已不匹配
    if (!Number.isSafeInteger(n) || n < 1) {
      throw new Error(`--since 「${spec}」的数值必须是 ≥1 的整数（收到 ${rel[1]}）`);
    }
    const unitMs = SINCE_UNIT_MS[rel[2].toLowerCase()];
    const cutoffMs = nowMs - n * unitMs;
    if (!Number.isFinite(cutoffMs)) {
      throw new Error(`--since 「${spec}」超出可表示的时间范围`);
    }
    return cutoffMs;
  }

  const matched = DATE_ONLY_RE.exec(spec) ?? ISO_DATETIME_RE.exec(spec);
  if (!matched) throw new Error(`--since 无法识别「${spec}」：需要 ${SINCE_HINT}`);

  const y = Number(matched[1]);
  const mo = Number(matched[2]);
  const d = Number(matched[3]);
  const calendar = new Date(Date.UTC(y, mo - 1, d));
  if (
    calendar.getUTCFullYear() !== y ||
    calendar.getUTCMonth() !== mo - 1 ||
    calendar.getUTCDate() !== d
  ) {
    throw new Error(`--since 「${spec}」不是合法日期（${y}-${matched[2]}-${matched[3]} 不存在）`);
  }

  const isDateOnly = DATE_ONLY_RE.test(spec);
  const cutoffMs = isDateOnly ? calendar.getTime() : Date.parse(spec);
  if (!Number.isFinite(cutoffMs)) {
    throw new Error(`--since 无法解析「${spec}」：需要 ${SINCE_HINT}`);
  }
  if (cutoffMs > nowMs + 60_000) {
    throw new Error(
      `--since 「${spec}」在未来：时间窗下界不能晚于当前时间，否则一个文件都不会被扫`,
    );
  }
  return cutoffMs;
}

/** 被 --since 跳过的文件统一用这条原因串，报告和负证据清单里一眼能认出来 */
export const SKIP_REASON_BEFORE_SINCE = "早于 --since 时间窗，未读取（不代表干净）";

// ---------- 负证据审计清单（--skipped-out） ----------

export type SkippedCategory =
  | "permission"
  | "oversized"
  | "symlink"
  | "read-error"
  | "truncated"
  | "other";

/**
 * 把 skipped 的自由文本原因归一化成机器可筛的类别。
 *
 * 顺序有讲究：`超过单文件上限` 里也含"上限"，必须先判 oversized 再判 truncated，
 * 否则超大文件会被审计清单归到"截断"桶里，用户按类别筛的时候会看错。
 * 「够不着」（不可读/不可访问/不存在）统一进 permission —— 这正是
 * "我扫不动、可能正藏着东西"那张清单要回答的问题。
 */
export function classifySkippedReason(reason: string): SkippedCategory {
  const r = String(reason ?? "").toLowerCase();
  if (/symlink|越界/.test(r)) return "symlink";
  if (/超过单文件上限|超出单文件上限|efbig/.test(r)) return "oversized";
  if (/达到文件数上限|其余文件未扫描|截断|truncat/.test(r)) return "truncated";
  if (/读取失败|eio|ebusy|einval/.test(r)) return "read-error";
  if (/不可读|不可访问|不存在|权限|eacces|eperm|拒绝/.test(r)) return "permission";
  return "other";
}

export interface SkippedAuditRecord {
  path: string;
  reason: string;
  category: SkippedCategory;
  /** 文件大小（字节），仅在已知时写入 */
  size?: number;
  /** 修改时间（毫秒），仅在已知时写入 */
  mtimeMs?: number;
  /** 本行生成时间（ISO-8601） */
  generatedAt: string;
}

/** 单条原因的长度上限：审计清单只需要"为什么没扫"，不需要整段错误原文 */
const MAX_REASON_CHARS = 400;

/**
 * 把"本次没扫到的文件"写成 JSONL 负证据清单（每行一个对象，末尾换行，权限 0600）。
 *
 * 纪律：这里**只写路径、原因、类别、时间**，永远不写任何文件内容 ——
 * 这份清单会被用户拿去对照、贴给他人或存进笔记，它必须是"就算全公开也无所谓"的形态。
 *
 * 目录不存在时清晰报错而不是自行 mkdir：`--skipped-out ~/不存在/x.jsonl` 多半是路径写错了，
 * 悄悄建目录会把清单丢进用户没预期的地方。
 *
 * @returns 写入的记录条数（0 条时写一个空文件：空清单 = 本次没有漏扫项，是个有效结论）
 */
export function writeSkippedJsonl(
  targetPath: string,
  skipped: { path: string; reason: string; size?: number; mtimeMs?: number }[],
  generatedAt: Date = new Date(),
): number {
  if (typeof targetPath !== "string" || targetPath.trim().length === 0) {
    throw new Error("--skipped-out 需要一个文件路径（例如 ~/Desktop/skipped.jsonl）");
  }
  const at = generatedAt.toISOString();
  const lines = skipped.map((s) => {
    const reason = String(s.reason ?? "").slice(0, MAX_REASON_CHARS);
    const record: SkippedAuditRecord = {
      path: s.path,
      reason,
      category: classifySkippedReason(reason),
      ...(typeof s.size === "number" ? { size: s.size } : {}),
      ...(typeof s.mtimeMs === "number" ? { mtimeMs: s.mtimeMs } : {}),
      generatedAt: at,
    };
    return JSON.stringify(record);
  });
  const body = lines.length > 0 ? lines.join("\n") + "\n" : "";

  try {
    writeFileSync(targetPath, body, { mode: 0o600, flag: "w" });
    // 文件已存在时 mode 参数不生效，显式再收一次（与 cache.ts 同一纪律）
    chmodSync(targetPath, 0o600);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    const detail = e instanceof Error ? e.message : String(e);
    const hint = code === "ENOENT" ? `（目录不存在：${dirname(targetPath)}，请先创建）` : "";
    throw new Error(`无法写入负证据清单「${targetPath}」${hint}：${detail}`);
  }
  return lines.length;
}

/** 固定并发数的任务池（JS 单线程，await 之间安全） */
export async function runPool<T>(
  items: T[],
  limit: number,
  fn: (item: T, index: number) => Promise<void>,
): Promise<void> {
  // 防线：limit 若是 NaN/Infinity/0，Math.min 会算出 NaN，Array.from({length:NaN}) 是
  // 空数组 —— 一个 worker 都不起，整个任务被静默跳过。宁可硬失败，绝不假装扫完了。
  if (!Number.isFinite(limit) || limit < 1) {
    throw new Error(`runPool 并发数非法：${String(limit)}（必须是 ≥1 的有限数字）`);
  }
  if (items.length === 0) return;
  let next = 0;
  const workers = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      await fn(items[i], i);
    }
  });
  await Promise.all(workers);
}

/**
 * 扫描一批目录，找出明文助记词/私钥。
 * 只读；不跟随 symlink；越界与超大文件都会记录原因。
 */
export async function scanFileSecrets(opts: ScanSecretsOptions): Promise<ScanSecretsResult> {
  const started = Date.now();
  const skipExt = opts.skipExtensions ?? DEFAULT_SKIP_EXTENSIONS;
  const maxFileBytes = opts.maxFileBytes ?? 8 * 1024 * 1024;
  const concurrency = Math.max(1, opts.concurrency ?? 8);
  const cache = opts.cache === undefined ? null : opts.cache;

  const walk = walkFiles(opts.roots, {
    followSymlinks: opts.followSymlinks ?? false,
    maxFileBytes,
  });
  const skipped: { path: string; reason: string; size?: number; mtimeMs?: number }[] = [...walk.skipped];

  const findings: SecretFinding[] = [];
  const seenKey = new Set<string>();

  let filesScanned = 0;
  let bytesRead = 0;
  let truncatedFiles = 0;
  let binarySkipped = 0;
  let lowConfidenceSkipped = 0;
  let scrambledSkipped = 0;
  let cacheHits = 0;
  let filesRead = 0;
  let sinceSkipped = 0;
  const sinceMs = opts.sinceMs;

  const candidates = walk.files.filter((f: PathInfo) => {
    if (isSkippedExt(f.realPath, skipExt)) {
      binarySkipped++;
      return false;
    }
    // 时间窗过滤必须在**读取之前**，而且绝不能把这个文件 markClean 进缓存：
    // 它只是"这次没看"，不是"看过且干净"。一旦进了缓存，之后的全盘扫描会因为
    // isCacheHit 直接跳过它 —— 等于把这台机器上的密钥永久藏起来（本项目第 N 例假阴性）。
    if (sinceMs !== undefined && f.mtimeMs < sinceMs) {
      sinceSkipped++;
      skipped.push({ path: f.realPath, reason: SKIP_REASON_BEFORE_SINCE, size: f.size, mtimeMs: f.mtimeMs });
      return false;
    }
    return true;
  });

  await runPool(candidates, concurrency, async (file: PathInfo, index: number) => {
    opts.onFile?.(file.realPath, index, candidates.length);

    // 增量缓存：文件没变过就跳过读取
    if (cache && isCacheHit(cache, file.realPath, file.mtimeMs, file.size)) {
      cacheHits++;
      filesScanned++;
      return;
    }

    let dirty = false;
    try {
      const res = await readOnceStreaming(
        file.realPath,
        (text, startLine, _carryChars) => {
          // 始终做完整检测（含乱序助记词），只是"展示"受 includeScrambled 控制。
          // 否则默认扫描时乱序命中不存在 → 文件被缓存成干净 → 以后 --scrambled 直接跳过（codex 2026-12-02）。
          const hits = detectInText(text, { includeScrambled: true });
          for (const hit of hits) {
            // 注意：低置信度命中同样算"这个文件有东西"——它只是这次不展示。
            // 若在这里 continue 之后不置 dirty，文件会被 markClean 进缓存，
            // 以后带 --all 再扫也直接命中缓存跳过 → 永久漏报（codex 2026-12-02 审查发现）。
            dirty = true;
            if (hit.confidence === "low" && opts.includeLowConfidence !== true) {
              lowConfidenceSkipped++;
              continue;
            }
            if (hit.kind === "mnemonic-scrambled" && opts.includeScrambled !== true) {
              scrambledSkipped++;
              continue;
            }
            const line = startLine + countNewlines(text.slice(0, hit.offset));
            const key = `${file.realPath}:${line}:${hit.kind}:${hit.fingerprint}`;
            if (seenKey.has(key)) continue;
            seenKey.add(key);
            findings.push({
              path: file.realPath,
              line,
              kind: hit.kind,
              fingerprint: hit.fingerprint,
              detail: hit.detail,
              confidence: hit.confidence,
              source: "text",
            });
          }
        },
        { maxBytes: maxFileBytes },
      );
      filesScanned++;
      filesRead++;
      bytesRead += res.bytesRead;
      if (res.truncated) truncatedFiles++;
      if (res.binary) binarySkipped++;

      if (cache) {
        if (dirty) markDirty(cache, file.realPath);
        // 只有"完整读完且没命中"才算干净；被字节上限截断或判定为二进制的文件，
        // 本次没看到的部分不能算干净，所以不入缓存（下次还会重扫）。
        else if (!res.truncated && !res.binary) markClean(cache, file.realPath, file.mtimeMs, file.size);
      }
    } catch (e) {
      skipped.push({
        path: file.realPath,
        reason: `读取失败：${e instanceof Error ? e.message : String(e)}`,
        size: file.size,
        mtimeMs: file.mtimeMs,
      });
    }
  });

  // 可观测性判定：必须与 scan-linked 共用同一套规则，否则同一目录两条命令结论不一致
  const scanState = computeScanState({
    walk,
    filesScanned,
    filesAttempted: candidates.length,
  });

  const stats: ScanStats = {
    filesScanned,
    filesSkipped: skipped.length,
    bytesRead,
    truncatedFiles,
    binarySkipped,
    durationMs: Date.now() - started,
    lowConfidenceSkipped,
    scrambledSkipped,
    cacheHits,
    filesRead,
    filesAttempted: candidates.length,
    scanState,
    rootCount: walk.rootCount,
    validRootCount: walk.validRootCount,
    // 时间窗必须写进 stats：report 与 --json 消费者都靠它判断"这次只是看了个角落"
    sinceCutoffMs: sinceMs,
    sinceSkipped,
  };

  // 同一份密钥出现在多个文件时，按位置全保留（用户要的就是"散落几处"）
  findings.sort((a, b) => (a.path === b.path ? a.line - b.line : a.path.localeCompare(b.path)));

  return { findings, stats, skipped, scanState, sinceSkipped };
}
