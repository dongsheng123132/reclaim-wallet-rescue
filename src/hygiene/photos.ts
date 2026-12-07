// M6a 照片库扫描（scan-photos）—— 手机相册是助记词泄露的第一大现场。
//
// 为什么单独一条命令：
//   相册里同时躺着截图、拍照、微信收藏图，任何有相册权限的 App 都读得到。
//   本机实测：Photos Library 里 1,708 个 originals，其中 622 张图片 OCR 全量要 284 秒
//   （0.46s/张），另有 1,086 个 mov/mp4 —— 视频没法直接丢给 Vision，需要先抽帧，本次不做。
//   这两件事**必须分开说**：如果只报"扫了 622 张图、没发现"，用户会以为整个相册扫完了，
//   而 1,086 个视频里完全可能有助记词录像。这正是本项目一直在消灭的假阴性形态。
//
// 三条纪律（与 scan-files / scan-backups 同口径）：
//   1. 视频/其他格式**显式报未扫**，单独计数，绝不混进图片数；
//   2. 增量缓存只收「OCR 成功且无命中」的图；有命中的图一律 markDirty ——
//      缓存文件若记录了"哪张图里藏着密钥"，它自己就变成一张密钥藏匿地图；
//   3. 照片库不可读 / OCR 不可用时，绝不输出「没有发现」。
//
// 复用而不是重写：OCR + 检测直接用 scanImageSecrets（把待扫图片当单文件 root 传进去），
// 三态用 computeScanState，缓存用 cache.ts，报告用 report.renderFindings。
// 只读：不修改、不移动、不删除照片库里的任何文件。

import { readdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, extname, join, resolve } from "node:path";
import {
  walkFiles,
  computeScanState,
  type PathInfo,
  type ScanState,
  type WalkResult,
} from "./paths.js";
import { probeDatalessDefault } from "./backups.js";
import { scanImageSecrets, IMAGE_EXTENSIONS } from "./scanImages.js";
import { isCacheHit, markClean, markDirty, type ScanCache } from "./cache.js";
import { ocrAvailability, type OcrOptions } from "./ocr/index.js";
import {
  renderFindings,
  renderFindingsJson,
  summarizeSkipped,
  type ScanStats,
  type SecretFinding,
} from "./report.js";

// ─────────────────────────── 照片库发现 ───────────────────────────

/** `--only` 的三种取值（顺序即 HELP 里的顺序） */
export type PhotoOnly = "png" | "images" | "all";
export const PHOTO_ONLY_VALUES: readonly PhotoOnly[] = ["png", "images", "all"];

/** macOS 默认照片库名：发现时优先它，避免多库机器上先扫到次要库 */
export const DEFAULT_LIBRARY_NAME = "Photos Library.photoslibrary";

/**
 * 视频扩展名：**只计数、不 OCR**。
 * 单列是因为"视频里可能有助记词"这件事必须让用户看见（见 renderPhotoScan）。
 */
export const VIDEO_EXTENSIONS = new Set([
  ".mov", ".mp4", ".m4v", ".avi", ".mkv", ".webm",
  ".3gp", ".mpg", ".mpeg", ".wmv", ".flv", ".ts",
]);

export interface PhotoLibrary {
  /** photoslibrary 根；用户直接给媒体目录时等于 originalsPath 本身 */
  libraryPath: string;
  /** 实际扫描根：originals 目录 */
  originalsPath: string;
  /** 是否来自 --library 显式指定 */
  explicit: boolean;
}

export interface PhotoDiscovery {
  libraries: PhotoLibrary[];
  /**
   * 找过的位置（含通配写法）。**找不到时必须原样告诉用户去哪里找过**，
   * 否则"未找到照片库"会被读成"你没有照片库"，用户无从纠正。
   */
  searched: string[];
}

export interface DiscoverPhotoOptions {
  /** 覆盖 home（测试用） */
  home?: string;
  /** 覆盖 Pictures 位置（测试用） */
  picturesDir?: string;
  /** --library：photoslibrary 根、originals 目录，或直接一个媒体目录 */
  library?: string;
}

function isDirectory(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}

/**
 * 发现照片库。按优先级：
 *   1) 显式 --library（用户说了算，不再猜）
 *   2) ~/Pictures/*.photoslibrary/originals，默认库名优先
 * 找不到返回空数组 + searched，由上层给 exit 6。
 */
export function discoverPhotoLibraries(opts: DiscoverPhotoOptions = {}): PhotoDiscovery {
  const home = opts.home ?? homedir();

  if (opts.library !== undefined) {
    const base = resolve(opts.library);
    if (!isDirectory(base)) return { libraries: [], searched: [base] };

    const asLibrary = (originalsPath: string, libraryPath: string): PhotoDiscovery => ({
      libraries: [{ originalsPath, libraryPath, explicit: true }],
      searched: [originalsPath],
    });

    if (basename(base) === "originals") return asLibrary(base, dirname(base));

    if (base.endsWith(".photoslibrary")) {
      const o = join(base, "originals");
      // .photoslibrary 里没有 originals = 库结构不对，如实说找不到，而不是扫别处
      if (isDirectory(o)) return asLibrary(o, base);
      return { libraries: [], searched: [o] };
    }

    const o = join(base, "originals");
    if (isDirectory(o)) return asLibrary(o, base);
    // 用户给的是普通媒体目录（比如自己导出的一堆截图）：直接当 originals 扫
    return asLibrary(base, base);
  }

  const pictures = opts.picturesDir ?? join(home, "Pictures");
  const searched = [
    join(pictures, "*.photoslibrary", "originals"),
    join(pictures, DEFAULT_LIBRARY_NAME, "originals"),
  ];

  let names: string[] = [];
  try {
    names = readdirSync(pictures);
  } catch {
    // ~/Pictures 不存在或无权限：交给上层报"未找到照片库"
  }

  const libraries = names
    .filter((n) => n.endsWith(".photoslibrary"))
    .map((n) => ({ name: n, path: join(pictures, n) }))
    .filter((l) => isDirectory(l.path) && isDirectory(join(l.path, "originals")))
    // 默认库优先；其余按名字稳定排序，保证同一台机器两次跑顺序一致
    .sort((a, b) =>
      a.name === DEFAULT_LIBRARY_NAME ? -1 : b.name === DEFAULT_LIBRARY_NAME ? 1 : a.name.localeCompare(b.name),
    )
    .map<PhotoLibrary>((l) => ({
      libraryPath: l.path,
      originalsPath: join(l.path, "originals"),
      explicit: false,
    }));

  return { libraries, searched };
}

// ─────────────────────────── 扫描 ───────────────────────────

export interface PhotoScanOptions {
  /** 注入已发现的结果（测试/CLI 复用发现逻辑时用）；不传则按 home/library 自动发现 */
  libraries?: PhotoLibrary[];
  home?: string;
  picturesDir?: string;
  library?: string;
  only?: PhotoOnly;
  /** 增量缓存；传 null / undefined 关闭 */
  cache?: ScanCache | null;
  includeLowConfidence?: boolean;
  includeScrambled?: boolean;
  /** 单图 OCR 上限，默认 20MB（与 scanImageSecrets 一致） */
  maxFileBytes?: number;
  maxFiles?: number;
  /** OCR 进度（done/total 均以**本次要 OCR 的图片**为基数，不含缓存命中的） */
  onProgress?: (done: number, total: number) => void;
  /**
   * 真正开跑 OCR 之前的回调。622 张要 5 分钟，用户需要先看到「扫哪个库、多少张、多少缓存」，
   * 否则长时间只有一行 \r 进度，看不出在做什么。
   */
  onStart?: (info: PhotoStartInfo) => void;
  ocr?: OcrOptions;
  /**
   * dataless 判据（依赖注入，测试用）。生产走 probeDatalessDefault。
   * 「优化储存」开着时照片库原图可能只在云端，OCR 会触发下载。
   */
  datalessProbe?: (paths: string[]) => Map<string, boolean>;
}

export interface PhotoStartInfo {
  libraries: PhotoLibrary[];
  /** 本次交给 OCR 的图片数 */
  toScan: number;
  /** 增量缓存命中、本次跳过 OCR 的图片数 */
  cacheHits: number;
  /** 库里视频数（本次不扫） */
  videos: number;
}

export interface PhotoLibraryReport {
  libraryPath: string;
  originalsPath: string;
  images: number;
  videos: number;
  others: number;
}

export interface PhotoStats extends ScanStats {
  only: PhotoOnly;
  /** 图片总数（所有图片扩展名） */
  imagesTotal: number;
  pngs: number;
  /** 本次纳入扫描范围的图片数（--only png 时 = pngs） */
  imagesInScope: number;
  /** 本次 OCR 成功的图片数 */
  imagesScanned: number;
  /** 增量缓存命中、本次没有重跑 OCR 的图片数 */
  imageCacheHits: number;
  /** 超过单图上限、本次没有 OCR 的图片数 */
  imagesOversized: number;
  /** 仅在 iCloud 云端未下载（dataless）、未 OCR 的图片数 */
  iCloudOnlyImages?: number;
  /** OCR 报错、内容没读到的图片数（绝不能算作"已检查"） */
  ocrFailed: number;
  /** 视频总数（本次**未扫**，必须在报告里显式出现） */
  videos: number;
  /** 其他格式（.aae / .plist 等）总数（本次未处理） */
  otherFiles: number;
  otherExts: { ext: string; count: number }[];
  libraryCount: number;
}

export interface PhotoScanResult {
  findings: SecretFinding[];
  stats: PhotoStats;
  skipped: { path: string; reason: string }[];
  ocrFailures: { path: string; error: string }[];
  ocrAvailable: boolean;
  ocrHint?: string;
  /** 与 scan-files/scan-linked 同口径：nothing-to-scan 时绝不能打「没有发现」 */
  scanState: ScanState;
  only: PhotoOnly;
  libraries: PhotoLibraryReport[];
  searched: string[];
}

/**
 * 扫描照片库（只读）。
 *
 * 流程：发现库 → 枚举 originals 分级（图片/视频/其他）→ 图片过增量缓存 →
 * 剩下的交给 scanImageSecrets（单文件 root）OCR + 检测 → 回写缓存 → 汇总。
 */
export async function scanPhotos(opts: PhotoScanOptions = {}): Promise<PhotoScanResult> {
  const started = Date.now();
  const only = opts.only ?? "images";
  const maxFileBytes = opts.maxFileBytes ?? 20 * 1024 * 1024;
  const maxFiles = opts.maxFiles ?? 200_000;
  const cache = opts.cache ?? null;

  const discovery: PhotoDiscovery = opts.libraries
    ? { libraries: opts.libraries, searched: opts.libraries.map((l) => l.originalsPath) }
    : discoverPhotoLibraries({ home: opts.home, picturesDir: opts.picturesDir, library: opts.library });

  const skipped: { path: string; reason: string }[] = [];
  const avail = ocrAvailability();

  // ── 没有任何库：报告与退出码都要承认"没看见"，而不是"没发现"（退出码 6 由 CLI 处理）──
  if (discovery.libraries.length === 0) {
    return {
      findings: [],
      stats: emptyStats({ only, scanState: "nothing-to-scan", durationMs: Date.now() - started }),
      skipped,
      ocrFailures: [],
      ocrAvailable: avail.available,
      ocrHint: avail.hint,
      scanState: "nothing-to-scan",
      only,
      libraries: [],
      searched: discovery.searched,
    };
  }

  // ── 枚举 + 分级 ──
  // maxFileBytes 传 MAX_SAFE_INTEGER：必须先枚举**全部**文件才能把
  // "图片多少 / 视频多少 / 其他多少"算准；超大图是否 OCR 在下一步单独判。
  const mergedWalk: WalkResult = {
    files: [],
    skipped: [],
    validRootCount: 0,
    rootCount: 0,
    unreadableRoots: [],
    truncatedByMaxFiles: false,
  };
  const seenInode = new Set<string>();
  const images: PathInfo[] = [];
  const otherExts = new Map<string, number>();
  let pngs = 0;
  let videos = 0;
  let otherFiles = 0;
  const perLibrary: PhotoLibraryReport[] = [];

  for (const lib of discovery.libraries) {
    const walk = walkFiles([lib.originalsPath], { maxFileBytes: Number.MAX_SAFE_INTEGER, maxFiles });
    mergedWalk.files.push(...walk.files);
    mergedWalk.validRootCount += walk.validRootCount;
    mergedWalk.rootCount += walk.rootCount;
    mergedWalk.unreadableRoots.push(...walk.unreadableRoots);
    mergedWalk.truncatedByMaxFiles = mergedWalk.truncatedByMaxFiles || walk.truncatedByMaxFiles;
    mergedWalk.skipped.push(...walk.skipped);
    skipped.push(...walk.skipped);

    const local = { images: 0, videos: 0, others: 0 };
    for (const f of walk.files) {
      const key = `${f.dev}:${f.ino}`;
      if (seenInode.has(key)) continue; // hardlink / 同一文件多路径只算一次
      seenInode.add(key);

      const ext = extname(f.realPath).toLowerCase();
      if (IMAGE_EXTENSIONS.has(ext)) {
        images.push(f);
        local.images++;
        if (ext === ".png") pngs++;
      } else if (VIDEO_EXTENSIONS.has(ext)) {
        videos++;
        local.videos++;
      } else {
        otherFiles++;
        local.others++;
        const label = ext === "" ? "(无扩展名)" : ext;
        otherExts.set(label, (otherExts.get(label) ?? 0) + 1);
      }
    }
    perLibrary.push({
      libraryPath: lib.libraryPath,
      originalsPath: lib.originalsPath,
      ...local,
    });
  }

  // ── 本次范围内的图片 → 先识别 iCloud 云端占位（dataless）→ 缓存筛选 → OCR 队列 ──
  const inScope = only === "png" ? images.filter((f) => extname(f.realPath).toLowerCase() === ".png") : images;

  // 「优化 Mac 储存空间」开着时，照片库里的原图可能是 dataless（只在云端）。
  // 必须在进 OCR 队列与 onStart 之前剔除，否则读它会触发整份下载（agy + codex-sol 2026-12-02 指出）。
  const remote = new Set<string>();
  {
    const candidates = opts.datalessProbe
      ? inScope.filter((f) => f.size > 0)
      : inScope.filter((f) => f.blocks === 0 && f.size > 0);
    if (candidates.length > 0) {
      const verdict = opts.datalessProbe
        ? opts.datalessProbe(candidates.map((f) => f.realPath))
        : probeDatalessDefault(candidates.map((f) => f.realPath));
      for (const f of candidates) {
        if (verdict.get(f.realPath) === true) remote.add(f.realPath);
      }
    }
  }
  const iCloudOnlyImages = remote.size;

  const toScan: PathInfo[] = [];
  let imageCacheHits = 0;
  let imagesOversized = 0;
  for (const f of inScope) {
    if (remote.has(f.realPath)) {
      skipped.push({
        path: f.realPath,
        reason: "在 iCloud 云端未下载（优化储存），未 OCR —— 读它会触发整份下载",
      });
      continue;
    }
    if (f.size > maxFileBytes) {
      // 不静默丢：用户要知道"这几张太大没 OCR"
      imagesOversized++;
      skipped.push({ path: f.realPath, reason: `超过单图 OCR 上限 ${maxFileBytes} 字节，未 OCR` });
      continue;
    }
    if (cache && isCacheHit(cache, f.realPath, f.mtimeMs, f.size)) {
      imageCacheHits++;
      continue;
    }
    toScan.push(f);
  }

  opts.onStart?.({ libraries: discovery.libraries, toScan: toScan.length, cacheHits: imageCacheHits, videos });

  let findings: SecretFinding[] = [];
  let ocrFailures: { path: string; error: string }[] = [];
  let imagesScanned = 0;
  let bytesRead = 0;
  let lowConfidenceSkipped = 0;
  let ocrIncomplete = false;

  if (toScan.length > 0 && avail.available) {
    // 关键复用点：把待扫图片当**单文件 root** 传给 scanImageSecrets ——
    // 它内部走的就是同一套 walkFiles/OCR/检测，不需要在这里重写一份。
    const res = await scanImageSecrets({
      roots: toScan.map((f) => f.realPath),
      maxFileBytes,
      includeLowConfidence: opts.includeLowConfidence,
      // 始终做全量检测：若按选项跳过，命中不会产生 → 图片会被 markClean 进缓存 →
      // 以后 --scrambled 永远跳过（agy 2026-12-02 指出）。展示层再按 opts.includeScrambled 过滤。
      includeScrambled: true,
      onProgress: opts.onProgress,
      ocr: opts.ocr,
    });

    const allFindings = res.findings;
    findings =
      opts.includeScrambled === true
        ? allFindings
        : allFindings.filter((f) => f.kind !== "mnemonic-scrambled");
    ocrFailures = res.ocrFailures;
    imagesScanned = res.stats.filesScanned;
    bytesRead = res.stats.bytesRead;
    lowConfidenceSkipped = res.stats.lowConfidenceSkipped;
    for (const s of res.skipped) skipped.push(s);

    // 任意命中（含按选项隐藏的乱序助记词）都必须标记 dirty，绝不进干净缓存
    const hitPaths = new Set(allFindings.map((f) => f.path));

    // 有命中的图无论如何都要踢出缓存（哪怕本轮结果不完整）
    if (cache) {
      for (const f of toScan) {
        if (hitPaths.has(f.realPath)) markDirty(cache, f.realPath);
      }
    }

    // 结果完整性防线：ocrImages 对输入是 1:1 返回的，filesScanned + 失败数 应当等于队列长度。
    // 不相等说明上游少返了文件 —— 那些图的"干净"是假的，绝不能写进缓存。
    const complete = imagesScanned + ocrFailures.length === toScan.length;
    if (!complete) ocrIncomplete = true;
    // 低置信命中（裸 hex/无上下文）没有路径信息，无法精确踢出单张图。
    // 安全起见：本轮只要出现过低置信，就**整轮不写缓存** —— 否则下次带 --all 重跑
    // 会直接命中缓存、把这些图跳过，那正是我们要防的"扫过一次就当干净"。
    const anyLowConfidence = (res.stats.lowConfidenceSkipped ?? 0) > 0;
    if (cache && complete && !anyLowConfidence) {
      const failed = new Set(ocrFailures.map((f) => f.path));
      for (const f of toScan) {
        if (hitPaths.has(f.realPath) || failed.has(f.realPath)) continue;
        markClean(cache, f.realPath, f.mtimeMs, f.size);
      }
    } else if (!complete) {
      skipped.push({
        path: toScan[0]?.realPath ?? "",
        reason: `OCR 返回结果不完整（${imagesScanned} 成功 + ${ocrFailures.length} 失败 ≠ ${toScan.length}），本轮结果不进缓存`,
      });
    }
  }

  // ── 三态：综合考虑本次 OCR、缓存命中、云端未下载、超大图与不完整返回 ──
  let scanState: ScanState = computeScanState({
    walk: mergedWalk,
    filesScanned: imagesScanned,
    filesAttempted: toScan.length,
  });
  // 缓存命中属于有效观测：若本次新增队列全失败但有缓存命中，是 partial 而不是 nothing-to-scan
  if (scanState === "nothing-to-scan" && imageCacheHits > 0) {
    scanState = "partial";
  }
  // 云端未下载、超大未 OCR 或上游漏返：只要有未覆盖范围就不能宣称 scanned
  if (
    scanState === "scanned" &&
    (iCloudOnlyImages > 0 || imagesOversized > 0 || ocrIncomplete || ocrFailures.length > 0)
  ) {
    scanState = "partial";
  }

  findings.sort((a, b) => (a.path === b.path ? a.line - b.line : a.path.localeCompare(b.path)));

  const stats: PhotoStats = {
    filesScanned: imagesScanned + imageCacheHits,
    filesSkipped: skipped.length,
    bytesRead,
    truncatedFiles: 0,
    binarySkipped: 0,
    durationMs: Date.now() - started,
    lowConfidenceSkipped,
    cacheHits: imageCacheHits,
    filesRead: imagesScanned,
    filesAttempted: toScan.length,
    scanState,
    rootCount: mergedWalk.rootCount,
    validRootCount: mergedWalk.validRootCount,
    only,
    imagesTotal: images.length,
    pngs,
    imagesInScope: inScope.length,
    imagesScanned,
    imageCacheHits,
    imagesOversized,
    iCloudOnlyImages,
    ocrFailed: ocrFailures.length,
    videos,
    otherFiles,
    otherExts: [...otherExts.entries()]
      .map(([ext, count]) => ({ ext, count }))
      .sort((a, b) => b.count - a.count),
    libraryCount: discovery.libraries.length,
  };

  return {
    findings,
    stats,
    skipped,
    ocrFailures,
    ocrAvailable: avail.available,
    ocrHint: avail.hint,
    scanState,
    only,
    libraries: perLibrary,
    searched: discovery.searched,
  };
}

function emptyStats(input: { only: PhotoOnly; scanState: ScanState; durationMs: number }): PhotoStats {
  return {
    filesScanned: 0,
    filesSkipped: 0,
    bytesRead: 0,
    truncatedFiles: 0,
    binarySkipped: 0,
    durationMs: input.durationMs,
    lowConfidenceSkipped: 0,
    cacheHits: 0,
    filesRead: 0,
    filesAttempted: 0,
    scanState: input.scanState,
    rootCount: 0,
    validRootCount: 0,
    only: input.only,
    imagesTotal: 0,
    pngs: 0,
    imagesInScope: 0,
    imagesScanned: 0,
    imageCacheHits: 0,
    imagesOversized: 0,
    ocrFailed: 0,
    videos: 0,
    otherFiles: 0,
    otherExts: [],
    libraryCount: 0,
  };
}

// ─────────────────────────── 输出 ───────────────────────────

/** 千分位：1,086 —— 相册数量级都在千位，不分组很难一眼读出 */
function fmtNum(n: number): string {
  return n.toLocaleString("en-US");
}

const ONLY_LABEL: Record<PhotoOnly, string> = {
  png: "只扫 PNG（截图几乎都是 PNG，最快）",
  images: "图片（跳过视频）",
  all: "图片 + 视频（视频仍只 OCR 不动 —— 需要抽帧，另行处理）",
};

/** 报告里"没扫什么"的统一措辞：视频一字不能省 */
function unobservedLines(res: PhotoScanResult): string[] {
  const s = res.stats;
  const lines: string[] = [];
  const observed = s.imagesScanned + s.imageCacheHits;
  const cacheNote = s.imageCacheHits > 0 ? `；增量缓存命中 ${fmtNum(s.imageCacheHits)} 张未重跑` : "";
  lines.push(`   图片：${fmtNum(s.imagesInScope)} 张（本次 OCR ${fmtNum(s.imagesScanned)} 张${cacheNote}，已检查 ${fmtNum(observed)} 张）`);
  if (s.imagesTotal > s.imagesInScope) {
    lines.push(`   ⏸️ 其他图片：${fmtNum(s.imagesTotal - s.imagesInScope)} 张（非 PNG，--only png 未扫）`);
  }
  if (s.imagesOversized > 0) {
    lines.push(`   ⏸️ 超大图片：${fmtNum(s.imagesOversized)} 张（超过单图上限，未 OCR）`);
  }
  if ((s.iCloudOnlyImages ?? 0) > 0) {
    lines.push(`   ☁️ iCloud 云端原图：${fmtNum(s.iCloudOnlyImages ?? 0)} 张（未下载到本地，未 OCR）`);
  }
  if (s.ocrFailed > 0) {
    // OCR 失败的图 = 没看到内容，绝不能被算进"已检查"
    lines.push(`   ❌ 识别失败：${fmtNum(s.ocrFailed)} 张（OCR 报错，内容未读到，不能当作干净）`);
  }
  lines.push(
    `   ⏸️ 视频：${fmtNum(s.videos)} 个（本次未扫 —— 视频里可能有助记词，但需要抽帧，另行处理）`,
  );
  lines.push(`   ⏸️ 其他格式：${fmtNum(s.otherFiles)} 个（非图片/视频，未处理）`);
  return lines;
}

/**
 * 人类可读报告。主体复用 report.renderFindings：
 *   - title 换成照片库扫描；
 *   - preamble 放分级统计 —— 必须排在 ✅/🚨 之前，用户才能先看到"有多少没扫"；
 *   - 只要还有视频/非 PNG/超大图没扫，就覆盖空结论，绝不打裸的「✅ 没有发现」。
 */
export function renderPhotoScan(res: PhotoScanResult): string {
  const s = res.stats;
  const lines: string[] = [];

  // ① 连库都没找到：只说"没看见"，一个字的"没发现"都不能有
  if (res.libraries.length === 0) {
    lines.push("❌ 无法扫描：未找到照片库，没有读取任何图片。");
    lines.push("   这不等于「相册是干净的」—— 任何『未发现』的结论都不成立。");
    lines.push("   查找过：");
    for (const p of res.searched) lines.push(`     ${p}`);
    lines.push("   用 --library <photoslibrary 或 originals 路径> 显式指定后再试。");
    return lines.join("\n");
  }

  // ② 库在，但 OCR 跑不起来：图片一张都没识别，同样不能下结论
  if (!res.ocrAvailable) {
    lines.push(`❌ 无法观测：本地 OCR 不可用，${fmtNum(s.imagesInScope)} 张图片一张都没有识别，不能判断相册是否干净。`);
    if (res.ocrHint) lines.push(`   ${res.ocrHint}`);
    lines.push("");
    lines.push("📷 照片库扫描（本次未能识别任何图片）");
    for (const lib of res.libraries) lines.push(`   照片库：${lib.originalsPath}`);
    lines.push(...unobservedLines(res));
    return lines.join("\n");
  }

  // ③ 库存在但一个可读 root 都没有（权限/IO）
  if (res.scanState === "nothing-to-scan") {
    lines.push("❌ 无法扫描：照片库存在，但一个文件都没能读取（权限/IO），没有观测到任何内容。");
    lines.push("   这不等于「相册是干净的」—— 任何『未发现』的结论都不成立。");
    for (const lib of res.libraries) lines.push(`     照片库：${lib.originalsPath}`);
    return lines.join("\n");
  }

  const preamble: string[] = [];
  for (const lib of res.libraries) preamble.push(`   照片库：${lib.originalsPath}`);
  preamble.push(`   模式：${ONLY_LABEL[res.only]}`);
  preamble.push(...unobservedLines(res));

  // 空结论：只要还有任何一类没扫，就明确说"不能据此判断整个相册干净"
  const unobserved: string[] = [];
  if (s.imagesTotal > s.imagesInScope) unobserved.push(`${fmtNum(s.imagesTotal - s.imagesInScope)} 张非 PNG 图片`);
  if (s.imagesOversized > 0) unobserved.push(`${fmtNum(s.imagesOversized)} 张超大图片`);
  if ((s.iCloudOnlyImages ?? 0) > 0) unobserved.push(`${fmtNum(s.iCloudOnlyImages ?? 0)} 张 iCloud 云端未下载图片`);
  if (s.videos > 0) unobserved.push(`${fmtNum(s.videos)} 个视频`);
  if (s.otherFiles > 0) unobserved.push(`${fmtNum(s.otherFiles)} 个其他格式文件`);
  // OCR 失败 = 内容根本没读到。哪怕没有任何视频，也绝不能说"已检查 N 张没发现"。
  if (s.ocrFailed > 0) unobserved.push(`${fmtNum(s.ocrFailed)} 张 OCR 失败`);

  const checked = s.imagesScanned + s.imageCacheHits;
  const emptyConclusion =
    unobserved.length > 0
      ? `⚠️ 已检查的 ${fmtNum(checked)} 张图片里没有发现明文助记词/私钥；但本次未扫：${unobserved.join("、")} —— 不能据此判断整个相册干净。`
      : undefined;

  lines.push(
    renderFindings(res.findings, s, summarizeSkipped(res.skipped), {
      title: "📷 照片库扫描（只读 · 本地 OCR · 图片不出本机 · 报告不含明文）",
      preamble,
      emptyConclusion,
    }),
  );
  return lines.join("\n");
}

/** JSON：复用 renderFindingsJson 的 stats/findings/skipped 形状，再补照片库专属字段。 */
export function renderPhotoScanJson(res: PhotoScanResult): string {
  const base = JSON.parse(
    renderFindingsJson(res.findings, res.stats, summarizeSkipped(res.skipped)),
  ) as Record<string, unknown>;
  return JSON.stringify(
    {
      ...base,
      scanState: res.scanState,
      only: res.only,
      ocrAvailable: res.ocrAvailable,
      ocrHint: res.ocrHint,
      ocrFailures: res.ocrFailures,
      libraries: res.libraries,
      searched: res.searched,
    },
    null,
    2,
  );
}
