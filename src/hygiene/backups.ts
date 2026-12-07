// 备份扫描（M2a）—— iCloud Drive / iCloud App 容器 / Time Machine / iOS 备份 / 外置盘。
//
// 为什么必须单独一条命令（本机实测）：
//   iCloud 里约 74% 的文件是 dataless（st.blocks === 0，内容不在本地）。
//   无脑读会触发整份下载 —— 实测 `head -c 200` 一个 3.8MB 文件就把整个文件拉了下来，
//   照这样扫 105k 文件会拖几 GB 流量、跑几小时。可「不读」又绝不能假装"扫过了很干净"，
//   那正是本项目要消灭的假阴性。
//
// 三条纪律：
//   1. dataless 判据纯 Node：`st.blocks === 0 && st.size > 0`（不调外部 stat 命令）；
//   2. 默认跳过 dataless，且只要 datalessSkipped > 0，scanState 必须是 partial，不能是 scanned；
//   3. 不读内容也能给价值：仅凭文件名匹配高风险关键词（密钥/钱包/助记词…），
//      不花流量就把用户引到最该看的地方。
// --download 是唯一例外：读即触发下载，必须先告知代价并受 --download-max-mb 约束。
// 全程只读；本模块不写、不删、不移动任何文件。

import { execFileSync } from "node:child_process";
import { readdirSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join } from "node:path";
import {
  walkFiles,
  computeScanState,
  type PathInfo,
  type ScanState,
  type WalkResult,
} from "./paths.js";
import { readOnceStreaming } from "./readKeyOnce.js";
import { detectInText } from "./detectInText.js";
import { DEFAULT_SKIP_EXTENSIONS, isSkippedExt, runPool } from "./index.js";
import {
  summarizeSkipped,
  renderFindings,
  renderFindingsJson,
  humanBytes,
  type ScanStats,
  type SecretFinding,
} from "./report.js";

// ─────────────────────────── 备份源发现 ───────────────────────────

export type BackupSourceKind = "icloud" | "tm" | "ios" | "volumes";

export const BACKUP_SOURCE_KINDS: readonly BackupSourceKind[] = ["icloud", "tm", "ios", "volumes"];

export interface BackupSource {
  kind: BackupSourceKind;
  /** 人读的标签 */
  label: string;
  /** 展示用路径（未找到时也告诉用户去哪里找过） */
  displayPath: string;
  /** 实际扫描根；未找到时为空数组 */
  roots: string[];
  /** 是否存在 */
  found: boolean;
}

export interface DiscoverBackupOptions {
  /** 覆盖 home（测试用） */
  home?: string;
  /**
   * /Volumes 的位置；传 null 表示不探测外置盘（非 macOS）。
   * 不传时 macOS 用 /Volumes，其它平台视为无。
   */
  volumesRoot?: string | null;
}

function isDirectory(p: string): boolean {
  try {
    return statSync(p).isDirectory();
  } catch {
    return false;
  }
}

/**
 * 发现本机备份源。**每种源都必须出现**（找不到也留一条 absent 记录）：
 * 用户需要知道「本机没有 Time Machine 备份」这件事本身，不能静默省略。
 */
export function discoverBackupSources(opts: DiscoverBackupOptions = {}): BackupSource[] {
  const home = opts.home ?? homedir();
  const volumesRoot =
    opts.volumesRoot === undefined
      ? process.platform === "darwin"
        ? "/Volumes"
        : null
      : opts.volumesRoot;

  const sources: BackupSource[] = [];
  const mobileDocs = join(home, "Library", "Mobile Documents");

  // 1) iCloud Drive
  const cloudDocs = join(mobileDocs, "com~apple~CloudDocs");
  const cloudFound = isDirectory(cloudDocs);
  sources.push({
    kind: "icloud",
    label: "iCloud Drive",
    displayPath: cloudDocs,
    roots: cloudFound ? [cloudDocs] : [],
    found: cloudFound,
  });

  // 2) iCloud App 容器（<TeamID>~<bundleid>：WhatsApp / GoodNotes / DayOne / Xcode…）
  const containers: string[] = [];
  try {
    for (const name of readdirSync(mobileDocs)) {
      if (name === "com~apple~CloudDocs" || name.startsWith(".")) continue;
      const p = join(mobileDocs, name);
      if (isDirectory(p)) containers.push(p);
    }
  } catch {
    // 目录不存在 / 无权限：如实报未找到，不静默省略
  }
  sources.push({
    kind: "icloud",
    label: containers.length > 0 ? `iCloud App 容器（${containers.length} 个）` : "iCloud App 容器",
    displayPath: mobileDocs,
    roots: containers,
    found: containers.length > 0,
  });

  // 3) Time Machine + 5) 外置盘：扫 /Volumes，优先识别 Backups.backupdb
  const tmRoots: { path: string; label: string }[] = [];
  const volumeRoots: { path: string; label: string }[] = [];
  if (volumesRoot) {
    let names: string[] = [];
    try {
      names = readdirSync(volumesRoot);
    } catch {
      names = [];
    }
    for (const name of names) {
      // .timemachine 等隐藏项不是可扫卷
      if (name.startsWith(".")) continue;
      const vol = join(volumesRoot, name);
      if (!isDirectory(vol)) continue;
      let real = vol;
      try {
        real = realpathSync(vol);
      } catch {
        continue;
      }
      // 启动盘（Macintosh HD → /）不算外置盘 / TM 备份
      if (real === "/") continue;
      const tm = join(vol, "Backups.backupdb");
      if (isDirectory(tm)) {
        tmRoots.push({ path: tm, label: `Time Machine（${name}）` });
      } else {
        volumeRoots.push({ path: vol, label: `外置盘 ${name}` });
      }
    }
  }

  if (tmRoots.length === 0) {
    sources.push({
      kind: "tm",
      label: "Time Machine",
      displayPath: volumesRoot ? join(volumesRoot, "*", "Backups.backupdb") : "(本机无 /Volumes)",
      roots: [],
      found: false,
    });
  } else {
    for (const t of tmRoots) {
      sources.push({ kind: "tm", label: t.label, displayPath: t.path, roots: [t.path], found: true });
    }
  }

  // 4) iOS 备份（存在但为空也要如实报「存在但为空」，不能当成没找到）
  const ios = join(home, "Library", "Application Support", "MobileSync", "Backup");
  const iosFound = isDirectory(ios);
  sources.push({
    kind: "ios",
    label: "iOS 备份",
    displayPath: ios,
    roots: iosFound ? [ios] : [],
    found: iosFound,
  });

  if (volumeRoots.length === 0) {
    sources.push({
      kind: "volumes",
      label: "外置盘",
      displayPath: volumesRoot ?? "(本机无 /Volumes)",
      roots: [],
      found: false,
    });
  } else {
    for (const v of volumeRoots) {
      sources.push({ kind: "volumes", label: v.label, displayPath: v.path, roots: [v.path], found: true });
    }
  }

  return sources;
}

// ─────────────────────────── dataless 与文件名预警 ───────────────────────────

/** dataless 判据：有大小但一个块都没分配 = 内容不在本地 */
export function isDatalessStat(st: { blocks: number; size: number }): boolean {
  return st.blocks === 0 && st.size > 0;
}

/** 直接对路径判 dataless（纯 Node statSync；测试与外部调用用） */
export function isDatalessFile(p: string): boolean {
  try {
    return isDatalessStat(statSync(p));
  } catch {
    return false;
  }
}

/**
 * 文件名高风险关键词（不区分大小写，中英都算）。
 * 只匹配**文件名**，不读内容 —— 这是本功能最特别的地方：不花流量也能把用户引到最该看的地方。
 */
export const SUSPICIOUS_NAME_KEYWORDS: readonly string[] = [
  "seed",
  "mnemonic",
  "privatekey",
  "private_key",
  "privkey",
  "keystore",
  "wallet",
  "密码",
  "密钥",
  "私钥",
  "助记词",
  "密语",
  "助记",
  "钱包",
  "口令",
];

/**
 * 弱关键词：单独出现时噪音极高，必须配合"像文本/文档"的扩展名才算。
 *
 * 实测教训（真实 iCloud 全量扫）：把 `password` 放进强关键词后，
 * 37 个"可疑文件"里大半是源码 `PasswordValueTextBox.cs`、`enterpassworddialog.quf`、
 * `seed4399Value.sol` —— 全是程序文件，不是密钥备份。
 * 这种噪音会让用户直接忽略整份清单，等于把功能废掉。
 */
export const WEAK_NAME_KEYWORDS: readonly string[] = ["password", "passwd"];

/** 弱关键词只有在这些扩展名上才算（用户会手工存密码的格式） */
const DOC_EXTENSIONS = new Set([
  ".txt", ".md", ".csv", ".json", ".rtf", ".pages", ".doc", ".docx",
  ".xls", ".xlsx", ".pdf", ".log", ".env", ".bak", ".1", ".zip", ".7z", ".rar",
]);

/** 源码/编译产物的扩展名：无论命中什么关键词都不算可疑（这些是程序，不是备份） */
const CODE_EXTENSIONS = new Set([
  ".cs", ".sol", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".java",
  ".php", ".rb", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".swift", ".kt",
  ".quf", ".dll", ".exe", ".so", ".dylib", ".o", ".a", ".class", ".jar",
  ".csproj", ".vbproj", ".sln", ".resx", ".xaml", ".jsonc", ".map",
  // 快捷方式是指向，不是内容
  ".lnk", ".url", ".webloc",
]);

/**
 * 图片扩展名：**英文关键词**不在这上面报（composeeditor.png 这类误报就是它），
 * 但**中文关键词照报** —— 「助记词.png」几乎一定是把助记词截了图，这是散户最高频的泄露形态。
 */
const IMAGE_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".heic", ".heif", ".tiff", ".bmp",
]);

function extOf(name: string): string {
  const i = name.lastIndexOf(".");
  return i > 0 ? name.slice(i).toLowerCase() : "";
}

/**
 * 返回命中的关键词；不命中返回 null。
 * 规则：
 *   - 源码/编译产物扩展名 → 一律不报（那是程序不是备份）
 *   - 强关键词（含中文词、seed/mnemonic/keystore/wallet）→ 直接报
 *   - 弱关键词（password/passwd）→ 必须落在文档类扩展名上才报
 */
/**
 * 英文关键词必须**词边界**匹配。
 *
 * 实测教训：用裸 includes 时 `seed` 会命中
 *   composeeditor.png         （po|seed|itor）
 *   EnterpriseEdition-w...    （pri|seEd|ition）
 * 两个纯误报。用户看到这种清单会直接关掉功能，等于把最有价值的提示废掉。
 * 中文没有词边界概念，仍用 includes。
 */
/** 允许的复数后缀：`wallets.txt`、`seeds.txt` 是真人命名，不能漏 */
function hasEnglishKeyword(haystack: string, kw: string): boolean {
  // 短词（≤5）必须前后都是边界；长词只要**后**边界。
  //   seed(4)        → 前后都要边界，否则 composeeditor / EnterpriseEdition 会中
  //   privatekey(10) → 只要后边界，这样 MyPRIVATEKEY.bak 这种真人命名也能中
  const needBefore = kw.length <= 5;
  let from = 0;
  for (;;) {
    const i = haystack.indexOf(kw, from);
    if (i < 0) return false;
    const before = i === 0 ? "" : haystack[i - 1];
    const after = haystack[i + kw.length] ?? "";
    const okBefore = !needBefore || !/[a-z]/.test(before);
    // 允许一个复数 s：wallets / seeds / keystores
    const afterChar = after;
    const okAfter = !/[a-z]/.test(afterChar) || (afterChar === "s" && !/[a-z]/.test(haystack[i + kw.length + 1] ?? ""));
    if (okBefore && okAfter) return true;
    from = i + 1;
  }
}

const CJK_RE = /[\u4e00-\u9fff]/;

function matchesKeyword(lowerName: string, kw: string): boolean {
  return CJK_RE.test(kw) ? lowerName.includes(kw) : hasEnglishKeyword(lowerName, kw);
}

export function suspiciousNameKeyword(name: string): string | null {
  const ext = extOf(name);
  if (CODE_EXTENSIONS.has(ext)) return null;

  // 无扩展名的文件（`passwd`、`私钥` 这种）按文档类处理：Linux 惯例里就是这样存的
  const isDocLike = ext === "" || DOC_EXTENSIONS.has(ext);
  const isImage = IMAGE_EXTENSIONS.has(ext);
  const lower = name.toLowerCase();

  for (const kw of SUSPICIOUS_NAME_KEYWORDS) {
    // 图片上：只排除**短**英文词（composeeditor.png 撞 seed 那类误报都来自短词）；
    // 长词如 mnemonic.png / keystore.jpg 恰恰是"把助记词截图存下来"的典型命名，必须报。
    if (isImage && !CJK_RE.test(kw) && kw.length <= 5) continue;
    // 中文词在非文档扩展名上噪音大（"手机密码篇.pdf"、"密码.视频" 之类），要求像文档
    if (CJK_RE.test(kw) && !isDocLike && !isImage) continue;
    if (matchesKeyword(lower, kw)) return kw;
  }
  for (const kw of WEAK_NAME_KEYWORDS) {
    if (isImage) continue;
    if (isDocLike && matchesKeyword(lower, kw)) return kw;
  }
  return null;
}

// ─────────────────────────── 扫描 + 报告 ───────────────────────────

export type BackupSourceStatus = "scanned" | "empty" | "unreadable" | "absent";

export interface BackupSourceReport {
  kind: BackupSourceKind;
  label: string;
  displayPath: string;
  status: BackupSourceStatus;
  /** 本源的普通文件数（跨源 hardlink 去重后） */
  files: number;
  /** 其中 dataless（内容不在本地）的个数 */
  datalessFiles: number;
  /** 本次真正读了内容的文件数 */
  scannedFiles: number;
}

export interface SuspiciousBackupFile {
  path: string;
  name: string;
  size: number;
  keyword: string;
}

export interface BackupDownloadInfo {
  enabled: boolean;
  limitMb: number;
  /** 成功读取的云端文件数 */
  filesRead: number;
  /** 这些文件的原始大小（≈ 从 iCloud 拉下来的字节数） */
  bytesRead: number;
  /** 是否因 --download-max-mb 上限提前停止 */
  aborted: boolean;
  /** 被上限挡下、未下载的文件数 */
  blockedFiles: number;
  blockedBytes: number;
}

export interface BackupStats extends ScanStats {
  /** 枚举到的普通文件总数（dataless 也算） */
  totalFiles: number;
  /** 内容在本地、可直接读的文件数 */
  localFiles: number;
  /** 本次没有读取的 dataless 文件数（默认跳过 / 超上限 / 读失败） */
  datalessSkipped: number;
  /** 未读取的 dataless 文件总大小 */
  datalessBytes: number;
  /** 文件名可疑且未读取的 dataless 文件数 */
  suspiciousNameCount: number;
  downloadFiles: number;
  downloadBytes: number;
  downloadLimitMb: number;
  downloadAborted: boolean;
}

export interface BackupScanResult {
  findings: SecretFinding[];
  stats: BackupStats;
  skipped: { path: string; reason: string }[];
  /**
   * 三态口径与 scan-files/scan-linked 一致。
   * 关键：只要 datalessSkipped > 0 或下载被上限截断，必须是 partial —— 不能是 scanned。
   */
  scanState: ScanState;
  sources: BackupSourceReport[];
  /** 未读取但文件名可疑的 dataless 文件（仅文件名匹配，未读内容） */
  suspicious: SuspiciousBackupFile[];
  download: BackupDownloadInfo;
}

export interface ScanBackupsOptions {
  /** 不传则自动发现 */
  sources?: BackupSource[];
  /** 只扫这些源类型（对应 --only） */
  only?: BackupSourceKind[];
  /** 显式同意读取 dataless 文件（读即触发下载） */
  download?: boolean;
  /** 下载总大小上限（MB），默认 200 */
  downloadMaxMb?: number;
  /** 单文件内容读取上限，默认 8MB */
  maxFileBytes?: number;
  /** walkFiles 文件数上限，默认 200000 */
  maxFiles?: number;
  concurrency?: number;
  /** 真正下载前的回调（CLI 用它先告诉用户代价） */
  beforeDownload?: (plan: { files: number; bytes: number; limitMb: number }) => void;
  onProgress?: (done: number, total: number) => void;
  /**
   * dataless 精确判据（依赖注入）。
   *
   * 生产实现读 BSD flags 里的 `dataless`；测试没法造真的 iCloud 占位文件，
   * 只能注入假判据。**不要**让测试去造假 sparse 文件 —— 那只有 blocks=0，
   * 会被真实判据（flags 无 dataless）正确改回"本地可读"，测的就不是同一件事了。
   */
  datalessProbe?: (paths: string[]) => Map<string, boolean>;
}

interface BackupFileEntry {
  file: PathInfo;
  sourceIndex: number;
  dataless: boolean;
  /** 粗筛命中但批量 stat 没问出结果（极端路径）：按"不确定"处理，不当作已扫 */
  datalessUnverified?: boolean;
  readOk: boolean;
}

/**
 * 备份扫描专用的跳过目录。
 *
 * **不能沿用 `DEFAULT_SKIP_DIRS`** —— 它含 `Library`，而 macOS 的钱包/密钥文件大量躺在
 * `~/Library/Application Support/*`（Electron 钱包、浏览器扩展 keystore、各钱包 App 的存储）。
 * 整棵跳过 Library 等于把最该查的地方划成盲区。
 *
 * 折中：Library 本身进，但只跳过其中确定是缓存/可重建的子树。
 */
const BACKUP_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".cache",
  ".npm",
  ".Trash",
  "dist",
  "build",
  "target",
  ".next",
  "System",
  // Library 下的纯缓存（内容可重建，且体量巨大）
  "Caches",
  "DerivedData",
  "Logs",
  "Code Cache",
  "GPUCache",
  "CachedData",
  "CacheStorage",
  "Service Worker",
]);

/**
 * 默认 dataless 判据：批量问内核要 BSD flags，只有含 `dataless` 才算。
 *
 * 为什么不能用 `st.blocks === 0 && st.size > 0`：
 * APFS 透明压缩文件也是 blocks=0（实测 /usr/share/man/man1/Mio.1: size=75 blocks=0 flags=compressed），
 * 它的内容**就在本地**。只用 blocks 会把这类文件误跳过 —— 真的漏扫。
 */
export function probeDatalessDefault(paths: string[]): Map<string, boolean> {
  const out = new Map<string, boolean>();
  const BATCH = 2000;
  for (let i = 0; i < paths.length; i += BATCH) {
    const batch = paths.slice(i, i + BATCH);
    try {
      const raw = execFileSync("stat", ["-f", "%Sf\t%N", ...batch], {
        encoding: "utf8",
        maxBuffer: 64 * 1024 * 1024,
      });
      const byPath = new Map<string, string>();
      for (const ln of raw.split("\n")) {
        if (!ln) continue;
        const tab = ln.indexOf("\t");
        if (tab < 0) continue;
        byPath.set(ln.slice(tab + 1), ln.slice(0, tab));
      }
      for (const p of batch) {
        const flags = byPath.get(p);
        // 问不到结果 → 保守当不确定（调用方会算成未验证，不当作已扫）
        out.set(p, flags === undefined ? false : flags.includes("dataless"));
      }
    } catch {
      for (const p of batch) out.set(p, false);
    }
  }
  return out;
}

const DOWNLOAD_EXTRA_NOTE = "只有显式 --download 才会读取云端内容";

/**
 * 扫描备份源：枚举 → 识别 dataless → 默认跳过 → 仅按文件名预警 →（可选）下载并检测。
 * 只读。默认绝不触发 iCloud 下载。
 */
export async function scanBackups(opts: ScanBackupsOptions = {}): Promise<BackupScanResult> {
  const started = Date.now();
  const discovered = opts.sources ?? discoverBackupSources();
  const only = opts.only && opts.only.length > 0 ? new Set(opts.only) : null;
  const selected = only ? discovered.filter((s) => only.has(s.kind)) : discovered;

  const download = opts.download === true;
  const downloadMaxMb = opts.downloadMaxMb ?? 200;
  const downloadBudget = downloadMaxMb * 1024 * 1024;
  const maxFileBytes = opts.maxFileBytes ?? 8 * 1024 * 1024;
  const maxFiles = opts.maxFiles ?? 200_000;
  const concurrency = Math.max(1, opts.concurrency ?? 8);

  const skipped: { path: string; reason: string }[] = [];
  const entries: BackupFileEntry[] = [];
  const seenInodes = new Set<string>();

  const merged: WalkResult = {
    files: [],
    skipped: [],
    validRootCount: 0,
    rootCount: 0,
    unreadableRoots: [],
    truncatedByMaxFiles: false,
  };

  interface SourceWalk {
    source: BackupSource;
    found: boolean;
    unreadable: boolean;
  }
  const walks: SourceWalk[] = [];

  for (const src of selected) {
    if (!src.found || src.roots.length === 0) {
      walks.push({ source: src, found: false, unreadable: false });
      continue;
    }
    // maxFileBytes 交给下游读取阶段控制：这里要枚举**全部**文件，
    // 否则 >8MB 的 dataless 文件会被提前丢掉，dataless 比例算不准。
    const walk = walkFiles(src.roots, {
      maxFileBytes: Number.MAX_SAFE_INTEGER,
      maxFiles,
      skipDirs: BACKUP_SKIP_DIRS,
    });
    merged.validRootCount += walk.validRootCount;
    merged.rootCount += walk.rootCount;
    merged.truncatedByMaxFiles = merged.truncatedByMaxFiles || walk.truncatedByMaxFiles;
    merged.unreadableRoots.push(...walk.unreadableRoots);
    merged.skipped.push(...walk.skipped);
    skipped.push(...walk.skipped);

    const sourceIndex = walks.length;
    walks.push({ source: src, found: true, unreadable: walk.validRootCount < walk.rootCount });

    for (const f of walk.files) {
      const key = `${f.dev}:${f.ino}`;
      if (seenInodes.has(key)) continue;
      seenInodes.add(key);
      entries.push({
        file: f,
        sourceIndex,
        // 先用 Node 原生 stat 粗筛（快），稍后批量 `stat -f %Sf` 精确确认。
        // 为什么不能只用 blocks：APFS 透明压缩文件（UF_COMPRESSED）同样是 blocks=0 && size>0，
        // 但它的内容**就在本地**（实测 /usr/share/man/man1/Mio.1: size=75 blocks=0 flags=compressed）。
        // 只用 blocks 会把本地可读的压缩文件误当云端文件跳过 —— 那是真的漏扫。
        dataless: f.blocks === 0 && f.size > 0,
        datalessUnverified: false,
        readOk: false,
      });
    }
  }

  // ── 精确确认 dataless：粗筛命中的文件交给 probe（生产=读 BSD flags，测试=注入）──
  // 注入 probe 时改为检查所有非空文件：dataless 依赖 APFS/BSD 语义，Windows 上
  // ftruncate 造不出 blocks=0，只能让注入判据自己说了算，否则这些用例在 Windows 全被粗筛漏掉。
  const coarse = opts.datalessProbe
    ? entries.filter((e) => e.file.size > 0)
    : entries.filter((e) => e.dataless);
  if (coarse.length > 0) {
    const probe = opts.datalessProbe ?? probeDatalessDefault;
    const verdict = probe(coarse.map((e) => e.file.realPath));
    for (const e of coarse) {
      const isDataless = verdict.get(e.file.realPath);
      if (isDataless === undefined) {
        e.datalessUnverified = true;
      } else {
        // 注入判据是权威结论：升级（测试夹具）或降级（纯 compressed 本地文件）都照办
        e.dataless = isDataless;
      }
    }
  }

  // 合并后的文件清单交给三态判定；不设置的话 computeScanState 会把"全 dataless"误判成空目录
  merged.files = entries.map((e) => e.file);

  const datalessEntries = entries.filter((e) => e.dataless);

  // ── 下载计划：先算清代价，再问用户（callback），最后才读 ──
  // 按路径排序保证同一输入下预算分配可复现。
  let planned: BackupFileEntry[] = [];
  let blocked: BackupFileEntry[] = [];
  let plannedBytes = 0;
  if (download) {
    let exceeded = false;
    for (const e of [...datalessEntries].sort((a, b) => a.file.realPath.localeCompare(b.file.realPath))) {
      // 压缩包/二进制：读了也无法用当前检测器解出内容，不浪费流量
      if (isSkippedExt(e.file.realPath, DEFAULT_SKIP_EXTENSIONS)) {
        skipped.push({
          path: e.file.realPath,
          reason: "云端文件扩展名不可直接检测（压缩包/二进制），未下载",
        });
        continue;
      }
      // 只跳过这一个装不下的，不整队停下。
      // 旧写法一旦超预算就 `exceeded = true` 把后面所有文件（包括几十字节的）
      // 全部拦掉，用户会以为"大文件占满了额度，小的也没法看"。
      if (plannedBytes + e.file.size > downloadBudget) {
        blocked.push(e);
        continue;
      }
      // 超大文件：拉整份只为读 8MB 不值当，单独说明而不是硬拉
      if (e.file.size > (opts.maxFileBytes ?? 8 * 1024 * 1024)) {
        skipped.push({
          path: e.file.realPath,
          reason: `云端文件 ${e.file.size} B 超过单文件上限，未下载（为读一段拉整份不划算）`,
        });
        continue;
      }
      plannedBytes += e.file.size;
      planned.push(e);
    }
    // 只有确实要拉文件时才提示代价（全是压缩包/全被上限挡住时不必吓人）
    if (planned.length > 0) {
      opts.beforeDownload?.({ files: planned.length, bytes: plannedBytes, limitMb: downloadMaxMb });
    }
  }

  // ── 读取队列：本地可读文件 + 预算内的云端文件 ──
  const toRead: BackupFileEntry[] = [];
  let binarySkipped = 0;
  for (const e of entries) {
    if (e.dataless) continue;
    if (isSkippedExt(e.file.realPath, DEFAULT_SKIP_EXTENSIONS)) {
      binarySkipped++;
      continue; // 图片/压缩包等：计入 binarySkipped，与 scan-files 同口径
    }
    toRead.push(e);
  }
  toRead.push(...planned);

  const findings: SecretFinding[] = [];
  const seenFindings = new Set<string>();
  let filesScanned = 0;
  let bytesRead = 0;
  let truncatedFiles = 0;
  let lowConfidenceSkipped = 0;

  await runPool(toRead, concurrency, async (entry: BackupFileEntry, index: number) => {
    const file = entry.file;
    try {
      const res = await readOnceStreaming(
        file.realPath,
        (text, startLine) => {
          for (const hit of detectInText(text)) {
            if (hit.confidence === "low") {
              lowConfidenceSkipped++;
              continue;
            }
            const line = startLine + countNewlines(text.slice(0, hit.offset));
            const key = `${file.realPath}:${line}:${hit.kind}:${hit.fingerprint}`;
            if (seenFindings.has(key)) continue;
            seenFindings.add(key);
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
      entry.readOk = true;
      filesScanned++;
      bytesRead += res.bytesRead;
      if (res.truncated) truncatedFiles++;
      if (res.binary) binarySkipped++;
    } catch (e) {
      skipped.push({
        path: file.realPath,
        reason: `读取失败：${e instanceof Error ? e.message : String(e)}`,
      });
    }
    opts.onProgress?.(index + 1, toRead.length);
  });

  const attempted = toRead.length;
  const downloaded = planned.filter((e) => e.readOk);

  // 没成功读到的 dataless（含：默认不下载 / 超上限 / 扩展名跳过 / 读失败）
  const unreadDataless = datalessEntries.filter((e) => !e.readOk);
  const datalessSkipped = unreadDataless.length;
  const datalessBytes = unreadDataless.reduce((a, e) => a + e.file.size, 0);

  const suspicious: SuspiciousBackupFile[] = [];
  for (const e of unreadDataless) {
    const name = basename(e.file.realPath);
    const keyword = suspiciousNameKeyword(name);
    if (keyword) {
      suspicious.push({ path: e.file.realPath, name, size: e.file.size, keyword });
    }
  }
  suspicious.sort((a, b) => (b.size - a.size) || a.path.localeCompare(b.path));

  const downloadInfo: BackupDownloadInfo = {
    enabled: download,
    limitMb: downloadMaxMb,
    filesRead: downloaded.length,
    bytesRead: downloaded.reduce((a, e) => a + e.file.size, 0),
    aborted: blocked.length > 0,
    blockedFiles: blocked.length,
    blockedBytes: blocked.reduce((a, e) => a + e.file.size, 0),
  };

  // ── 三态判定：先走共用规则，再叠加备份独有的"没读全" ──
  let scanState = computeScanState({ walk: merged, filesScanned, filesAttempted: attempted });

  // 备份特有的纠偏：`nothing-to-scan` 只该表示"一个源都打不开"。
  // 只要至少有一个 root 是通的，就说明备份**存在**，只是这次没读成内容
  // （典型：本地文件全读权限失败、或全在云端）。这时报 exit 6 等于告诉用户
  // "你没有备份" —— 而事实相反，是最需要他关注的情况。
  if (scanState === "nothing-to-scan" && merged.validRootCount > 0) {
    scanState = "partial";
  }

  if (scanState !== "nothing-to-scan" && (datalessSkipped > 0 || downloadInfo.aborted)) {
    // 只要有云端内容没读，就绝不能宣称 scanned —— 那会给出"扫过了很干净"的假阴性
    scanState = "partial";
  }

  const stats: BackupStats = {
    filesScanned,
    filesSkipped: skipped.length,
    bytesRead,
    truncatedFiles,
    binarySkipped,
    durationMs: Date.now() - started,
    lowConfidenceSkipped,
    cacheHits: 0,
    filesRead: filesScanned,
    filesAttempted: attempted,
    scanState,
    rootCount: merged.rootCount,
    validRootCount: merged.validRootCount,
    totalFiles: entries.length,
    localFiles: entries.length - datalessEntries.length,
    datalessSkipped,
    datalessBytes,
    suspiciousNameCount: suspicious.length,
    downloadFiles: downloadInfo.filesRead,
    downloadBytes: downloadInfo.bytesRead,
    downloadLimitMb: downloadMaxMb,
    downloadAborted: downloadInfo.aborted,
  };

  // ── 每个源的状态（找不到的也要出现） ──
  const sourceReports: BackupSourceReport[] = walks.map((w, idx) => {
    const mine = entries.filter((e) => e.sourceIndex === idx);
    const datalessFiles = mine.filter((e) => e.dataless).length;
    const status: BackupSourceStatus = !w.found
      ? "absent"
      : w.unreadable
        ? "unreadable"
        : mine.length === 0
          ? "empty"
          : "scanned";
    return {
      kind: w.source.kind,
      label: w.source.label,
      displayPath: w.source.displayPath,
      status,
      files: mine.length,
      datalessFiles,
      scannedFiles: mine.filter((e) => e.readOk).length,
    };
  });

  findings.sort((a, b) => (a.path === b.path ? a.line - b.line : a.path.localeCompare(b.path)));

  return { findings, stats, skipped, scanState, sources: sourceReports, suspicious, download: downloadInfo };
}

function countNewlines(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
  return n;
}

// ─────────────────────────── 输出 ───────────────────────────

const SOURCE_STATUS_ICON: Record<BackupSourceStatus, string> = {
  scanned: "✅",
  empty: "○",
  unreadable: "⚠️",
  absent: "∅",
};

function sourceLine(s: BackupSourceReport): string {
  const icon = SOURCE_STATUS_ICON[s.status];
  if (s.status === "absent") return `   ${icon} ${s.label} — 未找到（${s.displayPath}）`;
  if (s.status === "empty") return `   ${icon} ${s.label} — 存在但为空（${s.displayPath}）`;
  if (s.status === "unreadable") return `   ${icon} ${s.label} — 存在但不可读（${s.displayPath}）`;
  const dl = s.datalessFiles > 0 ? `，其中 ${s.datalessFiles} 个未下载` : "";
  return `   ${icon} ${s.label} — 扫描 ${s.files} 个文件${dl}`;
}

/** 人类可读报告。findings/stats 主体复用 report.renderFindings，备份专属信息作为前后缀。 */
export function renderBackupScan(res: BackupScanResult): string {
  const lines: string[] = [];
  const stats = res.stats;

  if (res.scanState === "nothing-to-scan") {
    // 一个备份源都没找到 / 全不可读：只报"没看见"，绝不输出"没有发现"
    lines.push("❌ 无法扫描：没有可用的备份源（全部未找到或不可读），没有读取任何文件。");
    lines.push("   这不等于「没有备份、没有泄漏」—— 任何『未发现』的结论都不成立。");
    const skipped = summarizeSkipped(res.skipped);
    if (skipped.length > 0) {
      const total = skipped.reduce((a, s) => a + s.count, 0);
      lines.push("");
      lines.push(`⚠️ 有 ${total} 项没扫：`);
      for (const s of skipped) {
        lines.push(`   ${s.reason} × ${s.count}`);
        for (const sample of s.samples) lines.push(`     例: ${sample}`);
      }
    }
  } else {
    const preamble: string[] = [];
    if (stats.datalessSkipped > 0) {
      const pct =
        stats.totalFiles > 0 ? `（占 ${((stats.datalessSkipped / stats.totalFiles) * 100).toFixed(1)}%）` : "";
      preamble.push(`⏸️ 有 ${stats.datalessSkipped} 个文件在云端未下载${pct}，本次没有读取它们（这不等于干净）`);
      if (res.suspicious.length > 0) {
        preamble.push(`   ⚠️ 其中 ${res.suspicious.length} 个文件名可疑，建议优先下载检查（见下方清单）`);
      }
      // 已经加了 --download 还剩下没读的，说明是超上限/扩展名/读取失败，
      // 此时再叫用户"加 --download"就是误导 —— 具体原因在下方与 skipped 明细里。
      if (!res.download.enabled) {
        preamble.push(`   要真正检查它们请显式加 --download（${DOWNLOAD_EXTRA_NOTE}，受 --download-max-mb 限制）`);
      }
    }
    if (res.download.aborted) {
      preamble.push(
        `⚠️ 已触及 --download-max-mb ${res.download.limitMb} 上限，提前停止下载：还有 ${res.download.blockedFiles} 个未下载`,
      );
    }

    // 只要还有文件没读，就绝不输出「✅ 没有发现」——只说实际观测到的那部分。
    const emptyConclusion =
      stats.datalessSkipped > 0
        ? stats.filesScanned > 0
          ? `⚠️ 已读取的 ${stats.filesScanned} 个本地文件里没有发现明文助记词/私钥；但云端未读取的 ${stats.datalessSkipped} 个文件里仍可能有（这不等于干净）。`
          : `⚠️ 一个文件都没有读到：${stats.datalessSkipped} 个文件都在云端未下载 —— 这不等于干净，不能据此下「没有密钥」的结论。`
        : undefined;

    lines.push(
      renderFindings(res.findings, stats, summarizeSkipped(res.skipped), {
        title: "🔎 备份扫描（只读 · 默认不触发 iCloud 下载）",
        preamble,
        emptyConclusion,
      }),
    );
  }

  // 未下载但文件名可疑 —— 不花流量也能给出的最高价值信息
  if (res.suspicious.length > 0) {
    lines.push("");
    lines.push("⏸️ 未下载但文件名可疑（建议优先下载检查）：");
    const shown = res.suspicious.slice(0, 20);
    const names = shown.map((s) => (s.name.length > 40 ? s.name.slice(0, 37) + "..." : s.name));
    const width = Math.max(...names.map((n) => n.length), 12);
    shown.forEach((s, i) => {
      lines.push(`   ${names[i].padEnd(width)}  ${humanBytes(s.size).padStart(9)}`);
    });
    if (res.suspicious.length > shown.length) {
      lines.push(`   … 另有 ${res.suspicious.length - shown.length} 个`);
    }
    lines.push(`   （共 ${res.suspicious.length} 个，仅按文件名匹配，未读取任何内容）`);
  }

  // 源状态：找不到的源也必须出现
  lines.push("");
  lines.push("📦 备份源状态：");
  for (const s of res.sources) lines.push(sourceLine(s));

  // 下载结论
  lines.push("");
  if (res.download.enabled) {
    lines.push(
      `📥 --download：已读取 ${res.download.filesRead} 个云端文件（下载约 ${humanBytes(res.download.bytesRead)}）`,
    );
    if (res.download.aborted) {
      lines.push(
        `   已触及上限 ${res.download.limitMb} MB，提前停止；未下载 ${res.download.blockedFiles} 个（约 ${humanBytes(res.download.blockedBytes)}）`,
      );
    }
  } else if (stats.datalessSkipped > 0) {
    lines.push(`提示：本次没有触发任何 iCloud 下载（${DOWNLOAD_EXTRA_NOTE}）`);
  }
  lines.push("本报告只含路径/指纹，不含任何明文。");

  return lines.join("\n");
}

/** JSON：复用 renderFindingsJson 的 stats/findings/skipped 形状，再补备份专属字段。 */
export function renderBackupScanJson(res: BackupScanResult): string {
  const base = JSON.parse(
    renderFindingsJson(res.findings, res.stats, summarizeSkipped(res.skipped)),
  ) as Record<string, unknown>;
  return JSON.stringify(
    {
      ...base,
      scanState: res.scanState,
      sources: res.sources,
      suspicious: res.suspicious,
      download: res.download,
    },
    null,
    2,
  );
}
