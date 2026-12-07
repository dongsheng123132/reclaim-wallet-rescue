// 扫描路径安全层 —— 所有被扫文件必须先解析真实路径，再校验仍在白名单根内。
//
// 为什么需要这一层（多模型会审 R3 / GPT）：如果直接递归 readdir，一个指向
// /Users 之外（或指向 ~/.ssh）的 symlink 就能把扫描带出用户指定目录，
// 变成"这个工具自己越权读了不该读的文件"。
//
// 规则：
//   1. 每个 root 先 realpath，得到真实根；
//   2. 每个候选路径 lstat -> realpath，realpath 必须仍在某个真实根之内（isWithin）；
//   3. 默认不跟随 symlink；即使跟随也必须过第 2 条；
//   4. 按 dev:ino 去重（hardlink / 同一文件多路径只扫一次）；
//   5. 超过 maxFileBytes 的文件直接跳过（不读内容，兼作超大文件/压缩炸弹防护）。
// 全程离线。

import { lstatSync, realpathSync, readdirSync, statSync } from "node:fs";
import { resolve, sep } from "node:path";

export interface PathInfo {
  /** 用户给的路径（绝对化后） */
  given: string;
  /** 解析 symlink 后的真实路径 */
  realPath: string;
  dev: number;
  ino: number;
  size: number;
  /**
   * 已分配的 512B 块数。`blocks === 0 && size > 0` 表示内容不在本地
   * （iCloud dataless 占位文件、稀疏文件）。备份扫描靠它决定「不读」，
   * 因为读 dataless 文件会触发整份下载。
   */
  blocks: number;
  /** 修改时间（毫秒），增量缓存用 */
  mtimeMs: number;
  isDir: boolean;
  isFile: boolean;
  wasSymlink: boolean;
}

/** 默认整目录跳过：版本库、依赖、缓存、系统目录、构建产物 */
export const DEFAULT_SKIP_DIRS = new Set([
  ".git",
  "node_modules",
  ".cache",
  ".npm",
  ".Trash",
  "dist",
  "build",
  "target",
  ".next",
  "Library",
  "System",
]);

export interface WalkOptions {
  /** 是否跟随 symlink（默认 false；跟随也仍受白名单约束） */
  followSymlinks?: boolean;
  skipDirs?: Set<string>;
  /** 单文件上限，默认 8MB；超过只跳过不读取 */
  maxFileBytes?: number;
  /** 最多返回多少文件（默认 200000，防失控） */
  maxFiles?: number;
}

export interface SkippedEntry {
  path: string;
  reason: string;
}

export interface WalkResult {
  files: PathInfo[];
  skipped: SkippedEntry[];
  /** 成功打开的真实根目录数（root 存在且**能 readdir**） */
  validRootCount: number;
  /** 用户传入的 root 总数 */
  rootCount: number;
  /**
   * 是否因 maxFiles 上限而提前停（还有目录没展开）。
   * 截断 = 没扫全，必须让状态降为 partial，不能静默。
   */
  truncatedByMaxFiles: boolean;
  /**
   * 存在但 readdir 失败的 root（权限/IO）。必须单独记，不能混进 skipped 的原因串里：
   * 否则「扫一个可读空目录、但里面某个子目录不可读」会被误判成「无法观测」→ exit 6，
   * 把正常操作打断。只有 **root 本身**读不了才算没观测到；子目录读不了只是少扫一块。
   */
  unreadableRoots: string[];
}

/** readdir 失败的统一原因串；调用方靠它区分"目录是空的"和"目录打不开" */
export const SKIP_REASON_DIR_UNREADABLE = "目录不可读";

/**
 * 扫描可观测性三态 —— 「无法观测」不能写成「观测到 0」。
 *
 * 为什么单列一个类型：项目里 valueState 已经把"查不到余额"和"确实没钱"分开了，
 * 扫描层必须用同一套纪律。旧实现里 walkFiles 在没有有效 root 时返回空 files，
 * 调用方把"空结果"一律当成"扫完了、没有发现"，于是扫一个不存在的目录会打出
 * ✅ 并退出 0 —— 脚本调用方会以为这台机器是干净的。
 */
export type ScanState = "scanned" | "partial" | "nothing-to-scan";

/**
 * 判定本次扫描到底"看见了多少"。
 * scan-files 与 scan-linked 必须共用这一个判定，否则同一个目录在两条命令下会给出不同结论。
 *
 * @param filesScanned  成功处理（真读 + 缓存命中）的文件数
 * @param filesAttempted 进入读取队列的候选文件数（已排除图片/二进制扩展名）
 */
export function computeScanState(input: {
  walk: WalkResult;
  filesScanned: number;
  filesAttempted: number;
}): ScanState {
  const { walk, filesScanned, filesAttempted } = input;

  /** 有 root 打不开（含根本不存在的）或触及文件数上限 → 覆盖不全 */
  const someRootUnusable = walk.validRootCount < walk.rootCount;
  const grade = (base: ScanState): ScanState =>
    someRootUnusable || walk.truncatedByMaxFiles ? "partial" : base;

  // 1) 一个 root 都用不上：压根没法观测
  if (walk.validRootCount === 0) return "nothing-to-scan";

  // 2) root 在，但里面一个文件都没找到。
  //    注意：这里只看 **root 本身**能不能读，不看子目录。可读目录里挂着 .Trashes 之类的
  //    不可读子目录是很常见的（外置盘/系统盘都有），不能因此把整次扫描判成"无法观测"。
  if (walk.files.length === 0) {
    return grade("scanned");
  }

  // 3) 找到了文件，却一个都没处理成（全部读取失败）——同样算没观测到
  if (filesScanned === 0) {
    if (filesAttempted > 0) return "nothing-to-scan";
    // 没有任何可扫候选（全是图片/二进制/超大文件/按策略跳过）：目录看过了，只是没内容可读
    return grade("scanned");
  }

  // 4) 部分文件没读成（0 < filesScanned < filesAttempted）：读到的部分可信，
  //    但不能宣称"全扫完没发现"——没读到的那部分里可能有东西。降级为 partial。
  if (filesScanned < filesAttempted) return "partial";

  // 5) 全读成了：只有 root 不全时才算 partial
  return grade("scanned");
}

/** 读取一个路径的真实身份；不存在或不可访问返回 null */
export function inspectPath(p: string): PathInfo | null {
  try {
    const abs = resolve(p);
    const lst = lstatSync(abs);
    const wasSymlink = lst.isSymbolicLink();
    const realPath = realpathSync(abs);
    const st = statSync(realPath);
    return {
      given: abs,
      realPath,
      dev: st.dev,
      ino: st.ino,
      size: st.size,
      blocks: st.blocks,
      mtimeMs: st.mtimeMs,
      isDir: st.isDirectory(),
      isFile: st.isFile(),
      wasSymlink,
    };
  } catch {
    return null;
  }
}

/** target 是否在 root 之内（含 root 本身）；纯字符串判定，入参必须是已 realpath 的路径 */
export function isWithin(rootReal: string, targetReal: string): boolean {
  const root = rootReal.endsWith(sep) ? rootReal.slice(0, -1) : rootReal;
  return targetReal === root || targetReal.startsWith(root + sep);
}

/**
 * 遍历 roots 下所有普通文件。
 * 越界的 symlink、超大文件、重复 inode 都会进 skipped 并附原因 —— 让用户知道"没扫什么"，
 * 而不是静默跳过。
 */
export function walkFiles(roots: string[], opts: WalkOptions = {}): WalkResult {
  const followSymlinks = opts.followSymlinks ?? false;
  const skipDirs = opts.skipDirs ?? DEFAULT_SKIP_DIRS;
  const maxFileBytes = opts.maxFileBytes ?? 8 * 1024 * 1024;
  const maxFiles = opts.maxFiles ?? 200_000;

  const files: PathInfo[] = [];
  const skipped: SkippedEntry[] = [];
  const seenInodes = new Set<string>();

  // 每个 root 的真实路径，作为白名单边界。
  // 必须记住 root 是目录还是文件：**单文件 root 是合法用法**（`scan-files package.json`），
  // 对它做 readdir 会抛 ENOTDIR —— 曾经因此把正常的单文件扫描误判成"无法观测"。
  const rootReals: string[] = [];
  const rootIsDir = new Map<string, boolean>();
  for (const r of roots) {
    const info = inspectPath(r);
    if (!info) {
      skipped.push({ path: r, reason: "不存在或不可访问" });
      continue;
    }
    rootReals.push(info.realPath);
    rootIsDir.set(info.realPath, info.isDir);
  }
  // 注意：这里不再提前 return。validRootCount 必须如实反映"用户给了几个 root、其中几个能用"，
  // 调用方靠它区分"扫完了没发现"和"根本没扫"。
  if (rootReals.length === 0) {
    return {
      files,
      skipped,
      validRootCount: 0,
      rootCount: roots.length,
      unreadableRoots: [],
      truncatedByMaxFiles: false,
    };
  }

  const inWhitelist = (realPath: string) => rootReals.some((root) => isWithin(root, realPath));

  let hitMaxFiles = false;
  const consider = (given: string): void => {
    if (files.length >= maxFiles) {
      // 静默截断 = 又一种"没扫完却看起来扫完了"。只记一次，避免刷屏。
      if (!hitMaxFiles) {
        hitMaxFiles = true;
        skipped.push({
          path: roots.join(","),
          reason: `达到文件数上限 ${maxFiles}，其余文件未扫描`,
        });
      }
      return;
    }
    const info = inspectPath(given);
    if (!info) {
      skipped.push({ path: given, reason: "不可访问" });
      return;
    }
    if (!inWhitelist(info.realPath)) {
      skipped.push({ path: given, reason: "越界（symlink 指向白名单外）" });
      return;
    }
    if (info.isDir) return; // 目录由调用方展开
    if (!info.isFile) {
      skipped.push({ path: given, reason: "不是普通文件" });
      return;
    }
    if (info.size > maxFileBytes) {
      skipped.push({ path: given, reason: `超过单文件上限 ${maxFileBytes} 字节` });
      return;
    }
    const key = `${info.dev}:${info.ino}`;
    if (seenInodes.has(key)) {
      skipped.push({ path: given, reason: "重复文件（同一 inode 已扫）" });
      return;
    }
    seenInodes.add(key);
    files.push(info);
  };

  // 显式栈遍历，避免深目录递归爆栈
  const stack: string[] = [];
  for (const r of roots) {
    const info = inspectPath(r);
    if (!info) continue;
    if (info.isDir) {
      if (!inWhitelist(info.realPath)) {
        skipped.push({ path: r, reason: "越界（根目录解析后不在白名单）" });
        continue;
      }
      stack.push(info.realPath);
    } else {
      consider(r);
    }
  }

  while (stack.length > 0 && files.length < maxFiles) {
    const dir = stack.pop() as string;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      skipped.push({ path: dir, reason: SKIP_REASON_DIR_UNREADABLE });
      continue;
    }
    for (const name of entries) {
      const full = dir + sep + name;
      let lst;
      try {
        lst = lstatSync(full);
      } catch {
        skipped.push({ path: full, reason: "不可访问" });
        continue;
      }
      if (lst.isSymbolicLink()) {
        if (!followSymlinks) {
          skipped.push({ path: full, reason: "symlink 未跟随（默认安全策略）" });
          continue;
        }
        const target = inspectPath(full);
        if (!target) {
          skipped.push({ path: full, reason: "失效 symlink" });
          continue;
        }
        if (!inWhitelist(target.realPath)) {
          skipped.push({ path: full, reason: "越界（symlink 指向白名单外）" });
          continue;
        }
        if (target.isDir) stack.push(target.realPath);
        else consider(full);
        continue;
      }
      if (lst.isDirectory()) {
        if (skipDirs.has(name)) {
          skipped.push({ path: full, reason: "按策略跳过目录" });
          continue;
        }
        stack.push(full);
        continue;
      }
      consider(full);
    }
  }

  // while 因 maxFiles 上限提前退出时，stack 里还压着没展开的目录。
  // 这条路径不会经过 consider()，所以必须在循环结束后补记，否则就是静默截断。
  // 两种截断都要算：① while 因上限退出但 stack 还没展开完；② 在单层/单文件 root 里
  // 直接被 consider() 的 maxFiles 判断拦住（此时 stack 已空，只看 stack 会漏）。
  const truncatedByMaxFiles = hitMaxFiles || (stack.length > 0 && files.length >= maxFiles);
  if (truncatedByMaxFiles && !hitMaxFiles) {
    skipped.push({
      path: roots.join(","),
      reason: `达到文件数上限 ${maxFiles}，其余文件未扫描`,
    });
  }

  // 逐个 root 复核可读性：stat 成功不代表能 readdir（权限）。
  // 关键区分：
  //   - 目录 root → 真跑一次 readdir，抛错才算不可用；
  //   - 文件 root → readdir 必抛 ENOTDIR，那是"不是目录"不是"读不了"，只要它进了文件清单就算可用。
  const unreadableRoots: string[] = [];
  let readableRoots = 0;
  for (const rootReal of rootReals) {
    if (rootIsDir.get(rootReal) === false) {
      // 文件 root：已经在遍历里作为候选文件处理过，视为可用
      readableRoots++;
      continue;
    }
    try {
      readdirSync(rootReal);
      readableRoots++;
    } catch {
      unreadableRoots.push(rootReal);
    }
  }

  return {
    files,
    skipped,
    validRootCount: readableRoots,
    rootCount: roots.length,
    unreadableRoots,
    truncatedByMaxFiles,
  };
}
