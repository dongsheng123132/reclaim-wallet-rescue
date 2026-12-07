// 密钥 → 资产 对撞编排（C2/F3 的"一条命令回答还有多少钱"）。
//
// 与 hygiene/index.ts（scan-files）的分工：
//   scan-files     只回答"哪里有明文密钥"，报告里只有指纹；
//   scanWithValue  在扫到的**同一块 chunk 内**立刻把密钥推成地址，之后磁盘上再没有明文需要读。
//
// 为什么对撞必须内联（规格 §2，红线）：
//   如果先出一份指纹报告、事后再拿明文，就得把文件再读一遍 —— 明文多活一整个阶段。
//   所以 linkSecretToAddresses 是在 readOnceStreaming 的 chunk 回调里、拿到 SecretHit 的
//   同一个同步调用栈里被调用的：还原、推导、只留地址，明文不跨这个栈。
//
// 复用而不重写：walkFiles / readOnceStreaming / detectInText / linkSecretToAddresses / scanAndValue。
// 余额查询只传地址（热侧），私钥永不出本进程。

import { walkFiles, computeScanState, type PathInfo, type ScanState } from "./paths.js";
import { readOnceStreaming } from "./readKeyOnce.js";
import { detectInText } from "./detectInText.js";
import { isCacheHit, markClean, markDirty, type ScanCache } from "./cache.js";
import { linkSecretToAddresses, canLinkKind, type KeyLinkage } from "./linkage.js";
import { DEFAULT_SKIP_EXTENSIONS, isSkippedExt, runPool } from "./index.js";
import { summarizeSkipped, nothingToScanHeadline, partialUnavailableLine, NOTHING_TO_SCAN_DETAIL, ZERO_FILES_NOTE, type ScanStats } from "./report.js";
import type { ScanReport } from "../scan/index.js";

export interface ScanWithValueOptions {
  roots: string[];
  maxFileBytes?: number;
  /** 是否真的联网查余额（默认 true；false 时只出地址清单，连网络模块都不加载） */
  queryBalances?: boolean;
  /** ETH 每密钥推导几个账户，默认 3 */
  ethAccounts?: number;
  /** 余额查询超时，默认 8000ms */
  timeoutMs?: number;
  concurrency?: number;
  cache?: ScanCache | null;
  onProgress?: (stage: "scan" | "value", done: number, total: number) => void;
}

/**
 * 余额结论的状态。核心目的：把"查不到"和"确实没钱"分开。
 * 旧实现只看 valueUsd<=0，网络失败（reports[].error）也会被说成"地址上没钱"，
 * 而这恰好是最容易让用户放心地放着密钥不管的一种错。
 */
export type ValueState = "has-value" | "confirmed-empty" | "query-failed" | "skipped";

export interface ExposedWalletResult {
  linkage: KeyLinkage;
  /** 该密钥名下所有地址的扫描结果（可能为 undefined = 未查询或查询失败） */
  report?: ScanReport;
  /** 余额结论状态：有余额 / 确认空 / 查询失败 / 未查询 */
  valueState: ValueState;
  /** 净回收价值汇总（美元） */
  totalValueUsd?: number;
  totalNetUsd?: number;
  /** 一句话结论，如"这张助记词上还有约 $120，建议立即归集" */
  verdict: string;
}

export interface ScanWithValueResult {
  results: ExposedWalletResult[];
  stats: ScanStats;
  skipped: { path: string; reason: string }[];
  /**
   * 本次扫描的可观测性：scanned / partial / nothing-to-scan。
   * nothing-to-scan 时 results 为空**不代表**干净 —— CLI 必须退出非 0。
   */
  scanState: ScanState;
}

function countNewlines(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
  return n;
}

function addressesOf(l: KeyLinkage): string[] {
  const out = new Set<string>(l.addresses.eth);
  if (l.addresses.btc) out.add(l.addresses.btc);
  // legacy 与主展示地址可能不同（hex 私钥两种都有效），两个都要查，否则漏掉 1... 上的钱
  if (l.addresses.btcLegacy) out.add(l.addresses.btcLegacy);
  if (l.addresses.sol) out.add(l.addresses.sol);
  return [...out];
}

const KIND_WORD: Partial<Record<KeyLinkage["kind"], string>> = {
  "mnemonic-valid": "这张助记词",
  "privkey-hex": "这把私钥",
  "privkey-wif": "这把私钥",
};

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

function verdictFor(
  linkage: KeyLinkage,
  report: ScanReport,
): { verdict: string; valueState: ValueState } {
  const what = KIND_WORD[linkage.kind] ?? "这份密钥";
  const valueUsd = report.totalValueUsd;
  const netUsd = report.totalNetUsd;
  // 口径：reports 里 error 非空的条目数 / 总条目数（一个地址可能对应多条链的记录）
  const entries = report.reports.length;
  const failed = report.reports.filter((r) => Boolean(r.error)).length;
  const net = Number.isFinite(netUsd) ? `（净回收 $${round2(netUsd)}）` : "";
  const retry = "请检查网络/代理后重试";
  const cannotTell = `这不代表地址上没钱，${retry}`;

  if (!Number.isFinite(valueUsd)) {
    return { valueState: "query-failed", verdict: `没能查到余额（结果异常），${cannotTell}` };
  }

  // 全部条目都报错：查询其实失败了，绝不能落到"没钱"
  if (entries > 0 && failed === entries) {
    return {
      valueState: "query-failed",
      verdict: `没能查到余额（${failed} 项查询全部失败），${cannotTell}`,
    };
  }

  // 部分失败：结论必须写明失败数量，不能笼统下判断
  if (failed > 0) {
    if (valueUsd > 0) {
      return {
        valueState: "has-value",
        verdict: `⚠️ ${what}上还有约 $${round2(valueUsd)}${net}，建议立即归集；但其中 ${failed} 个地址查询失败，实际资产可能更多`,
      };
    }
    return {
      valueState: "query-failed",
      verdict: `已查到的地址暂未发现资产，但其中 ${failed} 个地址查询失败，不能据此判断没钱，${retry}`,
    };
  }

  if (valueUsd > 0) {
    return {
      valueState: "has-value",
      verdict: `⚠️ ${what}上还有约 $${round2(valueUsd)}${net}，建议立即归集到安全钱包`,
    };
  }

  // 一条链的记录都没有、又有识别不了的地址：等于没查到，不能算"确认没钱"
  if (entries === 0 && report.unknownAddresses.length > 0) {
    return { valueState: "query-failed", verdict: `没能查到余额（没有可用的链上查询结果），${cannotTell}` };
  }

  // 查询成功且确认余额为 0，这时才允许说"没钱"
  return {
    valueState: "confirmed-empty",
    verdict: "地址上没钱，但仍建议核对该密钥是否在别处还有用",
  };
}

/** 同一份密钥只建一条结果；但它散落的每一处都要留下（用户要知道散在几个文件） */
function addOccurrence(linkage: KeyLinkage, path: string, line: number): void {
  if (linkage.occurrences.some((o) => o.path === path && o.line === line)) return;
  linkage.occurrences.push({ path, line });
}

/**
 * 扫描 + 对撞：找出暴露的明文密钥，推导地址，按需查余额。
 * 只读；不跟随 symlink；有命中的文件不进增量缓存（避免缓存变成"密钥藏匿地图"）。
 */
export async function scanWithValue(opts: ScanWithValueOptions): Promise<ScanWithValueResult> {
  const started = Date.now();
  const maxFileBytes = opts.maxFileBytes ?? 8 * 1024 * 1024;
  const concurrency = Math.max(1, opts.concurrency ?? 8);
  const ethAccounts = opts.ethAccounts;
  const cache = opts.cache ?? null;
  const wantValue = opts.queryBalances !== false;
  const timeoutMs = opts.timeoutMs ?? 8000;

  const walk = walkFiles(opts.roots, { maxFileBytes });
  const skipped = [...walk.skipped];

  const candidates = walk.files.filter((f: PathInfo) => !isSkippedExt(f.realPath, DEFAULT_SKIP_EXTENSIONS));
  const binarySkipped = walk.files.length - candidates.length;

  const results: ExposedWalletResult[] = [];
  /** kind:fingerprint -> 结果（同一份密钥只推导/查询一次） */
  const byKey = new Map<string, ExposedWalletResult>();
  const unsupportedSeen = new Set<string>();

  let filesScanned = 0;
  let filesRead = 0;
  let bytesRead = 0;
  let truncatedFiles = 0;
  let binaryFiles = binarySkipped;
  let lowConfidenceSkipped = 0;
  let cacheHits = 0;
  let filesDone = 0;

  const tick = () => {
    filesDone++;
    opts.onProgress?.("scan", filesDone, candidates.length);
  };

  await runPool(candidates, concurrency, async (file: PathInfo) => {
    if (cache && isCacheHit(cache, file.realPath, file.mtimeMs, file.size)) {
      cacheHits++;
      filesScanned++;
      tick();
      return;
    }

    let dirty = false;
    try {
      const res = await readOnceStreaming(
        file.realPath,
        (text, startLine) => {
          const hits = detectInText(text);
          for (const hit of hits) {
            // 低置信（裸 hex / 无上下文佐证）默认不处理：与 scan-files 的默认一致
            if (hit.confidence === "low") {
              lowConfidenceSkipped++;
              dirty = true;
              continue;
            }
            dirty = true;

            const key = `${hit.kind}:${hit.fingerprint}`;
            const existing = byKey.get(key);
            if (existing) {
              addOccurrence(existing.linkage, file.realPath, startLine + countNewlines(text.slice(0, hit.offset)));
              continue;
            }

            // ── 关键一步：仍在 chunk 回调的同一栈内，明文只作为局部变量存在 ──
            const linkage = linkSecretToAddresses(text, hit, {
              ethAccounts,
              path: file.realPath,
              startLine,
            });
            if (!linkage) {
              if (!canLinkKind(hit.kind)) {
                // xprv / keystore / 乱序助记词：不静默跳过，但要按文件去重，避免刷屏
                const sk = `${file.realPath}:${hit.kind}`;
                if (!unsupportedSeen.has(sk)) {
                  unsupportedSeen.add(sk);
                  skipped.push({
                    path: file.realPath,
                    reason: `无法从该密钥类型推导地址（${hit.kind}）`,
                  });
                }
              }
              // 可推导类型返回 null 只可能是块边界截断，下一块由 overlap 再命中，不用记
              continue;
            }

            const item: ExposedWalletResult = {
              linkage,
              // 还没查之前一律不能算"确认空"；--no-value 则明确标 skipped
              valueState: wantValue ? "query-failed" : "skipped",
              verdict: wantValue ? "（余额未查询）" : "已跳过余额查询（--no-value），仅出地址清单",
            };
            byKey.set(key, item);
            results.push(item);
          }
        },
        { maxBytes: maxFileBytes },
      );
      filesScanned++;
      filesRead++;
      bytesRead += res.bytesRead;
      if (res.truncated) truncatedFiles++;
      if (res.binary) binaryFiles++;

      if (cache) {
        if (dirty) markDirty(cache, file.realPath);
        // 与 scan-files 同口径：截断/二进制文件本轮没看全，不能记成干净（agy 2026-12-02 指出）
        else if (!res.truncated && !res.binary) markClean(cache, file.realPath, file.mtimeMs, file.size);
      }
    } catch (e) {
      skipped.push({
        path: file.realPath,
        reason: `读取失败：${e instanceof Error ? e.message : String(e)}`,
      });
    }
    tick();
  });

  // 并发读取下发现顺序不稳定；统一按位置排序，保证同一输入出同一份报告
  for (const r of results) {
    r.linkage.occurrences.sort((a, b) =>
      a.path === b.path ? a.line - b.line : a.path.localeCompare(b.path),
    );
    const first = r.linkage.occurrences[0];
    r.linkage.path = first.path;
    r.linkage.line = first.line;
  }
  results.sort((a, b) =>
    a.linkage.path === b.linkage.path
      ? a.linkage.line - b.linkage.line
      : a.linkage.path.localeCompare(b.linkage.path),
  );

  // ── 余额阶段：只把地址交给热侧，私钥/助记词到这一步已经不存在了 ──
  if (wantValue && results.length > 0) {
    // 动态 import：--no-value 时连网络模块都不加载
    const { scanAndValue } = await import("../scan/index.js");
    let done = 0;
    opts.onProgress?.("value", done, results.length);
    for (const item of results) {
      const addresses = addressesOf(item.linkage);
      try {
        const report = await scanAndValue(addresses, undefined, timeoutMs);
        item.report = report;
        item.totalValueUsd = report.totalValueUsd;
        item.totalNetUsd = report.totalNetUsd;
        const judged = verdictFor(item.linkage, report);
        item.verdict = judged.verdict;
        item.valueState = judged.valueState;
      } catch (e) {
        // 查询失败不影响其它条目：地址已经拿到了，用户可以手动 butler scan
        item.valueState = "query-failed";
        item.verdict = `余额查询失败（${e instanceof Error ? e.message : String(e)}）；这不代表地址上没钱，可用 butler scan ${addresses[0]} 手动复核`;
      }
      done++;
      opts.onProgress?.("value", done, results.length);
    }
  }

  // 可观测性判定：与 scan-files 共用同一套规则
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
    binarySkipped: binaryFiles,
    durationMs: Date.now() - started,
    lowConfidenceSkipped,
    cacheHits,
    filesRead,
    scanState,
    rootCount: walk.rootCount,
    validRootCount: walk.validRootCount,
  };

  return { results, stats, skipped, scanState };
}

// ─────────────────────────── 输出 ───────────────────────────

function shortAddr(a: string): string {
  return a.length <= 10 ? a : a.slice(0, 6) + "…";
}

function humanBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

const KIND_LABEL_SHORT: Partial<Record<KeyLinkage["kind"], string>> = {
  "mnemonic-valid": "助记词",
  "privkey-hex": "私钥(hex)",
  "privkey-wif": "私钥(WIF)",
};

/** 文本报告。风格对齐 report.ts：只出地址与指纹，永不出明文。 */
export function renderScanWithValue(
  res: ScanWithValueResult,
  opts: { valued?: boolean } = {},
): string {
  const lines: string[] = [];
  const scanState: ScanState = res.scanState ?? res.stats.scanState ?? "scanned";

  if (scanState === "nothing-to-scan") {
    // 一个文件都没读到：只报"无法扫描"，绝不输出"没有发现"
    lines.push(nothingToScanHeadline(res.stats));
    lines.push(`   ${NOTHING_TO_SCAN_DETAIL}`);
  } else {
    lines.push("🔗 密钥 → 资产 对撞（只读扫描 + 只查地址，不传密钥）");
    lines.push(
      `扫描 ${res.stats.filesScanned} 个文件 · 读取 ${humanBytes(res.stats.bytesRead)} · 用时 ${(res.stats.durationMs / 1000).toFixed(1)}s`,
    );
    if (res.stats.truncatedFiles > 0) {
      lines.push(`⚠️ ${res.stats.truncatedFiles} 个文件超过单文件上限，只扫了前面一段`);
    }
    if ((res.stats.cacheHits ?? 0) > 0) {
      lines.push(`⚡ 增量缓存命中 ${res.stats.cacheHits} 个未改动文件（跳过读取）`);
    }
    if (res.stats.lowConfidenceSkipped > 0) {
      lines.push(
        `ℹ️ 另有 ${res.stats.lowConfidenceSkipped} 处低置信命中（裸 64 位 hex / 无上下文佐证，多半是哈希），已默认隐藏`,
      );
    }
    if ((res.stats.binarySkipped ?? 0) > 0) {
      lines.push(`ℹ️ 跳过 ${res.stats.binarySkipped} 个二进制/图片文件（图片请用 scan-images）`);
    }

    const partial = partialUnavailableLine(res.stats);
    if (partial) lines.push(partial);

    lines.push("");
    if (res.results.length === 0) {
      if (scanState === "partial") {
        lines.push("⚠️ 已检查部分没有发现可用于对撞的明文助记词/私钥，但本次扫描不完整（仍有内容未覆盖，不能据此判断全盘干净）。");
      } else {
        lines.push("✅ 没有发现可用于对撞的明文助记词/私钥。");
        lines.push("   注意：这不代表安全 —— 截图、云备份、别的设备都还没扫。");
        if (res.stats.filesScanned === 0 && scanState === "scanned") lines.push(`   ${ZERO_FILES_NOTE}`);
      }
    } else {
      lines.push(`发现 ${res.results.length} 份暴露的密钥：`);
      for (const r of res.results) {
        const l = r.linkage;
        const kind = KIND_LABEL_SHORT[l.kind] ?? l.kind;
        lines.push(`  ${kind.padEnd(8)}  ${l.fingerprint}   ${l.path}:${l.line}`);

        if (l.addresses.eth.length > 0) {
          const accounts = l.addresses.eth.length > 1 ? `   (${l.addresses.eth.length} 个账户)` : "";
          lines.push(`    ETH  ${l.addresses.eth.map(shortAddr).join(" ")}${accounts}`);
        }
        if (l.addresses.btc) lines.push(`    BTC  ${shortAddr(l.addresses.btc)}`);
        if (l.addresses.btcLegacy && l.addresses.btcLegacy !== l.addresses.btc) {
          lines.push(`    BTC  ${shortAddr(l.addresses.btcLegacy)}  (legacy)`);
        }
        if (l.addresses.sol) lines.push(`    SOL  ${shortAddr(l.addresses.sol)}`);

        // 查询失败时不展示"$0.00 净回收 $0.00"，那会被读成"没钱"
        if (r.report && (r.valueState === "has-value" || r.valueState === "confirmed-empty")) {
          lines.push(
            `    → 名下资产：$${r.report.totalValueUsd.toFixed(2)}（净回收 $${r.report.totalNetUsd.toFixed(2)}）`,
          );
        }
        lines.push(`    → 结论：${r.verdict}`);
        if (l.occurrences.length > 1) {
          const rest = l.occurrences.slice(1).map((o) => `${o.path}:${o.line}`);
          lines.push(`    ↳ 另 ${rest.length} 处：${rest.join("  ")}`);
        }
        lines.push("");
      }
    }
  }

  const skippedSummary = summarizeSkipped(res.skipped);
  if (skippedSummary.length > 0) {
    const total = skippedSummary.reduce((a, s) => a + s.count, 0);
    lines.push("");
    lines.push(`⚠️ 有 ${total} 项没处理，原因如下（不会静默跳过）：`);
    for (const s of skippedSummary) {
      lines.push(`   ${s.reason} × ${s.count}`);
      for (const sample of s.samples) lines.push(`     例: ${sample}`);
    }
    lines.push("");
  }

  lines.push(
    opts.valued === false
      ? "本报告只含地址与指纹，不含任何明文。余额未查询（--no-value）。"
      : "本报告只含地址与指纹，不含任何明文。余额来自公开节点，只传了地址。",
  );
  return lines.join("\n");
}

export function renderScanWithValueJson(res: ScanWithValueResult): string {
  return JSON.stringify(res, null, 2);
}
