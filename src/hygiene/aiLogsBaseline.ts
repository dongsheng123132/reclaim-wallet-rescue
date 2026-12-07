// AI 会话扫描基线 —— 「定时复查、只报变化」的地基（360 式安全中心的巡检模式）。
//
// 为什么需要基线：一次性体检只能回答"现在有没有"，回答不了"这一小时有没有新增泄露"。
// 定时任务每跑一次都把全部历史命中重报一遍，等于没有告警。基线把"已知命中的指纹"
// 存下来，下一次只报新增 / 已消失。
//
// 安全约束：
//   - 基线只存 tool / kind / fingerprint / isTestVector（sha256 前 12 位）与创建时间，
//     绝不存明文；文件权限 0600（它暴露"哪些密钥在哪类日志里出现过"，与报告同级敏感）；
//   - 原子写入（tmp + rename），中途失败不会留下半份基线；
//   - 身份键是 tool:kind:fingerprint：同一份密钥换了出现位置不算新增（密钥没变），
//     但出现在另一个工具的日志里算新增暴露面，必须报。

import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";

export interface BaselineEntry {
  tool: string;
  kind: string;
  fingerprint: string;
  isTestVector: boolean;
}

export interface AiLogBaselineFile {
  version: 1;
  createdAt: string;
  /** 按身份键排序、已去重 */
  entries: BaselineEntry[];
}

export function baselineKey(entry: { tool: string; kind: string; fingerprint: string }): string {
  return `${entry.tool}:${entry.kind}:${entry.fingerprint}`;
}

/** 从一次扫描的命中构建基线（去重 + 稳定排序，便于 git diff / 人工审查） */
export function buildBaseline(
  findings: { tool: string; kind: string; fingerprint: string; isTestVector: boolean }[],
  now = new Date(),
): AiLogBaselineFile {
  const seen = new Set<string>();
  const entries: BaselineEntry[] = [];
  for (const f of findings) {
    const key = baselineKey(f);
    if (seen.has(key)) continue;
    seen.add(key);
    entries.push({
      tool: f.tool,
      kind: f.kind,
      fingerprint: f.fingerprint,
      isTestVector: f.isTestVector,
    });
  }
  entries.sort((a, b) => baselineKey(a).localeCompare(baselineKey(b)));
  return { version: 1, createdAt: now.toISOString(), entries };
}

export function saveBaseline(filePath: string, baseline: AiLogBaselineFile): string {
  const target = resolve(filePath);
  mkdirSync(dirname(target), { recursive: true });
  const tmp = `${target}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(baseline, null, 2) + "\n", { mode: 0o600 });
  renameSync(tmp, target);
  return target;
}

export function loadBaseline(filePath: string): { baseline: AiLogBaselineFile; path: string } {
  const target = resolve(filePath);
  if (!existsSync(target)) {
    throw new Error(`基线文件不存在：${target}（先跑一次 --save-baseline 生成）`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(target, "utf8"));
  } catch {
    throw new Error(`基线文件不是合法 JSON：${target}`);
  }
  const obj = parsed as Partial<AiLogBaselineFile>;
  if (!obj || obj.version !== 1 || typeof obj.createdAt !== "string" || !Array.isArray(obj.entries)) {
    throw new Error(`基线文件格式不支持（需要 version=1）：${target}`);
  }
  const entries: BaselineEntry[] = [];
  for (const raw of obj.entries) {
    const e = raw as Partial<BaselineEntry> | null;
    if (
      !e ||
      typeof e.tool !== "string" ||
      typeof e.kind !== "string" ||
      typeof e.fingerprint !== "string"
    ) {
      throw new Error(`基线文件条目损坏：${target}`);
    }
    entries.push({
      tool: e.tool,
      kind: e.kind,
      fingerprint: e.fingerprint,
      isTestVector: e.isTestVector === true,
    });
  }
  return { baseline: { version: 1, createdAt: obj.createdAt, entries }, path: target };
}

export interface BaselineDiff {
  baselineCreatedAt: string;
  /** 当前有、基线没有的唯一身份键（按当前记录去重） */
  newEntries: BaselineEntry[];
  /** 基线有、当前没有的条目 */
  resolvedEntries: BaselineEntry[];
  /** 两边都存在的唯一身份键数量 */
  unchangedCount: number;
}

export function compareBaseline(
  baseline: AiLogBaselineFile,
  current: { tool: string; kind: string; fingerprint: string; isTestVector: boolean }[],
): BaselineDiff {
  const currentMap = new Map<string, BaselineEntry>();
  for (const f of current) {
    const key = baselineKey(f);
    if (!currentMap.has(key)) {
      currentMap.set(key, {
        tool: f.tool,
        kind: f.kind,
        fingerprint: f.fingerprint,
        isTestVector: f.isTestVector,
      });
    }
  }

  const baselineKeys = new Set(baseline.entries.map(baselineKey));
  const newEntries: BaselineEntry[] = [];
  for (const [key, entry] of currentMap) {
    if (!baselineKeys.has(key)) newEntries.push(entry);
  }

  const resolvedEntries = baseline.entries.filter((e) => !currentMap.has(baselineKey(e)));
  let unchangedCount = 0;
  for (const e of baseline.entries) {
    if (currentMap.has(baselineKey(e))) unchangedCount++;
  }

  return {
    baselineCreatedAt: baseline.createdAt,
    newEntries,
    resolvedEntries,
    unchangedCount,
  };
}
