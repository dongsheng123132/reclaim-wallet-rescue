// T3 Code 会话 SQLite 扫描 —— 线程/消息持久化在 ~/.t3/userdata/statev2.sqlite。
//
// 为什么需要单独一条分支：
//   T3 Code 不像 DSH/Claude Code 那样把会话写成 .jsonl 文件，而是把每条消息与工具输出
//   存进本地 SQLite 的 orchestration_v2_projection_turn_items.payload_json。普通文件扫描
//   只会看到一堆二进制 SQLite 页，扫不到里面的密钥。本模块只读打开数据库，流式按线程
//   取 payload、抽取文本、交给调用方注入的检测器（与文件扫描共用同一套降噪规则）。
//
// 安全约束：
//   - 只读打开（readOnly），全程离线，绝不写库；
//   - 报告只回指纹与位置（线程 + turn item ordinal），不回明文；
//   - 单条 payload 有预算上限，超限只扫前部并计入 truncated，防止超大工具输出撑爆内存；
//   - node:sqlite 是 Node >= 22.5 内置模块，旧版本优雅降级为 unsupported。

import { statSync } from "node:fs";
import { loadNodeSqlite, type SqliteModule } from "./nodeSqlite.js";

export interface T3ScanHit {
  threadId: string;
  ordinal: number;
  itemType: string;
  kind: string;
  fingerprint: string;
  detail: string;
  confidence: string;
}

export interface T3ScanOutcome {
  /** 当前 Node 是否支持 node:sqlite（false 时调用方应记 skipped，而不是"没有泄露"） */
  supported: boolean;
  threadsScanned: number;
  itemsScanned: number;
  bytesRead: number;
  truncatedItems: number;
  hits: T3ScanHit[];
  /** 打开/查询失败时的原因（不含任何会话明文） */
  error?: string;
}

export interface T3ScanOptions {
  /** 最多扫描多少个线程（按最近更新排序），不传则全部 */
  maxThreads?: number;
  /** 仅扫描 updated_at >= sinceMs 的线程 */
  sinceMs?: number;
  /** 单条 turn item 最多抽取多少字符，默认 2MB */
  maxCharsPerItem?: number;
  /** 检测器由调用方注入：与文件日志扫描共用 refineAiLogHits，避免两套规则漂移 */
  scanText: (text: string) => {
    kind: string;
    fingerprint: string;
    detail: string;
    confidence: string;
  }[];
}

const DEFAULT_MAX_CHARS_PER_ITEM = 2 * 1024 * 1024;

/** payload 里的这些键只是定位元数据，扫它们只会制造噪音 */
const SKIP_KEYS = new Set([
  "id",
  "threadId",
  "runId",
  "nodeId",
  "providerThreadId",
  "providerTurnId",
  "messageId",
  "parentItemId",
  "nativeItemRef",
  "createdAt",
  "updatedAt",
  "startedAt",
  "completedAt",
  "creationSource",
  "createdBy",
]);

interface TextBudget {
  left: number;
  truncated: boolean;
}

/** 递归抽取 JSON 里的所有字符串值（消息正文、工具输出、命令等） */
function collectStrings(value: unknown, out: string[], budget: TextBudget): void {
  if (budget.left <= 0) {
    budget.truncated = true;
    return;
  }
  if (typeof value === "string") {
    if (value.length < 8) return;
    const slice = value.length > budget.left ? value.slice(0, budget.left) : value;
    if (slice.length < value.length) budget.truncated = true;
    budget.left -= slice.length;
    out.push(slice);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, budget);
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      if (SKIP_KEYS.has(key)) continue;
      collectStrings(child, out, budget);
    }
  }
}

function parseUpdatedAt(value: unknown): number {
  if (typeof value !== "string") return 0;
  const t = Date.parse(value);
  return Number.isFinite(t) ? t : 0;
}

/**
 * 只读扫描 T3 Code 的 SQLite 会话库。
 * 返回的是聚合统计 + 命中列表；调用方负责映射成统一的 AiLogFinding。
 */
export async function scanT3Sqlite(dbPath: string, opts: T3ScanOptions): Promise<T3ScanOutcome> {
  const empty: T3ScanOutcome = {
    supported: true,
    threadsScanned: 0,
    itemsScanned: 0,
    bytesRead: 0,
    truncatedItems: 0,
    hits: [],
  };

  try {
    statSync(dbPath);
  } catch {
    return { ...empty, error: "数据库不存在或无法读取" };
  }

  const sqlite = loadNodeSqlite();
  if (!sqlite) return { ...empty, supported: false };
  const DatabaseSync = sqlite.DatabaseSync;

  const maxChars = opts.maxCharsPerItem ?? DEFAULT_MAX_CHARS_PER_ITEM;
  let db: InstanceType<SqliteModule["DatabaseSync"]> | null = null;

  try {
    db = new DatabaseSync(dbPath, { readOnly: true });

    const hasTable = db
      .prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='orchestration_v2_projection_turn_items'",
      )
      .get();
    if (!hasTable) {
      return { ...empty, error: "未找到 T3 会话表（版本不兼容）" };
    }

    const threadRows = db
      .prepare(
        `SELECT thread_id AS threadId, MAX(updated_at) AS updatedAt
           FROM orchestration_v2_projection_turn_items
          GROUP BY thread_id
          ORDER BY updatedAt DESC`,
      )
      .all() as { threadId: string; updatedAt: string }[];

    const threads = threadRows.filter((row) => {
      if (opts.sinceMs === undefined) return true;
      return parseUpdatedAt(row.updatedAt) >= opts.sinceMs;
    });
    const limited =
      opts.maxThreads !== undefined && opts.maxThreads > 0
        ? threads.slice(0, opts.maxThreads)
        : threads;

    let itemsScanned = 0;
    let bytesRead = 0;
    let truncatedItems = 0;
    const hits: T3ScanHit[] = [];

    const itemStmt = db.prepare(
      `SELECT ordinal AS ordinal, type AS type, payload_json AS payload
         FROM orchestration_v2_projection_turn_items
        WHERE thread_id = ?
        ORDER BY ordinal`,
    );

    for (const thread of limited) {
      // 逐行迭代而不是 .all()：单个线程可能有一万多条 turn item，一次性载入会撑爆内存
      for (const raw of itemStmt.iterate(thread.threadId)) {
        const row = raw as { ordinal: number; type: string; payload: string };
        itemsScanned++;
        let parsed: unknown;
        try {
          parsed = JSON.parse(row.payload);
        } catch {
          continue;
        }

        const strings: string[] = [];
        const budget: TextBudget = { left: maxChars, truncated: false };
        collectStrings(parsed, strings, budget);
        if (budget.truncated) truncatedItems++;
        if (strings.length === 0) continue;

        const text = strings.join("\n");
        bytesRead += text.length;

        const seen = new Set<string>();
        for (const hit of opts.scanText(text)) {
          const key = `${hit.kind}:${hit.fingerprint}`;
          if (seen.has(key)) continue;
          seen.add(key);
          hits.push({
            threadId: thread.threadId,
            ordinal: Number(row.ordinal) || 0,
            itemType: String(row.type || "unknown"),
            kind: hit.kind,
            fingerprint: hit.fingerprint,
            detail: hit.detail,
            confidence: hit.confidence,
          });
        }
      }
    }

    return {
      supported: true,
      threadsScanned: limited.length,
      itemsScanned,
      bytesRead,
      truncatedItems,
      hits,
    };
  } catch {
    return { ...empty, error: "打开或查询 SQLite 失败（数据库可能被占用或版本不兼容）" };
  } finally {
    try {
      db?.close();
    } catch {
      // 关闭失败不影响已取得的只读结果
    }
  }
}
