// Google Antigravity 会话 SQLite 扫描 —— IDE 与 CLI 都把每段会话存成
//   ~/.gemini/antigravity/conversations/<uuid>.db
//   ~/.gemini/antigravity-cli/conversations/<uuid>.db
// 消息正文在 steps 等表的 protobuf BLOB 列里：普通文件扫描只会看到二进制乱码，
// 必须解出可读片段才能检测密钥。本模块只读打开数据库，逐表逐行提取可读文本，
// 交给调用方注入的检测器（与文件扫描共用同一套降噪规则）。
//
// 安全约束（与 aiLogsT3 一致）：
//   - 只读打开（readOnly），全程离线，绝不写库；
//   - 报告只回指纹与位置（库 + step 序号），不回明文；
//   - 单列 blob 有预算上限，超限只扫前部并计入 truncated，防止超大附件撑爆内存；
//   - 表结构按 sqlite_master 动态发现，Antigravity 升级换表名也不会假报"干净"：
//     没有可读表时返回 error，由调用方记 skipped。

import { statSync } from "node:fs";
import { loadNodeSqlite, type SqliteModule } from "./nodeSqlite.js";

export interface AntigravityScanHit {
  /** steps.idx（没有 idx 列的表用行号） */
  ordinal: number;
  /** 命中所在的表，例如 steps */
  table: string;
  kind: string;
  fingerprint: string;
  detail: string;
  confidence: string;
}

export interface AntigravityScanOutcome {
  /** 当前 Node 是否支持 node:sqlite（false 时调用方应记 skipped，而不是"没有泄露"） */
  supported: boolean;
  tablesScanned: number;
  rowsScanned: number;
  bytesRead: number;
  truncatedItems: number;
  hits: AntigravityScanHit[];
  /** 打开/查询失败时的原因（不含任何会话明文） */
  error?: string;
}

export interface AntigravityScanOptions {
  /** 单个字段最多提取多少字符，默认 2MB */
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

/** protobuf 的字符串字段是明文 UTF-8；按可读 ASCII 片段提取即可覆盖助记词/私钥 */
const PRINTABLE_RUN_RE = /[ -~]{8,}/g;

function escapeIdent(name: string): string {
  return `"${name.replace(/"/g, '""')}"`;
}

/** 从二进制 / 文本里提取可读片段；latin1 保证 ASCII 字节原样保留，非 ASCII 字节成为分隔符 */
function extractPrintable(value: unknown, maxChars: number): { text: string; truncated: boolean } {
  let raw: string;
  if (typeof value === "string") {
    raw = value;
  } else if (value && ArrayBuffer.isView(value)) {
    const view = value as ArrayBufferView;
    raw = Buffer.from(view.buffer, view.byteOffset, view.byteLength).toString("latin1");
  } else {
    return { text: "", truncated: false };
  }

  let truncated = false;
  if (raw.length > maxChars) {
    raw = raw.slice(0, maxChars);
    truncated = true;
  }

  const runs: string[] = [];
  for (const m of raw.matchAll(PRINTABLE_RUN_RE)) runs.push(m[0]);
  return { text: runs.join("\n"), truncated };
}

/**
 * 只读扫描一个 Antigravity 会话库（.db）。
 * 返回聚合统计 + 命中列表；调用方负责映射成统一的 AiLogFinding。
 */
export async function scanAntigravitySqlite(
  dbPath: string,
  opts: AntigravityScanOptions,
): Promise<AntigravityScanOutcome> {
  const empty: AntigravityScanOutcome = {
    supported: true,
    tablesScanned: 0,
    rowsScanned: 0,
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

  const maxChars = opts.maxCharsPerItem ?? DEFAULT_MAX_CHARS_PER_ITEM;
  let db: InstanceType<SqliteModule["DatabaseSync"]> | null = null;

  try {
    db = new sqlite.DatabaseSync(dbPath, { readOnly: true });

    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
      .all() as { name: string }[];
    if (tables.length === 0) {
      return { ...empty, error: "未找到可读表（数据库为空或版本不兼容）" };
    }

    let tablesScanned = 0;
    let rowsScanned = 0;
    let bytesRead = 0;
    let truncatedItems = 0;
    const hits: AntigravityScanHit[] = [];
    // 整库去重：同一密钥在几百个 step 的上下文里重复出现，没有额外信息量
    const seen = new Set<string>();

    for (const { name } of tables) {
      const ident = escapeIdent(name);
      let columns: string[];
      try {
        columns = (db.prepare(`PRAGMA table_info(${ident})`).all() as { name: string }[]).map(
          (c) => c.name,
        );
      } catch {
        continue;
      }
      if (columns.length === 0) continue;

      let stmt;
      try {
        stmt = db.prepare(`SELECT * FROM ${ident}`);
      } catch {
        continue;
      }

      tablesScanned++;
      let rowNo = 0;
      for (const raw of stmt.iterate()) {
        const row = raw as Record<string, unknown>;
        rowNo++;
        rowsScanned++;
        const ordinal = typeof row.idx === "number" ? row.idx : rowNo;

        const parts: string[] = [];
        for (const col of columns) {
          const { text, truncated } = extractPrintable(row[col], maxChars);
          if (truncated) truncatedItems++;
          if (text) parts.push(text);
        }
        if (parts.length === 0) continue;

        const text = parts.join("\n");
        bytesRead += text.length;

        for (const hit of opts.scanText(text)) {
          const key = `${hit.kind}:${hit.fingerprint}`;
          if (seen.has(key)) continue;
          seen.add(key);
          hits.push({
            ordinal,
            table: name,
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
      tablesScanned,
      rowsScanned,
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
