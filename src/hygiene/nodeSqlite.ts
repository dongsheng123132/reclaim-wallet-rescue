// Node 内置 node:sqlite 的统一加载入口（T3 / Antigravity 两处 SQLite 会话扫描共用）。
//
// 为什么用 createRequire 而不是 `import("node:sqlite")`：Vite/Vitest 的内置模块表尚未收录
// node:sqlite，静态/动态 import 都会在测试环境解析失败；createRequire 在 Node 运行时原样加载。
// node:sqlite 是 Node >= 22.5 的内置模块，旧版本返回 null，调用方必须记 skipped 而不是"没泄露"。

import { createRequire } from "node:module";

const nodeRequire = createRequire(import.meta.url);

export type SqliteModule = typeof import("node:sqlite");

export function loadNodeSqlite(): SqliteModule | null {
  try {
    return nodeRequire("node:sqlite") as SqliteModule;
  } catch {
    return null;
  }
}
