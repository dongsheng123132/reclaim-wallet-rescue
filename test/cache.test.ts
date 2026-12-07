// 增量扫描缓存测试（注意：缓存的正确性直接决定"会不会漏扫"）

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, rmSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  emptyCache, loadCache, saveCache, isCacheHit, markClean, markDirty,
} from "../src/hygiene/cache.js";
import { scanFileSecrets } from "../src/hygiene/index.js";

const VALID_MNEMONIC =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";

let dir: string;
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "cache-test-"));
});
afterEach(() => {
  rmSync(dir, { recursive: true, force: true });
});

describe("缓存基本语义", () => {
  it("空缓存不命中", () => {
    const c = emptyCache();
    expect(isCacheHit(c, "/x", 1, 1)).toBe(false);
  });

  it("mtime 或 size 变了就不命中", () => {
    const c = emptyCache();
    markClean(c, "/x", 111, 222);
    expect(isCacheHit(c, "/x", 111, 222)).toBe(true);
    expect(isCacheHit(c, "/x", 112, 222)).toBe(false);
    expect(isCacheHit(c, "/x", 111, 223)).toBe(false);
  });

  it("markDirty 后不再命中", () => {
    const c = emptyCache();
    markClean(c, "/x", 1, 2);
    markDirty(c, "/x");
    expect(isCacheHit(c, "/x", 1, 2)).toBe(false);
  });

  it("存盘再读回一致，且文件权限收紧（POSIX 600）", () => {
    const path = join(dir, "cache.json");
    const c = emptyCache();
    markClean(c, "/a", 5, 6);
    saveCache(c, path);
    const back = loadCache(path);
    expect(isCacheHit(back, "/a", 5, 6)).toBe(true);
    // Windows 不支持 POSIX mode（chmod 只 toggle readonly），权限由用户目录 ACL 控制
    if (process.platform !== "win32") {
      expect(statSync(path).mode & 0o777).toBe(0o600);
    }
  });

  it("缓存文件损坏时安全降级为空缓存", () => {
    const path = join(dir, "bad.json");
    writeFileSync(path, "{ not json");
    expect(loadCache(path).version).toBe(1);
    expect(Object.keys(loadCache(path).clean).length).toBe(0);
  });
});

describe("端到端：第二次扫描应命中缓存且不漏报", () => {
  it("干净文件进缓存，第二次跳过读取", async () => {
    writeFileSync(join(dir, "a.txt"), "hello world, nothing secret here");
    const cache = emptyCache();
    const r1 = await scanFileSecrets({ roots: [dir], cache });
    expect(r1.stats.filesRead).toBe(1);
    expect(r1.stats.cacheHits).toBe(0);

    const r2 = await scanFileSecrets({ roots: [dir], cache });
    expect(r2.stats.cacheHits).toBe(1);
    expect(r2.stats.filesRead).toBe(0);
  });

  it("有命中的文件不进缓存（避免缓存变成密钥位置地图）", async () => {
    writeFileSync(join(dir, "secret.txt"), `私钥：${"f".repeat(64)}`);
    const cache = emptyCache();
    const r1 = await scanFileSecrets({ roots: [dir], cache });
    expect(r1.findings.length).toBe(1);
    // 第二次必须重新读，不能靠缓存
    const r2 = await scanFileSecrets({ roots: [dir], cache });
    expect(r2.stats.cacheHits).toBe(0);
    expect(r2.stats.filesRead).toBe(1);
    expect(r2.findings.length).toBe(1);
  });

  it("文件被修改后缓存失效，新密钥不会被漏掉", async () => {
    const f = join(dir, "note.txt");
    writeFileSync(f, "clean content");
    const cache = emptyCache();
    await scanFileSecrets({ roots: [dir], cache });

    // 改写文件，加进助记词
    writeFileSync(f, `备注：${VALID_MNEMONIC}`);
    const r = await scanFileSecrets({ roots: [dir], cache });
    expect(r.findings.length).toBe(1);
    expect(r.stats.cacheHits).toBe(0);
  });
});
