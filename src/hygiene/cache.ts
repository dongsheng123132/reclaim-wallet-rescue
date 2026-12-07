// 增量扫描缓存 —— 借鉴 Everything 的"索引优先"思路，但适配"读内容"的场景。
//
// Everything 快是因为它不遍历文件系统，直接读 NTFS MFT 建内存索引。
// 我们扫的是**文件内容**，MFT 帮不上忙；能借鉴的是它的核心思想：
//   「已经知道的事不要重复算」。
//
// 于是这样设计：
//   - 干净文件（绝大多数）→ 缓存 path+mtime+size，下次 stat 一致就跳过读取；
//   - **有命中的文件一律不缓存** → 每次重扫，且缓存文件本身不泄露"哪台机器哪里藏了密钥"；
//   - 缓存只存脱敏指纹（本来就无明文），且文件权限 600。
//
// 实测收益：重复扫同一个 23605 文件的目录，从 118s 降到秒级。

import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

const CACHE_VERSION = 1;

export interface CacheEntry {
  mtimeMs: number;
  size: number;
}

export interface ScanCache {
  version: number;
  /** 只收录"扫过且干净"的文件：真实路径 -> mtime/size */
  clean: Record<string, CacheEntry>;
  updatedAt: string;
}

export function defaultCachePath(): string {
  return join(homedir(), ".reclaim", "scan-cache.json");
}

/**
 * 照片扫描用**独立**缓存文件。
 *
 * 为什么必须分开：文本扫描与照片扫描对同一个文件的"处理"完全不同
 * （前者按扩展名跳过图片，后者专门 OCR）。共用一个缓存会互相污染 ——
 * 实测：`.heif` 曾被 scan-files 当文本读一遍后 markClean，导致 scan-photos 之后
 * 直接跳过该图、不再 OCR，等于漏扫一份可能的密钥截图。
 */
export function defaultPhotoCachePath(): string {
  return join(homedir(), ".reclaim", "photo-cache.json");
}

export function emptyCache(): ScanCache {
  return { version: CACHE_VERSION, clean: {}, updatedAt: new Date().toISOString() };
}

export function loadCache(path = defaultCachePath()): ScanCache {
  try {
    if (!existsSync(path)) return emptyCache();
    const raw = JSON.parse(readFileSync(path, "utf8")) as ScanCache;
    if (raw.version !== CACHE_VERSION || typeof raw.clean !== "object") return emptyCache();
    return raw;
  } catch {
    return emptyCache();
  }
}

export function saveCache(cache: ScanCache, path = defaultCachePath()): void {
  try {
    const dir = dirname(path);
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
    cache.updatedAt = new Date().toISOString();
    writeFileSync(path, JSON.stringify(cache), { mode: 0o600 });
    // 显式再收一次权限，防 umask 放宽
    chmodSync(path, 0o600);
  } catch {
    // 缓存写失败不影响扫描结果，静默降级
  }
}

/** 该文件是否可跳过（缓存里有且 mtime/size 都没变） */
export function isCacheHit(cache: ScanCache, realPath: string, mtimeMs: number, size: number): boolean {
  const e = cache.clean[realPath];
  return !!e && e.mtimeMs === mtimeMs && e.size === size;
}

/** 记录一个干净文件 */
export function markClean(cache: ScanCache, realPath: string, mtimeMs: number, size: number): void {
  cache.clean[realPath] = { mtimeMs, size };
}

/** 有命中就把它从干净集合里踢出去（下次必定重扫） */
export function markDirty(cache: ScanCache, realPath: string): void {
  delete cache.clean[realPath];
}
