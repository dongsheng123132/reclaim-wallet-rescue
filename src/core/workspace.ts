// 钱包工作空间 —— 本地 JSON 存储（元数据，非私钥；助记词只存"存放提示"）
// 记录每个钱包的生命周期状态、标签、备注、退休档案。原子写，已 gitignore。

import { readFileSync, writeFileSync, existsSync, renameSync } from "node:fs";
import { randomUUID } from "node:crypto";
import type { LifecycleStatus } from "./lifecycle.js";

export interface RetireCard {
  label: string;
  address: string;
  chains: string[]; // 所属网络
  purpose?: string; // 创建用途
  lastUsedAt?: string; // 最后使用日期
  historicalAssets?: string; // 历史主要资产
  cleanedAt?: string; // 清理完成日期
  stillMonitor: boolean; // 是否仍需监控
  hasMemorabilia: boolean; // 是否存在纪念资产
  mnemonicHint?: string; // 助记词存放"提示"（绝非助记词本身）
  inheritanceNote?: string; // 继承说明
  retiredAt: string;
}

export interface WalletEntry {
  id: string;
  address: string;
  chains: string[];
  label: string;
  tags: string[]; // 主钱包/冷钱包/空投钱包/项目钱包/测试钱包/旧钱包/家人钱包/待退休/高风险
  status: LifecycleStatus;
  purpose?: string;
  notes?: string;
  lastUsedAt?: string;
  mnemonicHint?: string; // 助记词存放提示（非助记词）
  retireCard?: RetireCard;
  lastSnapshot?: { totalValueUsd: number; topAssets?: string; scannedAt: string };
  createdAt: string;
  updatedAt: string;
}

export interface Workspace {
  version: 1;
  wallets: WalletEntry[];
}

export function emptyWorkspace(): Workspace {
  return { version: 1, wallets: [] };
}

export function newWallet(address: string, label: string, opts: Partial<WalletEntry> = {}, now = new Date().toISOString()): WalletEntry {
  return {
    id: randomUUID(),
    address,
    chains: opts.chains ?? [],
    label,
    tags: opts.tags ?? [],
    status: opts.status ?? "unscanned",
    purpose: opts.purpose,
    notes: opts.notes,
    lastUsedAt: opts.lastUsedAt,
    mnemonicHint: opts.mnemonicHint,
    createdAt: now,
    updatedAt: now,
  };
}

/** 按 id 或地址找钱包 */
export function findWallet(ws: Workspace, idOrAddress: string): WalletEntry | undefined {
  const q = idOrAddress.toLowerCase();
  return ws.wallets.find((w) => w.id === idOrAddress || w.address.toLowerCase() === q);
}

/** 生成退休档案卡（从钱包条目 + 可选覆盖字段） */
export function buildRetireCard(w: WalletEntry, over: Partial<RetireCard> = {}, now = new Date().toISOString()): RetireCard {
  return {
    label: w.label,
    address: w.address,
    chains: w.chains,
    purpose: w.purpose,
    lastUsedAt: w.lastUsedAt,
    historicalAssets: w.lastSnapshot?.topAssets,
    cleanedAt: over.cleanedAt ?? now,
    stillMonitor: over.stillMonitor ?? true,
    hasMemorabilia: over.hasMemorabilia ?? false,
    mnemonicHint: over.mnemonicHint ?? w.mnemonicHint,
    inheritanceNote: over.inheritanceNote,
    retiredAt: now,
  };
}

// ---- 本地文件读写（原子写）----

export function loadWorkspace(path: string): Workspace {
  return JSON.parse(readFileSync(path, "utf8")) as Workspace;
}

export function saveWorkspace(path: string, ws: Workspace): void {
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, JSON.stringify(ws, null, 2), "utf8");
  renameSync(tmp, path);
}

export function workspaceExists(path: string): boolean {
  return existsSync(path);
}
