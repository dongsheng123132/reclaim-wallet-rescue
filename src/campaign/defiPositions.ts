// 「藏起来的仓位」体检（只读）—— 原生质押 / 委托中的 Solana stake account
//
// 背景：`vault scan` 只看钱包地址本身的余额和 SPL 代币，**看不到 stake account**。
// stake account 是独立账户、归 Stake Program 所有，lamports 不记在钱包余额里 ——
// 这就是「钱包显示空着，其实还有 0.0275 SOL 质押在 Marinade Native」的漏项来源。
//
// 本模块只做三件事，全部可单测：
//   1. buildSolStakeTargets：金库条目 -> 要查的 SOL 地址（纯函数）
//   2. scanSolStakePositions：查链（网络依赖可注入，串行 + 退避重试）
//   3. buildDefiStakeReport / renderDefiStakeReport / defiScanExitCode：汇总与渲染（纯函数）
//
// 红线：查不到 ≠ 没有。任何地址查询失败都必须进 failures，并在输出里显式列出，
// 调用方据此把退出码置 6；绝不把失败静默当成 0 余额。
//
// 输出只用 wallet id 与公开地址；标签一律先过 publicLabel 脱敏才进 JSON，人读文本不打印标签。

import type { EpochInfo } from "@solana/web3.js";
import { mnemonicAccounts, normalizeMnemonic } from "../core/derive.js";
import { publicLabel } from "./vaultInventory.js";
import type { VaultWallet } from "../core/types.js";
import {
  estimateStakeEpochs, loadSolStakeAccounts, summarizeStakeAccounts, type StakeAccountEntry,
} from "../sweep/solStake.js";
import { fetchSolBalance, withSolRpc } from "../sweep/solSweep.js";

/** `--accounts` 的上限：派生地址越多，getProgramAccounts 越容易被公共 RPC 限流。 */
export const DEFI_SCAN_MAX_ACCOUNTS = 20;
/** 有地址查询失败（或一个地址都没查）时的退出码，与 vault scan 的「结果不完整」保持同一档。 */
export const DEFI_SCAN_PARTIAL_EXIT = 6;

export interface SolStakeTarget {
  walletId: string;
  index: number;
  address: string;
  /** 已脱敏的标签（复用 vaultInventory.publicLabel：历史标签里可能带助记词片段）。 */
  label: string;
}

export interface SolStakeTargets {
  targets: SolStakeTarget[];
  /** 跳过的条目与原因（只含 wallet id，不含标签/秘密）。 */
  notes: string[];
}

/**
 * 金库条目 -> SOL 地址清单。
 * - 助记词钱包：派生前 N 个账户的 SOL 地址（SOL 走 ed25519 种子，与 secp256k1 路径无关）。
 * - 私钥钱包：只会用金库里已存的 `addresses.sol`；推不出就跳过并记一条 note。
 * - 同一地址只查一次（重复导入、私钥钱包与助记词撞地址都会产生重复）。
 */
export function buildSolStakeTargets(wallets: readonly VaultWallet[], accounts = 1): SolStakeTargets {
  if (!Number.isInteger(accounts) || accounts < 1 || accounts > DEFI_SCAN_MAX_ACCOUNTS) {
    throw new Error(`--accounts 必须是 1..${DEFI_SCAN_MAX_ACCOUNTS} 的整数`);
  }
  const targets: SolStakeTarget[] = [];
  const notes: string[] = [];
  for (const wallet of wallets) {
    const label = publicLabel(wallet);
    if (wallet.kind === "mnemonic") {
      let rows;
      try {
        rows = mnemonicAccounts(normalizeMnemonic(wallet.secret), accounts);
      } catch {
        notes.push(`跳过 ${wallet.id}：助记词校验不通过，无法派生 SOL 地址`);
        continue;
      }
      for (const row of rows) targets.push({ walletId: wallet.id, index: row.index, address: row.sol, label });
    } else {
      const address = wallet.addresses?.sol?.trim();
      if (!address) {
        notes.push(`跳过 ${wallet.id}：${wallet.kind} 钱包没有已存的 SOL 地址（私钥推不出 SOL 派生路径）`);
        continue;
      }
      targets.push({ walletId: wallet.id, index: 0, address, label });
    }
  }
  const seen = new Set<string>();
  const unique = targets.filter(target => {
    if (seen.has(target.address)) return false;
    seen.add(target.address);
    return true;
  });
  return { targets: unique, notes };
}

export interface DefiStakeAccountView {
  address: string;
  state: string;
  lamports: bigint;
  withdrawerIsSelf: boolean;
  /** 还要等几个 epoch 才能提；delegated 状态为 "-"。 */
  remainingEpochs: string;
  estimatedWithdrawAt: string | null;
}

export interface DefiStakeRow {
  walletId: string;
  /** 已脱敏标签（只进 JSON，人读文本用 wallet id）。 */
  label: string;
  index: number;
  address: string;
  balanceLamports: bigint;
  stakeLamports: bigint;
  delegatedLamports: bigint;
  accounts: DefiStakeAccountView[];
}

export interface DefiStakeFailure {
  walletId: string;
  index: number;
  address: string;
  message: string;
}

export interface DefiStakeReport {
  /** 实际尝试查询的地址数（失败也算查过）。 */
  checked: number;
  rows: DefiStakeRow[];
  failures: DefiStakeFailure[];
  totalStakeLamports: bigint;
  totalIdleLamports: bigint;
}

export interface SolStakeScanResult {
  entries: readonly StakeAccountEntry[];
  epochInfo: EpochInfo;
}

/** 网络依赖注入点：单测用桩替换，不联网。 */
export interface SolStakeScanDeps {
  loadStake(address: string): Promise<SolStakeScanResult>;
  loadBalance(address: string): Promise<bigint>;
  now?(): number;
  sleep?(ms: number): Promise<void>;
  onProgress?(done: number, total: number): void;
}

function defaultDeps(): SolStakeScanDeps {
  return {
    loadStake: address => loadSolStakeAccounts(address),
    // 余额查询失败必须抛错 —— 静默填 0 会把「查不到」伪装成「没有钱」。
    loadBalance: address => withSolRpc(endpoint => fetchSolBalance(endpoint, address)),
    now: () => Date.now(),
    sleep: ms => new Promise(resolve => setTimeout(resolve, ms)),
  };
}

/** 默认实现（真实 RPC）；CLI 在它上面挂 onProgress，单测整体替换成桩。 */
export function defaultSolStakeScanDeps(): SolStakeScanDeps {
  return defaultDeps();
}

const SLEEP = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

/** 公共 RPC 对 getProgramAccounts 极易 403/429：串行 + 1.5s × attempt 退避，最多 4 次。 */
const RETRYABLE = /429|403|too many requests|rate.?limit|failed|fetch|timeout|ECONN|ETIMEDOUT|socket hang up/i;

export interface RetryOptions {
  attempts?: number;
  sleep?(ms: number): Promise<void>;
}

export async function retrySolQuery<T>(run: () => Promise<T>, label: string, options: RetryOptions = {}): Promise<T> {
  const attempts = options.attempts ?? 4;
  const sleep = options.sleep ?? SLEEP;
  let lastError: unknown;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await run();
    } catch (error) {
      lastError = error;
      if (!RETRYABLE.test((error as Error)?.message ?? String(error))) throw error;
      if (attempt < attempts) await sleep(1500 * attempt);
    }
  }
  throw new Error(`${label} 重试 ${attempts} 次仍失败：${(lastError as Error)?.message ?? String(lastError)}`);
}

/**
 * RPC 错误会带完整 endpoint：如果用户用 `SOL_RPC_URL` 配了带 API key 的地址，
 * 原样写进报告/文件就是泄密。这里把 URL 打码，再把多行错误压成一行（getProgramAccounts
 * 失败时 withSolRpc 会把每个 endpoint 的错误拼成多行）。
 */
export function sanitizeRpcMessage(message: string): string {
  return message.replace(/https?:\/\/[^\s"'）)]+/gi, "<rpc>")
    .replace(/\s*\r?\n\s*/g, "；")
    .replace(/[ \t]+/g, " ")
    .trim();
}

/**
 * 逐地址串行查询：stake account（getProgramAccounts）+ 钱包余额。
 * 单个地址失败只记 failure（不中断其它地址），但仍由调用方把结果判为不完整。
 */
export async function scanSolStakePositions(
  targets: readonly SolStakeTarget[],
  deps: SolStakeScanDeps = defaultDeps(),
): Promise<DefiStakeReport> {
  const now = deps.now ?? (() => Date.now());
  const sleep = deps.sleep ?? SLEEP;
  const rows: DefiStakeRow[] = [];
  const failures: DefiStakeFailure[] = [];
  let done = 0;
  for (const target of targets) {
    try {
      // 重试包住「stake + 余额」整组：退避后重来一遍，避免两次查询拿到不同时刻的快照。
      const [{ entries, epochInfo }, balanceLamports] = await retrySolQuery(async () => {
        const stake = await deps.loadStake(target.address);
        const balance = await deps.loadBalance(target.address);
        return [stake, balance] as const;
      }, `${target.walletId}#${target.index}`, { sleep });
      const summary = summarizeStakeAccounts(entries, epochInfo.epoch, Math.floor(now() / 1000));
      const epochs = estimateStakeEpochs(epochInfo, now());
      rows.push({
        walletId: target.walletId,
        label: target.label,
        index: target.index,
        address: target.address,
        balanceLamports,
        stakeLamports: summary.totalLamports,
        delegatedLamports: summary.delegatedLamports,
        accounts: summary.accounts.map(entry => ({
          address: entry.address,
          state: entry.state,
          lamports: entry.lamports,
          withdrawerIsSelf: entry.withdrawer === target.address,
          remainingEpochs: entry.remainingEpochs === null ? "-" : String(entry.remainingEpochs),
          estimatedWithdrawAt: epochs.withdrawAt(entry),
        })),
      });
    } catch (error) {
      failures.push({
        walletId: target.walletId,
        index: target.index,
        address: target.address,
        message: sanitizeRpcMessage((error as Error)?.message ?? String(error)),
      });
    }
    done++;
    deps.onProgress?.(done, targets.length);
  }
  return buildDefiStakeReport(rows, failures, targets.length);
}

/** 汇总（纯函数）：排序 + 合计。没有行就是 0，但 failures 会由调用方判为「不完整」。 */
export function buildDefiStakeReport(
  rows: readonly DefiStakeRow[],
  failures: readonly DefiStakeFailure[],
  checked: number,
): DefiStakeReport {
  const sorted = [...rows].sort((a, b) =>
    Number(b.stakeLamports - a.stakeLamports) || Number(b.balanceLamports - a.balanceLamports));
  return {
    checked,
    rows: sorted,
    failures: [...failures],
    totalStakeLamports: sorted.reduce((sum, row) => sum + row.stakeLamports, 0n),
    totalIdleLamports: sorted.reduce((sum, row) => sum + row.balanceLamports, 0n),
  };
}

export function rowsWithStake(report: DefiStakeReport): DefiStakeRow[] {
  return report.rows.filter(row => row.stakeLamports > 0n);
}

/** 失败即 6（一个地址都没查也当 6：没查过不等于没有）。 */
export function defiScanExitCode(report: Pick<DefiStakeReport, "checked" | "failures">): number | undefined {
  return report.checked === 0 || report.failures.length > 0 ? DEFI_SCAN_PARTIAL_EXIT : undefined;
}

const sol = (lamports: bigint) => (Number(lamports) / 1e9).toFixed(9);

/** 人读文本（与临时脚本 scripts/defiSweep.ts 的历史输出保持一致）。 */
export function renderDefiStakeReport(report: DefiStakeReport): string {
  const withStake = rowsWithStake(report);
  const lines: string[] = [
    `查到 ${report.checked} 个 SOL 地址（失败 ${report.failures.length} 个）`,
  ];
  for (const row of withStake) {
    lines.push("");
    lines.push(`${row.walletId}#${row.index}  ${row.address}`);
    lines.push(`  质押合计 ${sol(row.stakeLamports)} SOL · 委托中 ${sol(row.delegatedLamports)} · 钱包余额 ${sol(row.balanceLamports)} SOL`);
    for (const entry of row.accounts) {
      lines.push(`  - ${entry.address}  ${entry.state}  ${sol(entry.lamports)} SOL` +
        `  withdrawer=${entry.withdrawerIsSelf ? "本人" : "他人"}  ${entry.estimatedWithdrawAt ?? ""}`);
    }
  }
  if (!withStake.length) {
    lines.push("");
    lines.push(report.failures.length
      ? "没有查到 stake account —— 但有地址查询失败，结果不完整，不能当成「没有质押」。"
      : "没有查到 stake account（这些地址名下没有 Solana 原生质押）。");
  }
  lines.push("");
  lines.push(`合计：stake account 里 ${sol(report.totalStakeLamports)} SOL（${withStake.length} 个地址有质押）；` +
    `钱包账面余额合计 ${sol(report.totalIdleLamports)} SOL`);
  if (report.failures.length) {
    lines.push("");
    lines.push("查询失败（结果不完整，不能当成「没有」）：");
    for (const failure of report.failures) {
      lines.push(`- ${failure.walletId}#${failure.index} ${failure.address}：${failure.message}`);
    }
  }
  return lines.join("\n");
}

/** JSON 输出：bigint 转字符串（JSON.stringify 直接遇到 bigint 会抛错）。 */
export function defiStakeReportJson(report: DefiStakeReport) {
  return {
    checked: report.checked,
    failures: report.failures,
    totalStakeLamports: String(report.totalStakeLamports),
    totalIdleLamports: String(report.totalIdleLamports),
    wallets: report.rows.map(row => ({
      ...row,
      balanceLamports: String(row.balanceLamports),
      stakeLamports: String(row.stakeLamports),
      delegatedLamports: String(row.delegatedLamports),
      accounts: row.accounts.map(entry => ({ ...entry, lamports: String(entry.lamports) })),
    })),
  };
}
