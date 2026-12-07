// Polkadot / Substrate 余额查询 —— 热侧（只发地址/公钥，从不接触助记词或私钥）。
//
// 做法：直接走 Substrate JSON-RPC 的 state_getStorage，自己拼存储键并解 SCALE。
// 不引 @polkadot/types（那要几十 MB 元数据），因为这个项目只需要读三个东西：
//   System.Account  → free / reserved / frozen（质押锁仓体现在 frozen 上）
//   Staking.Bonded  → stash → controller
//   Staking.Ledger  → total / active（到底有多少 DOT 在质押里）
//
// 存储键 = twox128(pallet) ++ twox128(item) ++ blake2b128(key) ++ key
// （blake2b_128 用 @noble/hashes，twox128 用 src/core/xxhash.ts）

import { blake2b } from "@noble/hashes/blake2b";
import { hexToBytes, bytesToHex, concatBytes } from "@noble/hashes/utils";
import { twox128 } from "../core/xxhash.js";
import { dotPublicKeyFromAddress, initPolkadot } from "../core/polkadot.js";
import { httpPostJson } from "../net/http.js";

export const DOT_DECIMALS = 10;
export const KSM_DECIMALS = 12;

/** 公共 RPC：主网优先，失败依次回退；可用 DOT_RPC_URL 覆盖 */
export const DEFAULT_DOT_RPCS = [
  "https://rpc.polkadot.io",
  "https://polkadot-rpc.dwellir.com",
  "https://polkadot.api.onfinality.io/public",
];

export interface DotBalance {
  address: string;
  /** 可用余额（planck）。质押中的钱仍然算在 free 里，只是被冻结 */
  free: bigint;
  /** 预留（保证金、代理等） */
  reserved: bigint;
  /** 冻结（质押锁仓、治理锁定等） */
  frozen: bigint;
  /** 质押账本里的总额（没有质押则为 0） */
  staked: bigint;
  /** 质押账本里的 active（实际在出块的份额） */
  stakedActive: bigint;
  /** 质押 controller（有质押才有） */
  controller?: string;
  /** 质押到底查没查成：false = 查询失败，不能当成「没有质押」 */
  stakingChecked: boolean;
  /** 地址在链上有没有账户（false = 从没收到过钱） */
  accountExists: boolean;
  /** 实际查询用到的 RPC */
  rpc: string;
}

export interface DotScanOptions {
  rpcUrls?: string[];
  timeoutMs?: number;
}

/** twox128(pallet) ++ twox128(item) ++ blake2b128(key) ++ key */
export function mapStorageKey(pallet: string, item: string, key: Uint8Array): Uint8Array {
  return concatBytes(
    hexToBytes(twox128(pallet)),
    hexToBytes(twox128(item)),
    blake2b(key, { dkLen: 16 }),
    key,
  );
}

/** System.Account 的存储键 */
export function systemAccountKey(publicKey: Uint8Array): Uint8Array {
  return mapStorageKey("System", "Account", publicKey);
}

/** Staking.Bonded（stash → controller）的存储键 */
export function stakingBondedKey(stash: Uint8Array): Uint8Array {
  return mapStorageKey("Staking", "Bonded", stash);
}

/** Staking.Ledger（controller → 账本）的存储键 */
export function stakingLedgerKey(controller: Uint8Array): Uint8Array {
  return mapStorageKey("Staking", "Ledger", controller);
}

function readU32(buf: Uint8Array, off: number): number {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function readU128(buf: Uint8Array, off: number): bigint {
  let v = 0n;
  for (let k = 15; k >= 0; k--) v = (v << 8n) | BigInt(buf[off + k]);
  return v;
}

export interface AccountInfo {
  nonce: number;
  free: bigint;
  reserved: bigint;
  frozen: bigint;
}

/**
 * 解 AccountInfo（现代 runtime 布局）：
 *   nonce u32 | consumers u32 | providers u32 | sufficients u32
 *   free u128 | reserved u128 | frozen u128 | flags u128
 * 更老的 runtime（余额是 u64）长度不同，这里按长度判定并明确报错，不猜。
 */
export function decodeAccountInfo(bytes: Uint8Array): AccountInfo {
  if (bytes.length < 80) {
    throw new Error(`System.Account 数据长度异常（${bytes.length} 字节），超出本工具支持的 runtime 布局`);
  }
  return {
    nonce: readU32(bytes, 0),
    free: readU128(bytes, 16),
    reserved: readU128(bytes, 32),
    frozen: readU128(bytes, 48),
  };
}

export interface StakingLedger {
  stash: Uint8Array;
  total: bigint;
  active: bigint;
}

/** 解 Staking.Ledger：stash(32) | total u128 | active u128 | …（后面不再读） */
export function decodeStakingLedger(bytes: Uint8Array): StakingLedger {
  if (bytes.length < 64) throw new Error(`Staking.Ledger 数据长度异常（${bytes.length} 字节）`);
  return {
    stash: bytes.slice(0, 32),
    total: readU128(bytes, 32),
    active: readU128(bytes, 48),
  };
}

interface RpcResponse<T> {
  result?: T;
  error?: { code: number; message: string };
}

async function rpcStorage(url: string, key: Uint8Array, timeoutMs: number): Promise<string | null> {
  const res = await httpPostJson<RpcResponse<string | null>>(
    url,
    { id: 1, jsonrpc: "2.0", method: "state_getStorage", params: ["0x" + bytesToHex(key)] },
    timeoutMs,
  );
  if (res.error) throw new Error(`RPC ${url} 报错: ${res.error.message}`);
  return res.result ?? null;
}

function rpcList(opts?: DotScanOptions): string[] {
  if (opts?.rpcUrls && opts.rpcUrls.length > 0) return opts.rpcUrls;
  const envUrl = process.env.DOT_RPC_URL;
  if (envUrl) return [envUrl];
  return DEFAULT_DOT_RPCS;
}

/** 依次尝试各 RPC，第一个成功返回结果的即采用 */
async function tryRpcs<T>(urls: string[], fn: (url: string) => Promise<T>): Promise<{ value: T; rpc: string }> {
  const errors: string[] = [];
  for (const url of urls) {
    try {
      return { value: await fn(url), rpc: url };
    } catch (e) {
      errors.push(`${url}: ${e instanceof Error ? e.message : String(e)}`);
    }
  }
  throw new Error(`所有 Polkadot RPC 都失败：\n  ${errors.join("\n  ")}`);
}

/**
 * 查一个 Polkadot 地址的余额 + 质押。
 * 只发送公钥（地址本身就是公开信息），助记词/私钥不进入这个函数。
 */
export async function fetchDotBalance(address: string, opts?: DotScanOptions): Promise<DotBalance> {
  await initPolkadot();
  const publicKey = dotPublicKeyFromAddress(address);
  const timeoutMs = opts?.timeoutMs ?? 10000;

  const account = await tryRpcs(rpcList(opts), async (url) => {
    const storage = await rpcStorage(url, systemAccountKey(publicKey), timeoutMs);
    if (!storage || storage === "0x") return null;
    return decodeAccountInfo(hexToBytes(storage.replace(/^0x/, "")));
  });

  const info = account.value;
  const result: DotBalance = {
    address,
    free: info?.free ?? 0n,
    reserved: info?.reserved ?? 0n,
    frozen: info?.frozen ?? 0n,
    staked: 0n,
    stakedActive: 0n,
    stakingChecked: false,
    accountExists: info !== null,
    rpc: account.rpc,
  };

  // 质押：Bonded(stash) → controller，再取 Ledger(controller)
  try {
    const bonded = await rpcStorage(account.rpc, stakingBondedKey(publicKey), timeoutMs);
    if (bonded && bonded !== "0x") {
      const controller = hexToBytes(bonded.replace(/^0x/, ""));
      if (controller.length === 32) {
        const { encodeAddress } = await import("@polkadot/util-crypto");
        result.controller = encodeAddress(controller, 0);
        const ledgerRaw = await rpcStorage(account.rpc, stakingLedgerKey(controller), timeoutMs);
        if (ledgerRaw && ledgerRaw !== "0x") {
          const ledger = decodeStakingLedger(hexToBytes(ledgerRaw.replace(/^0x/, "")));
          result.staked = ledger.total;
          result.stakedActive = ledger.active;
        }
      }
    }
    result.stakingChecked = true;
  } catch {
    // 质押查询失败不影响余额结论，但 stakingChecked=false 会被上层标出来
    result.stakingChecked = false;
  }

  return result;
}
