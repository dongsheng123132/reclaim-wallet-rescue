import { PublicKey, SystemProgram, Transaction, type Blockhash } from "@solana/web3.js";
import { ed25519 } from "@noble/curves/ed25519";
import { solAddressFromSeed } from "../core/derive.js";
import { httpPostJson } from "../net/http.js";

export const SOL_TRANSFER_FEE = 5000n;

export function parseSolAddress(address: string, flag = "to"): PublicKey {
  try {
    if (address.length < 32 || address.length > 44) throw new Error();
    return new PublicKey(address);
  } catch {
    throw new Error(`--${flag} 需要有效的 Solana base58 公钥`);
  }
}

export function parseSweepAmount(value: string, decimals: number, unit: string): bigint {
  const match = /^(\d+)(?:\.(\d+))?$/.exec(value);
  const fraction = match?.[2] ?? "";
  if (!match || fraction.length > decimals || !/[1-9]/.test(value)) {
    throw new Error(`--amount 需要正数 ${unit} 金额，最多 ${decimals} 位小数`);
  }
  return BigInt(match[1] + fraction.padEnd(decimals, "0"));
}

export function parseSolKeep(value: string): bigint {
  const match = /^(\d+)(?:\.(\d{1,9}))?$/.exec(value);
  if (!match) throw new Error("--keep 需要非负 SOL 金额，最多 9 位小数");
  return BigInt(match[1]) * 1_000_000_000n + BigInt((match[2] ?? "").padEnd(9, "0"));
}

export function planSolSweep({ balanceLamports, feeLamports, keepLamports, requestedAmountLamports }: {
  balanceLamports: bigint;
  feeLamports: bigint;
  keepLamports?: bigint;
  requestedAmountLamports?: bigint;
}): bigint {
  if (feeLamports < 0n || (keepLamports ?? 0n) < 0n) throw new Error("手续费和保留金额必须为非负数");
  if (requestedAmountLamports !== undefined) {
    if (keepLamports !== undefined) throw new Error("--amount 与 --keep 互斥");
    if (requestedAmountLamports <= 0n) throw new Error("--amount 必须大于 0");
    if (balanceLamports < requestedAmountLamports + feeLamports) {
      throw new Error("SOL 余额不足以支付 --amount 指定金额及手续费");
    }
    return requestedAmountLamports;
  }
  if (balanceLamports <= feeLamports) throw new Error("余额不足付手续费");
  const keep = keepLamports ?? 0n;
  if (keep > balanceLamports) throw new Error("--keep 不能大于余额");
  const amount = balanceLamports - feeLamports - keep;
  if (amount <= 0n) throw new Error("扣除手续费和 --keep 后没有可转出的 SOL");
  return amount;
}

export async function buildSolTransferTx({ key, to, blockhash, lastValidBlockHeight, lamports }: {
  key: Uint8Array;
  to: PublicKey;
  blockhash: Blockhash;
  lastValidBlockHeight: number;
  lamports: bigint;
}): Promise<Uint8Array> {
  const from = new PublicKey(solAddressFromSeed(key));
  const tx = new Transaction({ blockhash, lastValidBlockHeight, feePayer: from });
  tx.add(SystemProgram.transfer({ fromPubkey: from, toPubkey: to, lamports }));
  return signSolTransaction(tx, from, key);
}

export function signSolTransaction(tx: Transaction, signer: PublicKey, key: Uint8Array): Uint8Array {
  tx.addSignature(signer, Buffer.from(ed25519.sign(tx.serializeMessage(), key)));
  return tx.serialize();
}

export class SolRpcError extends Error {}

export async function solRpc<T>(endpoint: string, method: string, params: unknown[]): Promise<T> {
  try {
    const response = await httpPostJson<{ result?: T; error?: { code?: number; message: string; data?: unknown } }>(
      endpoint, { jsonrpc: "2.0", id: 1, method, params },
    );
    if (response.error) throw new Error(JSON.stringify(response.error));
    if (response.result === undefined) throw new Error("响应缺少 result");
    return response.result;
  } catch (error) {
    throw new SolRpcError(`SOL RPC ${endpoint} · ${method}: ${error instanceof Error ? error.message : String(error)}`);
  }
}

export async function loadSolBalance(address: string) {
  return withSolRpc(async endpoint => ({
    endpoint, balanceLamports: await fetchSolBalance(endpoint, address),
  }));
}

export async function fetchSolBalance(endpoint: string, address: string): Promise<bigint> {
  const { value } = await solRpc<{ value: number }>(endpoint, "getBalance", [address, { commitment: "confirmed" }]);
  return readRpcLamports(value, "余额");
}

export function readRpcLamports(value: number | null, label: string): bigint {
  if (value === null || !Number.isSafeInteger(value) || value < 0) {
    throw new SolRpcError(`SOL RPC 返回无效的${label}`);
  }
  return BigInt(value);
}

export async function withSolRpc<T>(read: (endpoint: string) => Promise<T>): Promise<T> {
  const endpoints = new Set([
    process.env.SOL_RPC_URL?.trim(),
    "https://solana-rpc.publicnode.com",
    "https://api.mainnet-beta.solana.com",
  ]);
  const failures = [];
  for (const endpoint of endpoints) {
    if (!endpoint) continue;
    try {
      return await read(endpoint);
    } catch (error) {
      if (!(error instanceof SolRpcError)) throw error;
      failures.push(String(error));
    }
  }
  throw new Error(failures.join("\n"));
}

export async function fetchSolBlockhash(endpoint: string) {
  const { value } = await solRpc<{ value: { blockhash: Blockhash; lastValidBlockHeight: number } }>(
    endpoint, "getLatestBlockhash", [{ commitment: "confirmed" }],
  );
  return value;
}

export function sendSolTransfer(endpoint: string, serialized: Uint8Array): Promise<string> {
  return solRpc(endpoint, "sendTransaction", [
    Buffer.from(serialized).toString("base64"),
    { encoding: "base64", preflightCommitment: "confirmed" },
  ]);
}
