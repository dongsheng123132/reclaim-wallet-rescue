// Sui 归集 —— 本地派生 + 本地签名 + 可选广播
//
// 复用 ed25519-hd-key 走 Phantom/OKX 一致的 Sui 路径 m/44'/784'/0'/0'/0'，
// 签名由 @mysten/sui 的 Ed25519Keypair 完成；助记词只在内存里经过。

import { suiKeyFromMnemonic } from "../core/sui.js";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { SuiGrpcClient } from "@mysten/sui/grpc";
import { Transaction } from "@mysten/sui/transactions";

export const SUI_RPC = process.env.SUI_RPC_URL || "https://fullnode.mainnet.sui.io:443";

export interface SuiAccount { address: string; keypair: Ed25519Keypair }

/** 从助记词派生 Sui 账户（默认账户 0） */
export function suiAccountFromMnemonic(mnemonic: string, index = 0): SuiAccount {
  const key = suiKeyFromMnemonic(mnemonic, index === 0 ? undefined : `m/44'/784'/${index}'/0'/0'`);
  try {
    const keypair = Ed25519Keypair.fromSecretKey(new Uint8Array(key.buffer, key.byteOffset, key.byteLength));
    return { address: keypair.getPublicKey().toSuiAddress(), keypair };
  } finally {
    key.fill(0);
  }
}

export interface SuiSweepResult {
  address: string;
  destination: string;
  balanceMist: bigint;
  amountMist: bigint;
  digest?: string;
  broadcast: boolean;
}

/** 把 SUI 原生币归集到目标地址；默认只算不发。reserveMist 留给 gas */
export async function suiSweep(opts: {
  secret: string; to: string; index?: number; broadcast?: boolean; reserveMist?: bigint; rpc?: string;
}): Promise<SuiSweepResult> {
  const { secret, to, index = 0, broadcast = false, reserveMist = 10_000_000n } = opts;
  if (!/^0x[0-9a-fA-F]{64}$/.test(to)) throw new Error("目标不是合法的 Sui 地址（0x + 64 hex）");
  const client = new SuiGrpcClient({ network: "mainnet", baseUrl: opts.rpc ?? SUI_RPC });
  const acc = suiAccountFromMnemonic(secret, index);
  const bal = await client.core.getBalance({ owner: acc.address });
  const total = BigInt(bal.balance.balance);
  const amountMist = total - reserveMist;
  const base: SuiSweepResult = { address: acc.address, destination: to, balanceMist: total, amountMist, broadcast };
  if (amountMist <= 0n) return base;

  const tx = new Transaction();
  tx.setSender(acc.address);
  tx.setGasBudget(reserveMist);
  const [coin] = tx.splitCoins(tx.gas, [amountMist]);
  tx.transferObjects([coin], to);
  const bytes = await tx.build({ client });
  const { signature } = await acc.keypair.signTransaction(bytes);
  if (!broadcast) return base;
  const res = await client.executeTransaction({ transaction: bytes, signatures: [signature] });
  const digest = (res as any).Transaction?.digest ?? (res as any).digest;
  return { ...base, digest };
}
