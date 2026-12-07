import {
  ACCOUNT_SIZE, TOKEN_PROGRAM_ID, createAssociatedTokenAccountIdempotentInstruction,
  createTransferCheckedInstruction, getAssociatedTokenAddressSync,
} from "@solana/spl-token";
import { PublicKey, Transaction, type Blockhash } from "@solana/web3.js";
import { formatUnits } from "viem";
import { solAddressFromSeed } from "../core/derive.js";
import {
  fetchSolBalance, fetchSolBlockhash, parseSweepAmount, readRpcLamports,
  signSolTransaction, solRpc, withSolRpc,
} from "./solSweep.js";

interface SplSweepInputs {
  tokenBalanceRaw: bigint;
  decimals: number;
  destinationAtaExists: boolean;
  solLamports: bigint;
  feeLamports: bigint;
  rentLamports: bigint;
  requestedAmountRaw?: bigint;
}

function splAmount(tokenBalanceRaw: bigint, requestedAmountRaw?: bigint): bigint {
  if (tokenBalanceRaw <= 0n) throw new Error("源地址的代币余额为 0");
  const amountRaw = requestedAmountRaw ?? tokenBalanceRaw;
  if (amountRaw <= 0n) throw new Error("--amount 必须大于 0");
  if (amountRaw > tokenBalanceRaw) throw new Error("--amount 超过代币余额");
  return amountRaw;
}

export function planSplSweep({
  tokenBalanceRaw, decimals, destinationAtaExists, solLamports, feeLamports, rentLamports, requestedAmountRaw,
}: SplSweepInputs) {
  const amountRaw = splAmount(tokenBalanceRaw, requestedAmountRaw);
  const needsAtaRent = !destinationAtaExists;
  const requiredSolLamports = feeLamports + (needsAtaRent ? rentLamports : 0n);
  if (solLamports < requiredSolLamports) {
    throw new Error(`SOL 余额不足以支付手续费及目标 ATA 租金（需要 ${formatUnits(requiredSolLamports, 9)} SOL，现有 ${formatUnits(solLamports, 9)} SOL）`);
  }
  return { amountRaw, decimals, needsAtaRent, requiredSolLamports };
}

interface SplTransfer {
  source: PublicKey;
  amountRaw: bigint;
}

interface SplTransaction {
  owner: PublicKey;
  to: PublicKey;
  mint: PublicKey;
  destinationAta: PublicKey;
  transfers: SplTransfer[];
  decimals: number;
  blockhash: Blockhash;
  lastValidBlockHeight: number;
}

function createSplTransferTx({
  owner, to, mint, destinationAta, transfers, decimals, blockhash, lastValidBlockHeight,
}: SplTransaction): Transaction {
  const tx = new Transaction({ blockhash, lastValidBlockHeight, feePayer: owner });
  tx.add(createAssociatedTokenAccountIdempotentInstruction(owner, destinationAta, to, mint));
  for (const { source, amountRaw } of transfers) {
    tx.add(createTransferCheckedInstruction(source, mint, destinationAta, owner, amountRaw, decimals));
  }
  return tx;
}

export function buildSplTransferTx({ key, ...options }: Omit<SplTransaction, "owner"> & { key: Uint8Array }) {
  const owner = new PublicKey(solAddressFromSeed(key));
  return signSolTransaction(createSplTransferTx({ ...options, owner }), owner, key);
}

interface ParsedTokenAccount {
  pubkey: string;
  account: {
    owner: string;
    data: {
      parsed: {
        info: {
          mint: string;
          owner: string;
          state: string;
          tokenAmount: { amount: string; decimals: number };
        };
      };
    };
  };
}

async function fetchSplAccounts(endpoint: string, owner: PublicKey, mint: PublicKey) {
  const { value } = await solRpc<{ value: ParsedTokenAccount[] }>(endpoint, "getTokenAccountsByOwner", [
    owner.toBase58(), { mint: mint.toBase58() }, { encoding: "jsonParsed", commitment: "confirmed" },
  ]);
  const entries = value.filter(({ account }) => account.data.parsed?.info.mint === mint.toBase58());
  if (entries.length === 0) throw new Error("源地址没有该 mint 的 SPL 代币账户");
  const { decimals } = entries[0].account.data.parsed.info.tokenAmount;
  const accounts = entries.map(({ pubkey, account }) => {
    if (account.owner !== TOKEN_PROGRAM_ID.toBase58()) throw new Error("sweep-spl 仅支持标准 SPL Token Program");
    const { owner: accountOwner, state, tokenAmount } = account.data.parsed.info;
    if (accountOwner !== owner.toBase58() || tokenAmount.decimals !== decimals ||
      !Number.isInteger(decimals) || decimals < 0 || decimals > 255 || !/^\d+$/.test(tokenAmount.amount)) {
      throw new Error("RPC 返回无效的 SPL 代币账户余额");
    }
    return { source: new PublicKey(pubkey), balanceRaw: BigInt(tokenAmount.amount), frozen: state === "frozen" };
  });
  return { accounts, decimals };
}

function selectSplTransfers(accounts: Awaited<ReturnType<typeof fetchSplAccounts>>["accounts"], amountRaw: bigint) {
  const transfers: SplTransfer[] = [];
  let remaining = amountRaw;
  const spendable = accounts.filter(account => !account.frozen && account.balanceRaw > 0n)
    .sort((left, right) => left.balanceRaw > right.balanceRaw ? -1 : left.balanceRaw === right.balanceRaw ? 0 : 1);
  for (const { source, balanceRaw } of spendable) {
    const amountRaw = balanceRaw < remaining ? balanceRaw : remaining;
    transfers.push({ source, amountRaw });
    remaining -= amountRaw;
    if (remaining === 0n) return transfers;
  }
  throw new Error("源地址可转出的代币余额不足，部分代币账户已冻结");
}

export async function loadSplSweep({ address, mint, to, requestedAmount }: {
  address: string;
  mint: PublicKey;
  to: PublicKey;
  requestedAmount?: string;
}) {
  const owner = new PublicKey(address);
  if (!PublicKey.isOnCurve(to)) throw new Error("--to 需要可创建关联代币账户的 Solana 钱包地址");
  const destinationAta = getAssociatedTokenAddressSync(mint, to);
  return withSolRpc(async endpoint => {
    const { accounts, decimals } = await fetchSplAccounts(endpoint, owner, mint);
    const tokenBalanceRaw = accounts.reduce((sum, account) => sum + account.balanceRaw, 0n);
    const requestedAmountRaw = requestedAmount === undefined ? undefined : parseSweepAmount(requestedAmount, decimals, "代币");
    const amountRaw = splAmount(tokenBalanceRaw, requestedAmountRaw);
    const transfers = selectSplTransfers(accounts, amountRaw);
    const [solLamports, { value: ata }, lifetime] = await Promise.all([
      fetchSolBalance(endpoint, owner.toBase58()),
      solRpc<{ value: { owner: string } | null }>(endpoint, "getAccountInfo", [
        destinationAta.toBase58(), { encoding: "base64", dataSlice: { offset: 0, length: 0 }, commitment: "confirmed" },
      ]),
      fetchSolBlockhash(endpoint),
    ]);
    if (ata && ata.owner !== TOKEN_PROGRAM_ID.toBase58()) throw new Error("目标 ATA 不属于标准 SPL Token Program");
    const transaction = { to, mint, destinationAta, transfers, decimals };
    const tx = createSplTransferTx({ ...transaction, owner, ...lifetime });
    // Apply the transaction packet size limit even in dry runs.
    try {
      tx.serialize({ requireAllSignatures: false, verifySignatures: false });
    } catch (error) {
      throw new Error(`无法构造单笔 SPL 交易（可用 --amount 减少涉及的代币账户）：${error instanceof Error ? error.message : String(error)}`);
    }
    const [fee, rent] = await Promise.all([
      solRpc<{ value: number | null }>(endpoint, "getFeeForMessage", [
        tx.serializeMessage().toString("base64"), { commitment: "confirmed" },
      ]),
      ata ? 0 : solRpc<number>(endpoint, "getMinimumBalanceForRentExemption", [ACCOUNT_SIZE, { commitment: "confirmed" }]),
    ]);
    const feeLamports = readRpcLamports(fee.value, "手续费");
    const rentLamports = readRpcLamports(rent, "ATA 租金");
    return {
      endpoint, transaction, destinationAtaExists: ata !== null, tokenBalanceRaw, decimals,
      requestedAmountRaw, amountRaw, solLamports, feeLamports, rentLamports,
    };
  });
}
