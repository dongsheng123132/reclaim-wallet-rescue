import { PublicKey, StakeInstruction, StakeProgram, Transaction, type EpochInfo, type TransactionInstruction } from "@solana/web3.js";
import { fetchSolBalance, fetchSolBlockhash, readRpcLamports, SolRpcError, solRpc, withSolRpc } from "./solSweep.js";

const STAKER_OFFSET = 12;
const WITHDRAWER_OFFSET = 44;
const STAKE_ACCOUNT_SIZE = 200;
const U64_MAX = (1n << 64n) - 1n;
const SLOT_MS = 400;
// A legacy transaction with 18 Withdraw instructions and distinct payer and recipient fits in 1232 bytes.
const STAKE_BATCH_SIZE = 18;

export interface StakeAccountEntry {
  address: string;
  staker: string;
  withdrawer: string;
  lamports: bigint;
  rentExemptReserve: bigint;
  lockupEpoch: bigint;
  lockupTimestamp: bigint;
  delegation: {
    voter: string;
    stake: bigint;
    activationEpoch: bigint;
    deactivationEpoch: bigint;
  } | null;
}

interface StakeRpcRow {
  pubkey: string;
  account: { owner: string; lamports: number; data: [string, string] };
}

const stakeProgram = StakeProgram.programId.toBase58();

function decodeStakeAccount(row: StakeRpcRow, authority: string, offset: number): StakeAccountEntry | null {
  try {
    const { data, owner, lamports } = row.account;
    const bytes = Buffer.from(data[0], "base64");
    if (owner !== stakeProgram || data[1] !== "base64" || bytes.length !== STAKE_ACCOUNT_SIZE) throw new Error();
    const pubkeyAt = (offset: number) => new PublicKey(bytes.subarray(offset, offset + 32)).toBase58();
    if (pubkeyAt(offset) !== authority) throw new Error();
    // StakeStateV2 uses a u32 discriminator, followed by Meta and (for Stake) Delegation.
    const state = bytes.readUInt32LE(0);
    if (state !== 1 && state !== 2) return null;
    return {
      address: new PublicKey(row.pubkey).toBase58(),
      staker: pubkeyAt(STAKER_OFFSET),
      withdrawer: pubkeyAt(WITHDRAWER_OFFSET),
      lamports: readRpcLamports(lamports, "质押账户余额"),
      rentExemptReserve: bytes.readBigUInt64LE(4),
      lockupTimestamp: bytes.readBigInt64LE(76),
      lockupEpoch: bytes.readBigUInt64LE(84),
      delegation: state === 2 ? {
        voter: pubkeyAt(124),
        stake: bytes.readBigUInt64LE(156),
        activationEpoch: bytes.readBigUInt64LE(164),
        deactivationEpoch: bytes.readBigUInt64LE(172),
      } : null,
    };
  } catch {
    throw new SolRpcError("SOL RPC 返回无效的质押账户");
  }
}

export function summarizeStakeAccounts(entries: readonly StakeAccountEntry[], currentEpoch: number, nowSeconds = 0) {
  const epoch = BigInt(currentEpoch);
  const accounts = entries.map(entry => {
    const deactivationEpoch = entry.delegation?.deactivationEpoch;
    const isDeactivating = deactivationEpoch !== undefined && deactivationEpoch !== U64_MAX;
    const state = !entry.delegation ? "initialized" : isDeactivating ? "deactivating" : "delegated";
    const cooldownEpochs = isDeactivating && deactivationEpoch > epoch ? deactivationEpoch - epoch : 0n;
    const lockupEpochs = entry.lockupEpoch > epoch ? entry.lockupEpoch - epoch : 0n;
    const remainingEpochs = state === "delegated" ? null : cooldownEpochs > lockupEpochs ? cooldownEpochs : lockupEpochs;
    const timeLocked = entry.lockupTimestamp > BigInt(nowSeconds);
    // Epoch eligibility is an estimate. The stake program checks effective stake during simulation.
    const canWithdraw = remainingEpochs === 0n && !timeLocked && entry.lamports > 0n;
    return { ...entry, state, isDeactivating, remainingEpochs, timeLocked, canWithdraw };
  });
  return {
    accounts,
    totalLamports: accounts.reduce((total, entry) => total + entry.lamports, 0n),
    delegatedLamports: accounts.reduce((total, entry) => total + (entry.delegation?.stake ?? 0n), 0n),
    epochEligibleLamports: accounts.reduce((total, entry) => total + (entry.canWithdraw ? entry.lamports : 0n), 0n),
  };
}

type StakeAccountStatus = ReturnType<typeof summarizeStakeAccounts>["accounts"][number];

export function buildDeactivateInstructions(accounts: readonly StakeAccountStatus[], authority: PublicKey) {
  const address = authority.toBase58();
  return accounts.filter(entry => entry.state === "delegated" && entry.staker === address).flatMap(entry =>
    StakeProgram.deactivate({ stakePubkey: new PublicKey(entry.address), authorizedPubkey: authority }).instructions,
  );
}

export function buildWithdrawInstructions(accounts: readonly StakeAccountStatus[], authority: PublicKey, to: PublicKey) {
  const address = authority.toBase58();
  return accounts.filter(entry => entry.canWithdraw && entry.withdrawer === address).flatMap(entry => {
    if (entry.lamports > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error("质押账户余额超出安全整数范围");
    return StakeProgram.withdraw({
      stakePubkey: new PublicKey(entry.address),
      authorizedPubkey: authority,
      toPubkey: to,
      lamports: Number(entry.lamports),
    }).instructions;
  });
}

export async function loadSolStakeAccounts(authority: string) {
  return withSolRpc(async endpoint => {
    const groups = await Promise.all([WITHDRAWER_OFFSET, STAKER_OFFSET].map(async offset => {
      const rows = await solRpc<StakeRpcRow[]>(endpoint, "getProgramAccounts", [stakeProgram, {
        commitment: "confirmed", encoding: "base64",
        filters: [{ dataSize: STAKE_ACCOUNT_SIZE }, { memcmp: { offset, bytes: authority } }],
      }]);
      if (!Array.isArray(rows)) throw new SolRpcError("SOL RPC 返回无效的质押账户列表");
      return rows.map(row => decodeStakeAccount(row, authority, offset));
    }));
    const epochInfo = await solRpc<EpochInfo>(endpoint, "getEpochInfo", [{ commitment: "confirmed" }]);
    if (![epochInfo?.epoch, epochInfo?.slotIndex, epochInfo?.slotsInEpoch].every(Number.isSafeInteger) ||
        epochInfo.epoch < 0 || epochInfo.slotIndex < 0 || epochInfo.slotIndex >= epochInfo.slotsInEpoch) {
      throw new SolRpcError("SOL RPC 返回无效的 epoch 调度");
    }
    const entries = new Map<string, StakeAccountEntry>();
    for (const entry of groups.flat()) if (entry) entries.set(entry.address, entry);
    return { endpoint, epochInfo, entries: [...entries.values()] };
  });
}

export function estimateStakeEpochs(epochInfo: EpochInfo, now: number) {
  const nextEpochAt = now + (epochInfo.slotsInEpoch - epochInfo.slotIndex) * SLOT_MS;
  return {
    nextEpochAt: new Date(nextEpochAt).toISOString(),
    withdrawAt(entry: StakeAccountStatus) {
      // A new deactivation takes effect at an epoch boundary. Cooldown can take longer.
      const deactivation = entry.delegation?.deactivationEpoch;
      const current = BigInt(epochInfo.epoch);
      const boundary = deactivation === undefined ? current
        : !entry.isDeactivating ? current + 1n : deactivation >= current ? deactivation + 1n : current;
      const readyEpoch = boundary > entry.lockupEpoch ? boundary : entry.lockupEpoch;
      const estimate = readyEpoch > current
        ? nextEpochAt + Number(readyEpoch - current - 1n) * epochInfo.slotsInEpoch * SLOT_MS : now;
      const readyAt = Math.max(estimate, Number(entry.lockupTimestamp) * 1000);
      return readyAt <= now || readyAt > 8.64e15 ? null : new Date(readyAt).toISOString();
    },
  };
}

export async function previewStakeTransactions(endpoint: string, payer: PublicKey, instructions: TransactionInstruction[]) {
  const transactions: { instructions: TransactionInstruction[]; feeLamports: bigint; error: unknown }[] = [];
  const blockedWithdrawals = new Set<string>();
  if (instructions.length === 0) return { transactions, feePayerBalance: null, blockedWithdrawals };
  const [lifetime, feePayerBalance] = await Promise.all([
    fetchSolBlockhash(endpoint),
    fetchSolBalance(endpoint, payer.toBase58()),
  ]);
  for (let start = 0; start < instructions.length; start += STAKE_BATCH_SIZE) {
    const batch = instructions.slice(start, start + STAKE_BATCH_SIZE);
    while (batch.length) {
      const tx = new Transaction({ ...lifetime, feePayer: payer }).add(...batch);
      const { value: simulation } = await solRpc<{ value: { err: unknown } }>(endpoint, "simulateTransaction", [
        tx.serialize({ requireAllSignatures: false, verifySignatures: false }).toString("base64"),
        { encoding: "base64", commitment: "confirmed", sigVerify: false, replaceRecentBlockhash: true },
      ]);
      if (!simulation || simulation.err === undefined) throw new SolRpcError("SOL RPC 返回无效的交易模拟结果");
      const failure = simulation.err as { InstructionError?: [number, string] } | null;
      const [failedIndex, failedReason] = failure?.InstructionError ?? [];
      const failedInstruction = failedIndex === undefined ? undefined : batch[failedIndex];
      // A full withdrawal can be rejected while effective stake remains. Retry the other accounts.
      if (failedIndex !== undefined && failedInstruction && failedReason === "InsufficientFunds" &&
          StakeInstruction.decodeInstructionType(failedInstruction) === "Withdraw") {
        blockedWithdrawals.add(failedInstruction.keys[0].pubkey.toBase58());
        batch.splice(failedIndex, 1);
        continue;
      }
      const { value: fee } = await solRpc<{ value: number | null }>(endpoint, "getFeeForMessage", [
        tx.serializeMessage().toString("base64"), { commitment: "confirmed" },
      ]);
      transactions.push({
        instructions: batch, feeLamports: readRpcLamports(fee, "质押交易手续费"), error: simulation.err,
      });
      break;
    }
  }
  return { transactions, feePayerBalance, blockedWithdrawals };
}
