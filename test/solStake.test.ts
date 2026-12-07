import { PublicKey, StakeInstruction, StakeProgram, Transaction } from "@solana/web3.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import * as http from "../src/net/http.js";
import {
  buildDeactivateInstructions, buildWithdrawInstructions, estimateStakeEpochs, loadSolStakeAccounts,
  previewStakeTransactions, summarizeStakeAccounts, type StakeAccountEntry,
} from "../src/sweep/solStake.js";

const pubkey = (id: number) => new PublicKey(Buffer.alloc(32, id));
const wallet = pubkey(1);
const other = pubkey(2);
const to = pubkey(3);
const U64_MAX = (1n << 64n) - 1n;
const delegation = { stake: 7_500_000n, activationEpoch: 4n, deactivationEpoch: U64_MAX, voter: pubkey(4).toBase58() };

function account(id: number, fields: Partial<StakeAccountEntry> = {}): StakeAccountEntry {
  return {
    address: pubkey(id).toBase58(), staker: wallet.toBase58(), withdrawer: wallet.toBase58(), lamports: 10_000_000n,
    rentExemptReserve: 2_282_880n, lockupEpoch: 0n, lockupTimestamp: 0n, delegation: null, ...fields,
  };
}

const entries = [
  account(5, { delegation }),
  account(6, { delegation: { ...delegation, deactivationEpoch: 10n } }),
  account(7, { delegation: { ...delegation, deactivationEpoch: 12n } }),
  account(8),
  account(9, { lockupEpoch: 14n }),
  account(10, { lockupTimestamp: 100n }),
  account(11, { staker: other.toBase58(), delegation }),
  account(12, { withdrawer: other.toBase58() }),
  account(13, { delegation: { ...delegation, deactivationEpoch: 8n } }),
];

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
});

describe("sol-stake 摘要和指令", () => {
  it("保留 u64 epoch 精度、求和、判断当前 epoch 及锁定条件", () => {
    const summary = summarizeStakeAccounts(entries, 10, 50);
    expect(summary.totalLamports).toBe(90_000_000n);
    expect(summary.delegatedLamports).toBe(37_500_000n);
    expect(summary.epochEligibleLamports).toBe(40_000_000n);
    expect(summary.accounts.map(a => [a.state, a.isDeactivating, a.remainingEpochs, a.canWithdraw])).toEqual([
      ["delegated", false, null, false],
      ["deactivating", true, 0n, true],
      ["deactivating", true, 2n, false],
      ["initialized", false, 0n, true],
      ["initialized", false, 4n, false],
      ["initialized", false, 0n, false],
      ["delegated", false, null, false],
      ["initialized", false, 0n, true],
      ["deactivating", true, 0n, true],
    ]);
    expect(summarizeStakeAccounts([entries[5]], 10, 100).accounts[0].canWithdraw).toBe(true);
  });

  it("按链上 slot 进度估算下一边界和最早提现时间", () => {
    const { nextEpochAt, withdrawAt } = estimateStakeEpochs({
      epoch: 10, slotIndex: 100, slotsInEpoch: 432_000, absoluteSlot: 1000,
    }, 0);
    expect(nextEpochAt).toBe(new Date(431_900 * 400).toISOString());
    const { accounts } = summarizeStakeAccounts(entries, 10);
    expect(withdrawAt(accounts[0])).toBe(nextEpochAt);
    expect(withdrawAt(accounts[1])).toBe(nextEpochAt);
    expect(withdrawAt(accounts[2])).toBe(new Date((431_900 + 2 * 432_000) * 400).toISOString());
    expect(withdrawAt(accounts[3])).toBeNull();
  });

  it("停用只为有 staker 权限的委托账户构造指令", () => {
    const instructions = buildDeactivateInstructions(summarizeStakeAccounts(entries, 10, 50).accounts, wallet);
    expect(instructions).toHaveLength(1);
    expect(StakeInstruction.decodeDeactivate(instructions[0])).toMatchObject({
      stakePubkey: pubkey(5), authorizedPubkey: wallet,
    });
  });

  it("提现指令包含收款地址与全部 lamports（含租金豁免储备）", () => {
    const instructions = buildWithdrawInstructions(summarizeStakeAccounts(entries, 10, 50).accounts, wallet, to);
    expect(instructions).toHaveLength(3);
    expect(instructions.map(ix => StakeInstruction.decodeWithdraw(ix))).toMatchObject([6, 8, 13].map(id => ({
      stakePubkey: pubkey(id), authorizedPubkey: wallet, toPubkey: to, lamports: 10_000_000,
    })));
  });
});

describe("sol-stake RPC", () => {
  it("分别过滤两种权限并去重，按二进制布局解析委托和锁定", async () => {
    vi.stubEnv("SOL_RPC_URL", "https://stake.test");
    const data = Buffer.alloc(200);
    data.writeUInt32LE(2);
    data.writeBigUInt64LE(2_282_880n, 4);
    wallet.toBuffer().copy(data, 12);
    wallet.toBuffer().copy(data, 44);
    data.writeBigInt64LE(42n, 76);
    data.writeBigUInt64LE(3n, 84);
    pubkey(4).toBuffer().copy(data, 124);
    data.writeBigUInt64LE(delegation.stake, 156);
    data.writeBigUInt64LE(delegation.activationEpoch, 164);
    data.writeBigUInt64LE(U64_MAX, 172);
    const rpc = vi.spyOn(http, "httpPostJson").mockImplementation(async (_url, body) => {
      const { method } = body as { method: string };
      return method === "getEpochInfo" ? { result: { epoch: 10, slotsInEpoch: 432_000, slotIndex: 100 } } : {
        result: [{
          pubkey: pubkey(5).toBase58(),
          account: { lamports: 10_000_000, owner: StakeProgram.programId.toBase58(), data: [data.toString("base64"), "base64"] },
        }],
      };
    });
    const result = await loadSolStakeAccounts(wallet.toBase58());
    expect(result.endpoint).toBe("https://stake.test");
    expect(result.entries).toEqual([account(5, { delegation, lockupEpoch: 3n, lockupTimestamp: 42n })]);
    for (const offset of [44, 12]) {
      expect(rpc).toHaveBeenCalledWith(result.endpoint, expect.objectContaining({
        method: "getProgramAccounts",
        params: [StakeProgram.programId.toBase58(), {
          encoding: "base64", commitment: "confirmed",
          filters: [{ dataSize: 200 }, { memcmp: { offset, bytes: wallet.toBase58() } }],
        }],
      }));
    }
  });

  it("用未签名交易模拟，跳过仍拒绝全额提现的账户后重新模拟", async () => {
    const instructions = buildWithdrawInstructions(summarizeStakeAccounts(entries, 10, 50).accounts, wallet, to);
    const simulated: number[] = [];
    vi.spyOn(http, "httpPostJson").mockImplementation(async (_url, body) => {
      const { method, params } = body as { method: string; params: [string, unknown] };
      switch (method) {
        case "getLatestBlockhash": return { result: { value: { blockhash: pubkey(4).toBase58(), lastValidBlockHeight: 10 } } };
        case "getBalance": return { result: { value: 20_000 } };
        case "getFeeForMessage": return { result: { value: 5000 } };
        case "simulateTransaction": {
          expect(params[1]).toMatchObject({ sigVerify: false, replaceRecentBlockhash: true });
          const tx = Transaction.from(Buffer.from(params[0], "base64"));
          expect(tx.feePayer).toEqual(wallet);
          expect(tx.signatures.every(signature => signature.signature === null)).toBe(true);
          simulated.push(tx.instructions.length);
          return { result: { value: { err: simulated.length === 1 ? { InstructionError: [0, "InsufficientFunds"] } : null } } };
        }
        default: throw new Error(`unexpected RPC: ${method}`);
      }
    });
    const preview = await previewStakeTransactions("https://stake.test", wallet, instructions);
    expect(simulated).toEqual([3, 2]);
    expect(preview.blockedWithdrawals).toEqual(new Set([entries[1].address]));
    expect(preview.transactions).toEqual([{ instructions: instructions.slice(1), feeLamports: 5000n, error: null }]);
  });

  it("批量提现超过交易字节上限时拆批", async () => {
    const entries = Array.from({ length: 19 }, (_, index) => account(20 + index));
    const instructions = buildWithdrawInstructions(summarizeStakeAccounts(entries, 10).accounts, wallet, to);
    vi.spyOn(http, "httpPostJson").mockImplementation(async (_url, body) => {
      const { method, params } = body as { method: string; params: [string] };
      switch (method) {
        case "getLatestBlockhash": return { result: { value: { blockhash: pubkey(4).toBase58(), lastValidBlockHeight: 10 } } };
        case "getBalance": return { result: { value: 20_000 } };
        case "getFeeForMessage": return { result: { value: 5000 } };
        case "simulateTransaction":
          expect(Buffer.from(params[0], "base64").length).toBeLessThanOrEqual(1232);
          return { result: { value: { err: null } } };
        default: throw new Error(`unexpected RPC: ${method}`);
      }
    });
    const { transactions } = await previewStakeTransactions("https://stake.test", wallet, instructions);
    expect(transactions.map(tx => tx.instructions.length)).toEqual([18, 1]);
  });
});
