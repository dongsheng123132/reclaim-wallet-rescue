import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { PublicKey, SystemInstruction, Transaction, type Blockhash } from "@solana/web3.js";
import { describe, expect, it, vi } from "vitest";
import { mnemonicToSolKey, solAddressFromSeed } from "../src/core/derive.js";
import * as http from "../src/net/http.js";
import {
  buildSolTransferTx, loadSolBalance, parseSolKeep, parseSweepAmount, planSolSweep, sendSolTransfer, SOL_TRANSFER_FEE,
} from "../src/sweep/solSweep.js";

// Public BIP39 vector, with no passphrase.
const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SOURCE = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
const DESTINATION = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";

describe("SOL sweep", () => {
  it("derives the expected Solana address at m/44'/501'/0'/0'", () => {
    const key = mnemonicToSolKey(MNEMONIC);
    try {
      expect(solAddressFromSeed(key)).toBe(SOURCE);
    } finally {
      key.fill(0);
    }
  });

  it("plans the balance less fee and keep in exact lamports", () => {
    const balanceLamports = 100_774_529n;
    const feeLamports = SOL_TRANSFER_FEE;
    expect(planSolSweep({ balanceLamports, feeLamports, keepLamports: 0n })).toBe(100_769_529n);
    expect(planSolSweep({ balanceLamports, feeLamports, keepLamports: parseSolKeep("0.001000001") }))
      .toBe(99_769_528n);
  });

  it.each([0n, 4999n, 5000n])("rejects a fee-only or lower balance of %s lamports", balanceLamports => {
    expect(() => planSolSweep({ balanceLamports, feeLamports: SOL_TRANSFER_FEE, keepLamports: 0n }))
      .toThrow("余额不足付手续费");
  });

  it("rejects a keep amount exceeding balance", () => {
    expect(() => planSolSweep({ balanceLamports: 6000n, feeLamports: SOL_TRANSFER_FEE, keepLamports: 6001n }))
      .toThrow("--keep 不能大于余额");
  });

  it("rejects a keep amount that leaves zero to transfer after fee", () => {
    expect(() => planSolSweep({ balanceLamports: 6000n, feeLamports: SOL_TRANSFER_FEE, keepLamports: 1000n }))
      .toThrow("没有可转出的 SOL");
  });

  it("plans an exact amount including the last lamport and requires enough for the fee", () => {
    const requestedAmountLamports = parseSweepAmount("0.01", 9, "SOL");
    const feeLamports = SOL_TRANSFER_FEE;
    expect(planSolSweep({ balanceLamports: 10_005_000n, feeLamports, requestedAmountLamports })).toBe(10_000_000n);
    expect(parseSweepAmount("0.000000001", 9, "SOL")).toBe(1n);
    expect(() => planSolSweep({ balanceLamports: 10_004_999n, feeLamports, requestedAmountLamports }))
      .toThrow("SOL 余额不足");
  });

  it("serializes one correctly signed native SOL transfer", async () => {
    const key = mnemonicToSolKey(MNEMONIC);
    try {
      const blockhash = "11111111111111111111111111111111" as Blockhash;
      const lamports = 100_769_529n;
      const serialized = await buildSolTransferTx({
        key, to: new PublicKey(DESTINATION), blockhash, lastValidBlockHeight: 1000, lamports,
      });
      const tx = Transaction.from(serialized);
      expect(tx.instructions).toHaveLength(1);
      expect(tx.recentBlockhash).toBe(blockhash);
      expect(tx.feePayer?.toBase58()).toBe(SOURCE);
      const transfer = SystemInstruction.decodeTransfer(tx.instructions[0]);
      expect(transfer.fromPubkey.toBase58()).toBe(SOURCE);
      expect(transfer.toPubkey.toBase58()).toBe(DESTINATION);
      expect(transfer.lamports).toBe(lamports);
      expect(await tx.verifySignatures()).toBe(true);
    } finally {
      key.fill(0);
    }
  });
});

describe("SOL JSON-RPC with a mocked transport", () => {
  it("tries SOL_RPC_URL first and falls back to publicnode and then mainnet-beta", async () => {
    vi.stubEnv("SOL_RPC_URL", "https://override.example");
    const post = vi.spyOn(http, "httpPostJson")
      .mockRejectedValueOnce(new Error("connection failed"))
      .mockRejectedValueOnce(new Error("connection failed"))
      .mockResolvedValueOnce({ result: { value: 100_774_529 } });
    try {
      const endpoint = "https://api.mainnet-beta.solana.com";
      await expect(loadSolBalance(SOURCE)).resolves.toEqual({ endpoint, balanceLamports: 100_774_529n });
      expect(post.mock.calls.map(([url]) => url)).toEqual([
        "https://override.example", "https://solana-rpc.publicnode.com", endpoint,
      ]);
    } finally {
      post.mockRestore();
      vi.unstubAllEnvs();
    }
  });

  it("includes the RPC endpoint and the complete preflight error", async () => {
    const endpoint = "https://override.example";
    const error = { code: -32002, message: "Transaction simulation failed", data: { logs: ["insufficient funds"] } };
    const post = vi.spyOn(http, "httpPostJson").mockResolvedValue({ error });
    try {
      await expect(sendSolTransfer(endpoint, new Uint8Array())).rejects.toThrow(
        `SOL RPC ${endpoint} · sendTransaction: ${JSON.stringify(error)}`,
      );
      expect(post).toHaveBeenCalledTimes(1);
    } finally {
      post.mockRestore();
    }
  });
});

describe("sweep-sol CLI validation", () => {
  const tsx = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
  const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));

  it.each([
    ["invalid address", ["--to", "not-a-key"], "有效的 Solana base58 公钥"],
    ["missing secret", ["--to", DESTINATION], "未提供 SOL 助记词"],
    ["broadcast without a terminal", ["--to", DESTINATION, "--broadcast"], "需要终端输入 YES"],
    ["negative keep", ["--to", DESTINATION, "--keep", "-0.1"], "--keep 需要非负 SOL 金额"],
    ["fractional lamport", ["--to", DESTINATION, "--keep", "0.0000000001"], "最多 9 位小数"],
    ["missing keep value", ["--to", DESTINATION, "--keep"], "--keep 需要一个值"],
    ["amount with keep", ["--to", DESTINATION, "--amount", "0.01", "--keep", "0"], "--amount 与 --keep 互斥"],
    ["invalid amount precision", ["--to", DESTINATION, "--amount", "0.0000000001"], "最多 9 位小数"],
    ["zero amount", ["--to", DESTINATION, "--amount", "0"], "--amount 需要正数"],
    ["out-of-range index", ["--to", DESTINATION, "--index", "2147483648"], "--index 需要"],
  ] as const)("exits 1 for %s before reaching RPC", (_label, args, message) => {
    const result = spawnSync(process.execPath, [tsx, cli, "sweep-sol", ...args], {
      encoding: "utf8", timeout: 30000,
    });
    if (result.error) throw result.error;
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(message);
    expect(result.stdout).toBe("");
  }, 30000);
});
