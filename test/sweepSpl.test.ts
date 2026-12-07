import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { ASSOCIATED_TOKEN_PROGRAM_ID, TOKEN_PROGRAM_ID, decodeTransferCheckedInstruction, getAssociatedTokenAddressSync } from "@solana/spl-token";
import { PublicKey, Transaction } from "@solana/web3.js";
import { describe, expect, it, vi } from "vitest";
import { mnemonicAccounts, mnemonicToSolKey, solAddressFromSeed } from "../src/core/derive.js";
import * as http from "../src/net/http.js";
import { buildSplTransferTx, loadSplSweep, planSplSweep } from "../src/sweep/splSweep.js";

// Public BIP39 vector, with no passphrase.
const MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const SOURCE = "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk";
const TO = new PublicKey("9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin");
const MINT = new PublicKey("LSTxxxnJzKDFSLr4dUkPcmCf5VyryEqzPLz5j4bpxFp");
const DESTINATION_ATA = getAssociatedTokenAddressSync(MINT, TO);
const SOURCE_ATA = getAssociatedTokenAddressSync(MINT, new PublicKey(SOURCE));
const BLOCKHASH = "11111111111111111111111111111111";

describe("SPL sweep", () => {
  it("uses the same standard Solana derivation as mnemonicAccounts", () => {
    const accounts = mnemonicAccounts(MNEMONIC, 2);
    for (const index of [0, 1]) {
      const key = mnemonicToSolKey(MNEMONIC, index);
      try {
        expect(solAddressFromSeed(key)).toBe(accounts[index].sol);
      } finally {
        key.fill(0);
      }
    }
    expect(accounts[0].sol).toBe(SOURCE);
  });

  const inputs = {
    tokenBalanceRaw: 333_235_986n, decimals: 9, destinationAtaExists: false,
    solLamports: 4_000_000n, feeLamports: 5_000n, rentLamports: 2_039_280n,
  };

  it("sweeps the full balance and includes the rent for a new ATA", () => {
    expect(planSplSweep(inputs)).toEqual({
      amountRaw: 333_235_986n, decimals: 9, needsAtaRent: true, requiredSolLamports: 2_044_280n,
    });
  });

  it("uses the requested amount and charges zero rent for an existing ATA", () => {
    expect(planSplSweep({
      ...inputs, destinationAtaExists: true, solLamports: 5_000n, requestedAmountRaw: 1n,
    })).toEqual({ amountRaw: 1n, decimals: 9, needsAtaRent: false, requiredSolLamports: 5_000n });
  });

  it("rejects insufficient SOL, an excessive token amount, and a zero token balance", () => {
    expect(() => planSplSweep({ ...inputs, solLamports: 2_044_279n })).toThrow("SOL 余额不足");
    expect(() => planSplSweep({ ...inputs, requestedAmountRaw: 333_235_987n })).toThrow("--amount 超过代币余额");
    expect(() => planSplSweep({ ...inputs, tokenBalanceRaw: 0n })).toThrow("代币余额为 0");
  });

  it("signs the idempotent ATA creation and transferChecked in one transaction", () => {
    const key = mnemonicToSolKey(MNEMONIC);
    try {
      const amountRaw = 333_235_986n;
      const tx = Transaction.from(buildSplTransferTx({
        key, to: TO, mint: MINT, destinationAta: DESTINATION_ATA,
        transfers: [{ source: SOURCE_ATA, amountRaw }], decimals: 9,
        blockhash: BLOCKHASH, lastValidBlockHeight: 1000,
      }));
      expect(tx.recentBlockhash).toBe(BLOCKHASH);
      expect(tx.feePayer?.toBase58()).toBe(SOURCE);
      expect(tx.signatures.map(s => s.publicKey.toBase58())).toEqual([SOURCE]);
      expect(tx.verifySignatures()).toBe(true);
      expect(tx.instructions).toHaveLength(2);
      const [create, transfer] = tx.instructions;
      expect(create.programId.equals(ASSOCIATED_TOKEN_PROGRAM_ID)).toBe(true);
      expect([...create.data]).toEqual([1]);
      expect(create.keys.slice(0, 4).map(key => key.pubkey.toBase58())).toEqual([
        SOURCE, DESTINATION_ATA.toBase58(), TO.toBase58(), MINT.toBase58(),
      ]);
      const decoded = decodeTransferCheckedInstruction(transfer);
      expect(decoded.keys.source.pubkey.equals(SOURCE_ATA)).toBe(true);
      expect(decoded.keys.destination.pubkey.equals(DESTINATION_ATA)).toBe(true);
      expect(decoded.keys.mint.pubkey.equals(MINT)).toBe(true);
      expect(decoded.keys.owner.pubkey.toBase58()).toBe(SOURCE);
      expect(decoded.data).toMatchObject({ amount: amountRaw, decimals: 9 });
    } finally {
      key.fill(0);
    }
  });

  it("quotes the transaction with multiple source accounts and falls back on a failed RPC", async () => {
    const otherAccount = new PublicKey("SysvarRent111111111111111111111111111111111");
    const tokenAccount = (pubkey: PublicKey, amount: string) => ({
      pubkey: pubkey.toBase58(), account: { owner: TOKEN_PROGRAM_ID.toBase58(), data: { parsed: { info: {
        mint: MINT.toBase58(), owner: SOURCE, state: "initialized", tokenAmount: { amount, decimals: 9 },
      } } } },
    });
    const replies: Record<string, unknown> = {
      getTokenAccountsByOwner: { value: [tokenAccount(SOURCE_ATA, "100000000"), tokenAccount(otherAccount, "40000000")] },
      getBalance: { value: 4000000 },
      getAccountInfo: { value: null },
      getLatestBlockhash: { value: { blockhash: BLOCKHASH, lastValidBlockHeight: 1000 } },
      getFeeForMessage: { value: 5000 },
      getMinimumBalanceForRentExemption: 2039280,
    };
    const override = "https://override.example";
    vi.stubEnv("SOL_RPC_URL", override);
    const post = vi.spyOn(http, "httpPostJson").mockImplementation(async (url, body) => {
      if (url === override) throw new Error("connection failed");
      const { method, params } = body as { method: string; params: unknown[] };
      if (!(method in replies)) throw new Error(`Unexpected RPC method ${method}`);
      if (method === "getTokenAccountsByOwner") expect(params[1]).toEqual({ mint: MINT.toBase58() });
      if (method === "getAccountInfo") expect(params[0]).toBe(DESTINATION_ATA.toBase58());
      return { result: replies[method] } as never;
    });
    try {
      const quote = await loadSplSweep({ address: SOURCE, mint: MINT, to: TO, requestedAmount: "0.120000001" });
      expect(quote).toMatchObject({
        endpoint: "https://solana-rpc.publicnode.com", tokenBalanceRaw: 140_000_000n, amountRaw: 120_000_001n,
        feeLamports: 5_000n, rentLamports: 2_039_280n, destinationAtaExists: false,
      });
      expect(quote.transaction.transfers).toEqual([
        { source: SOURCE_ATA, amountRaw: 100_000_000n }, { source: otherAccount, amountRaw: 20_000_001n },
      ]);
      expect(post.mock.calls[0][0]).toBe(override);
      replies.getAccountInfo = { value: { owner: TOKEN_PROGRAM_ID.toBase58() } };
      post.mockClear();
      await expect(loadSplSweep({ address: SOURCE, mint: MINT, to: TO })).resolves.toMatchObject({
        amountRaw: 140_000_000n, destinationAtaExists: true, rentLamports: 0n,
      });
      expect(post.mock.calls.map(([, body]) => body)).not.toContainEqual(
        expect.objectContaining({ method: "getMinimumBalanceForRentExemption" }),
      );
    } finally {
      post.mockRestore();
      vi.unstubAllEnvs();
    }
  });
});

describe("sweep-spl CLI validation", () => {
  const tsx = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
  const cli = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
  const validArgs = ["--mint", MINT.toBase58(), "--to", TO.toBase58()];

  it.each([
    ["bad mint", ["--mint", "not-a-mint", "--to", TO.toBase58()], "--mint 需要有效的 Solana base58 公钥"],
    ["bad address", ["--mint", MINT.toBase58(), "--to", "not-an-address"], "--to 需要有效的 Solana base58 公钥"],
    ["missing secret", validArgs, "未提供 SOL 助记词"],
    ["bad amount", [...validArgs, "--amount", "1e-8"], "--amount 需要正数"],
    ["missing amount value", [...validArgs, "--amount"], "--amount 需要一个值"],
    ["broadcast without a terminal", [...validArgs, "--broadcast"], "需要终端输入 YES"],
  ])("exits 1 for %s before reaching RPC", (_label, args, message) => {
    const result = spawnSync(process.execPath, [tsx, cli, "sweep-spl", ...args], {
      encoding: "utf8", timeout: 30000,
    });
    if (result.error) throw result.error;
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(message);
    expect(result.stdout).toBe("");
  }, 30000);
});
