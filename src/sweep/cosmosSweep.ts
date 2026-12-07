// Cosmos（Cosmos Hub）归集 —— CosmJS 本地签名，默认只算不发
import { DirectSecp256k1HdWallet, DirectSecp256k1Wallet, makeCosmoshubPath } from "@cosmjs/proto-signing";
import { hexPrivkeyToBytes, normalizeMnemonic, wifToBytes } from "../core/derive.js";
import { detect } from "../core/format.js";
import { SigningStargateClient, coins } from "@cosmjs/stargate";

export const COSMOS_RPC = process.env.COSMOS_RPC_URL || "https://cosmos-rpc.publicnode.com";

export interface CosmosSweepResult {
  address: string; destination: string; balanceUatom: bigint; amountUatom: bigint;
  feeUatom: bigint; broadcast: boolean; digest?: string;
}

export async function cosmosSweep(opts: {
  secret: string; to: string; index?: number; rpc?: string;
  broadcast?: boolean; feeUatom?: bigint; reserveUatom?: bigint;
}): Promise<CosmosSweepResult> {
  const { secret, to, broadcast = false, feeUatom = 6000n, reserveUatom = 0n } = opts;
  if (!/^cosmos1[0-9a-z]{38}$/.test(to)) throw new Error("目标不是合法的 cosmos1 地址");
  const index = opts.index ?? 0;
  const kind = detect(secret).kind;
  let key: Uint8Array | undefined;
  if (kind === "privkey-hex" || kind === "privkey-wif") {
    if (index !== 0) throw new Error("Cosmos 私钥只有账户 0");
    key = kind === "privkey-hex" ? hexPrivkeyToBytes(secret) : wifToBytes(secret);
  }
  try {
    const wallet = key
      ? await DirectSecp256k1Wallet.fromKey(key)
      : await DirectSecp256k1HdWallet.fromMnemonic(normalizeMnemonic(secret), {
        prefix: "cosmos", hdPaths: [makeCosmoshubPath(index)],
      });
    const [acc] = await wallet.getAccounts();
    const client = await SigningStargateClient.connectWithSigner(opts.rpc ?? COSMOS_RPC, wallet);
    const bal = await client.getBalance(acc.address, "uatom");
    const total = BigInt(bal.amount);
    const amountUatom = total - feeUatom - reserveUatom;
    const base: CosmosSweepResult = { address: acc.address, destination: to, balanceUatom: total, amountUatom, feeUatom, broadcast };
    if (amountUatom <= 0n || !broadcast) return base;
    const res = await client.sendTokens(acc.address, to, coins(amountUatom.toString(), "uatom"), { amount: coins(feeUatom.toString(), "uatom"), gas: "200000" }, "");
    return { ...base, digest: res.transactionHash };
  } finally {
    key?.fill(0);
  }
}
