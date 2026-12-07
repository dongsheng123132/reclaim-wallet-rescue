import { dogeAccountsFromMnemonic, dogeAddressFromPrivkey } from "../core/doge.js";
import { hexPrivkeyToBytes, mnemonicAccounts, normalizeMnemonic, privkeyToAddresses, wifToBytes, type EvmVariant } from "../core/derive.js";
import type { ScanResult, VaultWallet } from "../core/types.js";
import { runPool } from "../hygiene/index.js";
import { httpJson } from "../net/http.js";
import { scanBtc } from "../scan/bitcoin.js";
import { scanCosmos } from "../scan/cosmos.js";
import { scanDoge } from "../scan/doge.js";
import { EVM_CHAINS, scanEvmChain } from "../scan/evm.js";
import { SELECTABLE_EVM_CHAINS } from "../scan/index.js";
import { scanSol, scanSpl, SPL_TOKEN_PROGRAM, SPL_TOKEN_2022_PROGRAM } from "../scan/solana.js";
import { erc20LlamaId, getPrices, nativeLlamaId } from "../valuation/prices.js";

const TIMEOUT = 8000;
const OTHER_CHAINS = ["cosmos", "btc", "sol", "doge"];

export function inventoryChains(list = "evm,cosmos,btc,sol,doge"): string[] {
  const chains = list.split(",").map(chain => chain.trim().toLowerCase());
  if (chains.some(chain => !["evm", ...SELECTABLE_EVM_CHAINS, ...OTHER_CHAINS].includes(chain))) {
    throw new Error("--chains 需要逗号分隔的链名（evm、cosmos、btc、sol、doge 或单条 EVM 链）");
  }
  return [...new Set(chains.flatMap(chain => chain === "evm" ? SELECTABLE_EVM_CHAINS : [chain]))];
}

export interface InventoryAccount {
  index: number;
  addresses: Partial<Record<"eth" | "ethLedger" | "btcSegwit" | "cosmos" | "sol" | "doge", string>>;
}

export interface InventoryAsset {
  chain: string;
  symbol: string;
  amount: number;
  usd?: number;
  contract?: string;
  mint?: string;
  token2022?: boolean;
  frozen?: boolean;
  address?: string;
  index?: number;
  variant?: EvmVariant;
}

export interface InventoryError {
  chain: string;
  address?: string;
  query: string;
  message: string;
}

export interface WalletInventory {
  label: string;
  id?: string;
  kind?: VaultWallet["kind"];
  accounts: InventoryAccount[];
  assets: InventoryAsset[];
  errors: InventoryError[];
}

export interface InventoryReport {
  inventory: WalletInventory[];
  totalUsd: number;
  unknownUsd: number;
  scannedWallets: number;
}

/** 把标签里可能夹带的助记词片段/私钥明文换成「已隐藏」；defi-scan 等只读体检复用同一套脱敏。 */
export function publicLabel(wallet: VaultWallet): string {
  // Old labels sometimes recorded a few seed words as a mnemonic hint.
  let label = wallet.label.replace(/([（(])[a-z]+(?:\s+[a-z]+)+\s*(?:…|\.\.\.)\s*([）)])/gi, "$1已隐藏$2");
  if (wallet.kind === "mnemonic") {
    const words = normalizeMnemonic(wallet.secret).split(" ");
    for (let length = words.length; length >= 2; length--) {
      for (let i = 0; i <= words.length - length; i++) {
        const phrase = words.slice(i, i + length);
        if (phrase.every(word => /^[a-z]+$/.test(word))) {
          label = label.replace(new RegExp(`\\b${phrase.join("\\s+")}\\b`, "gi"), "已隐藏");
        }
      }
    }
  } else {
    const secret = wallet.secret.trim();
    if (secret) label = label.split(secret).join("已隐藏");
  }
  return label;
}

function deriveAccounts(wallet: VaultWallet, count: number): InventoryAccount[] {
  const { secret } = wallet;
  if (wallet.kind === "mnemonic") {
    const mnemonic = normalizeMnemonic(secret);
    const doge = dogeAccountsFromMnemonic(mnemonic, count);
    return mnemonicAccounts(mnemonic, count).map(({ index, eth, ethLedger, btcSegwit, cosmos, sol }) => ({
      index, addresses: { eth, ethLedger, btcSegwit, cosmos, sol, doge: doge[index].address },
    }));
  }
  const key = /^(?:0x)?[0-9a-f]{64}$/i.test(secret.trim()) ? hexPrivkeyToBytes(secret) : wifToBytes(secret);
  try {
    const { eth, btcSegwit, cosmos } = privkeyToAddresses(key);
    return [{ index: 0, addresses: { eth, btcSegwit, cosmos, doge: dogeAddressFromPrivkey(key) } }];
  } finally {
    key.fill(0);
  }
}

interface Query {
  chain: string;
  name: string;
  address: string;
  index: number;
  variant?: EvmVariant;
  token2022?: boolean;
  run: (signal: AbortSignal) => Promise<ScanResult>;
}

function walletQueries(accounts: InventoryAccount[], chains: string[]): Query[] {
  const queries: Query[] = [];
  for (const { index, addresses } of accounts) {
    for (const cfg of EVM_CHAINS) {
      if (!chains.includes(cfg.key)) continue;
      for (const [variant, address] of [["standard", addresses.eth], ["ledger", addresses.ethLedger]] as const) {
        if (address) queries.push({ chain: cfg.key, name: "EVM", index, variant, address,
          run: signal => scanEvmChain(address, cfg, TIMEOUT, true, signal) });
      }
    }
    for (const [chain, address, scan] of [
      ["cosmos", addresses.cosmos, scanCosmos], ["btc", addresses.btcSegwit, scanBtc],
      ["sol", addresses.sol, scanSol], ["doge", addresses.doge, scanDoge],
    ] as const) {
      if (address && chains.includes(chain)) {
        queries.push({ chain, name: "原生币", index, address, run: signal => scan(address, signal) });
      }
    }
    const address = addresses.sol;
    if (address && chains.includes("sol")) {
      queries.push({ chain: "sol", name: "SPL", index, address, run: signal => scanSpl(address, SPL_TOKEN_PROGRAM, signal) });
      queries.push({ chain: "sol", name: "Token-2022", index, address, token2022: true, run: signal => scanSpl(address, SPL_TOKEN_2022_PROGRAM, signal) });
    }
  }
  const seen = new Set<string>();
  return queries.filter(({ chain, name, address }) => {
    const key = `${chain}:${name}:${address}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
}

async function queryBalance(query: Query) {
  const { chain, name, address, index, variant, token2022 } = query;
  const signal = AbortSignal.timeout(TIMEOUT);
  const assets: InventoryAsset[] = [];
  let error: InventoryError | undefined;
  let succeeded = false;
  try {
    const result = await query.run(signal);
    succeeded = !result.error || result.balances.length > 0;
    if (result.error) {
      // Provider messages can contain credential-bearing RPC URLs.
      const detail = name !== "EVM" || succeeded ? result.error : "EVM RPC 查询失败";
      error = { chain, address, query: name, message: signal.aborted ? "查询超过 8 秒，结果不完整" : detail };
    }
    for (const balance of result.balances) {
      if (!Number.isFinite(balance.amount) || balance.amount <= 0 || (chain === "doge" && balance.amount < 0.1)) continue;
      const { symbol, amount, contract, frozen } = balance;
      assets.push({
        chain, symbol, amount, index, address, variant, token2022, frozen,
        ...(chain === "sol" ? { mint: contract } : { contract }),
      });
    }
  } catch {
    error = { chain, address, query: name, message: signal.aborted ? "查询超过 8 秒" : "数据源查询失败" };
  }
  return { assets, error, succeeded };
}

function priceId(asset: InventoryAsset) {
  return asset.contract ? erc20LlamaId(asset.chain, asset.contract) : nativeLlamaId(asset.symbol);
}

async function valueAssets(assets: InventoryAsset[]) {
  const llamaIds = [...new Set(assets.filter(asset => !asset.mint).map(priceId).filter((id): id is string => !!id))];
  const mints = [...new Set(assets.flatMap(asset => asset.mint ? [asset.mint] : []))];
  const prices = new Map<string, number>();
  const jupiter = new Map<string, number>();
  const jobs: (() => Promise<void>)[] = [];
  for (let i = 0; i < llamaIds.length; i += 50) {
    jobs.push(async () => {
      for (const [id, price] of await getPrices(llamaIds.slice(i, i + 50), TIMEOUT)) prices.set(id, price);
    });
  }
  for (let i = 0; i < mints.length; i += 50) {
    jobs.push(async () => {
      const ids = mints.slice(i, i + 50);
      const data = await httpJson<Record<string, { usdPrice?: number }>>(
        `https://lite-api.jup.ag/price/v3?ids=${ids.join(",")}`, TIMEOUT,
      );
      for (const mint of ids) {
        const price = data[mint]?.usdPrice;
        if (typeof price === "number") jupiter.set(mint, price);
      }
    });
  }
  await runPool(jobs, 14, async job => {
    try { await job(); } catch { /* Missing USD stays undefined. */ }
  });
  for (const asset of assets) {
    const price = asset.mint ? jupiter.get(asset.mint) : prices.get(priceId(asset) ?? "");
    if (price !== undefined && price > 0 && Number.isFinite(price * asset.amount)) asset.usd = price * asset.amount;
  }
}

export async function scanVaultInventory(
  wallets: VaultWallet[],
  count: number,
  chains: string[],
  onProgress?: (completed: number, wallet: WalletInventory) => void,
): Promise<InventoryReport> {
  let completed = 0;
  let scannedWallets = 0;
  const states = wallets.map(wallet => {
    const item: WalletInventory = { label: publicLabel(wallet), id: wallet.id, kind: wallet.kind, accounts: [], assets: [], errors: [] };
    try {
      item.accounts = deriveAccounts(wallet, count);
    } catch {
      item.errors.push({ chain: "vault", query: "派生", message: "无法从金库条目派生账户" });
    }
    const queries = walletQueries(item.accounts, chains);
    const results = new Array<Awaited<ReturnType<typeof queryBalance>>>(queries.length);
    return { item, queries, results, pending: queries.length };
  });
  const finish = ({ item, results }: typeof states[number]) => {
    if (results.some(result => result.succeeded)) scannedWallets++;
    else if (!results.length && !item.errors.length) {
      item.errors.push({ chain: "vault", query: "派生", message: "该条目在所选链没有可派生地址" });
    }
    for (const { assets, error } of results) {
      item.assets.push(...assets);
      if (error) item.errors.push(error);
    }
    completed++;
    onProgress?.(completed, item);
  };
  const jobs = states.flatMap(state => {
    if (!state.pending) finish(state);
    return state.queries.map((query, i) => ({ state, query, i }));
  });
  await runPool(jobs, 14, async ({ state, query, i }) => {
    state.results[i] = await queryBalance(query);
    if (--state.pending === 0) finish(state);
  });
  const inventory = states.map(state => state.item);
  await valueAssets(inventory.flatMap(wallet => wallet.assets));
  const seen = new Set<string>();
  const assets = inventory.flatMap(wallet => wallet.assets).filter(asset => {
    const key = inventoryAssetKey(asset);
    if (!key) return true;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  return {
    inventory, scannedWallets, totalUsd: assets.reduce((sum, asset) => sum + (asset.usd ?? 0), 0),
    unknownUsd: assets.filter(asset => asset.usd === undefined).length,
  };
}

export function inventoryAssetKey(asset: InventoryAsset): string | undefined {
  if (!asset.address) return undefined;
  return `${asset.chain}:${asset.address}:${asset.mint ?? asset.contract?.toLowerCase() ?? ""}`;
}
