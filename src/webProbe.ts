import { setImmediate } from "node:timers/promises";
import { formatUnits, parseAbi, type Address } from "viem";
import { mnemonicAccounts, type EvmVariant } from "./core/derive.js";
import type { WebIngestCandidate } from "./core/ingest.js";
import type { TokenBalance } from "./core/types.js";
import { scanBtc } from "./scan/bitcoin.js";
import { scanCosmos } from "./scan/cosmos.js";
import { EVM_CHAINS, makeClient, scanEvmChain } from "./scan/evm.js";
import { scanAndValue, SELECTABLE_EVM_CHAINS, validScanChains, type ScanScheduler } from "./scan/index.js";
import { scanSol } from "./scan/solana.js";
import { WebIngestError } from "./webVault.js";

const CONCURRENCY = 12;
const TIMEOUT_MS = 120_000;
const RPC_TIMEOUT_MS = 4000;
const QUICK_CHAIN_KEYS = ["ethereum", "bsc", "zksync", "polygon"];
const DEFAULT_CHAINS = [...QUICK_CHAIN_KEYS, "cosmos"];
const FAST_SCANNERS = {
  btc: (address: string) => scanBtc(address, RPC_TIMEOUT_MS),
  sol: (address: string) => scanSol(address, RPC_TIMEOUT_MS),
  cosmos: (address: string) => scanCosmos(address, RPC_TIMEOUT_MS),
};
const NATIVE_BALANCE_ABI = parseAbi(["function getEthBalance(address addr) view returns (uint256 balance)"]);
const QUICK_BATCH_SIZE = 64;

let active = 0;
const queue: (() => void)[] = [];

const schedule: ScanScheduler = (task) => new Promise((resolve, reject) => {
  const start = () => {
    active++;
    void task().then(resolve, reject).finally(() => {
      active--;
      queue.shift()?.();
    });
  };
  if (active < CONCURRENCY) start();
  else queue.push(start);
});

type Candidate = WebIngestCandidate & { id: string };
type Target = { address: string; index: number; variant: string; family: "evm" | "btc" | "sol" | "cosmos" };
type Hit = Omit<Target, "family"> & { chain: string; symbol: string; amount: number; usd?: number };
type Failure = { address?: string; chain?: string; message: string };
type ProbeState = { id: string; hits: Hit[]; errors: Failure[]; complete: boolean };

function targetsFor(candidate: Candidate, accounts: number, variants: EvmVariant[], evm: boolean, chains?: Set<string>): Target[] {
  const rows = candidate.kind === "mnemonic"
    ? mnemonicAccounts(candidate.secret, accounts)
    : [{ index: 0, ...candidate.addresses, ethLedger: undefined }];
  const targets = new Map<string, Target>();
  for (const row of rows) {
    const add = (address: string | undefined, variant: string, family: Target["family"]) => {
      if (address && !targets.has(address)) targets.set(address, { address, index: row.index, variant, family });
    };
    if (evm) {
      if (candidate.kind === "privkey" || variants.includes("standard")) add(row.eth, "standard", "evm");
      if (variants.includes("ledger")) add(row.ethLedger, "ledger", "evm");
    }
    if (chains && row.index >= 3) continue;
    if (!chains || chains.has("btc")) add(row.btcSegwit, "btcSegwit", "btc");
    if (!chains) {
      add(row.btcNested, "btcNested", "btc");
      add(row.btcTaproot, "btcTaproot", "btc");
      add(row.btcLegacy, "btcLegacy", "btc");
    }
    if (!chains || chains.has("sol")) add(row.sol, "sol", "sol");
    if (!chains || chains.has("cosmos")) add(row.cosmos, "cosmos", "cosmos");
  }
  return [...targets.values()];
}

function record(state: ProbeState, { address, index, variant }: Target, chain: string, balances: TokenBalance[], failed?: string) {
  if (failed) state.errors.push({ address, chain, message: failed });
  for (const b of balances) {
    if (b.amount > 0 && b.riskLevel !== "danger") {
      state.hits.push({ address, index, variant, chain, symbol: b.symbol, amount: b.amount, usd: b.valueUsd });
    }
  }
}

function probeFailure(error?: string) {
  if (!error) return undefined;
  return error.includes("数据源不可达") ? "数据源不可达" : "链查询失败";
}

export async function probeCandidates(
  candidates: Candidate[],
  { accounts = 5, variants = ["standard", "ledger"], mode = "fast", chains = DEFAULT_CHAINS }: Record<string, unknown>,
  stage: "quick" | "full" = "full",
) {
  const quick = stage === "quick";
  if (typeof accounts !== "number" || !Number.isInteger(accounts) || accounts < 1 || accounts > 50) {
    throw new WebIngestError(400, "账户数必须是 1–50 的整数");
  }
  if (!Array.isArray(variants) || !variants.length || variants.some((v) => v !== "standard" && v !== "ledger")) {
    throw new WebIngestError(400, "无效的 EVM 派生路径");
  }
  if (!quick && mode !== "full" && mode !== "fast") throw new WebIngestError(400, "无效的扫描模式");
  if (!validScanChains(chains)) throw new WebIngestError(400, "请选择至少一条受支持的链");
  const evmKeys = quick ? QUICK_CHAIN_KEYS : SELECTABLE_EVM_CHAINS;
  const evmChains = EVM_CHAINS.filter(({ key }) => evmKeys.includes(key) && chains.includes(key));
  if (quick && !evmChains.length) return { results: [] };
  // Full mode retains all chains and address variants. Quick is an independent prescreen.
  const allChains = !quick && mode === "full";
  const targetChains = quick ? new Set<string>() : allChains ? undefined : new Set(chains);
  const evm = allChains || evmChains.length > 0;
  const accountCount = quick ? Math.min(accounts, 5) : evm ? accounts : Math.min(accounts, 3);
  const requestedVariants: EvmVariant[] = quick ? ["standard", "ledger"] : variants as EvmVariant[];
  const controller = new AbortController();
  const deadline = Date.now() + TIMEOUT_MS;
  const expired = () => controller.signal.aborted || Date.now() >= deadline;
  const bounded: ScanScheduler = (task) => schedule(async () => {
    if (expired()) throw new Error("扫描超时");
    return task();
  });
  const states: ProbeState[] = candidates.map(({ id }) => ({ id, hits: [], errors: [], complete: false }));

  function candidateTargets(candidate: Candidate, state: ProbeState): Target[] {
    try {
      if (candidate.format === "mnemonic-scrambled") {
        state.errors.push({ message: "请先还原助记词顺序" });
      } else if (candidate.format === "mnemonic-fragment") {
        state.errors.push({ message: "请先合并助记词分片" });
      } else {
        const targets = targetsFor(candidate, accountCount, requestedVariants, evm, targetChains);
        if (!targets.length) state.complete = true;
        return targets;
      }
    } catch {
      state.errors.push({ message: "地址派生失败" });
    }
    state.complete = true;
    return [];
  }

  async function scanQuick() {
    const entries: { state: ProbeState; target: Target }[] = [];
    for (const [index, candidate] of candidates.entries()) {
      if (expired()) return;
      const state = states[index];
      for (const target of candidateTargets(candidate, state)) entries.push({ state, target });
      await setImmediate();
    }
    if (!entries.length || expired()) return;
    const scans: Promise<void>[] = [];
    for (const cfg of evmChains) {
      const address = cfg.chain?.contracts?.multicall3?.address;
      if (!address) {
        for (const { state, target } of entries) record(state, target, cfg.key, [], "链查询失败");
        continue;
      }
      let client: ReturnType<typeof makeClient> | undefined;
      for (let offset = 0; offset < entries.length; offset += QUICK_BATCH_SIZE) {
        const batch = entries.slice(offset, offset + QUICK_BATCH_SIZE);
        scans.push(bounded(async () => {
          client ??= makeClient(cfg, RPC_TIMEOUT_MS);
          const balances = await client.multicall({
            batchSize: 0,
            contracts: batch.map(({ target }) => ({
              address, abi: NATIVE_BALANCE_ABI, functionName: "getEthBalance", args: [target.address as Address],
            })),
          });
          for (const [index, { state, target }] of batch.entries()) {
            const balance = balances[index];
            if (balance.status === "failure") {
              record(state, target, cfg.key, [], "链查询失败");
            } else {
              record(state, target, cfg.key, [{
                chain: "eth", symbol: cfg.nativeSymbol, decimals: cfg.nativeDecimals,
                amount: Number(formatUnits(balance.result, cfg.nativeDecimals)),
              }]);
            }
          }
        }).catch(() => {
          if (expired()) return;
          for (const { state, target } of batch) record(state, target, cfg.key, [], "链查询失败");
        }));
      }
    }
    await Promise.all(scans);
    if (!expired()) for (const { state } of entries) state.complete = true;
  }

  async function scanCandidate(candidate: Candidate, state: ProbeState) {
    if (expired()) return;
    const targets = candidateTargets(candidate, state);
    if (!targets.length) return;

    const scanFast = async (target: Target, chain: string, task: () => ReturnType<typeof scanBtc>) => {
      try {
        const result = await bounded(task);
        record(state, target, chain, result.balances, probeFailure(result.error));
      } catch {
        if (!expired()) record(state, target, chain, [], "链查询失败");
      }
    };

    if (mode === "fast") {
      await Promise.all(targets.flatMap((target) => {
        const { address, family } = target;
        if (family === "evm") {
          return evmChains.map((cfg) => scanFast(target, cfg.key, () => scanEvmChain(address, cfg, RPC_TIMEOUT_MS, true)));
        }
        return [scanFast(target, family, () => FAST_SCANNERS[family](address))];
      }));
    } else {
      // Process one account at a time so a deadline still returns previous accounts' hits.
      for (let index = 0; index < accountCount && !expired(); index++) {
        const group = targets.filter((target) => target.index === index);
        if (!group.length) break;
        const byAddress = new Map(group.map((target) => [target.address, target]));
        try {
          const report = await scanAndValue([...byAddress.keys()], undefined, RPC_TIMEOUT_MS, { schedule: bounded, includeCosmos: true });
          for (const address of report.unknownAddresses) {
            const target = byAddress.get(address)!;
            record(state, target, target.family, [], "当前全链扫描器未覆盖该地址");
          }
          for (const chain of report.reports) {
            record(state, byAddress.get(chain.address)!, chain.chainKey, chain.balances, probeFailure(chain.error));
          }
        } catch {
          if (!expired()) {
            for (const target of group) record(state, target, target.family, [], "地址查询失败");
          }
        }
      }
    }
    state.complete = !expired();
  }

  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, TIMEOUT_MS);
  });
  let next = 0;
  async function worker() {
    while (!expired() && next < candidates.length) {
      const index = next++;
      await scanCandidate(candidates[index], states[index]);
      await setImmediate();
    }
  }
  try {
    const work = quick
      ? scanQuick()
      : Promise.all(Array.from({ length: Math.min(candidates.length, CONCURRENCY) }, worker));
    await Promise.race([timeout, work]);
  } finally {
    controller.abort();
    clearTimeout(timer);
  }
  const results = states.map(({ id, hits, errors, complete }) => {
    const usd = hits.filter((hit) => hit.usd !== undefined);
    return {
      id,
      hasMoney: hits.length > 0,
      totalUsd: usd.length ? usd.reduce((sum, hit) => sum + hit.usd!, 0) : undefined,
      hits: [...hits],
      errors: complete ? [...errors] : [...errors, { message: "扫描超时，部分地址未完成查询" }],
    };
  });
  return { results };
}
