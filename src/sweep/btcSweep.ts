// BTC 归集命令行实现 —— 挂在 cli.ts 上（由 cmdSweepBtc 调用）。
// 默认只算不广播；--broadcast 才真的发出去，并且每笔发完都自证一次"链上见到了"。
//
// 两金库自托管路由纪律（2026-12-02 联合会审）：
//   1. 普通 BTC 归集推荐转入用户新建的多链自托管安全钱包（如 OKX Web3），不建议直接充交易所；
//   2. Taproot UTXO 默认 fail-closed 隔离（无权威 ord/runes 索引时不自动花费，需显式 --allow-unverified-taproot）；
//   3. 对候选 UTXO 拉取前序 rawTx 做本地 ord/Runestone 标记检查，命中即冻结（即使 --protect-below 0 也不绕过）；
//   4. 冻结清单单独输出，指引在 UniSat / Xverse 等支持 Ordinals/Runes 的钱包中逐笔迁往独立新钱包。

import { existsSync, readFileSync } from "node:fs";
import { extractMnemonicFromText, extractMnemonicsFromNote } from "../core/format.js";
import { Address, NETWORK, TEST_NETWORK } from "@scure/btc-signer";
import {
  BTC_DUST_SATS,
  BTC_SWEEP_TYPES,
  buildSweepTx,
  deriveBtcKey,
  inspectBtcRawTxMarkers,
  type BtcAddressType,
  type BtcNetwork,
  type BtcUtxo,
  type ProtectedOutpoint,
} from "../sweep/btcSigner.js";
import { broadcastTx, fetchRawTxHex, fetchUtxos, suggestedFeeRate, txStatus } from "../scan/esplora.js";

export interface SweepBtcFlags {
  to?: string;
  secretFile?: string;
  secret?: string;
  index?: string;
  type?: string;
  network?: string;
  feeRate?: string;
  minSats?: string;
  maxFeeRatio?: string;
  protectBelowSats?: string;
  excludeUtxos?: string;
  allowUnverifiedTaproot?: boolean;
  broadcast?: boolean;
  json?: boolean;
}

export interface FrozenOutpointEntry extends ProtectedOutpoint {
  mnemonicIndex: number;
  type: BtcAddressType;
  accountIndex: number;
  address: string;
}

interface Plan {
  mnemonicIndex: number;
  type: BtcAddressType;
  accountIndex: number;
  address: string;
  totalIn: number;
  utxos: number;
  fee: number;
  sendAmount: number;
  vsize: number;
  txid: string;
  hex: string;
  /** 被跳过的不值得花的输入 */
  droppedInputs?: number;
  droppedSats?: number;
  protectedInputs?: number;
  protectedSats?: number;
  protectedOutpoints?: ProtectedOutpoint[];
  skipped?: string;
}

const VALID_TYPES: BtcAddressType[] = ["taproot", "nested", "segwit"];

export function parsePositiveInt(name: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) throw new Error(`--${name} 必须是正整数，收到「${raw}」`);
  return n;
}

/** 非负整数参数解析（--protect-below 0 允许关闭金额启发式，但不绕过显式资产保护） */
export function parseNonNegativeInt(name: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) throw new Error(`--${name} 必须是非负整数，收到「${raw}」`);
  return n;
}

/** 解析逗号分隔的 --exclude-utxo 列表，严格校验 txid:vout 格式 */
export function parseExcludeUtxos(raw: string | undefined): string[] {
  if (!raw || raw.trim().length === 0) return [];
  const items = raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  for (const item of items) {
    if (!/^[0-9a-f]{64}:(0|[1-9]\d*)$/.test(item)) {
      throw new Error(`--exclude-utxo 格式非法：「${item}」（需要 <64位hex txid>:<非负vout>，多个用逗号分隔）`);
    }
  }
  return [...new Set(items)];
}

/** 读助记词：--secret-file（一行一条）> --secret（会警告）> 隐藏输入由调用方负责 */
export function readBtcSecrets(flags: SweepBtcFlags, promptFallback: () => Promise<string>): Promise<string[]> | string[] {
  const collect = (text: string) =>
    text
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"))
      // 一行里可能同时有助记词和中文备注：先切出助记词，切不出就保留原行
      .map((l) => extractMnemonicFromText(l) ?? l)
      .filter((l, i, arr) => arr.indexOf(l) === i);

  if (flags.secretFile) {
    if (flags.secret) throw new Error("--secret-file 与 --secret 只能给一个");
    if (!existsSync(flags.secretFile)) throw new Error(`--secret-file 指向的文件不存在: ${flags.secretFile}`);
    const text = readFileSync(flags.secretFile, "utf8");
    const fromNote = extractMnemonicsFromNote(text);
    if (fromNote.length > 0) return fromNote;
    const lines = collect(text);
    if (lines.length === 0) throw new Error(`--secret-file 里没有内容: ${flags.secretFile}`);
    return lines;
  }
  if (flags.secret) {
    console.error("⚠️  --secret 明文会进 shell 历史；建议改用 --secret-file");
    return [flags.secret.trim()];
  }
  return promptFallback().then((s) => [s.trim()]);
}

/** 目标地址校验：必须是当前网络能识别的合法地址（写错网络直接拒，不广播） */
export function validateBtcDestination(to: string, network: BtcNetwork): void {
  const net = network === "testnet" ? TEST_NETWORK : NETWORK;
  try {
    Address(net).decode(to.trim());
  } catch (e) {
    throw new Error(
      `目标地址不是 ${network} 的合法 BTC 地址：${to}（${e instanceof Error ? e.message : String(e)}）`,
    );
  }
}

export interface SweepBtcResult {
  network: BtcNetwork;
  to: string;
  feeRate: number;
  feeRateSource: string;
  protectBelowSats: number;
  allowUnverifiedTaproot: boolean;
  broadcast: boolean;
  plans: Plan[];
  /** 所有被资产保护/冻结隔离的 outpoint 汇总（建议用 UniSat/Xverse 处理） */
  frozenOutpoints: FrozenOutpointEntry[];
  broadcastTxs: { txid: string; status: string }[];
  /** 输入里不像助记词、被跳过的行数（中文标注、地址等） */
  invalidLines: number;
}

export async function runSweepBtc(
  flags: SweepBtcFlags,
  prompts: { secret: () => Promise<string>; confirmBroadcast: (summary: string) => Promise<boolean> },
): Promise<SweepBtcResult> {
  if (!flags.to) {
    throw new Error(
      "用法: butler sweep-btc --to <目标自托管地址> [--secret-file <文件>] [--index N] [--type auto|taproot|nested|segwit] [--fee-rate N] [--protect-below N] [--exclude-utxo txid:vout,...] [--allow-unverified-taproot] [--broadcast]",
    );
  }
  const network: BtcNetwork = flags.network === "testnet" ? "testnet" : "mainnet";
  if (flags.network && !["mainnet", "testnet"].includes(flags.network)) {
    throw new Error(`--network 只支持 mainnet / testnet，收到「${flags.network}」`);
  }
  validateBtcDestination(flags.to, network);

  const secretsOrPromise = readBtcSecrets(flags, prompts.secret);
  const secrets = Array.isArray(secretsOrPromise) ? secretsOrPromise : await secretsOrPromise;
  if (secrets.length === 0) throw new Error("没有可用的助记词");

  const maxIndex = parsePositiveInt("index", flags.index, 5);
  const minSats = parsePositiveInt("min-sats", flags.minSats, BTC_DUST_SATS);
  const protectBelowSats = parseNonNegativeInt("protect-below", flags.protectBelowSats, 1000);
  const excludeOutpoints = parseExcludeUtxos(flags.excludeUtxos);
  const excludeSet = new Set(excludeOutpoints);
  const allowUnverifiedTaproot = flags.allowUnverifiedTaproot === true;

  // 手续费占"到账金额"的上限：默认 25%，避免"搬 856 sats 交 236 sats 手续费"这种蠢事
  const maxFeeRatio = flags.maxFeeRatio === undefined ? 0.25 : Number(flags.maxFeeRatio);
  if (!Number.isFinite(maxFeeRatio) || maxFeeRatio < 0 || maxFeeRatio > 10) {
    throw new Error(`--max-fee-ratio 必须是 0..10 的小数，收到「${flags.maxFeeRatio}」`);
  }
  const types: BtcAddressType[] =
    !flags.type || flags.type === "auto"
      ? BTC_SWEEP_TYPES
      : VALID_TYPES.includes(flags.type as BtcAddressType)
        ? [flags.type as BtcAddressType]
        : (() => {
            throw new Error(`--type 只支持 auto / taproot / nested / segwit，收到「${flags.type}」`);
          })();

  const feeRateGiven = flags.feeRate !== undefined ? parsePositiveInt("fee-rate", flags.feeRate, 0) : undefined;
  let feeRate = feeRateGiven ?? 0;
  let feeRateSource = feeRateGiven ? "命令行指定" : "";
  if (!feeRateGiven) {
    const s = await suggestedFeeRate(network, 6);
    feeRate = s.rate;
    feeRateSource = s.source;
  }

  const plans: Plan[] = [];
  const frozenOutpoints: FrozenOutpointEntry[] = [];
  const rawTxCache = new Map<string, string>();
  let invalidLines = 0;

  for (let mi = 0; mi < secrets.length; mi++) {
    // 一行一条里可能混进地址或注释：推导失败就跳过这一条，不要让整批崩掉
    try {
      deriveBtcKey(secrets[mi], "segwit", 0, network);
    } catch {
      invalidLines++;
      continue;
    }
    for (const type of types) {
      for (let i = 0; i < maxIndex; i++) {
        const key = deriveBtcKey(secrets[mi], type, i, network);
        let rawUtxos;
        try {
          rawUtxos = await fetchUtxos(key.address, network);
        } catch (e) {
          plans.push({
            mnemonicIndex: mi + 1,
            type,
            accountIndex: i,
            address: key.address,
            totalIn: 0,
            utxos: 0,
            fee: 0,
            sendAmount: 0,
            vsize: 0,
            txid: "",
            hex: "",
            skipped: `UTXO 查询失败：${e instanceof Error ? e.message : String(e)}`,
          });
          continue;
        }
        if (rawUtxos.length === 0) continue;

        const totalIn = rawUtxos.reduce((s, u) => s + u.value, 0);

        // 对 Taproot 未解锁的情况：直接把全部 UTXO 登记进隔离清单（不消耗额外 rawTx 请求）
        if (type === "taproot" && !allowUnverifiedTaproot) {
          const list: ProtectedOutpoint[] = rawUtxos.map((u) => ({
            txid: u.txid,
            vout: u.vout,
            value: u.value,
            state: "unknown",
            reason:
              "Taproot UTXO 默认 fail-closed 隔离（无权威 ord/runes 索引，禁止并入普通归集；请用 UniSat/Xverse 核查，确认无资产后可加 --allow-unverified-taproot）",
          }));
          for (const f of list) {
            frozenOutpoints.push({ ...f, mnemonicIndex: mi + 1, type, accountIndex: i, address: key.address });
          }
          plans.push({
            mnemonicIndex: mi + 1,
            type,
            accountIndex: i,
            address: key.address,
            totalIn,
            utxos: rawUtxos.length,
            fee: 0,
            sendAmount: 0,
            vsize: 0,
            txid: "",
            hex: "",
            protectedInputs: list.length,
            protectedSats: totalIn,
            protectedOutpoints: list,
            skipped: `Taproot 默认隔离（${list.length} 个 UTXO / ${totalIn} sats），请在 UniSat/Xverse 中检查铭文/符文后再处置`,
          });
          continue;
        }

        if (totalIn < minSats) {
          plans.push({
            mnemonicIndex: mi + 1,
            type,
            accountIndex: i,
            address: key.address,
            totalIn,
            utxos: rawUtxos.length,
            fee: 0,
            sendAmount: 0,
            vsize: 0,
            txid: "",
            hex: "",
            skipped: `余额 ${totalIn} sats 低于 --min-sats ${minSats}（单独花不划算）`,
          });
          continue;
        }

        // 拉取前序 rawTx 做本地 ord / Runestone 标记检测（命中即保护冻结；拉取失败保守冻结）
        const enriched: BtcUtxo[] = [];
        for (const u of rawUtxos) {
          const op = `${u.txid.trim().toLowerCase()}:${u.vout}`;
          if (excludeSet.has(op) || u.value < protectBelowSats) {
            enriched.push({ txid: u.txid, vout: u.vout, value: u.value });
            continue;
          }
          try {
            const rawTx = await fetchRawTxHex(u.txid, network, 15000, rawTxCache);
            const markers = inspectBtcRawTxMarkers(rawTx);
            enriched.push({
              txid: u.txid,
              vout: u.vout,
              value: u.value,
              rawTx,
              ...(markers.hasOrdEnvelope || markers.hasRunestone
                ? { assetState: "protected" as const, assetReason: markers.reasons.join("；") }
                : {}),
            });
          } catch (e) {
            enriched.push({
              txid: u.txid,
              vout: u.vout,
              value: u.value,
              assetState: "protected",
              assetReason: `前序交易拉取失败，无法做本地 ord/Runestone 检查（${e instanceof Error ? e.message.slice(0, 80) : String(e)}），保守冻结`,
            });
          }
        }

        try {
          const tx = buildSweepTx({
            key,
            utxos: enriched,
            to: flags.to,
            feeRate,
            network,
            protectBelowSats,
            excludeOutpoints,
            allowUnverifiedTaproot,
          });
          for (const f of tx.protectedOutpoints) {
            frozenOutpoints.push({ ...f, mnemonicIndex: mi + 1, type, accountIndex: i, address: key.address });
          }
          const feeRatio = tx.fee / tx.sendAmount;
          if (feeRatio > maxFeeRatio && tx.sendAmount > BTC_DUST_SATS) {
            plans.push({
              mnemonicIndex: mi + 1,
              type,
              accountIndex: i,
              address: key.address,
              totalIn: tx.totalIn,
              utxos: tx.inputCount,
              fee: tx.fee,
              sendAmount: tx.sendAmount,
              vsize: tx.vsize,
              txid: tx.txid,
              hex: tx.hex,
              droppedInputs: tx.droppedInputs,
              droppedSats: tx.droppedSats,
              protectedInputs: tx.protectedInputs,
              protectedSats: tx.protectedSats,
              protectedOutpoints: tx.protectedOutpoints,
              skipped: `手续费占比 ${(feeRatio * 100).toFixed(1)}% 超过上限 ${(maxFeeRatio * 100).toFixed(0)}%（要强搬用 --max-fee-ratio 1）`,
            });
            continue;
          }
          if (tx.sendAmount <= BTC_DUST_SATS) {
            plans.push({
              mnemonicIndex: mi + 1,
              type,
              accountIndex: i,
              address: key.address,
              totalIn: tx.totalIn,
              utxos: tx.inputCount,
              fee: tx.fee,
              sendAmount: tx.sendAmount,
              vsize: tx.vsize,
              txid: tx.txid,
              hex: tx.hex,
              droppedInputs: tx.droppedInputs,
              droppedSats: tx.droppedSats,
              protectedInputs: tx.protectedInputs,
              protectedSats: tx.protectedSats,
              protectedOutpoints: tx.protectedOutpoints,
              skipped: `扣完手续费只剩 ${tx.sendAmount} sats，低于灰尘线 ${BTC_DUST_SATS}`,
            });
            continue;
          }
          plans.push({
            mnemonicIndex: mi + 1,
            type,
            accountIndex: i,
            address: key.address,
            totalIn: tx.totalIn,
            utxos: tx.inputCount,
            fee: tx.fee,
            sendAmount: tx.sendAmount,
            vsize: tx.vsize,
            txid: tx.txid,
            hex: tx.hex,
            droppedInputs: tx.droppedInputs,
            droppedSats: tx.droppedSats,
            protectedInputs: tx.protectedInputs,
            protectedSats: tx.protectedSats,
            protectedOutpoints: tx.protectedOutpoints,
          });
        } catch (e) {
          // 即使整地址 UTXO 全被冻结而抛错，也把被冻结的 UTXO 登记进 frozenOutpoints
          for (const u of enriched) {
            const op = `${u.txid.trim().toLowerCase()}:${u.vout}`;
            if (excludeSet.has(op) || u.assetState === "protected" || u.value < protectBelowSats) {
              frozenOutpoints.push({
                mnemonicIndex: mi + 1,
                type,
                accountIndex: i,
                address: key.address,
                txid: u.txid,
                vout: u.vout,
                value: u.value,
                state: excludeSet.has(op) || u.assetState === "protected" ? "protected" : "unknown",
                reason:
                  u.assetReason ??
                  (excludeSet.has(op) ? "在 --exclude-utxo 人工冻结名单中" : `金额 ${u.value} sats < 保护线 ${protectBelowSats} sats`),
              });
            }
          }
          plans.push({
            mnemonicIndex: mi + 1,
            type,
            accountIndex: i,
            address: key.address,
            totalIn,
            utxos: rawUtxos.length,
            fee: 0,
            sendAmount: 0,
            vsize: 0,
            txid: "",
            hex: "",
            skipped: `构造失败：${e instanceof Error ? e.message : String(e)}`,
          });
        }
      }
    }
  }

  const payable = plans.filter((p) => !p.skipped);
  const totalFee = payable.reduce((s, p) => s + p.fee, 0);
  const totalSend = payable.reduce((s, p) => s + p.sendAmount, 0);

  let broadcast = false;
  const broadcastTxs: { txid: string; status: string }[] = [];
  if (flags.broadcast && payable.length > 0) {
    const summary = `即将广播 ${payable.length} 笔，合计发送 ${totalSend} sats（${(totalSend / 1e8).toFixed(8)} BTC），手续费 ${totalFee} sats，目标地址 ${flags.to}（${network}）`;
    const ok = await prompts.confirmBroadcast(summary);
    if (!ok) throw new Error("已取消：没有广播任何交易");
    broadcast = true;
    for (const p of payable) {
      // 逐笔保护：任何一笔失败都不能让前面的结果丢掉
      try {
        const txid = await broadcastTx(p.hex, network);
        let status = "已提交";
        for (let i = 0; i < 6; i++) {
          const st = await txStatus(txid, network);
          if (st.found) {
            status = st.confirmed ? "已确认" : "已进 mempool";
            break;
          }
          await new Promise((r) => setTimeout(r, 3000));
        }
        broadcastTxs.push({ txid, status });
      } catch (e) {
        broadcastTxs.push({
          txid: p.txid,
          status: `⚠️ 广播未确认：${e instanceof Error ? e.message.slice(0, 140) : String(e)}（本地 txid，可能已上链，请先查浏览器勿直接重建重播）`,
        });
      }
    }
  }

  return {
    network,
    to: flags.to,
    feeRate,
    feeRateSource,
    protectBelowSats,
    allowUnverifiedTaproot,
    broadcast,
    plans,
    frozenOutpoints,
    broadcastTxs,
    invalidLines,
  };
}

/** 人类可读输出 */
export function renderSweepBtc(r: SweepBtcResult): string {
  const lines: string[] = [];
  lines.push(`🟠 BTC 归集${r.broadcast ? "（已广播）" : "（预演，未广播）"}`);
  lines.push(`网络 ${r.network} · 目标 ${r.to} · 费率 ${r.feeRate} sat/vB（${r.feeRateSource}）`);
  lines.push("提示：普通资产推荐归集到新建多链自托管安全钱包（如 OKX Web3），不建议直接填交易所充值地址。");
  lines.push("");
  const payable = r.plans.filter((p) => !p.skipped);
  if (r.plans.length === 0) {
    lines.push("扫过的地址里没有可花的 UTXO。");
  }
  if (r.invalidLines > 0) {
    lines.push(`（另外跳过了 ${r.invalidLines} 行不像助记词的内容：中文标注、地址等）`);
  }
  for (const p of r.plans) {
    lines.push(`● #${p.mnemonicIndex} ${p.type} index=${p.accountIndex}`);
    lines.push(`  ${p.address}`);
    if (p.skipped) {
      lines.push(`  ⏭ ${p.skipped}`);
    } else {
      lines.push(
        `  输入 ${p.utxos} 个 / ${p.totalIn} sats → 发送 ${p.sendAmount} sats（${(p.sendAmount / 1e8).toFixed(8)} BTC），手续费 ${p.fee} sats（${p.vsize} vB）`,
      );
      if (p.droppedInputs) {
        lines.push(`  跳过 ${p.droppedInputs} 个不值得花的输入（${p.droppedSats} sats 留在链上，花它比它还贵）`);
      }
      if (p.protectedInputs && p.protectedInputs > 0) {
        lines.push(
          `  🛡️ 本地址保护性隔离 ${p.protectedInputs} 个 UTXO（共 ${p.protectedSats ?? 0} sats，阈值 <${r.protectBelowSats} sats 或命中本地资产规则）`,
        );
      }
      lines.push(`  本地 txid: ${p.txid}`);
    }
    lines.push("");
  }

  if (r.frozenOutpoints.length > 0) {
    lines.push(`🛡️ 铭文 / 符文隔离清单（共 ${r.frozenOutpoints.length} 个 UTXO，已冻结、未并入普通归集）：`);
    for (const f of r.frozenOutpoints) {
      lines.push(`  • [${f.state}] #${f.mnemonicIndex} ${f.type}[${f.accountIndex}] ${f.txid}:${f.vout} (${f.value} sats)`);
      lines.push(`    └ ${f.reason}`);
    }
    lines.push(
      "  建议：请勿用普通归集强行合并或直接充交易所；如需保留/处置，请用支持 Ordinals/Runes 的自托管钱包（如 UniSat / Xverse）逐笔转入新建独立铭文钱包。",
    );
    lines.push("");
  }

  const totalIn = payable.reduce((s, p) => s + p.totalIn, 0);
  const totalFee = payable.reduce((s, p) => s + p.fee, 0);
  const totalSend = payable.reduce((s, p) => s + p.sendAmount, 0);
  if (payable.length > 0) {
    lines.push(
      `合计：${payable.length} 笔，输入 ${totalIn} sats，发送 ${(totalSend / 1e8).toFixed(8)} BTC，手续费 ${totalFee} sats（费率 ${r.feeRate} sat/vB）`,
    );
    if (!r.broadcast) lines.push("确认无误后加 --broadcast 才会真的发出去。");
  }
  for (const t of r.broadcastTxs) lines.push(`✅ 已广播 ${t.txid}（${t.status}）`);
  return lines.join("\n");
}
