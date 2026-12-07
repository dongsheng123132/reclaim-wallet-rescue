// BTC 归集：密钥推导 + 交易构造 + 签名 —— 冷侧（不 import 任何网络模块）。
//
// 为什么单独一套：项目的 sweep 只有 EVM（EIP-1559）。BTC 要动的是 UTXO，
// 一笔交易可能花多个输入，还要处理 3 种地址形态（taproot / nested / segwit）——
// 这些跟 EVM 的账户模型完全是两套东西，混在一起会写出"看起来能跑"的错交易。
//
// 设计上守四条：
//   1. 归集只发 **一个** 输出（全部金额减手续费），不生成找零 → 不会留下尘埃找零；
//   2. 手续费用"先签一次量 vsize、再回填金额重签"的单调收敛方式算实数，并在签名后反序列化断言金额守恒；
//   3. 铭文/符文隔离：Ordinals 按 FIFO 分配聪（手续费吃掉的尾部聪可能含铭文）；Runes 普通转账虽按规则
//      落到首个非 OP_RETURN 输出、仅畸形 Runestone/cenotaph 或无普通输出时才销毁，但混入普通归集仍会
//      造成资产错配或丢失。本地特征（ord reveal 信封 / Runestone OP_RETURN OP_13）只能**增加怀疑（冻结）**，
//      绝不能当作"未检出即干净"的证明；
//   4. 默认只构造不广播（调用方必须显式 broadcast），和项目 EVM sweep 的口径一致。

import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import { NETWORK, RawTx, TEST_NETWORK, Transaction, p2sh, p2tr, p2wpkh } from "@scure/btc-signer";
import { hexToBytes } from "@noble/hashes/utils";

export type BtcAddressType = "taproot" | "nested" | "segwit";
export type BtcNetwork = "mainnet" | "testnet";
export type OutpointAssetState = "verified-clean" | "protected" | "unknown";

/** 归集覆盖面：三种最常见的地址形态（legacy 1… 不自动扫，除非显式指定） */
export const BTC_SWEEP_TYPES: BtcAddressType[] = ["taproot", "nested", "segwit"];

export function btcNetwork(network: BtcNetwork) {
  return network === "testnet" ? TEST_NETWORK : NETWORK;
}

/** BIP44 币种号：主网 0'，测试网 1'；purpose：84=segwit 49=nested 86=taproot */
export function btcPath(type: BtcAddressType, index: number, network: BtcNetwork): string {
  const coin = network === "testnet" ? 1 : 0;
  const purpose = type === "taproot" ? 86 : type === "nested" ? 49 : 84;
  return `m/${purpose}'/${coin}'/0'/0/${index}`;
}

export interface BtcKey {
  type: BtcAddressType;
  index: number;
  path: string;
  address: string;
  script: Uint8Array;
  publicKey: Uint8Array;
  privateKey: Uint8Array;
  /** taproot 签名要在输入里带内部键 */
  tapInternalKey?: Uint8Array;
  /** nested（P2SH-P2WPKH）签名要在输入里带 redeemScript，否则 sh 输入签不出来 */
  redeemScript?: Uint8Array;
}

/**
 * 助记词 + 形态 + 序号 → 可签名的 BTC 密钥。
 * 推导路径与 Sparrow / Ledger / Trezor 的默认一致，地址应当能与钱包软件对上。
 */
export function deriveBtcKey(
  mnemonic: string,
  type: BtcAddressType,
  index: number,
  network: BtcNetwork = "mainnet",
): BtcKey {
  const seed = mnemonicToSeedSync(mnemonic.trim());
  const path = btcPath(type, index, network);
  const node = HDKey.fromMasterSeed(seed).derive(path);
  if (!node.publicKey || !node.privateKey) throw new Error(`BTC 推导失败：${path} 拿不到密钥`);
  const net = btcNetwork(network);

  let payment: { address?: string; script: Uint8Array; redeemScript?: Uint8Array };
  let tapInternalKey: Uint8Array | undefined;
  let redeemScript: Uint8Array | undefined;
  if (type === "taproot") {
    // BIP86：内部键是 x-only 公钥（33 字节压缩公钥去掉前缀）
    tapInternalKey = node.publicKey.slice(1, 33);
    payment = p2tr(tapInternalKey, undefined, net);
  } else if (type === "nested") {
    payment = p2sh(p2wpkh(node.publicKey, net), net);
    redeemScript = payment.redeemScript;
  } else {
    payment = p2wpkh(node.publicKey, net);
  }
  if (!payment.address) throw new Error(`BTC 推导失败：${type} index=${index} 没有地址`);

  return {
    type,
    index,
    path,
    address: payment.address,
    script: payment.script,
    publicKey: node.publicKey,
    privateKey: node.privateKey,
    tapInternalKey,
    redeemScript,
  };
}

/** UTXO（sats） */
export interface BtcUtxo {
  txid: string;
  vout: number;
  value: number;
  /** 可选：前序原始交易（用于本地检测 ord reveal / Runestone 特征，仅增加怀疑、不证明干净） */
  rawTx?: string | Uint8Array;
  /** 可选：调用方已知的资产标记（protected 一律冻结，即使 --protect-below 0 也不得绕过） */
  assetState?: OutpointAssetState;
  assetReason?: string;
}

export interface ProtectedOutpoint {
  txid: string;
  vout: number;
  value: number;
  state: "protected" | "unknown";
  reason: string;
}

export interface RawTxAssetMarkers {
  hasOrdEnvelope: boolean;
  hasRunestone: boolean;
  reasons: string[];
}

// OP_FALSE(0x00) OP_IF(0x63) OP_PUSHBYTES_3(0x03) "ord"(0x6f 0x72 0x64)
const ORD_ENVELOPE_MARKER = new Uint8Array([0x00, 0x63, 0x03, 0x6f, 0x72, 0x64]);

function containsBytes(haystack: Uint8Array, needle: Uint8Array): boolean {
  if (needle.length === 0 || haystack.length < needle.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
    for (let j = 0; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

/**
 * 本地解析前序 BTC 原始交易，检查是否带 Ordinals reveal 信封或 Runes Runestone 输出。
 * 重要边界：
 *   - 命中 → 可作为保守冻结依据（protected）；
 *   - 未命中 ≠ 安全！转手后的铭文无 reveal 信封，Runes 普通转移也可能无 Runestone。
 */
export function inspectBtcRawTxMarkers(rawTx: string | Uint8Array): RawTxAssetMarkers {
  const bytes =
    rawTx instanceof Uint8Array
      ? rawTx
      : hexToBytes(String(rawTx).trim().replace(/^0x/i, ""));
  const decoded = RawTx.decode(bytes);
  let hasRunestone = false;
  let hasOrdEnvelope = false;

  for (const out of decoded.outputs) {
    // Runestone: OP_RETURN (0x6a) OP_13 (0x5d) 开头
    if (out.script.length >= 2 && out.script[0] === 0x6a && out.script[1] === 0x5d) {
      hasRunestone = true;
      break;
    }
  }
  if (decoded.witnesses) {
    outer: for (const stack of decoded.witnesses) {
      for (const item of stack) {
        if (containsBytes(item, ORD_ENVELOPE_MARKER)) {
          hasOrdEnvelope = true;
          break outer;
        }
      }
    }
  }
  const reasons: string[] = [];
  if (hasOrdEnvelope) reasons.push("前序交易 witness 含 Ordinals reveal 信封（0063036f7264）");
  if (hasRunestone) reasons.push("前序交易含 Runes Runestone 输出（OP_RETURN OP_13 / 6a5d）");
  return { hasOrdEnvelope, hasRunestone, reasons };
}

export interface SweepTx {
  hex: string;
  /** 虚拟字节数（签名后的实际值） */
  vsize: number;
  /** 手续费（sats） */
  fee: number;
  /** 输入合计（sats） */
  totalIn: number;
  /** 实际打给目标地址的金额（sats） */
  sendAmount: number;
  inputCount: number;
  /** 被跳过的"不值得花"的输入个数（花它比它还贵） */
  droppedInputs: number;
  /** 被跳过的输入合计金额 */
  droppedSats: number;
  /** 被"铭文/符文保护或人工冻结"跳过的输入个数与金额 */
  protectedInputs: number;
  protectedSats: number;
  /** 被隔离冻结的具体 outpoint 清单（供导出给 UniSat / Xverse 处理） */
  protectedOutpoints: ProtectedOutpoint[];
  /** 交易 id（本地算出来，未广播也能对账） */
  txid: string;
}

/** 一次构造+签名（不广播）。金额由调用方给，这里只负责把交易做出来。 */
function buildOnce(key: BtcKey, utxos: BtcUtxo[], to: string, sendAmount: number, network: BtcNetwork): Transaction {
  const net = btcNetwork(network);
  const tx = new Transaction();
  for (const u of utxos) {
    tx.addInput({
      txid: hexToBytes(u.txid),
      index: u.vout,
      witnessUtxo: { script: key.script, amount: BigInt(u.value) },
      ...(key.tapInternalKey ? { tapInternalKey: key.tapInternalKey } : {}),
      ...(key.redeemScript ? { redeemScript: key.redeemScript } : {}),
    });
  }
  tx.addOutputAddress(to, BigInt(sendAmount), net);
  for (let i = 0; i < tx.inputsLength; i++) tx.signIdx(key.privateKey, i);
  tx.finalize();
  return tx;
}

/**
 * 构造一笔归集交易：把获准使用的 utxos 全部花掉，只发一个输出给 `to`，手续费从余额里扣。
 * 手续费按**签名后的真实 vsize** × feeRate 单调收敛计算（最多 6 轮），不是估算公式。
 */
export function buildSweepTx(params: {
  key: BtcKey;
  utxos: BtcUtxo[];
  to: string;
  feeRate: number;
  network?: BtcNetwork;
  /** 低于这个金额的 UTXO 视为可能是铭文/符文邮资，默认不花（默认 1000 sats；传 0 仅关闭金额启发式，不绕过资产标记/冻结名单） */
  protectBelowSats?: number;
  /** 手动冻结名单（形如 txid:vout，不区分大小写） */
  excludeOutpoints?: Iterable<string>;
  /** 是否允许在无权威 ord/runes 索引时花费未验证的 Taproot UTXO（冷库构建器默认 true 兼容单测；CLI 默认 false 即 fail-closed） */
  allowUnverifiedTaproot?: boolean;
}): SweepTx {
  const { key, to, feeRate } = params;
  let { utxos } = params;
  const network = params.network ?? "mainnet";
  if (utxos.length === 0) throw new Error("没有可花的 UTXO");
  if (!Number.isFinite(feeRate) || feeRate < 1) {
    throw new Error(`--fee-rate 必须是 ≥1 的数（sat/vB，低于 1 会被节点 min-relay 拒收），收到 ${feeRate}`);
  }

  // 去重 outpoint，防止重复输入导致金额虚高或签名异常
  const seenOutpoints = new Set<string>();
  for (const u of utxos) {
    const op = `${u.txid.trim().toLowerCase()}:${u.vout}`;
    if (seenOutpoints.has(op)) throw new Error(`检测到重复 UTXO 输入：${op}`);
    seenOutpoints.add(op);
  }

  const excluded = new Set<string>();
  if (params.excludeOutpoints) {
    for (const raw of params.excludeOutpoints) {
      const clean = raw.trim().toLowerCase();
      if (clean) excluded.add(clean);
    }
  }

  // nested（P2SH-P2WPKH）实际约 91 vB；taproot key-path ~57.5，segwit P2WPKH ~68。
  const perInputVb = key.type === "taproot" ? 58 : key.type === "nested" ? 92 : 68;
  const minInputValue = Math.ceil(perInputVb * feeRate);

  const protectBelow = params.protectBelowSats ?? 1000;
  if (!Number.isInteger(protectBelow) || protectBelow < 0) {
    throw new Error(`--protect-below 必须是非负整数（sats），收到 ${protectBelow}`);
  }
  const allowUnverifiedTaproot = params.allowUnverifiedTaproot ?? true;

  const protectedOutpoints: ProtectedOutpoint[] = [];
  const afterProtect: BtcUtxo[] = [];

  for (const u of utxos) {
    const op = `${u.txid.trim().toLowerCase()}:${u.vout}`;
    // 1) 手动冻结名单 / 显式 protected 标记：永远冻结，--protect-below 0 不可绕过
    if (excluded.has(op)) {
      protectedOutpoints.push({
        txid: u.txid,
        vout: u.vout,
        value: u.value,
        state: "protected",
        reason: "在 --exclude-utxo 人工冻结名单中",
      });
      continue;
    }
    if (u.assetState === "protected") {
      protectedOutpoints.push({
        txid: u.txid,
        vout: u.vout,
        value: u.value,
        state: "protected",
        reason: u.assetReason ?? "已标记为受保护资产",
      });
      continue;
    }
    // 2) 本地前序 rawTx 特征检测（仅增加怀疑，不能证明干净；--protect-below 0 不可绕过）
    if (u.rawTx) {
      try {
        const markers = inspectBtcRawTxMarkers(u.rawTx);
        if (markers.hasOrdEnvelope || markers.hasRunestone) {
          protectedOutpoints.push({
            txid: u.txid,
            vout: u.vout,
            value: u.value,
            state: "protected",
            reason: markers.reasons.join("；"),
          });
          continue;
        }
      } catch {
        // 前序交易解析失败按未知保守冻结
        protectedOutpoints.push({
          txid: u.txid,
          vout: u.vout,
          value: u.value,
          state: "unknown",
          reason: "前序原始交易解析失败，按未知资产保守冻结",
        });
        continue;
      }
    }
    // 3) Taproot fail-closed（无权威 ord/runes 索引且未标记 verified-clean 时默认冻结）
    if (key.type === "taproot" && !allowUnverifiedTaproot && u.assetState !== "verified-clean") {
      protectedOutpoints.push({
        txid: u.txid,
        vout: u.vout,
        value: u.value,
        state: "unknown",
        reason: "Taproot UTXO 未经 ord/runes 索引核验（默认 fail-closed 隔离；建议在 UniSat/Xverse 处理，或确认无资产后加 --allow-unverified-taproot）",
      });
      continue;
    }
    // 4) 金额启发式保护（默认 < 1000 sats）
    if (u.value < protectBelow) {
      protectedOutpoints.push({
        txid: u.txid,
        vout: u.vout,
        value: u.value,
        state: "unknown",
        reason: `金额 ${u.value} sats 低于启发式保护线 ${protectBelow} sats（疑似邮资/尘埃）`,
      });
      continue;
    }
    afterProtect.push(u);
  }

  const protectedInputs = protectedOutpoints.length;
  const protectedSats = protectedOutpoints.reduce((s2, u) => s2 + u.value, 0);

  const usable = afterProtect.filter((u) => u.value > minInputValue);
  const droppedInputs = afterProtect.length - usable.length;
  const droppedSats = afterProtect.reduce((s, u) => s + u.value, 0) - usable.reduce((s, u) => s + u.value, 0);
  if (usable.length === 0) {
    throw new Error(
      `没有可花的 UTXO：${utxos.length} 个里 ${protectedInputs} 个被资产保护/冻结跳过，其余都小于 ${minInputValue} sats 的输入成本`,
    );
  }
  utxos = usable;
  const totalIn = utxos.reduce((s, u) => s + u.value, 0);

  // 先按一个保守初值构造，再用历史最大真实 vsize 单调回填，迭代到"手续费足够"为止
  let fee = Math.ceil((utxos.length * perInputVb + 40) * feeRate);
  let tx: Transaction | undefined;
  let sendAmount = 0;
  let feeUsed = fee;
  let maxSeenVsize = 0;
  let converged = false;
  for (let round = 0; round < 6; round++) {
    sendAmount = totalIn - fee;
    if (sendAmount <= 0) throw new Error(`余额 ${totalIn} sats 不够付手续费 ${fee} sats`);
    tx = buildOnce(key, utxos, to, sendAmount, network);
    feeUsed = fee;
    if (tx.vsize > maxSeenVsize) maxSeenVsize = tx.vsize;
    const need = Math.ceil(maxSeenVsize * feeRate);
    if (need <= feeUsed) {
      converged = true;
      break;
    }
    fee = need;
  }
  if (!tx) throw new Error("交易构造失败");
  if (!converged) {
    throw new Error(
      `手续费未收敛（6 轮）：${tx.vsize} vB × ${feeRate} sat/vB 需要 ${Math.ceil(tx.vsize * feeRate)}，最后一次只给了 ${feeUsed}；请调高 --fee-rate 或减少输入`,
    );
  }
  const finalNeed = Math.ceil(tx.vsize * feeRate);
  if (finalNeed > feeUsed) {
    throw new Error(`手续费自检失败：需要 ${finalNeed} sats，实际 ${feeUsed}`);
  }
  // 反序列化二次断言金额守恒：输入合计 − 唯一输出 === feeUsed
  const decodedFinal = RawTx.decode(hexToBytes(tx.hex));
  if (decodedFinal.outputs.length !== 1) {
    throw new Error(`最终交易输出数异常：期望 1，实际 ${decodedFinal.outputs.length}`);
  }
  const actualSend = Number(decodedFinal.outputs[0].amount);
  if (actualSend !== sendAmount || totalIn - actualSend !== feeUsed) {
    throw new Error(`金额守恒自检失败：totalIn=${totalIn}，out=${actualSend}，fee=${feeUsed}`);
  }

  fee = feeUsed;
  const vsize = tx.vsize;
  const txid = tx.id;
  return {
    hex: tx.hex,
    vsize,
    fee,
    totalIn,
    sendAmount,
    inputCount: utxos.length,
    droppedInputs,
    droppedSats,
    protectedInputs,
    protectedSats,
    protectedOutpoints,
    txid,
  };
}

/** 灰尘线：低于这个金额的 UTXO 单独花不划算（默认 546 sats，P2PKH 标准值） */
export const BTC_DUST_SATS = 546;
