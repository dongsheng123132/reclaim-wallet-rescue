// Dogecoin 归集：构造 + 签名（冷侧）。只做纯计算，不联网。
//
// DOGE 是 UTXO 链、P2PKH legacy 脚本（OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG），
// 签名用 ECDSA SIGHASH_ALL，和 BTC 的 legacy 输入一样；区别只在地址编码的版本字节（0x1e）。
//
// 安全红线（agy + codex-sol 2026-12-02 联合审查）：
//   Legacy ECDSA SIGHASH 不把输入金额签进 sighash，绝不允许使用 allowLegacyWitnessUtxo 盲信第三方 API 金额。
//   每个输入必须提供完整前序原始交易（nonWitnessUtxo）：
//     1. 本地校验 reverse(sha256d(rawTx)) === txid；
//     2. 解析真实输出，校验 vout 边界、输出脚本 === 来源地址脚本；
//     3. 校验 privkey 推导的公钥 HASH160 === 来源地址；
//     4. 若调用方传入 API 报告的 value，必须与 rawTx 真实输出金额完全相等，不符直接拒签；
//     5. 金额全程使用 bigint，签名后反序列化二次断言 输入 − 输出 === 手续费。

import { RawTx, Transaction } from "@scure/btc-signer";
import { HDKey } from "@scure/bip32";
import { mnemonicToSeedSync } from "@scure/bip39";
import { secp256k1 } from "@noble/curves/secp256k1";
import { sha256 } from "@noble/hashes/sha256";
import { ripemd160 } from "@noble/hashes/ripemd160";
import { hexToBytes, bytesToHex, concatBytes } from "@noble/hashes/utils";
import { base58 } from "@scure/base";
import { DOGE_VERSION, dogePath } from "../core/doge.js";

const OP_DUP = 0x76;
const OP_HASH160 = 0xa9;
const OP_EQUALVERIFY = 0x88;
const OP_CHECKSIG = 0xac;

/** DOGE 灰尘线（0.01 DOGE = 1,000,000 koinu）：低于此输出会被主网节点拒收或卡死 */
export const DOGE_DUST_KOINU = 1_000_000n;
/** DOGE 推荐费率（1000 koinu/B = 0.01 DOGE/kB） */
export const DOGE_DEFAULT_FEE_RATE = 1000;
/** DOGE 最低中继费率下限（100 koinu/B = 0.001 DOGE/kB） */
export const DOGE_MIN_FEE_RATE = 100;

/** P2PKH 锁定脚本：OP_DUP OP_HASH160 <hash160> OP_EQUALVERIFY OP_CHECKSIG */
export function p2pkhScript(hash160: Uint8Array): Uint8Array {
  return concatBytes(new Uint8Array([OP_DUP, OP_HASH160, 0x14]), hash160, new Uint8Array([OP_EQUALVERIFY, OP_CHECKSIG]));
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** 计算 legacy 交易的 txid（双 SHA-256 后反序 hex） */
export function legacyTxidFromRaw(raw: Uint8Array): string {
  const hash = sha256(sha256(raw));
  const rev = new Uint8Array(hash.length);
  for (let i = 0; i < hash.length; i++) rev[i] = hash[hash.length - 1 - i];
  return bytesToHex(rev);
}

/** DOGE 地址 → 输出脚本。0x1e=P2PKH（D 开头，普通钱包），0x16=P2SH（9/A 开头，交易所/多签常用） */
export function dogeAddressToScript(address: string): { script: Uint8Array; kind: "p2pkh" | "p2sh" } {
  const addr = address.trim();
  const raw = base58.decode(addr);
  if (raw.length !== 25) throw new Error(`DOGE 地址长度不对：${addr}`);
  const payload = raw.slice(0, 21);
  const checksum = raw.slice(21);
  if (bytesToHex(checksum) !== bytesToHex(sha256(sha256(payload)).slice(0, 4))) {
    throw new Error(`DOGE 地址校验和错误：${addr}`);
  }
  const version = payload[0];
  const h = payload.slice(1);
  if (version === DOGE_VERSION) return { script: p2pkhScript(h), kind: "p2pkh" };
  if (version === 0x16) {
    // P2SH：OP_HASH160 <20> OP_EQUAL
    return { script: concatBytes(new Uint8Array([0xa9, 0x14]), h, new Uint8Array([0x87])), kind: "p2sh" };
  }
  throw new Error(`不支持的 DOGE 地址版本 0x${version.toString(16)}（支持 0x1e P2PKH / 0x16 P2SH）：${addr}`);
}

/** DOGE 地址 → hash160（P2PKH，同时校验 base58check 与版本字节） */
export function dogeAddressToHash160(address: string): Uint8Array {
  const raw = base58.decode(address.trim());
  if (raw.length !== 25) throw new Error(`DOGE 地址长度不对：${address}`);
  const payload = raw.slice(0, 21);
  const checksum = raw.slice(21);
  const expect = sha256(sha256(payload)).slice(0, 4);
  if (bytesToHex(checksum) !== bytesToHex(expect)) throw new Error(`DOGE 地址校验和错误：${address}`);
  if (payload[0] !== DOGE_VERSION) {
    throw new Error(`不是 DOGE 主网 P2PKH 地址（版本字节 0x${payload[0].toString(16)}，要 0x1e）：${address}`);
  }
  return payload.slice(1);
}

/** 助记词 + index → DOGE 私钥（32 字节） */
export function dogePrivkeyFromMnemonic(mnemonic: string, index = 0): Uint8Array {
  const seed = mnemonicToSeedSync(mnemonic.trim());
  const node = HDKey.fromMasterSeed(seed).derive(dogePath(index));
  if (!node.privateKey) throw new Error(`DOGE 推导失败：m/44'/3'/0'/0/${index}`);
  return node.privateKey;
}

export interface DogeUtxo {
  txid: string;
  vout: number;
  /** 完整前序原始交易（hex 字符串或字节数组），用于本地校验并作为 nonWitnessUtxo */
  rawTx: string | Uint8Array;
  /** 可选：API 报出的 koinu 金额；若提供则必须与 rawTx 真实输出完全一致，否则拒签 */
  value?: number | bigint;
}

export interface DogeSweepTx {
  hex: string;
  txid: string;
  vsize: number;
  fee: number;
  totalIn: number;
  sendAmount: number;
  /** 精确 bigint 口径（防止大额 DOGE 超过 Number.MAX_SAFE_INTEGER） */
  feeKoinu: bigint;
  totalInKoinu: bigint;
  sendAmountKoinu: bigint;
  inputCount: number;
}

function toRawBytes(rawTx: string | Uint8Array, label: string): Uint8Array {
  if (rawTx instanceof Uint8Array) {
    if (rawTx.length === 0) throw new Error(`${label} 的前序原始交易为空`);
    return rawTx;
  }
  const clean = String(rawTx ?? "").trim().replace(/^0x/i, "");
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(clean)) {
    throw new Error(`${label} 的前序原始交易不是合法十六进制`);
  }
  return hexToBytes(clean);
}

function parseExpectedKoinu(value: number | bigint, label: string): bigint {
  if (typeof value === "bigint") {
    if (value < 0n) throw new Error(`${label} 的 API 金额非法（负数）`);
    return value;
  }
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${label} 的 API 金额超出安全整数范围或非法：${String(value)}`);
  }
  return BigInt(value);
}

function toSafeNumber(v: bigint, label: string): number {
  if (v > BigInt(Number.MAX_SAFE_INTEGER) || v < 0n) {
    throw new Error(`${label} 超出 JS 安全整数范围：${v.toString()}`);
  }
  return Number(v);
}

/**
 * 本地校验前序原始交易：hash === txid、vout 存在、script 匹配来源地址、金额与 API 一致。
 */
export function verifyDogePrevTx(params: {
  txid: string;
  vout: number;
  rawTx: string | Uint8Array;
  expectedScript: Uint8Array;
  expectedValue?: number | bigint;
}): { rawBytes: Uint8Array; amount: bigint; normTxid: string } {
  const normTxid = params.txid.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(normTxid)) {
    throw new Error(`DOGE UTXO txid 格式非法：${params.txid}`);
  }
  if (!Number.isInteger(params.vout) || params.vout < 0) {
    throw new Error(`DOGE UTXO vout 非法：${params.vout}`);
  }
  const label = `${normTxid.slice(0, 10)}…:${params.vout}`;
  const rawBytes = toRawBytes(params.rawTx, label);

  const actualTxid = legacyTxidFromRaw(rawBytes);
  if (actualTxid !== normTxid) {
    throw new Error(`前序原始交易哈希不匹配：期望 ${normTxid}，实际 ${actualTxid}（拒绝签可能被篡改的输入）`);
  }

  let decoded: ReturnType<typeof RawTx.decode>;
  try {
    decoded = RawTx.decode(rawBytes);
  } catch (e) {
    throw new Error(`无法解析前序原始交易 ${label}：${e instanceof Error ? e.message : String(e)}`);
  }
  if (decoded.segwitFlag) {
    throw new Error(`DOGE 不支持 SegWit 前序交易：${label}`);
  }
  if (params.vout >= decoded.outputs.length) {
    throw new Error(`前序交易 ${label} 只有 ${decoded.outputs.length} 个输出，vout=${params.vout} 越界`);
  }
  const prevOut = decoded.outputs[params.vout];
  if (prevOut.amount <= 0n) {
    throw new Error(`前序输出 ${label} 金额非正：${prevOut.amount.toString()}`);
  }
  if (!bytesEqual(prevOut.script, params.expectedScript)) {
    throw new Error(`前序输出 ${label} 的锁定脚本不属于来源地址（拒绝签非本地址 UTXO）`);
  }
  if (params.expectedValue !== undefined) {
    const apiAmount = parseExpectedKoinu(params.expectedValue, label);
    if (apiAmount !== prevOut.amount) {
      throw new Error(
        `API 报告金额与链上原始交易不一致（${label}）：API=${apiAmount.toString()} koinu，rawTx=${prevOut.amount.toString()} koinu（疑似数据源错误/篡改，已拒签）`,
      );
    }
  }
  return { rawBytes, amount: prevOut.amount, normTxid };
}

/**
 * 构造一笔 DOGE 归集交易：花掉同一地址的全部 UTXO，只发一个输出给 `to`。
 * 每个输入强制通过 nonWitnessUtxo 校验前序原始交易，绝不使用 allowLegacyWitnessUtxo。
 * 手续费按签名后的真实 vsize × feeRate 单调收敛（最多 6 轮）。
 */
export function buildDogeSweepTx(params: {
  privkey: Uint8Array;
  /** 这些 UTXO 都属于 sourceAddress（同一把钥匙、同一个脚本），且必须带完整 rawTx */
  utxos: DogeUtxo[];
  sourceAddress: string;
  to: string;
  feeRate: number;
  /** 允许的最小输出金额（默认 DOGE 灰尘线 1,000,000 koinu = 0.01 DOGE） */
  minOutputKoinu?: bigint;
  /** 可选：绝对手续费上限（koinu），超过即拒签 */
  maxFeeKoinu?: bigint;
  /** 可选：手续费占发送额上限（如 0.25 表示 25%），超过即拒签 */
  maxFeeRatio?: number;
}): DogeSweepTx {
  const { privkey, utxos, sourceAddress, to, feeRate } = params;
  if (utxos.length === 0) throw new Error("没有可花的 UTXO");
  if (!Number.isFinite(feeRate) || feeRate <= 0) throw new Error(`手续费率必须为正（koinu/vB），收到 ${feeRate}`);

  const srcHash160 = dogeAddressToHash160(sourceAddress);
  const pubCompressed = secp256k1.getPublicKey(privkey, true);
  const keyHash160 = ripemd160(sha256(pubCompressed));
  if (!bytesEqual(keyHash160, srcHash160)) {
    throw new Error(`私钥与来源地址 ${sourceAddress} 不匹配，拒绝构造交易`);
  }

  const srcScript = p2pkhScript(srcHash160);
  // 目标可以是普通 P2PKH（D 开头）或 P2SH（9/A 开头）
  const dstScript = dogeAddressToScript(to).script;

  // 逐条验证前序原始交易并去重 outpoint
  const seenOutpoints = new Set<string>();
  const verified: { txid: string; vout: number; rawBytes: Uint8Array; amount: bigint }[] = [];
  let totalInKoinu = 0n;
  for (const u of utxos) {
    const v = verifyDogePrevTx({
      txid: u.txid,
      vout: u.vout,
      rawTx: u.rawTx,
      expectedScript: srcScript,
      expectedValue: u.value,
    });
    const outpoint = `${v.normTxid}:${u.vout}`;
    if (seenOutpoints.has(outpoint)) {
      throw new Error(`检测到重复 UTXO 输入：${outpoint}`);
    }
    seenOutpoints.add(outpoint);
    verified.push({ txid: v.normTxid, vout: u.vout, rawBytes: v.rawBytes, amount: v.amount });
    totalInKoinu += v.amount;
  }

  const minOut = params.minOutputKoinu ?? DOGE_DUST_KOINU;

  const buildOnce = (sendAmount: bigint) => {
    // 严格模式：不开启 allowLegacyWitnessUtxo，完全由 nonWitnessUtxo 驱动签名校验
    const tx = new Transaction();
    for (const u of verified) {
      tx.addInput({
        txid: hexToBytes(u.txid),
        index: u.vout,
        nonWitnessUtxo: u.rawBytes,
      });
    }
    tx.addOutput({ script: dstScript, amount: sendAmount });
    for (let i = 0; i < tx.inputsLength; i++) tx.signIdx(privkey, i);
    tx.finalize();
    return tx;
  };

  let feeKoinu = BigInt(Math.ceil((verified.length * 148 + 40) * feeRate));
  let tx: Transaction | undefined;
  let feeUsed = feeKoinu;
  let sendUsed = 0n;
  let maxSeenVsize = 0;
  let converged = false;

  for (let round = 0; round < 6; round++) {
    const send = totalInKoinu - feeKoinu;
    if (send <= 0n) throw new Error(`余额 ${totalInKoinu.toString()} koinu 不够付手续费 ${feeKoinu.toString()}`);
    tx = buildOnce(send);
    feeUsed = feeKoinu;
    sendUsed = send;
    if (tx.vsize > maxSeenVsize) maxSeenVsize = tx.vsize;
    const need = BigInt(Math.ceil(maxSeenVsize * feeRate));
    if (need <= feeUsed) {
      converged = true;
      break;
    }
    feeKoinu = need;
  }

  if (!tx) throw new Error("交易构造失败");
  if (!converged) {
    throw new Error(
      `手续费未收敛（6 轮）：${tx.vsize} vB × ${feeRate} koinu/vB 需要 ${Math.ceil(tx.vsize * feeRate)}，最后一次只给了 ${feeUsed.toString()}`,
    );
  }
  const finalNeed = BigInt(Math.ceil(tx.vsize * feeRate));
  if (finalNeed > feeUsed) {
    throw new Error(`手续费自检失败：需要 ${finalNeed.toString()} koinu，实际 ${feeUsed.toString()}`);
  }

  // 反序列化已签交易二次断言金额守恒（输入 − 输出 === 手续费，且输出脚本匹配目标地址）
  const decodedFinal = RawTx.decode(hexToBytes(tx.hex));
  if (decodedFinal.outputs.length !== 1) {
    throw new Error(`最终交易输出数异常：期望 1，实际 ${decodedFinal.outputs.length}`);
  }
  const actualOut = decodedFinal.outputs[0];
  if (!bytesEqual(actualOut.script, dstScript)) {
    throw new Error("最终交易输出脚本与目标地址不匹配");
  }
  if (actualOut.amount !== sendUsed || totalInKoinu - actualOut.amount !== feeUsed) {
    throw new Error(
      `金额守恒自检失败：totalIn=${totalInKoinu.toString()}，out=${actualOut.amount.toString()}，fee=${feeUsed.toString()}`,
    );
  }
  if (actualOut.amount < minOut) {
    throw new Error(
      `扣完手续费后剩余 ${actualOut.amount.toString()} koinu，低于 DOGE 灰尘线 ${minOut.toString()} koinu（0.01 DOGE）`,
    );
  }
  if (params.maxFeeKoinu !== undefined && feeUsed > params.maxFeeKoinu) {
    throw new Error(`手续费 ${feeUsed.toString()} koinu 超过上限 ${params.maxFeeKoinu.toString()} koinu`);
  }
  if (params.maxFeeRatio !== undefined && Number(feeUsed) / Number(actualOut.amount) > params.maxFeeRatio) {
    throw new Error(
      `手续费占比 ${((Number(feeUsed) / Number(actualOut.amount)) * 100).toFixed(1)}% 超过上限 ${(params.maxFeeRatio * 100).toFixed(0)}%`,
    );
  }

  return {
    hex: tx.hex,
    txid: tx.id,
    vsize: tx.vsize,
    fee: toSafeNumber(feeUsed, "fee"),
    totalIn: toSafeNumber(totalInKoinu, "totalIn"),
    sendAmount: toSafeNumber(actualOut.amount, "sendAmount"),
    feeKoinu: feeUsed,
    totalInKoinu,
    sendAmountKoinu: actualOut.amount,
    inputCount: verified.length,
  };
}
