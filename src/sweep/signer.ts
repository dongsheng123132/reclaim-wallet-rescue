// 本地离线签名器 —— "秒集"的心脏（审计面最小化版）
//
// 安全模型（信任根基，见 PRINCIPLES.md）：
//   · 【只依赖 noble/scure 两个业界最小、被反复审计的密码学库，不 import viem、不 import 任何网络库】
//     —— 碰私钥的全部代码(derive/vault/signer)现在只依赖 noble/scure/node，一个下午能读完。
//   · 助记词/私钥只在内存经过；本模块不落盘、不上报、无遥测。
//   · 只负责【构造 + 签名】EIP-1559 交易，产出可广播的原始交易；是否广播由上层在用户同意下进行。
//
// 交易序列化(RLP + EIP-1559)为手写实现，正确性由「对拍测试」保证：对相同输入，
// 本签名器产出与 viem 字节完全一致（见 test/signer.test.ts）。

import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { bytesToHex, hexToBytes, utf8ToBytes, concatBytes } from "@noble/hashes/utils";
import {
  evmPrivateKeyFromMnemonic,
  hexPrivkeyToBytes,
  wifToBytes,
  ethAddressFromPubUncompressed,
  type EvmVariant,
} from "../core/derive.js";
import { detect } from "../core/format.js";

export type Hex = `0x${string}`;

export interface EvmAccount {
  address: Hex;
  privateKey: Uint8Array;
}

/** 交易费用/序号参数（由上层按链上状态填入；本模块不联网获取） */
export interface TxParams {
  chainId: number;
  nonce: number;
  gas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
}

export interface AccountOptions {
  /** 账户序号（同一助记词的第几个钱包，默认 0） */
  index?: number;
  /** EVM 派生路径变体 standard/ledger（仅对助记词有效） */
  variant?: EvmVariant;
}

/** 从助记词或私钥得到本地签名账户（助记词可指定账户序号与路径变体） */
export function accountFromSecret(secret: string, opts: AccountOptions = {}): EvmAccount {
  const d = detect(secret);
  let priv: Uint8Array;
  if (d.kind === "mnemonic-valid") priv = evmPrivateKeyFromMnemonic(secret.trim(), opts.index ?? 0, opts.variant ?? "standard");
  else if (d.kind === "privkey-hex") priv = hexPrivkeyToBytes(secret);
  else if (d.kind === "privkey-wif") priv = wifToBytes(secret);
  else if (d.kind === "mnemonic-scrambled") throw new Error("助记词顺序可能被打乱，请先用 recover 还原");
  else throw new Error(`无法从该输入取得签名账户：${d.note}`);
  const pub = secp256k1.getPublicKey(priv, false); // 非压缩公钥
  return { address: ethAddressFromPubUncompressed(pub) as Hex, privateKey: priv };
}

// ---------- RLP 编码（最小实现） ----------
type RlpInput = Uint8Array | RlpInput[];

function bigintToBytes(v: bigint): Uint8Array {
  if (v < 0n) throw new Error("不支持负数");
  if (v === 0n) return new Uint8Array(0); // RLP 里 0 = 空串
  let hex = v.toString(16);
  if (hex.length % 2) hex = "0" + hex;
  return hexToBytes(hex);
}

function encodeLength(len: number, offset: number): Uint8Array {
  if (len < 56) return Uint8Array.of(offset + len);
  const lenBytes = bigintToBytes(BigInt(len));
  return concatBytes(Uint8Array.of(offset + 55 + lenBytes.length), lenBytes);
}

function rlp(item: RlpInput): Uint8Array {
  if (item instanceof Uint8Array) {
    if (item.length === 1 && item[0] < 0x80) return item;
    return concatBytes(encodeLength(item.length, 0x80), item);
  }
  const payload = concatBytes(...item.map(rlp));
  return concatBytes(encodeLength(payload.length, 0xc0), payload);
}

function addrBytes(a: string): Uint8Array {
  const h = a.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(h)) throw new Error(`非法地址: ${a}`);
  return hexToBytes(h);
}

function to32(v: bigint): Uint8Array {
  const b = bigintToBytes(v);
  const out = new Uint8Array(32);
  out.set(b, 32 - b.length);
  return out;
}

// ---------- EIP-1559 签名 ----------
interface Tx1559 {
  chainId: number;
  nonce: number;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  gas: bigint;
  to: string;
  value: bigint;
  data: Uint8Array;
}

function signTx1559(priv: Uint8Array, t: Tx1559): Hex {
  const base: RlpInput[] = [
    bigintToBytes(BigInt(t.chainId)),
    bigintToBytes(BigInt(t.nonce)),
    bigintToBytes(t.maxPriorityFeePerGas),
    bigintToBytes(t.maxFeePerGas),
    bigintToBytes(t.gas),
    addrBytes(t.to),
    bigintToBytes(t.value),
    t.data,
    [], // accessList 空
  ];
  const unsigned = concatBytes(Uint8Array.of(0x02), rlp(base));
  const hash = keccak_256(unsigned);
  const sig = secp256k1.sign(hash, priv); // RFC6979 确定性 + lowS（EIP-1559 要求）
  const signed = concatBytes(
    Uint8Array.of(0x02),
    rlp([...base, bigintToBytes(BigInt(sig.recovery)), bigintToBytes(sig.r), bigintToBytes(sig.s)]),
  );
  return ("0x" + bytesToHex(signed)) as Hex;
}

const TRANSFER_SELECTOR = keccak_256(utf8ToBytes("transfer(address,uint256)")).slice(0, 4);

/** ERC20 transfer 的 calldata */
export function erc20TransferData(to: string, amount: bigint): Hex {
  const addr32 = new Uint8Array(32);
  addr32.set(addrBytes(to), 12);
  return ("0x" + bytesToHex(concatBytes(TRANSFER_SELECTOR, addr32, to32(amount)))) as Hex;
}

/** 签名一笔原生币转账 -> 原始已签名交易(0x...) */
export async function signNativeTransfer(account: EvmAccount, to: string, valueWei: bigint, p: TxParams): Promise<Hex> {
  return signTx1559(account.privateKey, {
    chainId: p.chainId,
    nonce: p.nonce,
    maxPriorityFeePerGas: p.maxPriorityFeePerGas,
    maxFeePerGas: p.maxFeePerGas,
    gas: p.gas,
    to,
    value: valueWei,
    data: new Uint8Array(0),
  });
}

/** 签名一笔 ERC20 transfer -> 原始已签名交易(0x...) */
export async function signErc20Transfer(account: EvmAccount, token: string, to: string, amount: bigint, p: TxParams): Promise<Hex> {
  const addr32 = new Uint8Array(32);
  addr32.set(addrBytes(to), 12);
  const data = concatBytes(TRANSFER_SELECTOR, addr32, to32(amount));
  return signTx1559(account.privateKey, {
    chainId: p.chainId,
    nonce: p.nonce,
    maxPriorityFeePerGas: p.maxPriorityFeePerGas,
    maxFeePerGas: p.maxFeePerGas,
    gas: p.gas,
    to: token,
    value: 0n,
    data,
  });
}
