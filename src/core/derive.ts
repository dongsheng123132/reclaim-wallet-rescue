// 多链地址推导 —— 100% 离线，无网络依赖
// ETH / BTC(segwit+legacy) / SOL，全部用纯 JS 的 noble/scure 密码学库

import { mnemonicToSeedSync, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { HDKey } from "@scure/bip32";
import { base58, bech32, bech32m } from "@scure/base";
import { keccak_256 } from "@noble/hashes/sha3";
import { sha256 } from "@noble/hashes/sha256";
import { ripemd160 } from "@noble/hashes/ripemd160";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils";
import { secp256k1 } from "@noble/curves/secp256k1";
import { ed25519 } from "@noble/curves/ed25519";
import { createHmac } from "node:crypto";
import type { DerivedAddresses, DerivedFromKey } from "./types.js";

// 标准派生路径（第一个账户第一个地址）
export const PATHS = {
  eth: "m/44'/60'/0'/0/0",
  btcSegwit: "m/84'/0'/0'/0/0",
  btcNested: "m/49'/0'/0'/0/0",
  btcTaproot: "m/86'/0'/0'/0/0",
  btcLegacy: "m/44'/0'/0'/0/0",
  sol: "m/44'/501'/0'/0'",
  cosmos: "m/44'/118'/0'/0/0",
} as const;

// 同一助记词按不同路径/序号派生多个账户（MetaMask/Ledger 等的多钱包来源）
export type EvmVariant = "standard" | "ledger";
/** EVM 路径：standard=MetaMask 等 m/44'/60'/0'/0/i；ledger=Ledger Live m/44'/60'/i'/0/0 */
export function evmPath(index: number, variant: EvmVariant = "standard"): string {
  return variant === "ledger" ? `m/44'/60'/${index}'/0/0` : `m/44'/60'/0'/0/${index}`;
}
export function btcSegwitPath(i: number): string { return `m/84'/0'/0'/0/${i}`; }
export function btcNestedPath(i: number): string { return `m/49'/0'/0'/0/${i}`; }
export function btcTaprootPath(i: number): string { return `m/86'/0'/0'/0/${i}`; }
export function btcLegacyPath(i: number): string { return `m/44'/0'/0'/0/${i}`; }
export function solPath(i: number): string { return `m/44'/501'/${i}'/0'`; }
export function cosmosPath(i: number): string { return `m/44'/118'/0'/0/${i}`; }

/** secp256k1 公钥 -> ETH 地址（EIP-55 校验和） */
export function ethAddressFromPubUncompressed(pubUncompressed: Uint8Array): string {
  // 去掉前缀 0x04，取 X||Y 共 64 字节做 keccak256
  const body = pubUncompressed.slice(1);
  const hash = keccak_256(body);
  const addr = hash.slice(-20);
  return toChecksumAddress(bytesToHex(addr));
}

function toChecksumAddress(lowerHexNo0x: string): string {
  const hash = bytesToHex(keccak_256(utf8ToBytes(lowerHexNo0x)));
  let out = "0x";
  for (let i = 0; i < lowerHexNo0x.length; i++) {
    out += parseInt(hash[i], 16) >= 8 ? lowerHexNo0x[i].toUpperCase() : lowerHexNo0x[i];
  }
  return out;
}

/** secp256k1 压缩公钥 -> BTC 原生隔离见证地址 (bc1q...) */
export function btcSegwitFromPubCompressed(pubCompressed: Uint8Array): string {
  const program = ripemd160(sha256(pubCompressed)); // 20 字节
  const words = [0, ...bech32.toWords(program)]; // witness v0 + program
  return bech32.encode("bc", words);
}

/** base58check：payload + 双 SHA-256 校验和前 4 字节 */
function base58checkEncode(payload: Uint8Array): string {
  const checksum = sha256(sha256(payload)).slice(0, 4);
  return base58.encode(concatBytes(payload, checksum));
}

/**
 * secp256k1 压缩公钥 -> BTC 嵌套隔离见证 P2SH-P2WPKH 地址 (3...)。
 * version 默认 0x05（主网 P2SH）；传 0x6f 可复现 BIP49 测试网向量。
 */
export function p2shP2wpkhAddress(pubCompressed: Uint8Array, version = 0x05): string {
  const keyHash = ripemd160(sha256(pubCompressed));
  const redeemScript = concatBytes(new Uint8Array([0x00, 0x14]), keyHash);
  const scriptHash = ripemd160(sha256(redeemScript));
  return base58checkEncode(concatBytes(new Uint8Array([version]), scriptHash));
}

/** secp256k1 压缩公钥 -> BIP49 主网嵌套隔离见证地址 (3...) */
export function btcNestedFromPubCompressed(pubCompressed: Uint8Array): string {
  return p2shP2wpkhAddress(pubCompressed, 0x05);
}

/** BIP340 tagged hash（TapTweak 用） */
function taggedHash(tag: string, msg: Uint8Array): Uint8Array {
  const tagHash = sha256(utf8ToBytes(tag));
  return sha256(concatBytes(tagHash, tagHash, msg));
}

/**
 * secp256k1 压缩公钥 -> BIP86 Taproot 地址 (bc1p...)。
 * BIP341：内部键按 x-only 约定取偶 y 点，再叠加 TapTweak 得到输出键。
 */
export function btcTaprootFromPubCompressed(pubCompressed: Uint8Array): string {
  const point = secp256k1.ProjectivePoint.fromHex(pubCompressed);
  const uncompressed = point.toRawBytes(false); // 0x04 || X(32) || Y(32)
  const internalKey = uncompressed.slice(1, 33);
  const evenPoint = (uncompressed[64] & 1) === 1 ? point.negate() : point;
  const tweak = taggedHash("TapTweak", internalKey);
  const outputKey = evenPoint
    .add(secp256k1.ProjectivePoint.fromPrivateKey(tweak))
    .toRawBytes(true)
    .slice(1);
  return bech32m.encode("bc", [1, ...bech32m.toWords(outputKey)]);
}

/**
 * secp256k1 压缩公钥 -> Cosmos 地址（bech32，默认 cosmos 前缀）。
 * Keplr 默认路径 m/44'/118'/0'/0/i；其它 Cosmos 链只改前缀，地址字节相同。
 */
export function cosmosAddressFromPubCompressed(
  pubCompressed: Uint8Array,
  prefix = "cosmos",
): string {
  const hash = ripemd160(sha256(pubCompressed));
  return bech32.encode(prefix, bech32.toWords(hash));
}

/** secp256k1 公钥（压缩或非压缩）-> BTC 传统地址 (1...) */
function btcLegacyFromPub(pub: Uint8Array): string {
  const h = ripemd160(sha256(pub));
  const payload = new Uint8Array(21);
  payload[0] = 0x00; // mainnet P2PKH version
  payload.set(h, 1);
  const checksum = sha256(sha256(payload)).slice(0, 4);
  const full = new Uint8Array(25);
  full.set(payload, 0);
  full.set(checksum, 21);
  return base58.encode(full);
}

/** secp256k1 压缩公钥 -> BTC 传统地址 (1...) */
export function btcLegacyFromPubCompressed(pubCompressed: Uint8Array): string {
  return btcLegacyFromPub(pubCompressed);
}

/**
 * secp256k1 **非压缩**公钥 -> BTC 传统地址 (1...)。
 * 非压缩 WIF（5 开头）对应的是这个地址，而不是压缩公钥推导出的那个。
 */
export function btcLegacyFromPubUncompressed(pubUncompressed: Uint8Array): string {
  return btcLegacyFromPub(pubUncompressed);
}

/** ed25519 私钥种子 -> Solana 地址 (base58) */
export function solAddressFromSeed(key32: Uint8Array): string {
  const pub = ed25519.getPublicKey(key32);
  return base58.encode(pub);
}

/** SLIP-0010 takes hardened child indices. The caller owns the returned key bytes. */
function solKeyFromSeed(seed: Uint8Array, index: number): Uint8Array {
  if (!Number.isInteger(index) || index < 0 || index >= 0x80000000) {
    throw new Error("--index 需要 0–2147483647 的整数");
  }
  let node = createHmac("sha512", "ed25519 seed").update(seed).digest();
  const data = Buffer.alloc(37);
  try {
    for (const part of solPath(index).split("/").slice(1)) {
      node.copy(data, 1, 0, 32);
      data.writeUInt32BE(Number(part.slice(0, -1)) + 0x80000000, 33);
      const child = createHmac("sha512", node.subarray(32)).update(data).digest();
      node.fill(0);
      node = child;
    }
    return Uint8Array.from(node.subarray(0, 32));
  } finally {
    data.fill(0);
    node.fill(0);
  }
}

export function mnemonicToSolKey(mnemonic: string, index = 0): Uint8Array {
  const normalized = normalizeMnemonic(mnemonic);
  if (!validateMnemonic(normalized, wordlist)) throw new Error("SOL 助记词校验和不通过");
  const seed = mnemonicToSeedSync(normalized);
  try {
    return solKeyFromSeed(seed, index);
  } finally {
    seed.fill(0);
  }
}

function solAddressAt(seed: Uint8Array, index: number): string {
  const key = solKeyFromSeed(seed, index);
  try {
    return solAddressFromSeed(key);
  } finally {
    key.fill(0);
  }
}

export interface DeriveOptions {
  passphrase?: string;
  /** 账户序号（同一助记词的第几个钱包，MetaMask 里的 Account 1=0,2=1,...） */
  accountIndex?: number;
  /** EVM 派生路径变体：standard(MetaMask) 或 ledger(Ledger Live) */
  evmVariant?: EvmVariant;
}

/** 助记词 -> 多链地址（指定账户序号；默认第 0 个） */
export function mnemonicToAddresses(mnemonic: string, opts: DeriveOptions = {}): DerivedAddresses {
  const m = normalizeMnemonic(mnemonic);
  if (!validateMnemonic(m, wordlist)) {
    throw new Error("助记词校验和不通过（可能顺序被打乱，试试 recover 还原）");
  }
  const i = opts.accountIndex ?? 0;
  const seed = mnemonicToSeedSync(m, opts.passphrase ?? "");
  const root = HDKey.fromMasterSeed(seed);

  const ethNode = root.derive(evmPath(i, opts.evmVariant));
  const segwitNode = root.derive(btcSegwitPath(i));
  const nestedNode = root.derive(btcNestedPath(i));
  const taprootNode = root.derive(btcTaprootPath(i));
  const legacyNode = root.derive(btcLegacyPath(i));
  const cosmosNode = root.derive(cosmosPath(i));
  if (
    !ethNode.privateKey ||
    !segwitNode.publicKey ||
    !nestedNode.publicKey ||
    !taprootNode.publicKey ||
    !legacyNode.publicKey ||
    !cosmosNode.publicKey
  ) {
    throw new Error("HD 推导失败");
  }

  const ethPubUncompressed = secp256k1.getPublicKey(ethNode.privateKey, false);

  return {
    eth: ethAddressFromPubUncompressed(ethPubUncompressed),
    btcSegwit: btcSegwitFromPubCompressed(segwitNode.publicKey),
    btcNested: btcNestedFromPubCompressed(nestedNode.publicKey),
    btcTaproot: btcTaprootFromPubCompressed(taprootNode.publicKey),
    btcLegacy: btcLegacyFromPubCompressed(legacyNode.publicKey),
    sol: solAddressAt(seed, i),
    cosmos: cosmosAddressFromPubCompressed(cosmosNode.publicKey),
  };
}

/** 同一助记词的前 count 个账户（含 EVM 标准/Ledger、BTC、SOL），用于"多钱包"展示 */
export interface AccountRow {
  index: number;
  eth: string; // MetaMask 标准路径
  ethLedger: string; // Ledger Live 路径
  btcSegwit: string;
  btcNested: string;
  btcTaproot: string;
  btcLegacy: string;
  sol: string;
  cosmos: string;
}
export function mnemonicAccounts(mnemonic: string, count = 5, passphrase = ""): AccountRow[] {
  const m = normalizeMnemonic(mnemonic);
  if (!validateMnemonic(m, wordlist)) throw new Error("助记词校验和不通过（可能顺序被打乱）");
  const seed = mnemonicToSeedSync(m, passphrase);
  const root = HDKey.fromMasterSeed(seed);
  const rows: AccountRow[] = [];
  for (let i = 0; i < count; i++) {
    const std = root.derive(evmPath(i, "standard"));
    const led = root.derive(evmPath(i, "ledger"));
    const seg = root.derive(btcSegwitPath(i));
    const nested = root.derive(btcNestedPath(i));
    const tap = root.derive(btcTaprootPath(i));
    const legacy = root.derive(btcLegacyPath(i));
    const cosmos = root.derive(cosmosPath(i));
    rows.push({
      index: i,
      eth: ethAddressFromPubUncompressed(secp256k1.getPublicKey(std.privateKey!, false)),
      ethLedger: ethAddressFromPubUncompressed(secp256k1.getPublicKey(led.privateKey!, false)),
      btcSegwit: btcSegwitFromPubCompressed(seg.publicKey!),
      btcNested: btcNestedFromPubCompressed(nested.publicKey!),
      btcTaproot: btcTaprootFromPubCompressed(tap.publicKey!),
      btcLegacy: btcLegacyFromPubCompressed(legacy.publicKey!),
      sol: solAddressAt(seed, i),
      cosmos: cosmosAddressFromPubCompressed(cosmos.publicKey!),
    });
  }
  return rows;
}

/** 助记词 -> EVM 私钥原始字节（指定序号/路径变体）。供本地签名用，仅 noble/scure。 */
export function evmPrivateKeyFromMnemonic(mnemonic: string, index = 0, variant: EvmVariant = "standard", passphrase = ""): Uint8Array {
  const m = normalizeMnemonic(mnemonic);
  if (!validateMnemonic(m, wordlist)) throw new Error("助记词校验和不通过（可能顺序被打乱）");
  const seed = mnemonicToSeedSync(m, passphrase);
  const node = HDKey.fromMasterSeed(seed).derive(evmPath(index, variant));
  if (!node.privateKey) throw new Error("HD 推导失败");
  return node.privateKey;
}

/** 原始 secp256k1 私钥 -> 地址（ETH + BTC） */
export interface PrivkeyAddressOptions {
  /**
   * 私钥来自非压缩 WIF（5 开头）时传 true：
   * 传统地址必须用**非压缩**公钥推导，否则推出来的是另一个 1... 地址（钱不在这上面）。
   */
  uncompressed?: boolean;
}

export function privkeyToAddresses(
  privkey: Uint8Array,
  opts: PrivkeyAddressOptions = {},
): DerivedFromKey {
  if (privkey.length !== 32) throw new Error("私钥必须是 32 字节");
  const pubUncompressed = secp256k1.getPublicKey(privkey, false);
  const pubCompressed = secp256k1.getPublicKey(privkey, true);
  return {
    eth: ethAddressFromPubUncompressed(pubUncompressed),
    btcSegwit: btcSegwitFromPubCompressed(pubCompressed),
    btcNested: btcNestedFromPubCompressed(pubCompressed),
    btcTaproot: btcTaprootFromPubCompressed(pubCompressed),
    btcLegacy: opts.uncompressed
      ? btcLegacyFromPubUncompressed(pubUncompressed)
      : btcLegacyFromPubCompressed(pubCompressed),
    cosmos: cosmosAddressFromPubCompressed(pubCompressed),
  };
}

/** 16 进制私钥字符串 -> 字节 */
export function hexPrivkeyToBytes(hex: string): Uint8Array {
  const clean = hex.trim().replace(/^0x/i, "").toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(clean)) throw new Error("不是合法的 64 位 16 进制私钥");
  return hexToBytes(clean);
}

/** WIF 私钥 -> 字节（Bitcoin base58check，主网 0x80） */
export function wifToBytes(wif: string): Uint8Array {
  const decoded = base58.decode(wif.trim());
  if (decoded.length < 37) throw new Error("WIF 长度不对");
  const payload = decoded.slice(0, decoded.length - 4);
  const checksum = decoded.slice(decoded.length - 4);
  const expect = sha256(sha256(payload)).slice(0, 4);
  if (!bytesEqual(checksum, expect)) throw new Error("WIF 校验和不通过");
  if (payload[0] !== 0x80) throw new Error("非主网 WIF");
  // payload = version(1) + key(32) + [压缩标志 0x01]
  return payload.slice(1, 33);
}

/**
 * WIF 是否带压缩标志。
 * base58check 解码后 payload = version(1) + key(32) + [压缩标志 0x01]：
 * 长度 34 → 压缩（K/L 开头，52 位）；长度 33 → 非压缩（5 开头，51 位）。
 * 注意：这里不改 wifToBytes（它只返回 32 字节私钥，压缩信息在字节里表达不出来）。
 */
export function wifIsCompressed(wif: string): boolean {
  const decoded = base58.decode(wif.trim());
  const payload = decoded.slice(0, decoded.length - 4);
  return payload.length === 34;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/** 归一化助记词：去多余空格、转小写 */
export function normalizeMnemonic(input: string): string {
  return input.trim().toLowerCase().split(/\s+/).join(" ");
}
