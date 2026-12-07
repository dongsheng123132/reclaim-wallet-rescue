// xxHash64 / twox128 —— Substrate 存储键的哈希原语。
//
// 为什么要自己实现：Polkadot 的 `System.Account` / `Staking.Bonded` 等存储键
// 用的是 twox128（两轮 xxHash64，seed 0 与 seed 1），而项目现有的密码学依赖
// （@noble/hashes、@scure/*）里没有 xxhash。这里只做纯计算，不联网、不碰密钥。
//
// 正确性由 test/polkadot.test.ts 里的三个公开常量钉死：
//   twox128("System")  = 26aa394eea5630e07c48ae0c9558cef7
//   twox128("Account") = b99d880ec681799c0cf30e8886371da9
//   twox128("Staking") = 5f3e4907f716ac89b6347d15ececedca

const MASK = (1n << 64n) - 1n;
const P1 = 11400714785074694791n;
const P2 = 14029467366897019727n;
const P3 = 1609587929392839161n;
const P4 = 9650029242287828579n;
const P5 = 2870177450012600261n;

function rotl(x: bigint, r: bigint): bigint {
  return ((x << r) | (x >> (64n - r))) & MASK;
}

function mul(a: bigint, b: bigint): bigint {
  return (a * b) & MASK;
}

function readU64LE(buf: Uint8Array, i: number): bigint {
  let v = 0n;
  for (let k = 7; k >= 0; k--) v = (v << 8n) | BigInt(buf[i + k]);
  return v;
}

function readU32LE(buf: Uint8Array, i: number): bigint {
  let v = 0n;
  for (let k = 3; k >= 0; k--) v = (v << 8n) | BigInt(buf[i + k]);
  return v;
}

function round(acc: bigint, input: bigint): bigint {
  acc = mul(acc + mul(input, P2), P1);
  return mul(rotl(acc, 31n), P1);
}

function mergeRound(acc: bigint, val: bigint): bigint {
  acc ^= round(0n, val);
  return mul(acc, P1) + P4 & MASK;
}

/** xxHash64（seed 可指定），返回 64 位无符号整数 */
export function xxhash64(input: Uint8Array, seed = 0n): bigint {
  const len = input.length;
  const s = seed & MASK;
  let h: bigint;
  let i = 0;

  if (len >= 32) {
    let v1 = (s + P1 + P2) & MASK;
    let v2 = (s + P2) & MASK;
    let v3 = s;
    let v4 = (s - P1) & MASK;
    const limit = len - 32;
    while (i <= limit) {
      v1 = round(v1, readU64LE(input, i));
      v2 = round(v2, readU64LE(input, i + 8));
      v3 = round(v3, readU64LE(input, i + 16));
      v4 = round(v4, readU64LE(input, i + 24));
      i += 32;
    }
    h = (rotl(v1, 1n) + rotl(v2, 7n) + rotl(v3, 12n) + rotl(v4, 18n)) & MASK;
    h = mergeRound(h, v1);
    h = mergeRound(h, v2);
    h = mergeRound(h, v3);
    h = mergeRound(h, v4);
  } else {
    h = (s + P5) & MASK;
  }

  h = (h + BigInt(len)) & MASK;

  while (i + 8 <= len) {
    const k1 = round(0n, readU64LE(input, i));
    h = (rotl(h ^ k1, 27n) * P1 + P4) & MASK;
    i += 8;
  }

  if (i + 4 <= len) {
    h = (rotl(h ^ mul(readU32LE(input, i), P1), 23n) * P2 + P3) & MASK;
    i += 4;
  }

  while (i < len) {
    h = (rotl(h ^ mul(BigInt(input[i]), P5), 11n) * P1) & MASK;
    i += 1;
  }

  h ^= h >> 33n;
  h = mul(h, P2);
  h ^= h >> 29n;
  h = mul(h, P3);
  h ^= h >> 32n;
  return h & MASK;
}

function u64leHex(v: bigint): string {
  let out = "";
  for (let k = 0; k < 8; k++) {
    out += Number((v >> BigInt(8 * k)) & 0xffn)
      .toString(16)
      .padStart(2, "0");
  }
  return out;
}

const encoder = new TextEncoder();

/** twox128：xxhash64(seed=0) ++ xxhash64(seed=1)，16 字节小端十六进制 */
export function twox128(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  return u64leHex(xxhash64(bytes, 0n)) + u64leHex(xxhash64(bytes, 1n));
}

/** blake2_128 的键哈希在调用方用 @noble/hashes 完成；这里只出 twox128 */
export function twox256(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? encoder.encode(input) : input;
  return (
    u64leHex(xxhash64(bytes, 0n)) +
    u64leHex(xxhash64(bytes, 1n)) +
    u64leHex(xxhash64(bytes, 2n)) +
    u64leHex(xxhash64(bytes, 3n))
  );
}
