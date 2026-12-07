// 密钥 → 地址对撞层（纯离线）。
//
// 为什么必须单独一层（规格 C2 / 会审 R2）：扫描报告里只有指纹、没有明文。
// 如果对撞阶段要重新拿明文，就只能再读一遍文件 —— 明文在内存里出现两次，
// 生命周期还拉得更长。所以这里的接口设计成"只接受已经在你手里的那块 chunk 文本"，
// 调用方在 readOnceStreaming 的 chunk 回调里、拿到 SecretHit 的同一栈内立刻调用它，
// 推导完只把地址交出去；返回类型里根本没有能放明文的字段。
//
// 约束：
//   - 只 import core/derive 的纯推导函数与 detectInText 的指纹函数，零网络依赖；
//   - 还原不出来就返回 null，绝不猜（指纹必须与原文逐字对上才算还原成功）；
//   - 助记词不 import 词表：直接用"指纹回算"做唯一校验 —— sha256 对上就等价于原文一致，
//     比再维护一份词表判定更严格，也少一个可能与 detectInText 漂移的真相源。

import {
  mnemonicToAddresses,
  privkeyToAddresses,
  hexPrivkeyToBytes,
  wifToBytes,
  wifIsCompressed,
} from "../core/derive.js";
import { fingerprintOf, type SecretHit, type SecretKind } from "./detectInText.js";

/** 一个暴露密钥与它名下地址的关联（不含明文） */
export interface KeyLinkage {
  /** 报告里已有的指纹，用于与 scan-files 结果对齐 */
  fingerprint: string;
  kind: SecretKind;
  /** 首次命中的位置（与 scan-files 报告同格式） */
  path: string;
  line: number;
  /** 该密钥推导出的地址（只含我们能扫的链） */
  addresses: {
    eth: string[];
    /** 主展示地址：压缩 WIF/hex/助记词用 segwit；非压缩 WIF 用 legacy */
    btc?: string;
    /**
     * 传统地址 (1...)。hex 私钥没有压缩概念，legacy 与 segwit 都有效，所以两个都给；
     * WIF 分支里按压缩标志给。
     */
    btcLegacy?: string;
    sol?: string;
  };
  /** 从密钥推导出的账户数（ETH 标准路径前 N 个） */
  ethAccountCount: number;
  /**
   * 同一份密钥在磁盘上出现的**所有**位置（规格 §3.2：同一指纹只处理一次，但位置全保留）。
   * path/line 就是本数组首项，方便沿用 scan-files 的展示格式。
   */
  occurrences: { path: string; line: number }[];
}

/**
 * 规格给的签名只有 `{ ethAccounts?: number }`，但返回类型要求带 path/line，
 * 而单靠 chunk 文本是推不出文件路径的。于是这里用可选字段补齐，
 * 规格里的两种调用写法（不传 opts / 只传 ethAccounts）依然完全兼容。
 */
export interface LinkOptions {
  /** ETH 每密钥推导几个账户（标准路径 m/44'/60'/0'/0/i），默认 3 */
  ethAccounts?: number;
  /** 命中所在的文件真实路径；不传则 path 为空串 */
  path?: string;
  /** 该 chunk 第一行的全局行号（readOnceStreaming 的 startLine），默认 1 */
  startLine?: number;
}

/** 哪些命中类型能推导出地址。其余（xprv/keystore/乱序助记词）宁可返回 null 也不猜。 */
export function canLinkKind(kind: SecretKind): boolean {
  return kind === "mnemonic-valid" || kind === "privkey-hex" || kind === "privkey-wif";
}

const WORD_RE = /[A-Za-z]+/g;
const MNEMONIC_LENGTHS = [12, 15, 18, 21, 24] as const;
const MAX_ACCOUNTS = 20;

function countNewlines(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
  return n;
}

function clampAccounts(n: number | undefined): number {
  const v = Math.floor(n ?? 3);
  if (!Number.isFinite(v)) return 3;
  return Math.max(1, Math.min(MAX_ACCOUNTS, v));
}

/**
 * 从 hit.offset 起按 detectInText 的拼法（小写、单空格 join）重建候选助记词，
 * 用指纹回算确认「重建出来的就是当初命中的那一串」。
 * 不依赖词表：候选对不上指纹就直接放弃，所以永远不会把一整段正常英文误当助记词。
 */
function recoverMnemonic(text: string, hit: SecretHit): string | null {
  // 只取前 24 个词：最长助记词就是 24 词，再多没意义，也避免长文本反复扫描
  WORD_RE.lastIndex = hit.offset;
  const words: string[] = [];
  let m: RegExpExecArray | null;
  while (words.length < 24 && (m = WORD_RE.exec(text)) !== null) {
    // 第一个词必须正好落在命中偏移上，否则说明 offset 不在词首
    if (words.length === 0 && m.index !== hit.offset) return null;
    words.push(m[0].toLowerCase());
  }
  if (words.length < 12) return null;

  for (const len of MNEMONIC_LENGTHS) {
    if (words.length < len) continue;
    const candidate = words.slice(0, len).join(" ");
    if (fingerprintOf("mnemonic-valid", candidate) === hit.fingerprint) return candidate;
  }
  return null;
}

/** 64 位 hex 私钥：从命中偏移取 64 字符，指纹对上才算还原成功 */
function recoverHex(text: string, hit: SecretHit): string | null {
  const plain = text.slice(hit.offset, hit.offset + 64);
  if (!/^[0-9a-fA-F]{64}$/.test(plain)) return null;
  return fingerprintOf("privkey-hex", plain.toLowerCase()) === hit.fingerprint ? plain : null;
}

/** WIF：正则允许 51/52 两个长度，用指纹判定到底是哪一个 */
function recoverWif(text: string, hit: SecretHit): string | null {
  for (const len of [52, 51]) {
    const plain = text.slice(hit.offset, hit.offset + len);
    if (plain.length !== len) continue;
    if (fingerprintOf("privkey-wif", plain) === hit.fingerprint) return plain;
  }
  return null;
}

function buildLinkage(
  hit: SecretHit,
  text: string,
  addresses: KeyLinkage["addresses"],
  ethAccountCount: number,
  opts: LinkOptions | undefined,
): KeyLinkage {
  const startLine = opts?.startLine ?? 1;
  const line = startLine + countNewlines(text.slice(0, hit.offset));
  const path = opts?.path ?? "";
  return {
    fingerprint: hit.fingerprint,
    kind: hit.kind,
    path,
    line,
    addresses,
    ethAccountCount,
    occurrences: [{ path, line }],
  };
}

/**
 * 从"一段文本 + 命中信息"推导地址（纯离线，不联网）。
 *
 * 必须与 detectInText 在同一栈内调用：text 就是命中所在的那块 chunk，
 * 还原出的明文只作为本函数内的局部变量存在，函数返回后即不可达；
 * 返回对象里只有地址、指纹、位置，没有任何明文字段。
 */
export function linkSecretToAddresses(
  text: string,
  hit: SecretHit,
  opts?: LinkOptions,
): KeyLinkage | null {
  if (hit.kind === "mnemonic-valid") {
    const mnemonic = recoverMnemonic(text, hit);
    if (!mnemonic) return null;
    const n = clampAccounts(opts?.ethAccounts);
    try {
      const eth: string[] = [];
      let btc: string | undefined;
      let sol: string | undefined;
      for (let i = 0; i < n; i++) {
        const d = mnemonicToAddresses(mnemonic, { accountIndex: i });
        eth.push(d.eth);
        if (i === 0) {
          btc = d.btcSegwit;
          sol = d.sol;
        }
      }
      return buildLinkage(hit, text, { eth, btc, sol }, n, opts);
    } catch {
      // 校验和不过 / HD 推导失败：不猜，交给上层跳过
      return null;
    }
  }

  if (hit.kind === "privkey-hex") {
    const plain = recoverHex(text, hit);
    if (!plain) return null;
    try {
      const a = privkeyToAddresses(hexPrivkeyToBytes(plain));
      // hex 私钥没有压缩标志：legacy 与 segwit 两种地址都可能收过钱，都给出来
      return buildLinkage(
        hit,
        text,
        { eth: [a.eth], btc: a.btcSegwit, btcLegacy: a.btcLegacy },
        1,
        opts,
      );
    } catch {
      return null;
    }
  }

  if (hit.kind === "privkey-wif") {
    const plain = recoverWif(text, hit);
    if (!plain) return null;
    try {
      // 压缩标志必须读出来：非压缩 WIF（5 开头）对应的是 1... legacy 地址，
      // 推成 bc1... 是另一个地址，用户会在错误的地方看余额。
      const compressed = wifIsCompressed(plain);
      const a = privkeyToAddresses(wifToBytes(plain), { uncompressed: !compressed });
      return buildLinkage(
        hit,
        text,
        {
          eth: [a.eth],
          btc: compressed ? a.btcSegwit : a.btcLegacy,
          btcLegacy: a.btcLegacy,
        },
        1,
        opts,
      );
    } catch {
      return null;
    }
  }

  // xprv / keystore-json / mnemonic-scrambled：需要额外能力或先还原顺序，
  // 规格只授权用 mnemonicToAddresses / privkeyToAddresses，所以这里返回 null 而不是猜。
  return null;
}
