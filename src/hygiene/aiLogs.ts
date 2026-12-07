// scan-ai-logs —— 流式扫描本机 AI 编码工具/Agent 的历史会话日志，并交叉比对"是否已确认外传"。
//
// 为什么单独做这条命令（2026-11 DSH 50万U 泄密事件复盘）：
//   1. DSH 会话以 ~/.dsh/sessions/**/*.jsonl.zstd（zstd 压缩）存放，普通文件扫描跳过压缩包，
//      根本扫不到里面的 .env 私钥与工具输出！
//   2. 即使没压缩（Claude Code / Codex / OpenClaw / Hermes / Cursor），会话日志里大量使用
//      JSON 转义（\n / \t / \"），直接正则极易漏报跨行助记词或 .env 键值。
//   3. 最致命的是**外传状态交叉核验**：DSH 只要触发过 dsh-session-log-deepseek 上传，
//      本地会话里就会留下 `session-log-deepseek/delivery-accepted` 标记。
//      「命中真实密钥 × 命中已上传标记」= 最高危警报（CONFIRMED_UPLOADED），必须立刻转移资产！
//
// 严格遵守安全铁律（CI 冷侧门禁覆盖本文件）：
//   - 全程离线、只读，零网络引用；
//   - 禁止聚合明文：普通文件与 zstd 解压均走 64KB 流式分块 + zeroBuffer() 立即清零；
//   - 报告只出 sha256 前 12 位指纹与定位，永不出明文（连异常报错也不透传原始文本片段）；
//   - 三态诚实报告：缺少 zstd 解压器、损坏、超限均计入 skipped 并使 scanState=partial/nothing-to-scan。

import { createReadStream, existsSync, readFileSync, statSync } from "node:fs";
import { spawn, spawnSync } from "node:child_process";
import * as zlib from "node:zlib";
import { homedir } from "node:os";
import { basename, extname, join, resolve } from "node:path";
import { Readable } from "node:stream";
import { StringDecoder } from "node:string_decoder";
import { walkFiles, type PathInfo, type ScanState } from "./paths.js";
import { detectInText, fingerprintOf, type Confidence, type SecretKind } from "./detectInText.js";
import { scanT3Sqlite } from "./aiLogsT3.js";
import { scanAntigravitySqlite } from "./aiLogsAntigravity.js";
import { wifToBytes } from "../core/derive.js";
import { looksBinary, zeroBuffer } from "./readKeyOnce.js";
import { KIND_LABEL, humanBytes, summarizeSkipped, type ScanStats } from "./report.js";

export type AiLogTool =
  | "dsh"
  | "claude"
  | "codex"
  | "openclaw"
  | "hermes"
  | "cursor"
  | "aider"
  | "t3"
  | "gemini"
  | "antigravity"
  | "custom";

export const AI_LOG_TOOL_VALUES = [
  "dsh",
  "claude",
  "codex",
  "openclaw",
  "hermes",
  "cursor",
  "aider",
  "t3",
  "gemini",
  "antigravity",
] as const;

export type ExposureLevel = "confirmed-uploaded" | "local-ai-log";

export interface AiLogFinding {
  path: string;
  tool: AiLogTool;
  line: number;
  kind: SecretKind;
  fingerprint: string;
  detail: string;
  confidence: Confidence;
  exposureLevel: ExposureLevel;
  /** 同会话中是否检测到服务端签收上传标记（如 session-log-deepseek/delivery-accepted） */
  uploadedConfirmed: boolean;
  /** 是否命中公认的公开测试向量（如 BIP39 abandon×11+about / Hardhat 默认测试助记词） */
  isTestVector: boolean;
  /** 相对 --baseline 的新增命中（只有传了基线时才设置） */
  isNew?: boolean;
}

export interface AiLogScanOptions {
  /** 自定义扫描路径；不传则自动发现本机各 AI 工具默认会话目录 */
  roots?: string[];
  /** 限定扫描哪些工具（不传则全扫） */
  tools?: AiLogTool[];
  homeDir?: string;
  /** 单文件解压后最多读取多少字节，默认 32MB（防压缩炸弹/超大历史） */
  maxBytesPerFile?: number;
  /** 最多扫描多少个会话文件（按 mtime 从新到旧），不传则全扫 */
  maxFiles?: number;
  /** 并发数，默认 4 */
  concurrency?: number;
  /** 仅扫描 mtime >= sinceMs 的会话文件 */
  sinceMs?: number;
  includeScrambled?: boolean;
  includeLowConfidence?: boolean;
  followSymlinks?: boolean;
  /** 进度回调 */
  onFile?: (path: string, index: number, total: number) => void;
  /** 测试注入：自定义 zstd 可执行文件路径（null 表示强制模拟无 zstd，且跳过内置 zlib zstd） */
  zstdBin?: string | null;
}

export interface AiLogStats extends ScanStats {
  toolsScanned: AiLogTool[];
  /** 实际解压/读取的 zstd 会话数 */
  zstdFilesScanned: number;
  /** 检出 session-log-deepseek/delivery-accepted 已上传标记的会话总数（含未命中密钥的） */
  sessionsWithUploadMarker: number;
  /** 已确认上传且命中真实密钥的高危条数 */
  confirmedUploadedSecrets: number;
  /** 命中公认公开测试向量的条数（单独标出，绝不静默丢弃） */
  testVectorFindings: number;
  /** 因 --since 跳过的更早文件数 */
  sinceSkipped: number;
  /** 本机是否检测到可用的 zstd 解压器 */
  zstdAvailable: boolean;
}

export interface AiLogScanResult {
  findings: AiLogFinding[];
  stats: AiLogStats;
  skipped: { path: string; reason: string; size?: number; mtimeMs?: number }[];
  scanState: ScanState;
  /** 出现上传标记的会话路径列表（最多前 20 条，便于排查） */
  uploadedSessionSamples: string[];
}

const DEFAULT_MAX_BYTES = 32 * 1024 * 1024;
const CHUNK_BYTES = 64 * 1024;
const OVERLAP_CHARS = 2048;

/**
 * 确认远端签收上传的结构化事件正则（实测自 DSH 0.2.x .jsonl.zstd 会话日志）。
 * 必须匹配 JSON 事件字段（如 `"type":"session-log-deepseek/delivery-accepted"`），
 * 并且仅在 DSH 会话中计入，防止聊天里讨论该事件名称或测试代码时产生假阳性。
 */
const DSH_UPLOAD_EVENT_RE =
  /"(?:type|event|kind|name|entryType|customType)"\s*:\s*"session-log-deepseek\/delivery-accepted"/;

/**
 * AI 编程日志里 SHA-256 / trace / commit hash 遍地都是，
 * 因此对 64-hex 私钥必须要求附近出现明确密钥/钱包上下文（否则降为 low，传 --all 才显示）。
 * 助记词(BIP39 校验和) / WIF / xprv / keystore 自身强特征，不受此限制。
 */
const AI_LOG_HEX_KEY_CONTEXT_RE =
  /(?:private[_\s-]?key|priv[_\s-]?key|privkey|secret[_\s-]?key|wallet[_\s-]?key|deployer[_\s-]?key|signer[_\s-]?key|eth[_\s-]?key|evm[_\s-]?key|sol[_\s-]?key|btc[_\s-]?key|私钥|钱包密钥|签名密钥)/i;

/**
 * 公开标准测试向量指纹表（预计算 sha256 前 12 位，不硬编码任何真实密钥）。
 * 这些向量在 Web3 开发/测试对话中极其常见：我们**绝不静默丢弃**，而是标记 `isTestVector: true`
 * 并在报告里与"真实高危命中"分组展示，既不漏报也不让开发者被噪音淹没。
 */
const KNOWN_TEST_VECTOR_FINGERPRINTS = new Set<string>([
  // BIP39 官方测试向量 12/24 词
  fingerprintOf("mnemonic-valid", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"),
  fingerprintOf(
    "mnemonic-valid",
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
  ),
  fingerprintOf("mnemonic-valid", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"),
  fingerprintOf("mnemonic-valid", "legal winner thank year wave sausage worth useful legal winner thank yellow"),
  fingerprintOf("mnemonic-valid", "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"),
  fingerprintOf("mnemonic-valid", "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold"),
  // Hardhat / Foundry / Anvil / Ganache 默认测试助记词
  fingerprintOf("mnemonic-valid", "test test test test test test test test test test test junk"),
  // 常见全零/极小测试 hex 私钥 (1..3) 与 Hardhat #0/#1/#2 默认账户私钥
  fingerprintOf("privkey-hex", "0000000000000000000000000000000000000000000000000000000000000001"),
  fingerprintOf("privkey-hex", "0000000000000000000000000000000000000000000000000000000000000002"),
  fingerprintOf("privkey-hex", "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"),
  fingerprintOf("privkey-hex", "59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"),
  fingerprintOf("privkey-hex", "5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a"),
  // Bitcoin WIF 公开测试向量（私钥 = 1，非压缩 / 压缩各一）——教程与项目自身测试里极常见
  fingerprintOf("privkey-wif", "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"),
  fingerprintOf("privkey-wif", "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"),
]);

function countNewlines(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
  return n;
}

/** 仅扫描 JSONL/JSON/LOG/MD/ZSTD 等 AI 会话日志后缀 */
function isCandidateAiLogFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".jsonl.zstd") || lower.endsWith(".jsonl.zst") || lower.endsWith(".zstd") || lower.endsWith(".zst")) {
    return true;
  }
  const ext = extname(lower);
  if (ext === ".sqlite" || ext === ".sqlite3") return true;
  return ext === ".jsonl" || ext === ".json" || ext === ".log" || ext === ".md" || ext === ".txt";
}

/** Antigravity 会话库是 .db；只在该工具自己的目录里认，用户随手传的 .db 不会被当成会话日志 */
function isAntigravityDb(tool: AiLogTool, filePath: string): boolean {
  return tool === "antigravity" && /\.db$/i.test(filePath);
}

function isZstdFile(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  return lower.endsWith(".zstd") || lower.endsWith(".zst");
}

type ZstdDecompressSyncFn = (input: Buffer) => Buffer;

/** 检查当前 Node 运行时是否内置了原生 zstd 解压（Node >= 22.15 / 24+） */
export function getNativeZstdSync(): ZstdDecompressSyncFn | null {
  const fn = (zlib as unknown as { zstdDecompressSync?: ZstdDecompressSyncFn }).zstdDecompressSync;
  return typeof fn === "function" ? fn : null;
}

const ZSTD_FRAME_MAGIC = Buffer.from([0x28, 0xb5, 0x2f, 0xfd]);

/** 校验候选 Bitcoin WIF 是否通过真实 Base58Check 双 SHA-256 校验和，过滤 Base64 假阳性 */
function isValidBitcoinWifCandidate(raw: string): boolean {
  try {
    wifToBytes(raw);
    return true;
  } catch {
    return false;
  }
}

const WIF_EXTRACT_RE = /^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}/;

/** 探测本机可用的外部 zstd 可执行文件（Node 20 等旧版本回退用） */
export function detectZstdBinary(): string | null {
  const candidates =
    process.platform === "win32"
      ? [
          "zstd.exe",
          "zstd",
          "C:\\Program Files\\zstd\\zstd.exe",
          "C:\\Program Files\\Git\\usr\\bin\\zstd.exe",
        ]
      : ["zstd", "/opt/homebrew/bin/zstd", "/usr/local/bin/zstd", "/usr/bin/zstd"];

  for (const bin of candidates) {
    try {
      const r = spawnSync(bin, ["--version"], { stdio: "ignore", timeout: 2000 });
      if (r.status === 0) return bin;
    } catch {
      // try next
    }
  }
  return null;
}

/** 根据路径推断所属 AI 工具 */
export function inferToolFromPath(filePath: string): AiLogTool {
  const norm = filePath.replace(/\\/g, "/").toLowerCase();
  if (norm.includes("/.dsh/")) return "dsh";
  if (norm.includes("/.claude/")) return "claude";
  if (norm.includes("/.codex/")) return "codex";
  if (norm.includes("/.openclaw/")) return "openclaw";
  if (norm.includes("/.hermes/")) return "hermes";
  if (norm.includes("/.cursor/")) return "cursor";
  if (norm.includes("/.t3/")) return "t3";
  // Antigravity 的会话库也放在 ~/.gemini/ 下，必须先于 Gemini CLI 判断
  if (norm.includes("/.gemini/antigravity")) return "antigravity";
  if (norm.includes("/.gemini/")) return "gemini";
  if (norm.includes(".aider")) return "aider";
  return "custom";
}

/** 发现本机各 AI 工具的默认会话日志目录 */
export function discoverAiLogRoots(
  homeDir = homedir(),
  filterTools?: AiLogTool[],
): { tool: AiLogTool; path: string }[] {
  const allow = filterTools && filterTools.length > 0 ? new Set(filterTools) : null;
  const candidates: { tool: AiLogTool; path: string }[] = [
    { tool: "dsh", path: join(homeDir, ".dsh", "sessions") },
    { tool: "claude", path: join(homeDir, ".claude", "projects") },
    { tool: "claude", path: join(homeDir, ".claude", "history.jsonl") },
    { tool: "codex", path: join(homeDir, ".codex", "sessions") },
    { tool: "codex", path: join(homeDir, ".codex", "history.jsonl") },
    { tool: "openclaw", path: join(homeDir, ".openclaw") },
    { tool: "hermes", path: join(homeDir, ".hermes") },
    { tool: "cursor", path: join(homeDir, ".cursor", "projects") },
    { tool: "aider", path: join(homeDir, ".aider.chat.history.md") },
    // T3 Code 把线程历史存在本地 SQLite（不是文件日志），需专门走 SQLite 扫描分支
    { tool: "t3", path: join(homeDir, ".t3", "userdata", "statev2.sqlite") },
    { tool: "t3", path: join(homeDir, ".t3", "userdata", "state.sqlite") },
    // Gemini CLI 会话是 ~/.gemini/tmp/<projectHash>/chats/session-*.json（普通 JSON 扫描）
    { tool: "gemini", path: join(homeDir, ".gemini", "tmp") },
    // Google Antigravity（IDE / CLI）会话是 SQLite .db，消息在 protobuf BLOB 里
    { tool: "antigravity", path: join(homeDir, ".gemini", "antigravity", "conversations") },
    { tool: "antigravity", path: join(homeDir, ".gemini", "antigravity-cli", "conversations") },
  ];

  return candidates.filter((c) => (!allow || allow.has(c.tool)) && existsSync(c.path));
}

/**
 * 将 JSON 转义换行/制表符轻量还原为空格，用于 detectInText 避免 `"word1\\nword2"` 中的 `n`
 * 粘到下一个助记词上导致漏报。保持长度近似且不破坏文本结构。
 */
function unescapeJsonDelimitersForScan(chunk: string): string {
  // 仅当包含反斜杠时做替换，避免热路径无谓分配
  if (!chunk.includes("\\")) return chunk;
  return chunk.replace(/\\(?:r\\n|n|r|t)/g, "   ").replace(/\\"/g, ' "');
}

export interface RefinedAiLogHit {
  kind: SecretKind;
  fingerprint: string;
  detail: string;
  confidence: Confidence;
  offset: number;
}

/**
 * AI 日志场景的命中降噪 —— 文件流扫描与 T3 SQLite 会话扫描共用的**唯一实现**。
 *   1. 裸 64-hex 绝大多数是 git/sha256/trace 哈希，必须有明确密钥上下文才算 high；
 *   2. WIF 必须通过真实 Base58Check 双 SHA-256 校验和（消除 Base64 签名误报）；
 *   3. 默认只保留 high（--all 才显示 low）。
 */
export function refineAiLogHits(
  scanInput: string,
  rawHits: ReturnType<typeof detectInText>,
  opts: { includeLowConfidence: boolean },
): RefinedAiLogHit[] {
  const out: RefinedAiLogHit[] = [];
  for (const h of rawHits) {
    let effectiveConfidence: Confidence = h.confidence;
    if (h.kind === "privkey-hex" && effectiveConfidence === "high") {
      const ctxStart = Math.max(0, h.offset - 160);
      const ctxEnd = Math.min(scanInput.length, h.offset + 220);
      const ctx = scanInput.slice(ctxStart, ctxEnd);
      if (!AI_LOG_HEX_KEY_CONTEXT_RE.test(ctx)) {
        effectiveConfidence = "low";
      }
    }
    if (h.kind === "privkey-wif") {
      const m = WIF_EXTRACT_RE.exec(scanInput.slice(h.offset, h.offset + 54));
      if (!m || !isValidBitcoinWifCandidate(m[0])) {
        continue;
      }
    }
    if (!opts.includeLowConfidence && effectiveConfidence !== "high") continue;
    out.push({
      kind: h.kind,
      fingerprint: h.fingerprint,
      detail: h.detail,
      confidence: effectiveConfidence,
      offset: h.offset,
    });
  }
  return out;
}

interface StreamScanOutcome {
  bytesRead: number;
  truncated: boolean;
  binary: boolean;
  uploadedConfirmed: boolean;
  hits: {
    line: number;
    kind: SecretKind;
    fingerprint: string;
    detail: string;
    confidence: Confidence;
  }[];
}

/** 对任意 Readable 流执行分块扫描 + 立即 zeroBuffer()，绝不聚合全文 */
async function scanReadableStream(
  stream: Readable,
  opts: {
    tool: AiLogTool;
    maxBytes: number;
    isJsonLike: boolean;
    includeScrambled: boolean;
    includeLowConfidence: boolean;
  },
): Promise<StreamScanOutcome> {
  const decoder = new StringDecoder("utf8");
  let bytesRead = 0;
  let truncated = false;
  let binary = false;
  let uploadedConfirmed = false;
  let carry = "";
  let carryNewlines = 0;
  let nextLine = 1;

  const seen = new Set<string>();
  const hits: StreamScanOutcome["hits"] = [];

  const processWindow = (windowText: string, startLine: number, carryChars: number) => {
    if (!uploadedConfirmed && (opts.tool === "dsh" || opts.tool === "custom")) {
      if (DSH_UPLOAD_EVENT_RE.test(windowText)) {
        uploadedConfirmed = true;
      }
    }

    const scanInput = opts.isJsonLike ? unescapeJsonDelimitersForScan(windowText) : windowText;
    const refined = refineAiLogHits(
      scanInput,
      detectInText(scanInput, { includeScrambled: opts.includeScrambled }),
      opts,
    );
    for (const h of refined) {
      const line = startLine + countNewlines(scanInput.slice(0, Math.min(h.offset, scanInput.length)));
      const dedupKey = `${h.kind}:${h.fingerprint}`;
      // 如果命中完全落在 carry 重叠区且已被上一块记录，则跳过
      if (h.offset < carryChars && seen.has(dedupKey)) continue;
      if (seen.has(dedupKey)) continue;
      seen.add(dedupKey);
      hits.push({
        line,
        kind: h.kind,
        fingerprint: h.fingerprint,
        detail: h.detail,
        confidence: h.confidence,
      });
    }
  };

  for await (const raw of stream) {
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    bytesRead += buf.length;

    if (bytesRead > opts.maxBytes) {
      truncated = true;
      zeroBuffer(buf);
      stream.destroy();
      break;
    }

    if (looksBinary(buf)) {
      binary = true;
      zeroBuffer(buf);
      stream.destroy();
      break;
    }

    const decoded = decoder.write(buf);
    zeroBuffer(buf);

    if (decoded.length === 0) continue;
    const windowText = carry + decoded;
    const startLine = nextLine - carryNewlines;
    processWindow(windowText, startLine, carry.length);

    nextLine += countNewlines(decoded);
    carry = windowText.length > OVERLAP_CHARS ? windowText.slice(windowText.length - OVERLAP_CHARS) : windowText;
    carryNewlines = countNewlines(carry);
  }

  if (!binary && !truncated) {
    const tail = decoder.end();
    if (tail.length > 0) {
      processWindow(carry + tail, nextLine - carryNewlines, carry.length);
    }
  }

  return { bytesRead, truncated, binary, uploadedConfirmed, hits };
}

/**
 * 使用 Node 原生 zlib.zstdDecompressSync() 逐帧解压多帧拼接 .zstd/.zst（零外部依赖，兼容 Windows）。
 *
 * 关键背景（真实 DSH 会话实测）：
 *   DeepSeek Harness 的 session.v4.jsonl.zstd 采用追加写入的多帧拼接 zstd（concatenated frames），
 *   而 Node 内置 zstdDecompressSync/createZstdDecompress 读完第一帧（仅 208B header）就会静默停止！
 *   这里按 Zstd 帧魔数 28 B5 2F FD 定位并逐帧解压（若帧内偶发假魔数导致解压报错则自动向后延展到下一魔数），
 *   每帧推送给流式扫描器并立即 zeroBuffer()，100% 还原所有帧且不堆积明文。
 */
async function scanZstdFileNativeMultiFrame(
  filePath: string,
  decompressSync: ZstdDecompressSyncFn,
  opts: { tool: AiLogTool; maxBytes: number; includeScrambled: boolean; includeLowConfidence: boolean },
): Promise<StreamScanOutcome> {
  const compressed = readFileSync(filePath);
  const offsets: number[] = [];
  let pos = 0;
  while ((pos = compressed.indexOf(ZSTD_FRAME_MAGIC, pos)) !== -1) {
    offsets.push(pos);
    pos += 4;
  }
  if (offsets.length === 0) {
    zeroBuffer(compressed);
    throw new Error("非有效 zstd 文件（缺少帧魔数）");
  }

  let decodedAnyFrame = false;
  async function* frameGenerator(): AsyncGenerator<Buffer> {
    try {
      let i = 0;
      while (i < offsets.length) {
        let endIdx = i + 1;
        let out: Buffer | null = null;
        while (endIdx <= offsets.length) {
          const endByte = endIdx < offsets.length ? offsets[endIdx] : compressed.length;
          const slice = compressed.subarray(offsets[i], endByte);
          try {
            out = decompressSync(slice);
            break;
          } catch {
            // 可能是压缩载荷里碰巧出现 4 字节魔数，向后延展一帧边界重试
            endIdx++;
          }
        }
        if (out) {
          decodedAnyFrame = true;
          yield out;
          i = endIdx;
        } else {
          i++;
        }
      }
    } finally {
      zeroBuffer(compressed);
    }
  }

  const outcome = await scanReadableStream(Readable.from(frameGenerator()), {
    tool: opts.tool,
    maxBytes: opts.maxBytes,
    isJsonLike: true,
    includeScrambled: opts.includeScrambled,
    includeLowConfidence: opts.includeLowConfidence,
  });

  if (!decodedAnyFrame) {
    throw new Error("zstd 多帧解压失败（文件可能损坏）");
  }
  return outcome;
}

/** 流式解压并扫描单个 .zstd/.zst 文件（外部 zstd 二进制回退） */
async function scanZstdFile(
  filePath: string,
  zstdBin: string,
  opts: { tool: AiLogTool; maxBytes: number; includeScrambled: boolean; includeLowConfidence: boolean },
): Promise<StreamScanOutcome> {
  const child = spawn(zstdBin, ["-dc", "--", filePath], {
    stdio: ["ignore", "pipe", "ignore"],
  });

  let spawnError: Error | null = null;
  child.on("error", (err) => {
    spawnError = err;
  });

  const outcome = await scanReadableStream(child.stdout, {
    tool: opts.tool,
    maxBytes: opts.maxBytes,
    isJsonLike: true,
    includeScrambled: opts.includeScrambled,
    includeLowConfidence: opts.includeLowConfidence,
  });

  // 如果因超限提前截断，主动结束解压进程避免僵尸子进程
  if (outcome.truncated || outcome.binary) {
    try {
      child.kill();
    } catch {
      // ignore
    }
  }

  await new Promise<void>((resolveExit) => {
    if (child.exitCode !== null || child.killed) {
      resolveExit();
      return;
    }
    child.once("close", () => resolveExit());
    child.once("error", () => resolveExit());
  });

  if (spawnError) throw spawnError;
  // 未主动杀掉且返回非 0（如文件损坏）时报错；绝不暴露明文内容
  if (!outcome.truncated && !outcome.binary && child.exitCode !== 0 && outcome.bytesRead === 0) {
    throw new Error("zstd 解压失败（文件可能损坏或非有效 zstd 格式）");
  }

  return outcome;
}

export async function scanAiLogs(opts: AiLogScanOptions = {}): Promise<AiLogScanResult> {
  const startTime = Date.now();
  const home = resolve(opts.homeDir ?? homedir());
  const maxBytes = opts.maxBytesPerFile ?? DEFAULT_MAX_BYTES;
  const concurrency = Math.max(1, Math.min(16, opts.concurrency ?? 4));
  const includeScrambled = opts.includeScrambled ?? false;
  const includeLowConfidence = opts.includeLowConfidence ?? false;
  const followSymlinks = opts.followSymlinks ?? false;

  // SQLite 会话（T3 / Antigravity）共用的文本检测入口：与文件扫描同一套降噪规则，
  // 并做 JSON 转义还原，避免 `word1\\nword2` 这类跨行助记词漏报。
  const scanSqliteText = (text: string) => {
    const normalized = unescapeJsonDelimitersForScan(text);
    return refineAiLogHits(normalized, detectInText(normalized, { includeScrambled }), {
      includeLowConfidence,
    });
  };

  // 优先用系统 zstd 二进制（真流式多帧、内存占用恒定）；缺失时回退到 Node 原生多帧 zstd 解压（Windows 零依赖）
  const zstdBin = opts.zstdBin !== undefined ? opts.zstdBin : detectZstdBinary();
  const nativeZstdSync = opts.zstdBin === null ? null : getNativeZstdSync();
  const zstdAvailable = zstdBin !== null || nativeZstdSync !== null;

  const skipped: { path: string; reason: string; size?: number; mtimeMs?: number }[] = [];
  const candidateEntries: { path: string; size: number; mtimeMs: number; tool: AiLogTool }[] = [];
  const toolsSet = new Set<AiLogTool>();

  const rootTargets: { tool: AiLogTool; path: string }[] =
    opts.roots && opts.roots.length > 0
      ? opts.roots.map((r) => ({ tool: inferToolFromPath(resolve(r)), path: resolve(r) }))
      : discoverAiLogRoots(home, opts.tools);

  for (const target of rootTargets) {
    if (!existsSync(target.path)) {
      skipped.push({ path: target.path, reason: "路径不存在" });
      continue;
    }
    let st;
    try {
      st = statSync(target.path);
    } catch {
      skipped.push({ path: target.path, reason: "无法读取路径状态" });
      continue;
    }

    if (st.isFile()) {
      if (isCandidateAiLogFile(target.path) || isAntigravityDb(target.tool, target.path)) {
        toolsSet.add(target.tool);
        candidateEntries.push({
          tool: target.tool,
          path: target.path,
          size: st.size,
          mtimeMs: st.mtimeMs,
        });
      }
      continue;
    }

    const walked = walkFiles([target.path], { followSymlinks, maxFileBytes: maxBytes });
    for (const s of walked.skipped) skipped.push(s);
    for (const f of walked.files as PathInfo[]) {
      if (!isCandidateAiLogFile(f.realPath) && !isAntigravityDb(target.tool, f.realPath)) continue;
      const bn = basename(f.realPath).toLowerCase();
      if (bn === "package-lock.json" || bn === "tsconfig.json") continue;
      toolsSet.add(target.tool);
      candidateEntries.push({ tool: target.tool, path: f.realPath, size: f.size, mtimeMs: f.mtimeMs });
    }
  }

  // 按修改时间倒序，优先扫最新会话
  candidateEntries.sort((a, b) => b.mtimeMs - a.mtimeMs);

  let sinceSkipped = 0;
  const filtered: { path: string; size: number; mtimeMs: number; tool: AiLogTool }[] = [];
  for (const item of candidateEntries) {
    if (opts.sinceMs !== undefined && item.mtimeMs < opts.sinceMs) {
      sinceSkipped++;
      continue;
    }
    filtered.push(item);
  }

  const workList =
    opts.maxFiles !== undefined && opts.maxFiles > 0 ? filtered.slice(0, opts.maxFiles) : filtered;
  if (opts.maxFiles !== undefined && filtered.length > workList.length) {
    skipped.push({
      path: "(max-files)",
      reason: `受 --max-files=${opts.maxFiles} 限制，尚有 ${filtered.length - workList.length} 个更早会话未扫`,
    });
  }

  const findings: AiLogFinding[] = [];
  const uploadedSessionSamples: string[] = [];
  let filesScanned = 0;
  let bytesRead = 0;
  let zstdFilesScanned = 0;
  let sessionsWithUploadMarker = 0;
  let truncatedFiles = 0;
  let binarySkipped = 0;
  let cursor = 0;

  async function worker() {
    while (true) {
      const idx = cursor++;
      if (idx >= workList.length) break;
      const item = workList[idx];
      opts.onFile?.(item.path, idx + 1, workList.length);

      // T3 Code：会话存在 SQLite 里，走只读 SQLite 分支（与文件日志共用同一套命中降噪）。
      // 只对 t3 生效：用户显式传目录时，其它 .sqlite 不能被误当成 T3 会话库。
      if (item.tool === "t3" && /\.sqlite3?$/i.test(item.path)) {
        const outcome = await scanT3Sqlite(item.path, {
          maxThreads: opts.maxFiles,
          sinceMs: opts.sinceMs,
          scanText: scanSqliteText,
        });
        if (!outcome.supported) {
          skipped.push({
            path: item.path,
            reason: "node:sqlite 不可用（需要 Node >= 22.5），跳过 T3 SQLite 会话库",
            size: item.size,
            mtimeMs: item.mtimeMs,
          });
          continue;
        }
        if (outcome.error) {
          skipped.push({
            path: item.path,
            reason: outcome.error,
            size: item.size,
            mtimeMs: item.mtimeMs,
          });
          continue;
        }
        // 一个 T3 线程 ≈ 一个会话，沿用 filesScanned 的"会话数"口径
        filesScanned += outcome.threadsScanned;
        bytesRead += outcome.bytesRead;
        truncatedFiles += outcome.truncatedItems;
        for (const hit of outcome.hits) {
          findings.push({
            path: `${item.path}#thread:${hit.threadId}`,
            tool: "t3",
            line: hit.ordinal,
            kind: hit.kind as SecretKind,
            fingerprint: hit.fingerprint,
            detail: `${hit.itemType} · ${hit.detail}`,
            confidence: hit.confidence as Confidence,
            exposureLevel: "local-ai-log",
            uploadedConfirmed: false,
            isTestVector: KNOWN_TEST_VECTOR_FINGERPRINTS.has(hit.fingerprint),
          });
        }
        continue;
      }

      // Google Antigravity：每段会话是一个 SQLite .db，消息在 protobuf BLOB 里
      if (isAntigravityDb(item.tool, item.path)) {
        const outcome = await scanAntigravitySqlite(item.path, { scanText: scanSqliteText });
        if (!outcome.supported) {
          skipped.push({
            path: item.path,
            reason: "node:sqlite 不可用（需要 Node >= 22.5），跳过 Antigravity SQLite 会话库",
            size: item.size,
            mtimeMs: item.mtimeMs,
          });
          continue;
        }
        if (outcome.error) {
          skipped.push({
            path: item.path,
            reason: outcome.error,
            size: item.size,
            mtimeMs: item.mtimeMs,
          });
          continue;
        }
        // 一个 .db ≈ 一段会话，沿用 filesScanned 的"会话数"口径
        filesScanned += 1;
        bytesRead += outcome.bytesRead;
        truncatedFiles += outcome.truncatedItems;
        for (const hit of outcome.hits) {
          findings.push({
            path: item.path,
            tool: "antigravity",
            line: hit.ordinal,
            kind: hit.kind as SecretKind,
            fingerprint: hit.fingerprint,
            detail: `${hit.table} · ${hit.detail}`,
            confidence: hit.confidence as Confidence,
            exposureLevel: "local-ai-log",
            uploadedConfirmed: false,
            isTestVector: KNOWN_TEST_VECTOR_FINGERPRINTS.has(hit.fingerprint),
          });
        }
        continue;
      }

      const zstd = isZstdFile(item.path);
      if (zstd && !zstdBin && !nativeZstdSync) {
        skipped.push({
          path: item.path,
          reason: "zstd-unavailable（未安装 zstd 且当前 Node 无内置 zstd，无法解压 .zstd 会话日志）",
          size: item.size,
          mtimeMs: item.mtimeMs,
        });
        continue;
      }

      try {
        const isJsonLike =
          zstd ||
          item.path.toLowerCase().endsWith(".jsonl") ||
          item.path.toLowerCase().endsWith(".json");

        const outcome = zstd
          ? zstdBin
            ? await scanZstdFile(item.path, zstdBin, {
                tool: item.tool,
                maxBytes,
                includeScrambled,
                includeLowConfidence,
              })
            : await scanZstdFileNativeMultiFrame(item.path, nativeZstdSync!, {
                tool: item.tool,
                maxBytes,
                includeScrambled,
                includeLowConfidence,
              })
          : await scanReadableStream(createReadStream(item.path, { highWaterMark: CHUNK_BYTES }), {
              tool: item.tool,
              maxBytes,
              isJsonLike,
              includeScrambled,
              includeLowConfidence,
            });

        if (outcome.binary) {
          binarySkipped++;
          skipped.push({ path: item.path, reason: "二进制文件", size: item.size, mtimeMs: item.mtimeMs });
          continue;
        }

        filesScanned++;
        bytesRead += outcome.bytesRead;
        if (zstd) zstdFilesScanned++;
        if (outcome.truncated) {
          truncatedFiles++;
          skipped.push({
            path: item.path,
            reason: `超过单文件解压上限 ${humanBytes(maxBytes)}，仅扫前部`,
            size: item.size,
            mtimeMs: item.mtimeMs,
          });
        }

        if (outcome.uploadedConfirmed) {
          sessionsWithUploadMarker++;
          if (uploadedSessionSamples.length < 20) {
            uploadedSessionSamples.push(item.path);
          }
        }

        for (const h of outcome.hits) {
          const isTestVector = KNOWN_TEST_VECTOR_FINGERPRINTS.has(h.fingerprint);
          findings.push({
            path: item.path,
            tool: item.tool,
            line: h.line,
            kind: h.kind,
            fingerprint: h.fingerprint,
            detail: h.detail,
            confidence: h.confidence,
            exposureLevel: outcome.uploadedConfirmed ? "confirmed-uploaded" : "local-ai-log",
            uploadedConfirmed: outcome.uploadedConfirmed,
            isTestVector,
          });
        }
      } catch {
        skipped.push({
          path: item.path,
          reason: zstd ? "zstd 解压或读取失败" : "读取失败",
          size: item.size,
          mtimeMs: item.mtimeMs,
        });
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, workList.length)) }, () => worker()));

  // 排序：已确认上传且非测试向量最前 → 真实本地泄露 → 测试向量最后
  findings.sort((a, b) => {
    const rank = (f: AiLogFinding) =>
      f.isTestVector ? 2 : f.exposureLevel === "confirmed-uploaded" ? 0 : 1;
    const dr = rank(a) - rank(b);
    if (dr !== 0) return dr;
    return a.path.localeCompare(b.path) || a.line - b.line;
  });

  const confirmedUploadedSecrets = findings.filter(
    (f) => f.exposureLevel === "confirmed-uploaded" && !f.isTestVector,
  ).length;
  const testVectorFindings = findings.filter((f) => f.isTestVector).length;

  const scanState: ScanState =
    filesScanned === 0
      ? "nothing-to-scan"
      : skipped.length > 0 || truncatedFiles > 0 || sinceSkipped > 0
        ? "partial"
        : "scanned";

  const stats: AiLogStats = {
    filesScanned,
    filesSkipped: skipped.length,
    bytesRead,
    truncatedFiles,
    binarySkipped,
    durationMs: Date.now() - startTime,
    lowConfidenceSkipped: 0,
    scanState,
    toolsScanned: [...toolsSet].sort(),
    zstdFilesScanned,
    sessionsWithUploadMarker,
    confirmedUploadedSecrets,
    testVectorFindings,
    sinceSkipped,
    zstdAvailable,
  };

  return {
    findings,
    stats,
    skipped,
    scanState,
    uploadedSessionSamples,
  };
}

export function renderAiLogScan(result: AiLogScanResult): string {
  const { findings, stats, skipped, scanState, uploadedSessionSamples } = result;
  const lines: string[] = [];

  lines.push("══════════════════════════════════════════════════════════════");
  lines.push("  Reclaim AI-Logs · AI 会话历史密钥泄露与外传溯源（100% 离线）");
  lines.push("══════════════════════════════════════════════════════════════");
  lines.push(
    `工具范围：${stats.toolsScanned.length > 0 ? stats.toolsScanned.join(", ") : "未发现"}  |  已扫 ${stats.filesScanned} 个会话（含 zstd ${stats.zstdFilesScanned} 个，${humanBytes(stats.bytesRead)}）`,
  );
  if (stats.sinceSkipped > 0) {
    lines.push(`时间窗过滤：跳过 ${stats.sinceSkipped} 个早于 --since 的旧会话（未扫描）`);
  }
  lines.push(
    `上传标记审计：共发现 ${stats.sessionsWithUploadMarker} 个会话含服务端上传签收标记（session-log-deepseek/delivery-accepted）`,
  );

  if (scanState === "nothing-to-scan") {
    lines.push("\n⚠️  未成功扫描任何 AI 会话日志（不代表安全！）");
    if (!stats.zstdAvailable && skipped.some((s) => s.reason.includes("zstd-unavailable"))) {
      lines.push("  原因：本机未检测到 zstd 解压工具，无法扫 .jsonl.zstd 会话。");
      lines.push("  安装方法：macOS `brew install zstd` / Windows `winget install Facebook.Zstd`");
    }
  } else if (scanState === "partial") {
    lines.push(`\n⚠️  本次为不完整扫描（${skipped.length} 项跳过或截断），下方结果仅覆盖已扫部分。`);
  }

  const realConfirmed = findings.filter((f) => !f.isTestVector && f.exposureLevel === "confirmed-uploaded");
  const realLocal = findings.filter((f) => !f.isTestVector && f.exposureLevel === "local-ai-log");
  const testVectors = findings.filter((f) => f.isTestVector);
  // SQLite 会话没有"行号"：f.line 对 T3 是 turn item 序号，对 Antigravity 是 step 序号；
  // 报告里必须说清楚，别伪装成文件行
  const locationLabel = (f: AiLogFinding) => {
    if (f.tool === "t3") return `turn item #${f.line}`;
    if (f.tool === "antigravity") return `step #${f.line}`;
    return `行 ${f.line}`;
  };

  if (realConfirmed.length > 0) {
    lines.push(`\n🚨 最高危：${realConfirmed.length} 条密钥既命中 AI 会话，又命中【已确认上传】标记！`);
    lines.push("   → 对应私钥极可能已经离开本机！请立即用 `reclaim sweep` 转移链上资产并作废原钱包：");
    for (const f of realConfirmed) {
      lines.push(
        `  ${f.isNew ? "🆕 " : ""}🔴 [${f.tool}] ${KIND_LABEL[f.kind] ?? f.kind}  指纹=${f.fingerprint}  ${locationLabel(f)}  (${f.detail})`,
      );
      lines.push(`     文件：${f.path}`);
    }
  }

  if (realLocal.length > 0) {
    lines.push(`\n🟠 高危：${realLocal.length} 条密钥滞留在本地 AI 会话日志中（可能已随对话上下文发往模型/中转站）：`);
    const uniqueFps = new Set(realLocal.map((f) => f.fingerprint));
    lines.push(`   （去重后涉及 ${uniqueFps.size} 个独立指纹；报告永不含明文）`);
    for (const f of realLocal.slice(0, 40)) {
      lines.push(
        `  ${f.isNew ? "🆕 " : ""}• [${f.tool}] ${KIND_LABEL[f.kind] ?? f.kind}  指纹=${f.fingerprint}  ${locationLabel(f)}  (${f.detail})`,
      );
      lines.push(`    文件：${f.path}`);
    }
    if (realLocal.length > 40) {
      lines.push(`  ... 其余 ${realLocal.length - 40} 条请加 --json 导出查看`);
    }
  }

  if (testVectors.length > 0) {
    lines.push(
      `\nℹ️  另检出 ${testVectors.length} 条疑似公开测试向量（BIP39 abandon/Hardhat 默认样例，已自动分组；若你真的往测试助记词里转过真钱，仍需立即转移）。`,
    );
  }

  if (realConfirmed.length === 0 && realLocal.length === 0 && scanState === "scanned") {
    lines.push("\n✅ 在已扫 AI 会话日志中未检出真实私钥/助记词。");
  }

  if (uploadedSessionSamples.length > 0 && realConfirmed.length === 0) {
    lines.push(`\n📋 含已上传标记（delivery-accepted）的会话样本（前 ${Math.min(5, uploadedSessionSamples.length)} 个）：`);
    for (const p of uploadedSessionSamples.slice(0, 5)) {
      lines.push(`  • ${p}`);
    }
    lines.push("  建议：核对这些项目目录是否含敏感代码/API Key，并关闭 DSH Session Log 上传。");
  }

  if (skipped.length > 0) {
    const summary = summarizeSkipped(skipped);
    lines.push(`\n跳过汇总（共 ${skipped.length} 项）：`);
    for (const item of summary) {
      lines.push(`  • ${item.reason}: ${item.count}`);
    }
  }

  return lines.join("\n");
}

export function renderAiLogScanJson(result: AiLogScanResult): string {
  return JSON.stringify(
    {
      scanState: result.scanState,
      stats: result.stats,
      findings: result.findings,
      uploadedSessionSamples: result.uploadedSessionSamples,
      skipped: summarizeSkipped(result.skipped),
    },
    null,
    2,
  );
}
