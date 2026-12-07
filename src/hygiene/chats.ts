// scan-chats（M7）—— Discord / Telegram 聊天记录导出里的明文助记词/私钥。
//
// 为什么单独一条命令：
//   聊天记录是助记词泄露的另一个高频现场（自己记给自己、发给朋友"帮我看一下"）。
//   三种导出的结构完全不同：Discord Data Package（数组或 JSONL）、DiscordChatExporter
//   （`{ channel, messages }`）、Telegram Desktop JSON（`result.json`，富文本 `text` 是数组）。
//   如果直接把它们当普通文本交给 scan-files，等于**整份文件读成 string 再正则**，
//   正是 R2 铁律明令禁止的形态。所以这里按"消息"粒度解析：一条消息一段文本，
//   检测完立刻丢弃正文，报告里只留消息定位 + 指纹。
//
// 三条纪律（与 scan-files / scan-photos 同口径）：
//   1. 明文零泄露：报告文本、JSON、错误消息里只出现 kind / confidence / detail /
//      fingerprint 与 path、平台、频道、消息 ID、时间戳。**解析错误的原始 e.message
//      一律不透传** —— Node 的 JSON.parse 报错会把输入片段一起带出来，那就是明文。
//   2. 内存：整份 JSON 用 Buffer 读，finally 里 buf.fill(0)；JSONL 逐行分块流式读，
//      每块解码后立即清零，不让明文在 Buffer 里堆着。
//   3. 三态：损坏 / 超限 / 不可读 / 云端未下载 → partial；一个聊天导出都没解析成 →
//      nothing-to-scan（CLI 退 6），绝不输出「✅ 没有发现」。
//
// 复用而不是重写：检测直接调 detectInText（不改它一个字），路径遍历用 walkFiles，
// 统计/跳过汇总用 report.ts。全程只读、不联网、不改任何文件。

import { closeSync, createReadStream, lstatSync, openSync, readSync } from "node:fs";
import { basename, dirname, extname, join } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { walkFiles, type PathInfo, type ScanState } from "./paths.js";
import { probeDatalessDefault } from "./backups.js";
import { detectInText, type Confidence, type SecretKind } from "./detectInText.js";
import {
  KIND_LABEL,
  humanBytes,
  summarizeSkipped,
  type ScanStats,
  type SkippedSummary,
} from "./report.js";

/** Discord Data Package 的频道元数据：同目录有它就拿它的 name/id 当频道名，且它本身不是聊天导出 */
export const CHANNEL_META_BASENAME = "channel.json";

/** 默认单文件上限：聊天导出动辄几十 MB；64MB 是"能读完、又不至于吃爆内存"的折中 */
export const DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024;

/** 嗅探头部：只用来判断"这是顶层数组，还是逐行 JSON" */
const HEAD_BYTES = 8 * 1024;
/** 流式分块大小 */
const CHUNK_BYTES = 64 * 1024;

/** 频道名本身被检出密钥时，报告里的替代文案（绝不回显原文） */
const CHANNEL_LABEL_REDACTED = "(频道名含可疑密钥内容，已隐去)";

// ─────────────────────────── 类型 ───────────────────────────

export type ChatPlatform = "discord" | "telegram";
export const CHAT_PLATFORMS: readonly ChatPlatform[] = ["discord", "telegram"];

/** `--platform` 的取值（顺序即 HELP 里的顺序） */
export type PlatformFilter = "auto" | ChatPlatform;
export const PLATFORM_FILTER_VALUES: readonly PlatformFilter[] = ["auto", "discord", "telegram"];

export interface ChatMessage {
  platform: ChatPlatform;
  /** 频道/会话名：Discord 频道名或 guild/频道，Telegram 会话名 */
  channel: string;
  messageId: string;
  timestamp: string;
  /** 消息正文。检测完由 scanChats 置空，避免明文在堆里长期驻留 */
  text: string;
}

export interface ChatFinding {
  /** 聊天导出文件真实路径 */
  path: string;
  platform: ChatPlatform;
  channel: string;
  messageId: string;
  timestamp: string;
  kind: SecretKind;
  /** sha256 前 12 位，报告里唯一允许出现的"身份" */
  fingerprint: string;
  detail: string;
  confidence: Confidence;
}

export interface ChatScanOptions {
  /** 目录或单个文件（单文件 root 是合法用法） */
  roots: string[];
  platform?: PlatformFilter;
  /** 单文件上限，默认 64MB */
  maxFileBytes?: number;
  /** 默认 false（安全策略）；跟随也仍受 walkFiles 白名单约束 */
  followSymlinks?: boolean;
  /** 是否报告"疑似乱序助记词"，默认 false */
  includeScrambled?: boolean;
  /** 是否包含低置信命中（裸 hex / 无上下文佐证），默认 false */
  includeLowConfidence?: boolean;
  maxFiles?: number;
  /** 每处理一个候选文件回调一次（进度） */
  onFile?: (path: string, index: number, total: number) => void;
  /** dataless 精确判据（依赖注入，测试用）。生产默认读 BSD flags（probeDatalessDefault） */
  datalessProbe?: (paths: string[]) => Map<string, boolean>;
}

export interface ChatStats extends ScanStats {
  platform: PlatformFilter;
  /** 本次真正解析成功的聊天导出文件数 */
  chatFilesParsed: number;
  /** 枚举到的消息条数（只算带文本的；纯媒体消息没有可检测内容） */
  messagesScanned: number;
  /** 出现过消息的频道/会话去重数 */
  channels: number;
  /** 损坏 / 超限 / 不可读 / 云端未下载的候选文件数（>0 即 partial） */
  filesFailed: number;
  /** 解析成功但部分行损坏的 JSONL 文件数（>0 即 partial） */
  incompleteFiles: number;
  /** 是合法 JSON 但不是 Discord/Telegram 聊天导出的文件数（配置、其他导出等） */
  nonChatJsonSkipped: number;
  /** 非 .json/.jsonl 文件数（本命令不处理，单列以免被读成"全扫过了"） */
  otherFiles: number;
}

export interface ChatScanResult {
  findings: ChatFinding[];
  stats: ChatStats;
  skipped: { path: string; reason: string }[];
  /** 非聊天 JSON 的样本（含被 --platform 过滤掉的另一平台导出） */
  nonChatJson: { path: string; reason: string }[];
  /** 与 scan-files / scan-photos 同口径：nothing-to-scan 时 CLI 必须退 6 */
  scanState: ScanState;
  platform: PlatformFilter;
  roots: string[];
}

// ─────────────────────────── 小工具 ───────────────────────────

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

/** 统一取字符串字段；数字 ID 也接受（部分导出把 id 写成 number） */
function asStr(v: unknown): string | undefined {
  if (typeof v === "string") return v;
  if (typeof v === "number" && Number.isFinite(v)) return String(v);
  return undefined;
}

/** 只带错误码，绝不带 e.message —— 底层报错可能把文件内容片段带出来 */
function errCode(e: unknown): string {
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === "string" ? `（${code}）` : "";
}

// ─────────────────────────── 读取层 ───────────────────────────

interface ReadTextResult {
  ok: boolean;
  text: string;
  bytesRead: number;
  reason?: string;
}

/** 读文件头部若干字节用于结构嗅探；Buffer 用完立刻清零 */
function readHead(path: string, length: number): { ok: boolean; text: string; reason?: string } {
  if (length <= 0) return { ok: true, text: "" };
  const buf = Buffer.alloc(length);
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    const n = readSync(fd, buf, 0, length, 0);
    return { ok: true, text: buf.toString("utf8", 0, n) };
  } catch (e) {
    return { ok: false, text: "", reason: `读取失败${errCode(e)}` };
  } finally {
    try {
      if (fd !== undefined) closeSync(fd);
    } catch {
      /* 关闭失败不影响结论 */
    }
    buf.fill(0);
  }
}

/**
 * 整份读取（仅用于顶层数组 / 完整 JSON 文档）。
 * Buffer 在 finally 里 fill(0)：唯一无法清零的是交给 JSON.parse 的那份字符串，
 * 它不被任何数据结构持有，解析完即随作用域释放 —— 且解析出的消息正文在检测后也会被置空。
 */
function readWholeText(path: string, size: number, maxBytes: number): ReadTextResult {
  if (size > maxBytes) {
    return { ok: false, text: "", bytesRead: 0, reason: `超过单文件上限 ${maxBytes} 字节，未解析` };
  }
  const buf = Buffer.alloc(size);
  let fd: number | undefined;
  try {
    fd = openSync(path, "r");
    let off = 0;
    while (off < size) {
      const n = readSync(fd, buf, off, size - off, off);
      if (n <= 0) break;
      off += n;
    }
    return { ok: true, text: buf.toString("utf8", 0, off), bytesRead: off };
  } catch (e) {
    return { ok: false, text: "", bytesRead: 0, reason: `读取失败${errCode(e)}` };
  } finally {
    try {
      if (fd !== undefined) closeSync(fd);
    } catch {
      /* ignore */
    }
    buf.fill(0);
  }
}

interface JsonlResult {
  ok: boolean;
  bytesRead: number;
  reason?: string;
}

/**
 * 逐行流式读：每块 decode 完立刻 buf.fill(0)，只保留"还没成行"的尾巴。
 * 不整文件驻留，避免一个 50MB 的 messages.json（JSONL 形态）被读成两份。
 */
async function readJsonlLines(
  path: string,
  maxBytes: number,
  onLine: (line: string) => void,
): Promise<JsonlResult> {
  const decoder = new StringDecoder("utf8");
  const rs = createReadStream(path, { highWaterMark: CHUNK_BYTES });
  let carry = "";
  let bytesRead = 0;
  try {
    for await (const raw of rs) {
      const buf = raw as Buffer;
      bytesRead += buf.length;
      if (bytesRead > maxBytes) {
        buf.fill(0);
        rs.destroy();
        return { ok: false, bytesRead, reason: `超过单文件上限 ${maxBytes} 字节，未解析完` };
      }
      const chunk = decoder.write(buf);
      buf.fill(0);
      carry += chunk;
      let idx = carry.indexOf("\n");
      while (idx >= 0) {
        onLine(carry.slice(0, idx));
        carry = carry.slice(idx + 1);
        idx = carry.indexOf("\n");
      }
    }
    carry += decoder.end();
    if (carry.length > 0) onLine(carry);
    return { ok: true, bytesRead };
  } catch (e) {
    return { ok: false, bytesRead, reason: `读取失败${errCode(e)}` };
  } finally {
    rs.destroy();
  }
}

// ─────────────────────────── 消息级解析 ───────────────────────────

/**
 * 拼 Telegram 富文本片段（`["前缀 ", {"type":"code","text":"abandon …"}, "\n"]`）。
 * 片段本该原样相连，但两段相邻字符都是英文/数字时必须补一个空格：
 * 否则 `["abandon", {"text":"abandon abandon …"}]` 会粘成 `abandonabandon`，
 * 助记词第一个词直接消失 —— 一个静默漏报。
 */
export function joinRichText(parts: string[]): string {
  let out = "";
  for (const p of parts) {
    if (!p) continue;
    if (out.length > 0) {
      const prev = out[out.length - 1];
      const next = p[0];
      if (/[A-Za-z0-9]/.test(prev) && /[A-Za-z0-9]/.test(next)) out += " ";
    }
    out += p;
  }
  return out;
}

/** Telegram 的 text 既可能是字符串，也可能是富文本数组 */
function telegramText(v: unknown): string {
  if (typeof v === "string") return v;
  if (!Array.isArray(v)) return "";
  const parts: string[] = [];
  for (const part of v) {
    if (typeof part === "string") {
      parts.push(part);
      continue;
    }
    const r = asRecord(part);
    const t = r ? asStr(r.text) : undefined;
    if (t) parts.push(t);
  }
  return joinRichText(parts);
}

function parseTelegramMessage(o: Record<string, unknown> | null, channel: string): ChatMessage | null {
  if (!o) return null;
  const text = telegramText(o.text);
  if (text.trim() === "") return null;
  return {
    platform: "telegram",
    channel,
    messageId: asStr(o.id) ?? "",
    timestamp: asStr(o.date) ?? asStr(o.date_unixtime) ?? "",
    text,
  };
}

/**
 * Discord 消息（Data Package 与 DiscordChatExporter 共用一套字段）：
 *   正文 = Contents/content + embeds[].title/description/fields[].value + author.name。
 * 用 \n 连接，避免把两段英文粘成一个词。
 */
function parseDiscordMessage(o: Record<string, unknown> | null, channel: string): ChatMessage | null {
  if (!o) return null;
  const parts: string[] = [];
  const body = asStr(o.Contents) ?? asStr(o.content);
  if (body) parts.push(body);

  const embeds = o.embeds;
  if (Array.isArray(embeds)) {
    for (const e of embeds) {
      const er = asRecord(e);
      if (!er) continue;
      const title = asStr(er.title);
      if (title) parts.push(title);
      const desc = asStr(er.description);
      if (desc) parts.push(desc);
      const fields = er.fields;
      if (Array.isArray(fields)) {
        for (const f of fields) {
          const fr = asRecord(f);
          const v = fr ? asStr(fr.value) : undefined;
          if (v) parts.push(v);
        }
      }
    }
  }

  const author = asRecord(o.author);
  const authorName = author ? asStr(author.name) : undefined;
  if (authorName) parts.push(authorName);

  if (parts.length === 0) return null;
  return {
    platform: "discord",
    channel,
    messageId: asStr(o.ID) ?? asStr(o.id) ?? "",
    timestamp: asStr(o.Timestamp) ?? asStr(o.timestamp) ?? "",
    text: parts.join("\n"),
  };
}

/** 单个对象是不是"某条消息"；只认结构，不看内容 */
function sniffObjectPlatform(o: Record<string, unknown>): ChatPlatform | null {
  if ("Contents" in o || "content" in o || Array.isArray(o.embeds)) return "discord";
  if ("text" in o || "date" in o || "date_unixtime" in o) return "telegram";
  return null;
}

/** 顶层数组的平台嗅探：取第一个能判断的元素的特征 */
function sniffArrayPlatform(arr: unknown[]): ChatPlatform | null {
  for (const item of arr) {
    const o = asRecord(item);
    if (!o) continue;
    const p = sniffObjectPlatform(o);
    if (p) return p;
    if ("ID" in o || "Timestamp" in o) return "discord";
  }
  return null;
}

interface ParsedChat {
  platform: ChatPlatform;
  channel: string;
  messages: ChatMessage[];
}

/** Telegram 完整导出：`{ chats: { list: [...] } }` */
function extractTelegramFull(o: Record<string, unknown>): ParsedChat | null {
  const chats = asRecord(o.chats);
  if (chats && Array.isArray(chats.list)) {
    const messages: ChatMessage[] = [];
    let chatCount = 0;
    for (const c of chats.list) {
      const cr = asRecord(c);
      if (!cr) continue;
      const name = asStr(cr.name) ?? asStr(cr.id) ?? "(未命名会话)";
      if (!Array.isArray(cr.messages)) continue;
      chatCount++;
      for (const m of cr.messages) {
        const msg = parseTelegramMessage(asRecord(m), name);
        if (msg) messages.push(msg);
      }
    }
    return {
      platform: "telegram",
      channel:
        chatCount === 0
          ? "(无会话)"
          : chatCount === 1
            ? asStr(asRecord(chats.list[0])?.name) ?? "(未命名会话)"
            : `${chatCount} 个会话`,
      messages,
    };
  }
  return null;
}

/** Telegram 单会话导出：`{ name, id, messages }` */
function extractTelegramSingle(o: Record<string, unknown>): ParsedChat | null {
  if (Array.isArray(o.messages) && ("name" in o || "type" in o)) {
    const name = asStr(o.name) ?? asStr(o.id) ?? "(未命名会话)";
    const messages: ChatMessage[] = [];
    for (const m of o.messages) {
      const msg = parseTelegramMessage(asRecord(m), name);
      if (msg) messages.push(msg);
    }
    return { platform: "telegram", channel: name, messages };
  }
  return null;
}

/** Discord 文档：ChatExporter 的 `{ channel, guild, messages }` */
function extractDiscordExporter(o: Record<string, unknown>, fallbackChannel: string): ParsedChat | null {
  const channelMeta = asRecord(o.channel);
  const guildMeta = asRecord(o.guild);

  if (Array.isArray(o.messages) && (channelMeta || guildMeta)) {
    const channelName = channelMeta ? asStr(channelMeta.name) ?? asStr(channelMeta.id) : undefined;
    const guildName = guildMeta ? asStr(guildMeta.name) : undefined;
    const label = [guildName, channelName].filter((x): x is string => Boolean(x)).join(" / ") || fallbackChannel;
    const messages: ChatMessage[] = [];
    for (const m of o.messages) {
      const msg = parseDiscordMessage(asRecord(m), label);
      if (msg) messages.push(msg);
    }
    return { platform: "discord", channel: label, messages };
  }
  return null;
}

/** 把一个已解析的 JSON 值识别成聊天导出；认不出来返回 null（由调用方计入 nonChatJson） */
function extractFromValue(value: unknown, fallbackChannel: string): ParsedChat | null {
  if (Array.isArray(value)) {
    const platform = sniffArrayPlatform(value);
    if (platform === null) return null;
    const messages: ChatMessage[] = [];
    for (const item of value) {
      const o = asRecord(item);
      if (!o) continue;
      const msg = platform === "discord" ? parseDiscordMessage(o, fallbackChannel) : parseTelegramMessage(o, fallbackChannel);
      if (msg) messages.push(msg);
    }
    return { platform, channel: fallbackChannel, messages };
  }

  const o = asRecord(value);
  if (!o) return null;

  // 顺序要紧：
  //   1) 带 chats.list 的 Telegram 完整导出（结构唯一）
  //   2) 带 channel/guild + messages 的 DiscordChatExporter（必须排在 Telegram 单会话之前，
  //      否则当 Discord 导出同时含 `type` 或 `name` 字段时会被误当成 Telegram 单会话导致静默漏扫）
  //   3) 带 name/type + messages 的 Telegram 单会话导出
  //   4) 最后才认单条消息对象（JSONL 逐行等）
  const tgFull = extractTelegramFull(o);
  if (tgFull) return tgFull;

  const dcExporter = extractDiscordExporter(o, fallbackChannel);
  if (dcExporter) return dcExporter;

  const tgSingle = extractTelegramSingle(o);
  if (tgSingle) return tgSingle;

  const platform = sniffObjectPlatform(o);
  if (platform === "discord") {
    const msg = parseDiscordMessage(o, fallbackChannel);
    return { platform: "discord", channel: fallbackChannel, messages: msg ? [msg] : [] };
  }
  if (platform === "telegram" && !Array.isArray(o.messages)) {
    const msg = parseTelegramMessage(o, fallbackChannel);
    return { platform: "telegram", channel: fallbackChannel, messages: msg ? [msg] : [] };
  }
  return null;
}

// ─────────────────────────── 文件级解析 ───────────────────────────

interface ParsedFileResult {
  kind: "chat" | "not-chat" | "failed";
  reason?: string;
  platform?: ChatPlatform;
  channel?: string;
  messages: ChatMessage[];
  bytesRead: number;
  /** JSONL 中 JSON 解析失败的行数（>0 = 该文件结果不完整） */
  invalidLines: number;
}

function notChat(reason: string, bytesRead: number): ParsedFileResult {
  return { kind: "not-chat", reason, messages: [], bytesRead, invalidLines: 0 };
}

function failed(reason: string, bytesRead: number): ParsedFileResult {
  return { kind: "failed", reason, messages: [], bytesRead, invalidLines: 0 };
}

function chatResult(chat: ParsedChat, bytesRead: number, invalidLines: number): ParsedFileResult {
  return {
    kind: "chat",
    platform: chat.platform,
    channel: chat.channel,
    messages: chat.messages,
    bytesRead,
    invalidLines,
  };
}

/** 逐行 JSON：每行既可能是消息，也可能是单行 wrapper（压缩过的完整导出） */
async function parseJsonlFile(f: PathInfo, maxBytes: number, fallbackChannel: string): Promise<ParsedFileResult> {
  const messages: ChatMessage[] = [];
  let platform: ChatPlatform | undefined;
  let channel = fallbackChannel;
  let invalidLines = 0;
  let parsedLines = 0;

  const res = await readJsonlLines(f.realPath, maxBytes, (line) => {
    const t = line.trim();
    if (t === "") return;
    let v: unknown;
    try {
      v = JSON.parse(t);
    } catch {
      // 绝不透传 JSON.parse 的 message：Node 会把输入片段带进报错，那就是明文
      invalidLines++;
      return;
    }
    parsedLines++;
    const chat = extractFromValue(v, fallbackChannel);
    if (!chat) return; // 合法 JSON 但不是消息：不算损坏行
    if (platform === undefined) {
      platform = chat.platform;
      channel = chat.channel;
    }
    messages.push(...chat.messages);
  });

  if (!res.ok) return failed(res.reason ?? "读取失败", res.bytesRead);
  if (parsedLines === 0) return failed("文件为空（没有可解析的行）", res.bytesRead);
  if (platform === undefined) return notChat("不是可识别的 Discord/Telegram 聊天导出", res.bytesRead);
  return chatResult({ platform, channel, messages }, res.bytesRead, invalidLines);
}

/**
 * 解析一个候选文件。结构判断顺序：
 *   ① 头部第一个非空白字符是 `[` → 顶层数组（Discord Data Package）；
 *   ② `.jsonl` 扩展名，或首行本身就是一条完整 JSON 对象 → 逐行流式；
 *   ③ 其余按整份 JSON 解析（Buffer 读 + finally 清零）。
 * 解析失败一律只给固定文案，绝不把底层报错（可能含明文片段）带出去。
 */
async function parseChatFile(f: PathInfo, maxBytes: number, fallbackChannel: string): Promise<ParsedFileResult> {
  const ext = extname(f.realPath).toLowerCase();
  const head = readHead(f.realPath, Math.min(f.size, HEAD_BYTES));
  if (!head.ok) return failed(head.reason ?? "读取失败", 0);

  const trimmed = head.text.replace(/^﻿/, "").trimStart();
  if (trimmed === "") return failed("文件为空（没有可解析的内容）", 0);

  if (trimmed[0] !== "[") {
    const firstLine = (trimmed.split("\n")[0] ?? "").trim();
    let firstLineIsObject = false;
    if (firstLine.startsWith("{")) {
      try {
        firstLineIsObject = asRecord(JSON.parse(firstLine)) !== null;
      } catch {
        firstLineIsObject = false; // 美化输出的首行只有 "{"，属于整份 JSON
      }
    }
    // 头部里连一个换行都没有、且文件比头部大 → 首行就超过 8KB：
    // 这既可能是压缩过的单行完整导出（逐行也能处理，一行即整个文档），
    // 也可能是 Discord Data Package 的 JSONL（Contents 很长）。两种都走逐行流式，
    // 避免把一份 50MB 的 JSONL 先整份读进来、解析失败、再重来一遍。
    const singleGiantLine = f.size > HEAD_BYTES && !head.text.includes("\n");
    if (ext === ".jsonl" || firstLineIsObject || singleGiantLine) {
      return parseJsonlFile(f, maxBytes, fallbackChannel);
    }
  }

  const read = readWholeText(f.realPath, f.size, maxBytes);
  if (!read.ok) return failed(read.reason ?? "读取失败", read.bytesRead);

  let value: unknown;
  try {
    // 兼容 Windows 导出的 UTF-8 BOM（否则 JSON.parse 直接抛 SyntaxError 造成静默漏扫）
    value = JSON.parse(read.text.replace(/^\uFEFF/, ""));
  } catch {
    return failed("JSON 解析失败（内容未纳入扫描）", read.bytesRead);
  }

  const chat = extractFromValue(value, fallbackChannel);
  if (!chat) return notChat("不是可识别的 Discord/Telegram 聊天导出", read.bytesRead);
  return chatResult(chat, read.bytesRead, 0);
}

// ─────────────────────────── 主流程 ───────────────────────────

/** 读一个 Discord Data Package 目录下的 channel.json，取其 name/id 当频道名 */
function channelMetaFor(dir: string, cache: Map<string, string | undefined>, followSymlinks: boolean): string | undefined {
  if (cache.has(dir)) return cache.get(dir);
  let name: string | undefined;
  const p = join(dir, CHANNEL_META_BASENAME);
  try {
    const lst = lstatSync(p);
    // 默认不跟随 symlink（防止恶意 channel.json 软链越界读其他文件）
    if (!followSymlinks && lst.isSymbolicLink()) {
      cache.set(dir, undefined);
      return undefined;
    }
    // 元数据很小；超过 1MB 说明不是 channel.json，不读（防被别的同名文件牵着走）
    if (lst.isFile() && lst.size > 0 && lst.size <= 1024 * 1024) {
      const read = readWholeText(p, lst.size, 1024 * 1024);
      if (read.ok) {
        const o = asRecord(JSON.parse(read.text.replace(/^\uFEFF/, "")));
        name = o ? asStr(o.name) ?? asStr(o.id) : undefined;
      }
    }
  } catch {
    // channel.json 不存在 / 不是 JSON：回落到父目录名，不影响扫描
  }
  cache.set(dir, name);
  return name;
}

/**
 * 判定可观测性。与 paths.computeScanState 的差别在于"候选文件"的定义：
 * 合法的非聊天 JSON 不算失败，也不算"扫过聊天"——所以这里必须自己算，
 * 否则一个只放 config.json 的目录会打出「✅ 没有发现」。
 */
function chatScanState(input: {
  rootCount: number;
  validRootCount: number;
  fileCount: number;
  parsed: number;
  failedCount: number;
  truncatedByMaxFiles: boolean;
}): ScanState {
  // 1) 一个 root 都用不上：压根没法观测
  if (input.validRootCount === 0) return "nothing-to-scan";
  // 2) 可读目录里一个文件都没有：真扫过了（报告里会说明扫了 0 个文件）
  if (input.fileCount === 0) return "scanned";
  // 3) 有候选文件，却一个聊天导出都没解析成（全损坏，或根本没有聊天导出）
  if (input.parsed === 0) return "nothing-to-scan";
  // 4) 有文件没读成 / 部分行坏了 / root 不全 / 被文件数上限截断：结论只能算参考
  if (input.failedCount > 0) return "partial";
  if (input.validRootCount < input.rootCount) return "partial";
  if (input.truncatedByMaxFiles) return "partial";
  return "scanned";
}

/**
 * 扫描一批目录/文件里的 Discord / Telegram 聊天导出（只读）。
 * 只挑 `.json` / `.jsonl`；channel.json 作为元数据单独使用，不当聊天导出。
 */
export async function scanChats(opts: ChatScanOptions): Promise<ChatScanResult> {
  const started = Date.now();
  const platform: PlatformFilter = opts.platform ?? "auto";
  const maxFileBytes = opts.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const roots = opts.roots;

  // maxFileBytes 传 MAX_SAFE_INTEGER：先把文件枚举全，才能把"超大 / 非 JSON / 不可读"
  // 分开计数。超限与否在下面逐个判，超限的会进 skipped 并拉低 scanState，不静默吞。
  const walk = walkFiles(roots, {
    followSymlinks: opts.followSymlinks ?? false,
    maxFileBytes: Number.MAX_SAFE_INTEGER,
    maxFiles: opts.maxFiles,
  });

  const skipped: { path: string; reason: string }[] = [...walk.skipped];
  const candidates: PathInfo[] = [];
  let otherFiles = 0;

  for (const f of walk.files) {
    const ext = extname(f.realPath).toLowerCase();
    if (ext !== ".json" && ext !== ".jsonl") {
      otherFiles++;
      continue;
    }
    // channel.json 是 Discord Data Package 的频道元数据，不是聊天导出：
    // 既不当候选（会被算成"非聊天 JSON"噪音），也不算 otherFiles。
    if (basename(f.realPath).toLowerCase() === CHANNEL_META_BASENAME) continue;
    candidates.push(f);
  }

  const findings: ChatFinding[] = [];
  const nonChatJson: { path: string; reason: string }[] = [];
  const channels = new Set<string>();
  const metaCache = new Map<string, string | undefined>();

  // 频道名/会话名是导出里的用户可控文本，报告却要原样回显它做定位 ——
  // 万一某个频道名本身就被写成一段助记词，回显出去就是第二次泄露。
  // 只在"标签本身被检测出密钥"时隐去；正常频道名一个字节都不改（定位价值不能丢）。
  const labelCache = new Map<string, string>();
  const safeLabel = (label: string): string => {
    if (label === "") return label;
    const cached = labelCache.get(label);
    if (cached !== undefined) return cached;
    const redacted = detectInText(label).length > 0 ? CHANNEL_LABEL_REDACTED : label;
    labelCache.set(label, redacted);
    return redacted;
  };

  let filesParsed = 0;
  let filesFailed = 0;
  let incompleteFiles = 0;
  let oversized = 0;
  let messagesScanned = 0;
  let bytesRead = 0;
  let lowConfidenceSkipped = 0;

  // 铁律 6：dataless 判据必须读 BSD flags，绝不能仅凭 blocks === 0 && size > 0 跳过
  // （APFS 透明压缩文件同样 blocks=0，但内容就在本地；粗筛后必须交给 probe 复核）。
  const datalessSet = new Set<string>();
  const coarseDataless = candidates.filter((f) => f.blocks === 0 && f.size > 0);
  if (coarseDataless.length > 0) {
    const probe = opts.datalessProbe ?? probeDatalessDefault;
    const verdict = probe(coarseDataless.map((f) => f.realPath));
    for (const f of coarseDataless) {
      if (verdict.get(f.realPath) === true) datalessSet.add(f.realPath);
    }
  }

  for (let i = 0; i < candidates.length; i++) {
    const f = candidates[i];
    opts.onFile?.(f.realPath, i, candidates.length);

    if (f.size > maxFileBytes) {
      filesFailed++;
      oversized++;
      skipped.push({ path: f.realPath, reason: `超过单文件上限 ${maxFileBytes} 字节，未解析` });
      continue;
    }
    if (datalessSet.has(f.realPath)) {
      filesFailed++;
      skipped.push({
        path: f.realPath,
        reason: "在云端未下载（优化储存占位文件），未解析 —— 读它会触发整份下载",
      });
      continue;
    }

    const dir = dirname(f.realPath);
    const fallbackChannel =
      channelMetaFor(dir, metaCache, opts.followSymlinks ?? false) ?? basename(dir) ?? basename(f.realPath);

    const parsed = await parseChatFile(f, maxFileBytes, fallbackChannel);
    bytesRead += parsed.bytesRead;

    if (parsed.kind === "failed") {
      filesFailed++;
      skipped.push({ path: f.realPath, reason: parsed.reason ?? "解析失败" });
      continue;
    }
    if (parsed.kind === "not-chat") {
      nonChatJson.push({ path: f.realPath, reason: parsed.reason ?? "不是聊天导出" });
      continue;
    }
    // --platform 显式指定时只解析对应格式：另一平台的导出算"不在本次范围"，不是错误
    if (platform !== "auto" && parsed.platform !== platform) {
      nonChatJson.push({
        path: f.realPath,
        reason: `不是 ${platform} 格式（该文件是 ${parsed.platform}），按 --platform 跳过`,
      });
      continue;
    }

    filesParsed++;
    if (parsed.invalidLines > 0) {
      incompleteFiles++;
      skipped.push({
        path: f.realPath,
        reason: `${parsed.invalidLines} 行 JSON 无法解析（该文件结果不完整）`,
      });
    }

    for (const m of parsed.messages) {
      const hits = detectInText(m.text, { includeScrambled: opts.includeScrambled });
      const channel = safeLabel(m.channel);
      // 检测完立刻放掉正文引用：明文不留在堆里陪跑整轮扫描
      m.text = "";
      if (channel) channels.add(`${m.platform}:${channel}`);
      messagesScanned++;
      for (const hit of hits) {
        if (hit.confidence === "low" && opts.includeLowConfidence !== true) {
          lowConfidenceSkipped++;
          continue;
        }
        findings.push({
          path: f.realPath,
          platform: m.platform,
          channel,
          messageId: m.messageId,
          timestamp: m.timestamp,
          kind: hit.kind,
          fingerprint: hit.fingerprint,
          detail: hit.detail,
          confidence: hit.confidence,
        });
      }
    }
  }

  const scanState = chatScanState({
    rootCount: walk.rootCount,
    validRootCount: walk.validRootCount,
    fileCount: walk.files.length,
    parsed: filesParsed,
    failedCount: filesFailed + incompleteFiles,
    truncatedByMaxFiles: walk.truncatedByMaxFiles,
  });

  const stats: ChatStats = {
    filesScanned: filesParsed,
    filesSkipped: skipped.length,
    bytesRead,
    truncatedFiles: oversized,
    binarySkipped: 0,
    durationMs: Date.now() - started,
    lowConfidenceSkipped,
    filesRead: filesParsed,
    filesAttempted: candidates.length,
    scanState,
    rootCount: walk.rootCount,
    validRootCount: walk.validRootCount,
    platform,
    chatFilesParsed: filesParsed,
    messagesScanned,
    channels: channels.size,
    filesFailed,
    incompleteFiles,
    nonChatJsonSkipped: nonChatJson.length,
    otherFiles,
  };

  findings.sort((a, b) =>
    a.path === b.path
      ? a.messageId.localeCompare(b.messageId) || a.fingerprint.localeCompare(b.fingerprint)
      : a.path.localeCompare(b.path),
  );

  return { findings, stats, skipped, nonChatJson, scanState, platform, roots };
}

// ─────────────────────────── 输出 ───────────────────────────

const PLATFORM_LABEL: Record<ChatPlatform, string> = {
  discord: "Discord",
  telegram: "Telegram",
};

const FILTER_LABEL: Record<PlatformFilter, string> = {
  auto: "自动识别（Discord + Telegram）",
  discord: "只解析 Discord",
  telegram: "只解析 Telegram",
};

/** 千分位：聊天导出动辄几万条消息 */
function fmtNum(n: number): string {
  return n.toLocaleString("en-US");
}

/** 「没看见」的首行：三种成因必须分开说，不能笼统来一句"读取失败" */
function nothingHeadline(res: ChatScanResult): string {
  const s = res.stats;
  if ((s.validRootCount ?? 0) === 0) {
    return `❌ 无法扫描：给定的 ${s.rootCount ?? 0} 个路径都不可访问，没有读取任何文件。`;
  }
  if (s.filesFailed > 0) {
    return `❌ 无法扫描：候选聊天文件 ${s.filesAttempted} 个全部没能解析（损坏/超限/不可读），没有读到任何消息。`;
  }
  return `❌ 无法扫描：没有找到可识别的 Discord/Telegram 聊天导出（检查了 ${s.filesAttempted} 个 .json/.jsonl）。`;
}

function renderSkippedBlock(skipped: SkippedSummary[]): string[] {
  if (skipped.length === 0) return [];
  const total = skipped.reduce((a, s) => a + s.count, 0);
  const lines = ["", `⚠️ 有 ${total} 项没扫，原因如下（不会静默跳过）：`];
  for (const s of skipped) {
    lines.push(`   ${s.reason} × ${s.count}`);
    for (const sample of s.samples) lines.push(`     例: ${sample}`);
  }
  return lines;
}

/**
 * 人类可读报告。三态各有各的措辞：
 *   - nothing-to-scan：只说"没看见"，一个字的"没发现"都不能有；
 *   - partial：明确"本次扫描不完整"，0 命中时绝不打裸的「✅ 没有发现」；
 *   - scanned：正常结论，并打印已扫文件数与消息数。
 */
export function renderChatScan(res: ChatScanResult): string {
  const s = res.stats;
  const lines: string[] = [];

  if (res.scanState === "nothing-to-scan") {
    lines.push(nothingHeadline(res));
    lines.push("   这不等于「聊天记录是干净的」—— 任何『未发现』的结论都不成立。");
    lines.push(`   查找过：${res.roots.join("  ")}`);
    lines.push(
      `   候选文件：${s.filesAttempted} 个 .json/.jsonl（成功解析 ${s.chatFilesParsed} 个 · 无法解析 ${s.filesFailed} 个）；` +
        `另有 ${s.nonChatJsonSkipped} 个非聊天 JSON、${s.otherFiles} 个其他文件`,
    );
    if (s.nonChatJsonSkipped > 0) {
      lines.push("   非聊天 JSON 不算扫描结果：它们既不是 Discord 也不是 Telegram 导出。");
      for (const n of res.nonChatJson.slice(0, 5)) lines.push(`     例: ${n.path} — ${n.reason}`);
      if (res.nonChatJson.length > 5) lines.push(`     … 另有 ${res.nonChatJson.length - 5} 个`);
    }
    lines.push(...renderSkippedBlock(summarizeSkipped(res.skipped)));
    return lines.join("\n");
  }

  lines.push("💬 聊天记录扫描（Discord + Telegram · 只读 · 报告不含明文）");
  lines.push(
    `扫描 ${fmtNum(s.chatFilesParsed)} 个聊天导出 · ${fmtNum(s.messagesScanned)} 条消息 · ` +
      `${fmtNum(s.channels)} 个频道/会话 · 读取 ${humanBytes(s.bytesRead)} · 用时 ${(s.durationMs / 1000).toFixed(1)}s`,
  );
  lines.push(`   平台：${FILTER_LABEL[res.platform]}`);
  if (s.nonChatJsonSkipped > 0) {
    lines.push(`ℹ️ 跳过 ${fmtNum(s.nonChatJsonSkipped)} 个非聊天 JSON（配置/其他导出等，不属于本命令范围）`);
  }
  if (s.otherFiles > 0) {
    lines.push(`ℹ️ 另有 ${fmtNum(s.otherFiles)} 个非 .json/.jsonl 文件未处理（本命令只读聊天导出）`);
  }
  if (s.lowConfidenceSkipped > 0) {
    lines.push(
      `ℹ️ 另有 ${fmtNum(s.lowConfidenceSkipped)} 处低置信命中（裸 64 位 hex / 无上下文佐证，多半是哈希），已默认隐藏；需要看请加 --all`,
    );
  }

  // partial 警示必须排在 ✅/🚨 之前：覆盖全部 partial 成因（文件失败、行坏、root 不可用、maxFiles 截断）
  const unparsed = s.filesFailed + s.incompleteFiles;
  const unavailableRoots = (s.rootCount ?? 0) - (s.validRootCount ?? 0);
  if (res.scanState === "partial") {
    const bits: string[] = [];
    if (unavailableRoots > 0) bits.push(`${fmtNum(unavailableRoots)} 个路径不可访问`);
    if (s.filesFailed > 0) bits.push(`${fmtNum(s.filesFailed)} 个文件未能解析（损坏/超限/不可读/云端未下载）`);
    if (s.incompleteFiles > 0) bits.push(`${fmtNum(s.incompleteFiles)} 个文件部分行无法解析`);
    if (bits.length === 0) bits.push("部分文件触及上限未覆盖");
    lines.push(`⚠️ 本次扫描不完整：${bits.join("；")} —— 没读到的那部分里仍可能有密钥，请排查后重试`);
  }

  lines.push("");
  if (res.findings.length === 0) {
    if (res.scanState === "partial") {
      // 关键措辞：只要是 partial，绝不能出现裸的「✅ 没有发现」
      const detail =
        unparsed > 0
          ? `有 ${fmtNum(unparsed)} 个文件未能完整解析`
          : unavailableRoots > 0
            ? `有 ${fmtNum(unavailableRoots)} 个路径不可访问`
            : "部分内容未覆盖";
      lines.push(
        `⚠️ 已扫描的 ${fmtNum(s.messagesScanned)} 条消息中未发现高置信密钥，但${detail}，请排查后重试。`,
      );
    } else {
      lines.push("✅ 没有发现明文助记词/私钥。");
      if (s.messagesScanned === 0) {
        lines.push(
          "   本次扫了 0 条消息：聊天文件可解析，但里面没有文本消息 —— 这是真实的扫描结果，不是无法观测。",
        );
      } else {
        lines.push("   注意：这不代表安全 —— 其他平台、删掉的消息、截图和云备份里都还没扫。");
      }
    }
  } else {
    lines.push(`🚨 命中 ${fmtNum(res.findings.length)} 处（只出指纹与消息定位，不含明文）：`);
    const shown = res.findings.slice(0, 50);
    const kindW = Math.max(...shown.map((f) => KIND_LABEL[f.kind].length), 4);
    for (const f of shown) {
      const kind = `${KIND_LABEL[f.kind] ?? f.kind}${f.confidence === "low" ? "(低置信)" : ""}`;
      const where = [
        `${PLATFORM_LABEL[f.platform]}/${f.channel || "(未知频道)"}`,
        `消息 ${f.messageId || "(无 ID)"}`,
        f.timestamp || "(无时间)",
      ].join(" · ");
      lines.push(`   ${kind.padEnd(kindW)}  ${f.fingerprint}  ${where}`);
      lines.push(`   ${" ".repeat(kindW)}  ${" ".repeat(12)}  └ ${f.detail}`);
      lines.push(`   ${" ".repeat(kindW)}  ${" ".repeat(12)}    文件: ${f.path}`);
    }
    if (res.findings.length > shown.length) {
      lines.push(`   … 另有 ${fmtNum(res.findings.length - shown.length)} 处（完整清单见 --json）`);
    }
    lines.push("");
    lines.push("处置建议（本工具不会自动执行）：");
    lines.push("   1) 确认这些密钥背后的地址是否还有资产 —— `butler scan <地址>`");
    lines.push("   2) 有资产：先归集到安全钱包（`butler sweep`），再处理聊天记录");
    lines.push("   3) 删消息 ≠ 清除：对方设备、平台服务器、导出包和云备份里仍是明文，");
    lines.push("      凡在聊天里出现过助记词，一律按已泄露处理 —— 换新钱包并转移资产。");
  }

  lines.push(...renderSkippedBlock(summarizeSkipped(res.skipped)));

  if (res.nonChatJson.length > 0 && res.scanState === "partial") {
    // partial 时才给样本：正常扫描里这些文件本来就该被跳过，不值得占屏
    lines.push("");
    lines.push("ℹ️ 未被识别的 JSON（不在本命令范围）：");
    for (const n of res.nonChatJson.slice(0, 5)) lines.push(`   ${n.path} — ${n.reason}`);
    if (res.nonChatJson.length > 5) lines.push(`   … 另有 ${res.nonChatJson.length - 5} 个`);
  }

  lines.push("");
  lines.push("提示：同一指纹 = 同一份密钥；可据此判断它散落在了几个频道/会话。");
  return lines.join("\n");
}

/** JSON：脚本要能直接解析，所以只给结构化字段，且永不含明文。 */
export function renderChatScanJson(res: ChatScanResult): string {
  return JSON.stringify(
    {
      scanState: res.scanState,
      platform: res.platform,
      roots: res.roots,
      stats: res.stats,
      findings: res.findings,
      skipped: summarizeSkipped(res.skipped),
      nonChatJson: res.nonChatJson,
    },
    null,
    2,
  );
}
