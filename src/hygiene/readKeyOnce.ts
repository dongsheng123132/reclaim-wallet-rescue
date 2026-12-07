// 单条流式读取 —— 绝不把文件整体读进内存，也绝不让明文在内存里堆成数组。
//
// 为什么（多模型会审 R2 / Gemini+GPT）：如果先把整个文件读成 string、再对全文跑正则，
// 那些明文就会同时存在于 JS 堆里，而且 JS 无法安全擦除 —— 一次崩溃转储、交换分区落盘，
// 就等于把所有散落的助记词抄了一份。这里改成：
//   - 分块读（默认 64KB），每块处理完立即 Buffer.fill(0) 并自证清零；
//   - 块尾保留少量 overlap，只为了抓住跨块边界的助记词；
//   - 二进制文件（含 NUL 字节）直接放弃，不解码；
//   - 超过 maxBytes 直接停止（超大文件 / 压缩炸弹防护）。
// 全程离线。

import { createReadStream } from "node:fs";
import { StringDecoder } from "node:string_decoder";

export interface ScanStreamOptions {
  /** 最多读多少字节；超过即停止并标 truncated */
  maxBytes: number;
  /** 每次读多少字节，默认 64KB */
  chunkBytes?: number;
  /** 块间保留多少字符，防跨块边界漏检，默认 2048 */
  overlapChars?: number;
}

export interface ScanStreamResult {
  bytesRead: number;
  truncated: boolean;
  /** 是否因二进制特征放弃解码 */
  binary: boolean;
  /** 成功清零的 buffer 个数（用于自检与测试） */
  buffersCleared: number;
}

/**
 * 清零一个 Buffer，并在清零后逐字节自证。
 * 清零失败会抛错 —— 宁可让扫描失败，也不留下"以为清了其实没清"的状态。
 */
export function zeroBuffer(buf: Buffer): void {
  buf.fill(0);
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== 0) {
      throw new Error(`zeroBuffer 自证失败：偏移 ${i} 未清零`);
    }
  }
}

/** 含 NUL 字节即视为二进制（文本文件不会有 NUL） */
export function looksBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8192);
  for (let i = 0; i < n; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function countNewlines(s: string): number {
  let n = 0;
  for (let i = 0; i < s.length; i++) if (s.charCodeAt(i) === 10) n++;
  return n;
}

/**
 * 流式读一个文件，每读到一块就回调 onChunk(文本, 该块起始行号, 块首重复字符数)。
 * onChunk 收到的是**当前块的文本 + 上一块尾部 overlap**，不是全文。
 * startLine 已扣掉 overlap 带来的行号漂移，所以块内偏移算出的行号可直接用。
 */
export async function readOnceStreaming(
  path: string,
  onChunk: (text: string, startLine: number, carryChars: number) => void,
  opts: ScanStreamOptions,
): Promise<ScanStreamResult> {
  const chunkBytes = opts.chunkBytes ?? 64 * 1024;
  const overlapChars = opts.overlapChars ?? 2048;
  const decoder = new StringDecoder("utf8");

  let bytesRead = 0;
  let truncated = false;
  let binary = false;
  let buffersCleared = 0;
  let carry = "";
  /** carry 里含多少个换行 —— 用来把行号从"新内容起始"倒推回"本块起始" */
  let carryNewlines = 0;
  /** 下一块新内容的第一行行号（1-based） */
  let nextLine = 1;

  const rs = createReadStream(path, { highWaterMark: chunkBytes });
  try {
    for await (const raw of rs) {
      const buf = raw as Buffer;
      bytesRead += buf.length;

      if (bytesRead > opts.maxBytes) {
        truncated = true;
        zeroBuffer(buf);
        buffersCleared++;
        rs.destroy();
        break;
      }
      if (looksBinary(buf)) {
        binary = true;
        zeroBuffer(buf);
        buffersCleared++;
        rs.destroy();
        break;
      }

      const text = carry + decoder.write(buf);
      zeroBuffer(buf);
      buffersCleared++;

      const carryChars = carry.length;
      const startLine = Math.max(1, nextLine - carryNewlines);

      // 下一块的 carry：只留尾部 overlap，避免明文在内存里越滚越大
      const keep = Math.min(overlapChars, text.length);
      carry = keep > 0 ? text.slice(text.length - keep) : "";
      carryNewlines = countNewlines(carry);
      nextLine += countNewlines(text.slice(carryChars));

      onChunk(text, startLine, carryChars);
    }
  } catch (e) {
    // destroy() 会触发 premature close；那是我们主动停的，不算错误
    const code = (e as { code?: string }).code;
    if (code !== "ERR_STREAM_PREMATURE_CLOSE") throw e;
  } finally {
    rs.destroy();
  }

  return { bytesRead, truncated, binary, buffersCleared };
}
