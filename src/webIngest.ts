import { randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import type { IncomingMessage } from "node:http";
import { tmpdir } from "node:os";
import { basename, extname, join } from "node:path";
import { validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { createIngestParser, prepareIngestCandidate, prepareIngestFragment, safeIngestDisplay, type WebIngestCandidate } from "./core/ingest.js";
import { recoverMnemonic } from "./core/recover.js";
import { ocrAvailability, ocrImages } from "./hygiene/ocr/index.js";
import { scanAndValue } from "./scan/index.js";
import { probeCandidates } from "./webProbe.js";
import { createGasStation, findGasStation, GAS_NOTE, importWebWallets, readWebVault, renameWebWallet, vaultViews, WebIngestError } from "./webVault.js";

const MAX_CANDIDATES = 300;
const MAX_MERGE_ATTEMPTS = 200;
const CANDIDATE_TTL = 30 * 60_000;
const IMAGE_EXTENSIONS = new Set([".png", ".jpg", ".jpeg", ".webp", ".heic"]);
type Candidate = WebIngestCandidate & { id: string; source?: string };

function candidateView({ id, kind, format, wordCount, fingerprint, recoveredBy, addresses, source }: Candidate) {
  return { id, kind, wordCount, fingerprint, recoveredBy, addresses, source,
    scrambled: format === "mnemonic-scrambled" || undefined, fragment: format === "mnemonic-fragment" || undefined };
}

async function readJsonBody(req: IncomingMessage, limit: number) {
  if (Number(req.headers["content-length"]) > limit) {
    req.resume();
    throw new WebIngestError(413, "请求体过大");
  }
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    // Keep the request alive long enough to return 413 on oversized chunked bodies.
    for await (const chunk of req.iterator({ destroyOnReturn: false })) {
      size += chunk.length;
      if (size > limit) {
        chunk.fill(0);
        req.resume();
        throw new WebIngestError(413, "请求体过大");
      }
      chunks.push(chunk);
    }
    if (!size) return {};
    const bytes = Buffer.concat(chunks, size);
    try {
      const body: unknown = JSON.parse(bytes.toString("utf8"));
      if (!body || typeof body !== "object" || Array.isArray(body)) throw new Error();
      return body as Record<string, unknown>;
    } catch {
      throw new WebIngestError(400, "请求体不是合法 JSON 对象");
    } finally {
      bytes.fill(0);
    }
  } finally {
    for (const chunk of chunks) chunk.fill(0);
  }
}

function readBodyLarge(req: IncomingMessage) {
  return readJsonBody(req, 12 * 1024 * 1024);
}

function parseInput(feed: (parser: ReturnType<typeof createIngestParser>) => void): WebIngestCandidate[] {
  const candidates: WebIngestCandidate[] = [];
  const seen = new Set<string>();
  const parser = createIngestParser((result) => {
    if (!("candidate" in result)) return;
    const candidate = result.candidate;
    if (candidate.format !== "mnemonic-fragment" && seen.has(candidate.secret)) return;
    if (candidates.length >= MAX_CANDIDATES) {
      throw new WebIngestError(400, "一次最多解析 300 条候选，请分批导入");
    }
    seen.add(candidate.secret);
    candidates.push(candidate);
  }, { keepScrambled: true, keepFragments: true });
  feed(parser);
  parser.finish();
  return candidates;
}

async function parseAsset({ name, kind, dataBase64 }: Record<string, unknown>) {
  if (typeof name !== "string" || typeof dataBase64 !== "string" || !dataBase64 ||
      dataBase64.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(dataBase64)) {
    throw new WebIngestError(400, "请提供文件名和有效的 Base64 文件数据");
  }
  const source = safeIngestDisplay(basename(name.replaceAll("\\", "/"))).slice(0, 160);
  if (kind === "text") {
    const bytes = dataBase64.length * 3 / 4 - (dataBase64.endsWith("==") ? 2 : dataBase64.endsWith("=") ? 1 : 0);
    if (bytes > 8 * 1024 * 1024) throw new WebIngestError(413, "文本文件超过 8 MB");
    const decoder = new TextDecoder();
    const candidates = parseInput((parser) => {
      const chunkSize = 16 * 1024;
      for (let i = 0; i < dataBase64.length; i += chunkSize) {
        const chunk = Buffer.from(dataBase64.slice(i, i + chunkSize), "base64");
        let decoded: string;
        try {
          decoded = decoder.decode(chunk, { stream: true });
        } finally {
          chunk.fill(0);
        }
        parser.write(decoded);
      }
      parser.write(decoder.decode());
    });
    return { source, candidates };
  }
  const ext = extname(name).toLowerCase();
  if (kind !== "image" || !IMAGE_EXTENSIONS.has(ext)) throw new WebIngestError(400, "不支持该文件类型");
  if (!ocrAvailability().available) throw new WebIngestError(503, "本地 OCR 不可用");
  const dir = await mkdtemp(join(tmpdir(), "reclaim-web-ocr-"));
  try {
    const file = join(dir, "image" + ext);
    const bytes = Buffer.from(dataBase64, "base64");
    try {
      await writeFile(file, bytes, { mode: 0o600, flag: "wx" });
    } finally {
      bytes.fill(0);
    }
    const [result] = await ocrImages([file]);
    if (!result || result.error) throw new WebIngestError(422, "图片 OCR 失败");
    return {
      source,
      ocrLines: result.lines.length,
      candidates: parseInput((parser) => {
        for (const line of result.lines) {
          parser.write(line.text);
          parser.write("\n");
        }
      }),
    };
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export function createWebIngest() {
  const cache = new Map<string, { candidate: Candidate; timer: NodeJS.Timeout; expiresAt: number }>();

  function drop(id: string) {
    const entry = cache.get(id);
    if (entry) clearTimeout(entry.timer);
    cache.delete(id);
  }

  function store(candidate: WebIngestCandidate, source?: string, id: string = randomUUID()) {
    drop(id);
    if (cache.size >= MAX_CANDIDATES) drop(cache.keys().next().value!);
    const input = { ...candidate, id, source };
    cache.set(id, { candidate: input, expiresAt: Date.now() + CANDIDATE_TTL, timer: setTimeout(() => drop(id), CANDIDATE_TTL).unref() });
    return candidateView(input);
  }

  function liveCandidate(id: unknown) {
    if (typeof id !== "string") return;
    const entry = cache.get(id);
    if (entry && entry.expiresAt > Date.now()) return entry.candidate;
    drop(id);
  }

  function get(id: unknown): Candidate {
    const candidate = liveCandidate(id);
    if (!candidate) throw new WebIngestError(404, "候选不存在或已过期，请重新解析");
    return candidate;
  }

  function recoverViews(secret: string, previous?: Candidate) {
    const matches = recoverMnemonic(secret, { deriveAddress: false });
    const existing = new Map([...cache.values()].map(({ candidate }) => [candidate.secret, candidate.id]));
    return matches.flatMap(({ mnemonic, label }) => {
      if (previous?.secret === mnemonic) return [candidateView(previous)];
      const result = prepareIngestCandidate(mnemonic);
      return result && "candidate" in result
        ? [store({ ...result.candidate, recoveredBy: label }, previous?.source, existing.get(mnemonic))]
        : [];
    });
  }

  function mergeViews(ids: unknown) {
    if (!Array.isArray(ids) || ids.length < 2 || ids.length > MAX_CANDIDATES ||
        !ids.every(id => typeof id === "string")) {
      throw new WebIngestError(400, "请提供 2–300 个候选 ID");
    }
    const completeSeeds = new Set<string>();
    const inputs = [...new Set(ids)].flatMap(id => {
      const candidate = liveCandidate(id);
      if (candidate?.kind !== "mnemonic" || completeSeeds.has(candidate.secret)) return [];
      if (candidate.format === "mnemonic-valid") completeSeeds.add(candidate.secret);
      return [{ fingerprint: candidate.fingerprint, words: candidate.secret.split(" ") }];
    });
    const existing = new Set([...cache.values()].filter(entry => entry.expiresAt > Date.now())
      .map(({ candidate }) => candidate.secret));
    const candidates: ReturnType<typeof candidateView>[] = [];
    let attempts = 0;

    function* joins(left: string[], right: string[]) {
      const minOverlap = Math.max(0, left.length + right.length - 24);
      // Full overlap of the shorter input produces an existing sequence.
      const maxOverlap = Math.min(8, Math.min(left.length, right.length) - 1);
      for (let overlap = minOverlap; overlap <= maxOverlap && attempts < MAX_MERGE_ATTEMPTS; overlap++) {
        if (!right.slice(0, overlap).every((word, i) => word === left[left.length - overlap + i])) continue;
        attempts++;
        yield { words: [...left, ...right.slice(overlap)], overlap };
      }
    }

    function add(words: string[], fingerprints: string[], overlaps: number[]) {
      const secret = words.join(" ");
      if (existing.has(secret) || !validateMnemonic(secret, wordlist)) return;
      existing.add(secret);
      const result = prepareIngestCandidate(secret);
      if (!result || !("candidate" in result)) return;
      const removed = overlaps.reduce((sum, count) => sum + count, 0);
      const detail = overlaps.length > 1 ? `，两个接缝分别 ${overlaps.join("、")} 词` : "";
      candidates.push(store(result.candidate, `合并 ${fingerprints.join("+")}（去重 ${removed} 词${detail}）`));
    }

    const pairs: Array<{ left: number; right: number; words: string[]; overlap: number }> = [];
    for (let left = 0; left < inputs.length && attempts < MAX_MERGE_ATTEMPTS; left++) {
      for (let right = 0; right < inputs.length && attempts < MAX_MERGE_ATTEMPTS; right++) {
        if (left === right) continue;
        for (const { words, overlap } of joins(inputs[left].words, inputs[right].words)) {
          add(words, [inputs[left].fingerprint, inputs[right].fingerprint], [overlap]);
          if (words.length < 24) pairs.push({ left, right, words, overlap });
        }
      }
    }
    for (const pair of pairs) {
      for (let third = 0; third < inputs.length && attempts < MAX_MERGE_ATTEMPTS; third++) {
        if (third === pair.left || third === pair.right) continue;
        for (const { words, overlap } of joins(pair.words, inputs[third].words)) {
          add(words, [inputs[pair.left].fingerprint, inputs[pair.right].fingerprint, inputs[third].fingerprint],
            [pair.overlap, overlap]);
        }
      }
    }
    return candidates;
  }

  return {
    clear() {
      for (const id of cache.keys()) drop(id);
    },

    async handle(req: IncomingMessage, pathname: string): Promise<{ status: number; body: unknown }> {
      const success = (body: unknown) => ({ status: 200, body });
      try {
        if (req.method === "GET") {
          if (pathname.startsWith("/api/ingest/candidate/")) {
            return success({ secret: get(pathname.slice("/api/ingest/candidate/".length)).secret });
          }
          if (pathname === "/api/vault" || pathname === "/api/vault/addresses") {
            const wallets = vaultViews(readWebVault().wallets);
            if (pathname === "/api/vault") return success({ wallets });
            return success({
              labels: wallets.map((wallet) => wallet.label),
              addresses: [...new Set(wallets.flatMap((wallet) => Object.values(wallet.addresses)))],
            });
          }
          if (pathname === "/api/gas") {
            const address = findGasStation(readWebVault().wallets)?.addresses.eth;
            if (!address) return success({ note: GAS_NOTE });
            try {
              const report = await scanAndValue([address]);
              const balances = report.reports.flatMap((chain) => chain.balances.filter((b) => b.amount > 0)
                .map(({ symbol, amount, valueUsd }) => ({ chain: chain.chainKey, symbol, amount, usd: valueUsd })));
              return success({ address, ...(balances.length || !report.reports.some((chain) => chain.error) ? { balances } : {}), note: GAS_NOTE });
            } catch {
              return success({ address, note: GAS_NOTE });
            }
          }
        }
        if (req.method === "POST") {
          if (pathname === "/api/recover") {
            const { text } = await readJsonBody(req, 1_000_000);
            if (typeof text !== "string" || ![12, 15, 18, 21, 24].includes(text.trim().split(/\s+/).length)) {
              throw new WebIngestError(400, "词数应为 12/15/18/21/24");
            }
            const candidates = recoverViews(text).map(({ id, recoveredBy, addresses }) => ({
              id, label: recoveredBy, valid: true, ethAddress: addresses.eth,
            }));
            return success({ candidates });
          }
          if (pathname === "/api/gas/create") return success(createGasStation());
          if (pathname === "/api/vault/rename") {
            const { id, label } = await readJsonBody(req, 1_000_000);
            return success(renameWebWallet(id, label));
          }
          if (pathname === "/api/ingest/parse") {
            const { text } = await readBodyLarge(req);
            if (typeof text !== "string") throw new WebIngestError(400, "请提供要解析的文字");
            return success({ candidates: parseInput((parser) => parser.write(text)).map((c) => store(c, "粘贴文字")) });
          }
          if (pathname === "/api/ingest/parse-asset") {
            const { candidates, source } = await parseAsset(await readBodyLarge(req));
            return success({ candidates: candidates.map((c) => store(c, source)) });
          }
          if (pathname === "/api/ingest/merge") {
            const { ids } = await readJsonBody(req, 1_000_000);
            return success({ candidates: mergeViews(ids) });
          }
          if (["/api/ingest/edit", "/api/ingest/recover", "/api/ingest/probe", "/api/ingest/import"].includes(pathname)) {
            const body = await readJsonBody(req, 1_000_000);
            if (pathname === "/api/ingest/edit") {
              const previous = get(body.id);
              const result = typeof body.secret === "string" && prepareIngestCandidate(body.secret, true);
              if (!result && previous.format === "mnemonic-fragment" && typeof body.secret === "string") {
                const fragment = prepareIngestFragment(body.secret);
                if (fragment) return success(store(fragment, previous.source, previous.id));
              }
              if (!result || !("candidate" in result)) throw new WebIngestError(400, "无法识别或派生地址");
              return success(store(result.candidate, previous.source, previous.id));
            }
            if (pathname === "/api/ingest/recover") {
              const previous = get(body.id);
              if (previous.kind !== "mnemonic") throw new WebIngestError(400, "只有助记词支持词序还原");
              if (previous.format === "mnemonic-fragment") throw new WebIngestError(400, "请先合并助记词分片");
              const candidates = recoverViews(previous.secret, previous);
              if (candidates.length !== 1) {
                if (previous.format === "mnemonic-scrambled") candidates.unshift(candidateView(previous));
                return success({ candidates, ambiguous: true });
              }
              return success({ candidates });
            }
            if (pathname === "/api/ingest/probe") {
              const { stage = "full" } = body;
              if (stage !== "quick" && stage !== "full") throw new WebIngestError(400, "无效的探测阶段");
              if (!Array.isArray(body.ids) || !body.ids.length || body.ids.length > MAX_CANDIDATES) {
                throw new WebIngestError(400, "请提供 1–300 个候选 ID");
              }
              return success(await probeCandidates([...new Set(body.ids)].map(get), body, stage));
            }
            if (body.confirm !== true) throw new WebIngestError(400, "请明确确认入库");
            if (!Array.isArray(body.items) || !body.items.length || body.items.length > MAX_CANDIDATES) {
              throw new WebIngestError(400, "请选择 1–300 条候选");
            }
            const items = body.items.map((item: unknown) => {
              if (!item || typeof item !== "object" || !("id" in item)) throw new WebIngestError(400, "无效的入库条目");
              const candidate = get(item.id);
              if (candidate.format === "mnemonic-scrambled") throw new WebIngestError(400, "请先还原助记词顺序");
              if (candidate.format === "mnemonic-fragment") throw new WebIngestError(400, "请先合并助记词分片");
              const rawLabel = "label" in item ? item.label : undefined;
              const label = typeof rawLabel === "string" ? rawLabel.trim() : undefined;
              if (rawLabel !== undefined && (label === undefined || label.length > 160)) {
                throw new WebIngestError(400, "标签最多 160 个字符");
              }
              return { candidate, label };
            });
            return success(importWebWallets(items));
          }
        }
        return { status: 404, body: { error: "找不到导入接口" } };
      } catch (error) {
        if (error instanceof WebIngestError) return { status: error.status, body: { error: error.message } };
        return { status: 500, body: { error: "导入器操作失败" } };
      }
    },
  };
}
