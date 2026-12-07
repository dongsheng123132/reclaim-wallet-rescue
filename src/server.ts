// 本地网页服务 —— 仅监听 127.0.0.1，全在你自己机器上跑，数据不出本机。
// 启动：npm run web    然后浏览器打开 http://127.0.0.1:8899

import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { randomBytes, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join, resolve } from "node:path";
import { scanAndValue, validScanChains } from "./scan/index.js";
import { sweepWallet } from "./sweep/index.js";
import { EVM_CHAINS } from "./scan/evm.js";
import { detect } from "./core/format.js";
import {
  mnemonicToAddresses,
  mnemonicAccounts,
  privkeyToAddresses,
  hexPrivkeyToBytes,
  wifToBytes,
} from "./core/derive.js";
import {
  loadWorkspace,
  saveWorkspace,
  workspaceExists,
  emptyWorkspace,
  newWallet,
  findWallet,
  buildRetireCard,
  type Workspace,
} from "./core/workspace.js";
import {
  applyEvent,
  statusLabel,
  canMark,
  ALL_STATUSES,
  STATUS_LABEL,
  type LifecycleStatus,
} from "./core/lifecycle.js";
import { applyScanToWorkspace } from "./core/patrol.js";
import { detectAddressChain } from "./scan/address.js";
import { runAiAudit } from "./hygiene/aiAudit.js";
import { scanAiLogs, AI_LOG_TOOL_VALUES, type AiLogTool } from "./hygiene/aiLogs.js";
import { summarizeSkipped } from "./hygiene/report.js";
import { createWebIngest } from "./webIngest.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const PUBLIC = join(__dirname, "..", "public");
const PORT = Number(process.env.BUTLER_PORT || process.env.PORT || 8899);
const DEFAULT_WS_PATH = process.env.BUTLER_WORKSPACE || join(process.cwd(), "butler.workspace.json");

// 页面版本：每次改 public/index.html 的交互就 bump 一下。
// 页面自己会对比 meta 与 /api/version：老页面（没有这段 meta 或版本不一致）会弹出"请强制刷新"横幅，
// 避免用户拿着缓存的旧 JS 却以为是新功能（2026-12-02 用户实测"粘贴图片没找到"就是旧页面导致）。
const UI_VERSION = "2026-12-02.2";

const HTML_CSP =
  "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

export interface AppServerOptions {
  workspacePath?: string;
  token?: string;
  publicDir?: string;
}

function chainFamily(addr: string): string {
  const c = detectAddressChain(addr);
  return c === "eth" ? "EVM" : c === "btc" ? "Bitcoin" : c === "sol" ? "Solana" : "未知";
}
/** 给 UI 用：钱包 + 中文状态标签 */
function wsView(ws: Workspace) {
  return {
    wallets: ws.wallets.map((w) => ({ ...w, statusLabelText: statusLabel(w.status) })),
    statuses: ALL_STATUSES.filter((s) => s !== "unscanned").map((s) => ({ value: s, label: STATUS_LABEL[s] })),
  };
}

function send(
  res: ServerResponse,
  code: number,
  body: string,
  type = "application/json; charset=utf-8",
  extraHeaders: Record<string, string> = {},
) {
  res.writeHead(code, {
    "content-type": type,
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
    "cache-control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}
function json(res: ServerResponse, code: number, obj: unknown) {
  send(res, code, JSON.stringify(obj, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));
}

function getBoundPort(srv: Server): number {
  const addr = srv.address();
  return typeof addr === "object" && addr ? addr.port : PORT;
}

function isAllowedHost(hostHeader: string | undefined, port: number): boolean {
  if (!hostHeader) return false;
  const h = hostHeader.trim().toLowerCase();
  if (h === `127.0.0.1:${port}` || h === `localhost:${port}` || h === `[::1]:${port}`) return true;
  if (port === 80 && (h === "127.0.0.1" || h === "localhost" || h === "[::1]")) return true;
  return false;
}

function isAllowedOrigin(originHeader: string | undefined, port: number): boolean {
  if (originHeader === undefined) return true;
  const o = originHeader.trim().toLowerCase();
  if (o === `http://127.0.0.1:${port}` || o === `http://localhost:${port}` || o === `http://[::1]:${port}`) return true;
  if (port === 80 && (o === "http://127.0.0.1" || o === "http://localhost" || o === "http://[::1]")) return true;
  return false;
}

function isAllowedFetchSite(fetchSiteHeader: string | string[] | undefined): boolean {
  if (fetchSiteHeader === undefined) return true;
  if (Array.isArray(fetchSiteHeader)) return false;
  const s = fetchSiteHeader.trim().toLowerCase();
  return s === "same-origin" || s === "none";
}

function verifyToken(provided: string | string[] | undefined, expected: string): boolean {
  if (typeof provided !== "string" || !provided) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function injectTokenMeta(html: string, token: string): string {
  const tag = `<meta name="reclaim-token" content="${token}" />\n<meta name="reclaim-ui-version" content="${UI_VERSION}" />`;
  if (html.includes('<meta charset="utf-8" />')) {
    return html.replace('<meta charset="utf-8" />', `<meta charset="utf-8" />\n${tag}`);
  }
  return html.replace("</head>", `${tag}\n</head>`);
}

function readBody(req: IncomingMessage): Promise<any> {
  return new Promise((resolve, reject) => {
    let data = "";
    req.on("data", (c) => {
      data += c;
      if (data.length > 1e6) reject(new Error("请求体过大"));
    });
    req.on("end", () => {
      try {
        resolve(data ? JSON.parse(data) : {});
      } catch {
        reject(new Error("请求体不是合法 JSON"));
      }
    });
    req.on("error", reject);
  });
}

function addressesFromSecret(secret: string) {
  const d = detect(secret);
  if (d.kind === "mnemonic-valid") return { kind: "mnemonic", addresses: mnemonicToAddresses(secret) };
  if (d.kind === "privkey-hex") return { kind: "privkey", addresses: privkeyToAddresses(hexPrivkeyToBytes(secret)) };
  if (d.kind === "privkey-wif") return { kind: "privkey", addresses: privkeyToAddresses(wifToBytes(secret)) };
  if (d.kind === "mnemonic-scrambled") throw new Error("助记词顺序可能被打乱，请用「还原」页");
  throw new Error(`无法识别：${d.note}`);
}

export function createAppServer(opts: AppServerOptions = {}): { server: Server; token: string } {
  const token = opts.token || randomBytes(32).toString("hex");
  const wsPath = opts.workspacePath || DEFAULT_WS_PATH;
  const publicDir = opts.publicDir || PUBLIC;
  const webIngest = createWebIngest();

  function loadOrInitWs(): Workspace {
    if (!workspaceExists(wsPath)) saveWorkspace(wsPath, emptyWorkspace());
    return loadWorkspace(wsPath);
  }

  const server = createServer(async (req, res) => {
    try {
      const boundPort = getBoundPort(server);
      // 1. 严格 Host 白名单：防御 DNS Rebinding
      if (!isAllowedHost(req.headers.host, boundPort)) {
        return json(res, 403, { error: "禁止访问：无效 Host" });
      }

      const url = new URL(req.url || "/", `http://127.0.0.1:${boundPort}`);

      // 静态页面（注入进程级随机 CSRF token）
      if (req.method === "GET" && (url.pathname === "/" || url.pathname === "/index.html")) {
        const html = injectTokenMeta(readFileSync(join(publicDir, "index.html"), "utf8"), token);
        return send(res, 200, html, "text/html; charset=utf-8", {
          "content-security-policy": HTML_CSP,
        });
      }

      // 2. 所有 /api/* 校验 Origin、Sec-Fetch-Site 与会话 Token：防御跨站 CSRF 与盲打
      if (url.pathname.startsWith("/api/")) {
        if (!isAllowedOrigin(req.headers.origin, boundPort)) {
          return json(res, 403, { error: "禁止跨站访问：无效 Origin" });
        }
        if (!isAllowedFetchSite(req.headers["sec-fetch-site"])) {
          return json(res, 403, { error: "禁止跨站访问：无效 Sec-Fetch-Site" });
        }
        if (!verifyToken(req.headers["x-reclaim-token"], token)) {
          return json(res, 403, { error: "禁止访问：缺少或无效的会话令牌（请刷新页面）" });
        }
      }

      if (url.pathname === "/api/recover" || /^\/api\/(?:ingest|vault|gas)(?:\/|$)/.test(url.pathname)) {
        const { status, body } = await webIngest.handle(req, url.pathname);
        return json(res, status, body);
      }

      // API
      if (req.method === "POST" && url.pathname === "/api/detect") {
        const { text } = await readBody(req);
        return json(res, 200, detect(String(text || "")));
      }
      if (req.method === "POST" && url.pathname === "/api/derive") {
        const { secret } = await readBody(req);
        return json(res, 200, addressesFromSecret(String(secret || "")));
      }
      // 多账户：同一助记词派生前 N 个账户（MetaMask/Ledger 多钱包）
      if (req.method === "POST" && url.pathname === "/api/accounts") {
        const b = await readBody(req);
        const secret = String(b.secret || "");
        const count = Math.min(Math.max(Number(b.count) || 5, 1), 20);
        const d = detect(secret);
        if (d.kind === "mnemonic-valid") {
          return json(res, 200, { kind: "mnemonic", accounts: mnemonicAccounts(secret, count) });
        }
        if (d.kind === "privkey-hex" || d.kind === "privkey-wif") {
          const one = addressesFromSecret(secret);
          return json(res, 200, { kind: "privkey", accounts: [{ index: 0, ...one.addresses }] });
        }
        if (d.kind === "mnemonic-scrambled") return json(res, 400, { error: "助记词顺序可能被打乱，请先用「倒序还原」" });
        return json(res, 400, { error: `无法识别：${d.note}` });
      }
      if (req.method === "GET" && url.pathname === "/api/version") {
        return json(res, 200, { ui: UI_VERSION });
      }
      if (req.method === "POST" && url.pathname === "/api/scan") {
        const body = await readBody(req);
        const addrs: string[] = Array.isArray(body.addresses)
          ? body.addresses
          : String(body.addresses || "")
              .split(/[\s,]+/)
              .filter(Boolean);
        if (addrs.length === 0) return json(res, 400, { error: "请提供至少一个地址" });
        if (addrs.length > 50) return json(res, 400, { error: "一次最多 50 个地址（MVP 限制）" });
        const { chains } = body;
        if (chains !== undefined && !validScanChains(chains)) return json(res, 400, { error: "请选择至少一条受支持的链" });
        const mainWallet = body.mainWallet ? String(body.mainWallet).trim() : undefined;
        const report = await scanAndValue(addrs, mainWallet || undefined, undefined, { chains });
        return json(res, 200, report);
      }

      // ---- AI 安全中心（全本地只读：AI 工具体检 + 历史会话泄密扫描，零联网）----
      if (req.method === "GET" && url.pathname === "/api/ai-audit") {
        return json(res, 200, runAiAudit());
      }
      if (req.method === "POST" && url.pathname === "/api/ai-logs/scan") {
        let body: any;
        try {
          body = await readBody(req);
        } catch {
          return json(res, 400, { error: "请求体不是合法 JSON" });
        }
        if (!body || typeof body !== "object") body = {};
        // 严格白名单校验 tools：只接受 AI_LOG_TOOL_VALUES，杜绝任意路径/工具注入
        let tools: AiLogTool[] | undefined;
        if (body.tools !== undefined) {
          if (!Array.isArray(body.tools)) return json(res, 400, { error: "tools 必须是字符串数组" });
          const allowed = new Set<string>(AI_LOG_TOOL_VALUES);
          const invalid = body.tools.filter((t: unknown) => typeof t !== "string" || !allowed.has(t));
          if (invalid.length > 0) {
            return json(res, 400, { error: `不支持的工具：${invalid.map((t: unknown) => String(t)).join(", ")}` });
          }
          if (body.tools.length > 0) tools = body.tools as AiLogTool[];
        }
        // maxFiles 限制在 1..5000，缺省 500，避免前端长时间阻塞
        const rawMax = Number(body.maxFiles);
        const maxFiles = Number.isFinite(rawMax) && rawMax >= 1 ? Math.min(Math.floor(rawMax), 5000) : 500;
        const result = await scanAiLogs({ tools, maxFiles });
        return json(res, 200, {
          scanState: result.scanState,
          stats: result.stats,
          findings: result.findings,
          skipped: summarizeSkipped(result.skipped),
          uploadedSessionSamples: result.uploadedSessionSamples,
        });
      }

      // ---- 秒集（本地签名归集：网页接口仅允许离线预演，禁止直接广播）----
      if (req.method === "GET" && url.pathname === "/api/chains") {
        return json(res, 200, { chains: EVM_CHAINS.map((c) => ({ key: c.key, name: c.name })) });
      }
      if (req.method === "POST" && url.pathname === "/api/sweep") {
        const b = await readBody(req);
        if (b.broadcast === true) {
          return json(res, 403, {
            error:
              "网页接口仅支持本地预演签名，禁止直接广播。请核对预演结果后通过命令行执行：npm run butler -- sweep --to <安全地址> --chain <链> --broadcast",
          });
        }
        const secret = String(b.secret || "");
        const destination = String(b.destination || "").trim();
        const chainKey = String(b.chainKey || "ethereum");
        const accountIndex = Math.max(0, Number(b.accountIndex) || 0);
        const variant = b.variant === "ledger" ? "ledger" : "standard";
        if (!secret) return json(res, 400, { error: "缺少助记词/私钥" });
        if (!destination) return json(res, 400, { error: "缺少目标地址" });
        // 注意：secret 仅本机内存使用，不落盘、不日志、不返回；且强制 broadcast: false
        const result = await sweepWallet({ secret, destination, chainKey, broadcast: false, accountIndex, variant });
        return json(res, 200, result);
      }

      // ---- 钱包库（工作空间）----
      if (req.method === "GET" && url.pathname === "/api/ws") {
        return json(res, 200, wsView(loadOrInitWs()));
      }
      if (req.method === "POST" && url.pathname === "/api/ws/add") {
        const b = await readBody(req);
        const address = String(b.address || "").trim();
        if (!address) return json(res, 400, { error: "缺少地址" });
        if (detectAddressChain(address) === "unknown") return json(res, 400, { error: "无法识别的地址（支持 EVM/BTC/SOL）" });
        const ws = loadOrInitWs();
        if (findWallet(ws, address)) return json(res, 400, { error: "该地址已存在" });
        const w = newWallet(address, String(b.label || "未命名钱包"), {
          chains: [chainFamily(address)],
          tags: typeof b.tags === "string" ? b.tags.split(",").map((s: string) => s.trim()).filter(Boolean) : Array.isArray(b.tags) ? b.tags : [],
          purpose: b.purpose ? String(b.purpose) : undefined,
          notes: b.notes ? String(b.notes) : undefined,
          mnemonicHint: b.hint ? String(b.hint) : undefined,
        });
        ws.wallets.push(w);
        saveWorkspace(wsPath, ws);
        return json(res, 200, wsView(ws));
      }
      if (req.method === "POST" && url.pathname === "/api/ws/set") {
        const b = await readBody(req);
        const ws = loadOrInitWs();
        const w = findWallet(ws, String(b.id || ""));
        if (!w) return json(res, 404, { error: "找不到该钱包" });
        const to = String(b.status || "") as LifecycleStatus;
        if (!canMark(to)) return json(res, 400, { error: "无效状态" });
        w.status = applyEvent(w.status, { type: "mark", to });
        w.updatedAt = new Date().toISOString();
        saveWorkspace(wsPath, ws);
        return json(res, 200, wsView(ws));
      }
      if (req.method === "POST" && url.pathname === "/api/ws/retire") {
        const b = await readBody(req);
        const ws = loadOrInitWs();
        const w = findWallet(ws, String(b.id || ""));
        if (!w) return json(res, 404, { error: "找不到该钱包" });
        w.retireCard = buildRetireCard(w, {
          stillMonitor: b.monitor !== false,
          hasMemorabilia: b.memorabilia === true,
          mnemonicHint: b.hint ? String(b.hint) : undefined,
          inheritanceNote: b.inheritance ? String(b.inheritance) : undefined,
        });
        w.status = "retired";
        w.updatedAt = new Date().toISOString();
        saveWorkspace(wsPath, ws);
        return json(res, 200, wsView(ws));
      }
      if (req.method === "POST" && url.pathname === "/api/ws/remove") {
        const b = await readBody(req);
        const ws = loadOrInitWs();
        const before = ws.wallets.length;
        ws.wallets = ws.wallets.filter((w) => w.id !== b.id && w.address.toLowerCase() !== String(b.id || "").toLowerCase());
        if (ws.wallets.length === before) return json(res, 404, { error: "找不到该钱包" });
        saveWorkspace(wsPath, ws);
        return json(res, 200, wsView(ws));
      }
      if (req.method === "POST" && url.pathname === "/api/ws/sync") {
        const ws = loadOrInitWs();
        if (ws.wallets.length === 0) return json(res, 200, { ...wsView(ws), changes: [] });
        const report = await scanAndValue(ws.wallets.map((w) => w.address));
        const changes = applyScanToWorkspace(ws, report, new Date().toISOString());
        saveWorkspace(wsPath, ws);
        return json(res, 200, { ...wsView(ws), changes, totalValueUsd: report.totalValueUsd, totalNetUsd: report.totalNetUsd });
      }

      return json(res, 404, { error: "not found" });
    } catch (e) {
      return json(res, 500, { error: e instanceof Error ? e.message : String(e) });
    }
  });

  server.on("close", webIngest.clear);
  return { server, token };
}

const isMain = Boolean(process.argv[1]) && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  const { server } = createAppServer();
  server.listen(PORT, "127.0.0.1", () => {
    const proxy = process.env.BUTLER_PROXY || process.env.HTTPS_PROXY || process.env.HTTP_PROXY;
    console.log(`\n  Reclaim 已启动（全本地 · 已启用 Host/Origin/Token 防护）`);
    console.log(`  → 浏览器打开  http://127.0.0.1:${PORT}`);
    console.log(`  → 代理: ${proxy ? proxy + "（扫描走此代理）" : "未设，国内扫描请设 BUTLER_PROXY"}`);
    console.log(`  → 按 Ctrl+C 停止\n`);
  });
}
