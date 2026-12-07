import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { request as httpRequest, type IncomingHttpHeaders, type Server } from "node:http";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, rmdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { createAppServer } from "../src/server.js";
import { mnemonicAccounts, mnemonicToAddresses } from "../src/core/derive.js";
import { ingestFingerprint } from "../src/core/ingest.js";
import { openVault } from "../src/core/vault.js";
import type { ChainId, ScanResult } from "../src/core/types.js";
import * as btcScan from "../src/scan/bitcoin.js";
import * as cosmosScan from "../src/scan/cosmos.js";
import * as evmScan from "../src/scan/evm.js";
import * as solScan from "../src/scan/solana.js";
import * as prices from "../src/valuation/prices.js";

interface RawResponse {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}

function sendRaw(opts: {
  port: number;
  method?: string;
  path: string;
  headers?: Record<string, string>;
  body?: string;
}): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port: opts.port,
        method: opts.method || "GET",
        path: opts.path,
        headers: opts.headers,
      },
      (res) => {
        let body = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          body += chunk;
        });
        res.on("end", () => {
          resolve({ status: res.statusCode || 0, headers: res.headers, body });
        });
      },
    );
    req.on("error", reject);
    if (opts.body !== undefined) req.write(opts.body);
    req.end();
  });
}

describe("local HTTP server security boundary", () => {
  let tmpDir: string;
  let server: Server;
  let port: number;
  let token: string;

  beforeAll(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), "reclaim-server-test-"));
    const created = createAppServer({
      workspacePath: join(tmpDir, "workspace.json"),
    });
    server = created.server;
    token = created.token;
    await new Promise<void>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === "string") throw new Error("failed to bind ephemeral port");
    port = addr.port;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it("blocks DNS rebinding via invalid Host header on HTML and API routes", async () => {
    const htmlRes = await sendRaw({
      port,
      path: "/",
      headers: { host: `evil.com:${port}` },
    });
    expect(htmlRes.status).toBe(403);

    const apiRes = await sendRaw({
      port,
      path: "/api/chains",
      headers: { host: `evil.com:${port}`, "x-reclaim-token": token },
    });
    expect(apiRes.status).toBe(403);
  });

  it("injects session token into HTML and sets strict security headers", async () => {
    const res = await sendRaw({
      port,
      path: "/",
      headers: { host: `127.0.0.1:${port}` },
    });
    expect(res.status).toBe(200);
    expect(res.headers["x-frame-options"]).toBe("DENY");
    expect(res.headers["x-content-type-options"]).toBe("nosniff");
    expect(res.headers["referrer-policy"]).toBe("no-referrer");
    expect(res.headers["cache-control"]).toBe("no-store");
    expect(res.headers["content-security-policy"]).toContain("frame-ancestors 'none'");
    expect(res.body).toContain(`<meta name="reclaim-token" content="${token}" />`);
  });

  it("rejects /api/* without valid x-reclaim-token", async () => {
    for (const [method, path, body] of [
      ["GET", "/api/chains", undefined],
      ["GET", "/api/ws", undefined],
      ["POST", "/api/detect", JSON.stringify({ text: "hello" })],
      ["POST", "/api/sweep", JSON.stringify({ secret: "x", destination: "0x0" })],
    ] as const) {
      const noTok = await sendRaw({
        port,
        method,
        path,
        headers: { host: `127.0.0.1:${port}`, "content-type": "application/json" },
        body,
      });
      expect(noTok.status).toBe(403);

      const badTok = await sendRaw({
        port,
        method,
        path,
        headers: {
          host: `127.0.0.1:${port}`,
          "content-type": "application/json",
          "x-reclaim-token": "wrong-token",
        },
        body,
      });
      expect(badTok.status).toBe(403);
    }
  });

  it("rejects cross-origin Origin and cross-site Sec-Fetch-Site even with valid token", async () => {
    const badOrigin = await sendRaw({
      port,
      method: "POST",
      path: "/api/detect",
      headers: {
        host: `127.0.0.1:${port}`,
        origin: "https://evil.example",
        "x-reclaim-token": token,
        "content-type": "application/json",
      },
      body: JSON.stringify({ text: "test" }),
    });
    expect(badOrigin.status).toBe(403);

    const badFetchSite = await sendRaw({
      port,
      method: "POST",
      path: "/api/detect",
      headers: {
        host: `127.0.0.1:${port}`,
        "sec-fetch-site": "cross-site",
        "x-reclaim-token": token,
        "content-type": "application/json",
      },
      body: JSON.stringify({ text: "test" }),
    });
    expect(badFetchSite.status).toBe(403);
  });

  it("allows same-origin requests with valid Host and token extracted from HTML", async () => {
    const htmlRes = await sendRaw({
      port,
      path: "/",
      headers: { host: `localhost:${port}` },
    });
    const m = htmlRes.body.match(/<meta name="reclaim-token" content="([0-9a-f]+)" \/>/);
    expect(m?.[1]).toBe(token);

    const chainsRes = await sendRaw({
      port,
      path: "/api/chains",
      headers: {
        host: `localhost:${port}`,
        origin: `http://localhost:${port}`,
        "sec-fetch-site": "same-origin",
        "x-reclaim-token": m![1],
      },
    });
    expect(chainsRes.status).toBe(200);
    expect(chainsRes.headers["cache-control"]).toBe("no-store");
    const parsed = JSON.parse(chainsRes.body);
    expect(Array.isArray(parsed.chains)).toBe(true);
    expect(parsed.chains.length).toBeGreaterThan(0);

    const detectRes = await sendRaw({
      port,
      method: "POST",
      path: "/api/detect",
      headers: {
        host: `127.0.0.1:${port}`,
        origin: `http://127.0.0.1:${port}`,
        "sec-fetch-site": "same-origin",
        "x-reclaim-token": m![1],
        "content-type": "application/json",
      },
      body: JSON.stringify({
        text: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
      }),
    });
    expect(detectRes.status).toBe(200);
    expect(JSON.parse(detectRes.body).kind).toBe("mnemonic-valid");
  });

  it("refuses broadcast=true on POST /api/sweep with 403", async () => {
    const res = await sendRaw({
      port,
      method: "POST",
      path: "/api/sweep",
      headers: {
        host: `127.0.0.1:${port}`,
        origin: `http://127.0.0.1:${port}`,
        "x-reclaim-token": token,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        secret: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        destination: "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
        chainKey: "ethereum",
        broadcast: true,
      }),
    });
    expect(res.status).toBe(403);
    expect(JSON.parse(res.body).error).toContain("禁止直接广播");
  });

  it("protects AI security endpoints without x-reclaim-token", async () => {
    const audit = await sendRaw({
      port,
      path: "/api/ai-audit",
      headers: { host: `127.0.0.1:${port}` },
    });
    expect(audit.status).toBe(403);

    const scan = await sendRaw({
      port,
      method: "POST",
      path: "/api/ai-logs/scan",
      headers: { host: `127.0.0.1:${port}`, "content-type": "application/json" },
      body: JSON.stringify({ maxFiles: 1 }),
    });
    expect(scan.status).toBe(403);
  });

  it("returns a full AI audit report with valid Host and token", async () => {
    const res = await sendRaw({
      port,
      path: "/api/ai-audit",
      headers: {
        host: `127.0.0.1:${port}`,
        origin: `http://127.0.0.1:${port}`,
        "sec-fetch-site": "same-origin",
        "x-reclaim-token": token,
      },
    });
    expect(res.status).toBe(200);
    const parsed = JSON.parse(res.body);
    expect(typeof parsed.score).toBe("number");
    expect(typeof parsed.grade).toBe("string");
    expect(Array.isArray(parsed.detectedTools)).toBe(true);
    expect(Array.isArray(parsed.findings)).toBe(true);
    expect(typeof parsed.counts).toBe("object");
  }, 30000);

  it("rejects POST /api/ai-logs/scan with an unknown tool (400)", async () => {
    const res = await sendRaw({
      port,
      method: "POST",
      path: "/api/ai-logs/scan",
      headers: {
        host: `127.0.0.1:${port}`,
        origin: `http://127.0.0.1:${port}`,
        "sec-fetch-site": "same-origin",
        "x-reclaim-token": token,
        "content-type": "application/json",
      },
      body: JSON.stringify({ tools: ["evil-tool"] }),
    });
    expect(res.status).toBe(400);
  });

  it("serves the AI security center panel entry in HTML", async () => {
    const res = await sendRaw({
      port,
      path: "/",
      headers: { host: `127.0.0.1:${port}` },
    });
    expect(res.status).toBe(200);
    expect(res.body).toContain("AI 安全中心");
  });
});

describe("web ingest and vault", () => {
  // Public BIP39 test vector only. Never print response bodies containing the candidate secret.
  const mnemonic = [...Array<string>(11).fill("abandon"), "about"].join(" ");
  const reversed = mnemonic.split(" ").reverse().join(" ");
  const password = "test-pw";
  let dir: string;
  let vaultPath: string;
  let server: Server;
  let port: number;
  let token: string;

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), "reclaim-web-vault-test-"));
    vaultPath = join(dir, "vault.json");
    vi.stubEnv("BUTLER_VAULT", vaultPath);
    vi.stubEnv("BUTLER_PASSWORD", password);
    ({ server, token } = createAppServer({ workspacePath: join(dir, "workspace.json") }));
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    const bound = server.address();
    if (!bound || typeof bound === "string") throw new Error("failed to bind ephemeral port");
    port = bound.port;
  });

  afterAll(async () => {
    await new Promise<void>(resolve => server.close(() => resolve()));
    vi.unstubAllEnvs();
    rmSync(dir, { recursive: true, force: true });
  });

  const request = (path: string, body?: unknown, headers: Record<string, string> = {}) => sendRaw({
    port, path, method: body === undefined ? "GET" : "POST",
    headers: {
      "content-type": "application/json",
      "x-reclaim-token": token,
      "sec-fetch-site": "same-origin",
      origin: `http://127.0.0.1:${port}`,
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });

  function checkPublic(response: RawResponse) {
    expect(response.body.includes(mnemonic)).toBe(false);
    expect(response.body.includes(reversed)).toBe(false);
    expect(response.body.includes('"secret"')).toBe(false);
  }

  async function parse(text = mnemonic) {
    const response = await request("/api/ingest/parse", { text });
    expect(response.status).toBe(200);
    checkPublic(response);
    return JSON.parse(response.body).candidates;
  }

  it("extracts a public candidate view and protects plaintext with the existing boundary", async () => {
    expect((await request("/api/ingest/parse", { text: mnemonic }, { origin: "https://other.example" })).status).toBe(403);
    const candidates = await parse(`旧钱包笔记\n助记词：${mnemonic}\n\n待核对`);
    expect(candidates).toHaveLength(1);
    const [candidate] = candidates;
    expect(candidate).toMatchObject({
      kind: "mnemonic", wordCount: 12, fingerprint: ingestFingerprint(mnemonic),
      addresses: mnemonicToAddresses(mnemonic),
    });
    const path = "/api/ingest/candidate/" + candidate.id;
    expect((await sendRaw({ port, path })).status).toBe(403);
    expect((await request(path, undefined, { "sec-fetch-site": "cross-site" })).status).toBe(403);
    const response = await request(path);
    expect(response.status).toBe(200);
    expect(response.headers["cache-control"]).toBe("no-store");
    expect(JSON.parse(response.body).secret === mnemonic).toBe(true);
  });

  it("decodes UTF-8 text assets larger than the legacy request limit", async () => {
    const text = "# 笔记\n" + "#\n".repeat(400_000) + "助记词：" + mnemonic;
    const response = await request("/api/ingest/parse-asset", {
      name: "backup.md",
      kind: "text",
      dataBase64: Buffer.from(text).toString("base64"),
    });
    expect(response.status).toBe(200);
    checkPublic(response);
    const { candidates } = JSON.parse(response.body);
    expect(candidates).toHaveLength(1);
    expect(candidates[0]).toMatchObject({ source: "backup.md", fingerprint: ingestFingerprint(mnemonic) });

    const oversized = await request("/api/ingest/parse-asset", {
      name: "large.txt", kind: "text", dataBase64: Buffer.alloc(8 * 1024 * 1024 + 1).toString("base64"),
    });
    expect(oversized.status).toBe(413);
    const largeBody = await request("/api/ingest/parse", { text: "x".repeat(12 * 1024 * 1024) });
    expect(largeBody.status).toBe(413);
  });

  it("preserves scrambled input, returns independent recovered IDs, and updates a candidate after editing", async () => {
    const [candidate] = await parse(reversed);
    expect(candidate).toMatchObject({ scrambled: true, addresses: {}, fingerprint: ingestFingerprint(reversed) });
    const recover = await request("/api/ingest/recover", { id: candidate.id });
    expect(recover.status).toBe(200);
    checkPublic(recover);
    const restored = JSON.parse(recover.body).candidates.find((c: { fingerprint: string }) => c.fingerprint === ingestFingerprint(mnemonic));
    expect(restored).toMatchObject({ recoveredBy: expect.stringContaining("reversed"), addresses: mnemonicToAddresses(mnemonic) });
    expect(restored.id).not.toBe(candidate.id);
    const invalid = await request("/api/ingest/edit", { id: candidate.id, secret: "invalid " + mnemonic });
    expect(invalid.status).toBe(400);
    checkPublic(invalid);
    const edited = await request("/api/ingest/edit", { id: candidate.id, secret: mnemonic });
    expect(edited.status).toBe(200);
    checkPublic(edited);
    expect(JSON.parse(edited.body)).toMatchObject({ id: candidate.id, addresses: mnemonicToAddresses(mnemonic) });
  });

  it("merges a generated 24-word mnemonic with four overlapping words and only returns new views", async () => {
    const seed = generateMnemonic(wordlist, 256);
    const words = seed.split(" ");
    const [a] = await parse(words.slice(0, 12).join(" "));
    const [b] = await parse(words.slice(8).join(" "));
    const [complete] = await parse();
    const [duplicate] = await parse();
    expect(b).toMatchObject({ kind: "mnemonic", fragment: true, wordCount: 16, addresses: {} });
    expect((await request("/api/ingest/recover", { id: b.id })).status).toBe(400);
    expect((await request("/api/ingest/import", { confirm: true, items: [{ id: b.id }] })).status).toBe(400);
    const payload = { ids: ["expired-candidate-id", b.id, a.id, b.id] };
    expect((await request("/api/ingest/merge", payload, { origin: "https://other.example" })).status).toBe(403);
    const response = await request("/api/ingest/merge", payload);
    expect(response.status).toBe(200);
    checkPublic(response);
    expect(response.body.includes(seed)).toBe(false);
    const { candidates } = JSON.parse(response.body);
    const hits = candidates.filter((candidate: { fingerprint: string }) => candidate.fingerprint === ingestFingerprint(seed));
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ wordCount: 24, source: expect.stringContaining("去重 4 词") });
    const revealed = await request("/api/ingest/candidate/" + hits[0].id);
    expect(JSON.parse(revealed.body).secret === seed).toBe(true);
    expect(JSON.parse((await request("/api/ingest/merge", payload)).body)).toEqual({ candidates: [] });
    expect(JSON.parse((await request("/api/ingest/merge", { ids: [complete.id, duplicate.id] })).body))
      .toEqual({ candidates: [] });
    expect(existsSync(vaultPath)).toBe(false);
  });

  it("joins three fragments even when the first pair is incomplete and preserves repeated words", async () => {
    // The public vector repeats several words away from the fragment boundaries.
    const seed = "legal winner thank year wave sausage worth useful legal winner thank yellow";
    const words = seed.split(" ");
    const fragments = [words.slice(0, 5), words.slice(3, 9), words.slice(8)];
    const ids: string[] = [];
    for (const fragment of fragments) {
      const [candidate] = await parse(fragment.join(" "));
      ids.unshift(candidate.id);
    }
    const response = await request("/api/ingest/merge", { ids });
    expect(response.status).toBe(200);
    checkPublic(response);
    const hits = JSON.parse(response.body).candidates.filter((candidate: { fingerprint: string }) =>
      candidate.fingerprint === ingestFingerprint(seed));
    expect(hits).toHaveLength(1);
    expect(hits[0].source).toContain("去重 3 词");
    const revealed = await request("/api/ingest/candidate/" + hits[0].id);
    expect(JSON.parse(revealed.body).secret === seed).toBe(true);
  });

  it("joins two fragments with no overlap", async () => {
    const seed = generateMnemonic(wordlist, 128);
    const words = seed.split(" ");
    const [first] = await parse(words.slice(0, 5).join(" "));
    const [last] = await parse(words.slice(5).join(" "));
    const response = await request("/api/ingest/merge", { ids: [last.id, first.id] });
    expect(response.status).toBe(200);
    const merged = JSON.parse(response.body).candidates.find((candidate: { fingerprint: string }) =>
      candidate.fingerprint === ingestFingerprint(seed));
    expect(merged).toMatchObject({ wordCount: 12, source: expect.stringContaining("去重 0 词") });
  });

  it("keeps identical short fragments from separate blocks when both are needed", async () => {
    const shared = Array(8).fill("abandon").join(" ");
    const suffix = `${"abandon ".repeat(7)}art`;
    const pieces = await parse([shared, shared, suffix].join("\n\n"));
    expect(pieces).toHaveLength(3);
    const response = await request("/api/ingest/merge", { ids: pieces.map((piece: { id: string }) => piece.id) });
    const fingerprint = ingestFingerprint([shared, shared, suffix].join(" "));
    const matches = JSON.parse(response.body).candidates.filter((candidate: { fingerprint: string }) =>
      candidate.fingerprint === fingerprint);
    expect(matches).toHaveLength(1);
  });

  it("returns only public views from the standalone recovery endpoint", async () => {
    const response = await request("/api/recover", { text: reversed });
    expect(response.status).toBe(200);
    checkPublic(response);
    const [restored] = JSON.parse(response.body).candidates;
    expect(restored).not.toHaveProperty("mnemonic");
    expect(restored.ethAddress).toBe(mnemonicToAddresses(mnemonic).eth);
    const revealed = await request("/api/ingest/candidate/" + restored.id);
    expect(revealed.status).toBe(200);
    expect(JSON.parse(revealed.body).secret === mnemonic).toBe(true);
  });

  it("recomputes addresses after editing a private key without echoing the key", async () => {
    const first = "1".padStart(64, "0");
    const second = "2".padStart(64, "0");
    const [candidate] = await parse(first);
    const response = await request("/api/ingest/edit", { id: candidate.id, secret: second });
    expect(response.status).toBe(200);
    expect(response.body.includes(first) || response.body.includes(second) || response.body.includes('"secret"')).toBe(false);
    const updated = JSON.parse(response.body);
    expect(updated).toMatchObject({ kind: "privkey", id: candidate.id, fingerprint: ingestFingerprint(second) });
    expect(updated.addresses.eth).not.toBe(candidate.addresses.eth);
  });

  function result(address: string, chain: ChainId, amount = 0): ScanResult {
    const symbols: Partial<Record<ChainId, string>> = { eth: "ETH", btc: "BTC", sol: "SOL", cosmos: "ATOM" };
    return {
      address, chain, fetchedAt: "", source: "mock",
      balances: [{ chain, symbol: symbols[chain]!, amount, decimals: 8 }],
    };
  }

  it.each(["invalid", null])("rejects an invalid probe stage (%s)", async stage => {
    const [candidate] = await parse();
    const response = await request("/api/ingest/probe", { ids: [candidate.id], stage });
    expect(response.status).toBe(400);
    checkPublic(response);
  });

  it.each([[], ["celo"], ["cosmos", 1], "cosmos", null])("rejects invalid scan chains %j", async chains => {
    const [candidate] = await parse();
    expect((await request("/api/ingest/probe", { ids: [candidate.id], chains })).status).toBe(400);
    expect((await request("/api/scan", { addresses: [candidate.addresses.cosmos], chains })).status).toBe(400);
  });

  it("quick probes a batch using only native balances on four chains and up to five accounts", async () => {
    const [first] = await parse();
    const [second] = await parse("1".padStart(64, "0"));
    const queried = new Map<string, string[]>();
    const makeClient = vi.spyOn(evmScan, "makeClient").mockImplementation(cfg => ({
      multicall: async ({ contracts }: { contracts: { functionName: string; args: [string] }[] }) => {
        expect(contracts.every(call => call.functionName === "getEthBalance")).toBe(true);
        queried.set(cfg.key, contracts.map(call => call.args[0]));
        return contracts.map(() => ({ status: "success", result: 10n ** 18n }));
      },
    }) as ReturnType<typeof evmScan.makeClient>);
    const evm = vi.spyOn(evmScan, "scanEvmChain");
    const btc = vi.spyOn(btcScan, "scanBtc");
    const sol = vi.spyOn(solScan, "scanSol");
    const cosmos = vi.spyOn(cosmosScan, "scanCosmos");
    try {
      const response = await request("/api/ingest/probe", {
        ids: [first.id, second.id], stage: "quick", accounts: 20, mode: "ignored", variants: ["standard"],
      });
      expect(response.status).toBe(200);
      checkPublic(response);
      const symbols = { ethereum: "ETH", polygon: "POL", bsc: "BNB", zksync: "ETH" };
      const expectedAddresses = new Set(mnemonicAccounts(mnemonic, 5).flatMap(row => [row.eth, row.ethLedger]));
      expect([...queried.keys()].sort()).toEqual(Object.keys(symbols).sort());
      for (const addresses of queried.values()) {
        expect(addresses).toHaveLength(expectedAddresses.size + 1);
        expect(new Set(addresses)).toEqual(new Set([...expectedAddresses, second.addresses.eth]));
      }
      const { results } = JSON.parse(response.body);
      expect(results.map(({ id }: { id: string }) => id)).toEqual([first.id, second.id]);
      for (const [index, probe] of results.entries()) {
        expect(probe).toMatchObject({ hasMoney: true, errors: [] });
        expect(probe.hits).toHaveLength(4 * (index === 0 ? expectedAddresses.size : 1));
        for (const [chain, symbol] of Object.entries(symbols)) {
          expect(probe.hits).toContainEqual(expect.objectContaining({ chain, symbol, amount: 1 }));
        }
      }
      for (const scan of [evm, btc, sol, cosmos]) expect(scan).not.toHaveBeenCalled();
      queried.clear();
      const selected = await request("/api/ingest/probe", {
        ids: [first.id], stage: "quick", chains: ["bsc", "cosmos"],
      });
      expect(selected.status).toBe(200);
      expect([...queried.keys()]).toEqual(["bsc"]);
    } finally {
      for (const spy of [makeClient, evm, btc, sol, cosmos]) spy.mockRestore();
    }
  });

  it("probes both EVM paths with a 12-task cap and keeps hits when individual scans fail", async () => {
    const [, account] = mnemonicAccounts(mnemonic, 2);
    let active = 0;
    let max = 0;
    const evm = vi.spyOn(evmScan, "scanEvmChain").mockImplementation(async (address, chain) => {
      max = Math.max(max, ++active);
      await new Promise(resolve => setTimeout(resolve, 5));
      active--;
      if (chain.key === "bsc") throw new Error(mnemonic);
      return result(address, "eth", address === account.ethLedger && chain.key === "base" ? 1 : 0);
    });
    const btc = vi.spyOn(btcScan, "scanBtc").mockImplementation(async address => result(address, "btc"));
    const sol = vi.spyOn(solScan, "scanSol").mockImplementation(async address => result(address, "sol"));
    try {
      const [candidate] = await parse();
      const response = await request("/api/ingest/probe", {
        ids: [candidate.id], accounts: 5, mode: "fast",
        chains: ["ethereum", "bsc", "base", "btc", "sol"],
      });
      expect(response.status).toBe(200);
      checkPublic(response);
      const [probe] = JSON.parse(response.body).results;
      expect(probe).toMatchObject({
        id: candidate.id, hasMoney: true,
        hits: [{ address: account.ethLedger, index: 1, variant: "ledger", chain: "base", symbol: "ETH", amount: 1 }],
        errors: expect.arrayContaining([expect.objectContaining({ chain: "bsc" })]),
      });
      expect(evm).toHaveBeenCalledTimes(27);
      const rows = mnemonicAccounts(mnemonic, 3);
      expect(btc.mock.calls.map(([address]) => address)).toEqual(rows.map(row => row.btcSegwit));
      expect(sol.mock.calls.map(([address]) => address)).toEqual(rows.map(row => row.sol));
      expect(max).toBeLessThanOrEqual(12);
    } finally {
      evm.mockRestore();
      btc.mockRestore();
      sol.mockRestore();
    }
  });

  it("defaults to four EVM chains and Cosmos and supports Cosmos-only fast probe and saved-address scan", async () => {
    const evm = vi.spyOn(evmScan, "scanEvmChain").mockImplementation(async address => result(address, "eth"));
    const btc = vi.spyOn(btcScan, "scanBtc");
    const sol = vi.spyOn(solScan, "scanSol");
    const cosmos = vi.spyOn(cosmosScan, "scanCosmos").mockImplementation(async address => result(address, "cosmos", 25.72));
    const price = vi.spyOn(prices, "getPrices").mockResolvedValue(new Map());
    try {
      const [candidate] = await parse();
      const ids = [candidate.id];
      const defaults = await request("/api/ingest/probe", { ids });
      expect(defaults.status).toBe(200);
      expect(new Set(evm.mock.calls.map(([, cfg]) => cfg.key))).toEqual(new Set(["ethereum", "bsc", "zksync", "polygon"]));
      expect(evm).toHaveBeenCalledTimes(36);
      expect(cosmos).toHaveBeenCalledTimes(3);
      evm.mockClear();
      cosmos.mockClear();
      const quick = await request("/api/ingest/probe", { ids, chains: ["cosmos"], stage: "quick" });
      expect(quick.status).toBe(200);
      expect(JSON.parse(quick.body)).toEqual({ results: [] });
      expect(cosmos).not.toHaveBeenCalled();
      const fast = await request("/api/ingest/probe", { ids, accounts: 2, chains: ["cosmos"] });
      expect(fast.status).toBe(200);
      checkPublic(fast);
      const [probe] = JSON.parse(fast.body).results;
      expect(probe.errors).toEqual([]);
      expect(probe.hits).toHaveLength(2);
      expect(probe.hits.every((hit: { chain: string }) => hit.chain === "cosmos")).toBe(true);

      const { eth, btcSegwit, sol: solAddress, cosmos: cosmosAddress } = candidate.addresses;
      const scanned = await request("/api/scan", {
        addresses: [eth, btcSegwit, solAddress, cosmosAddress], chains: ["cosmos"],
      });
      expect(scanned.status).toBe(200);
      checkPublic(scanned);
      expect(JSON.parse(scanned.body)).toMatchObject({
        unknownAddresses: [],
        reports: [{
          address: cosmosAddress, chainKey: "cosmos", balances: [{ symbol: "ATOM", amount: 25.72 }],
        }],
      });
      for (const scan of [evm, btc, sol]) expect(scan).not.toHaveBeenCalled();
    } finally {
      for (const spy of [evm, btc, sol, cosmos, price]) spy.mockRestore();
    }
  });

  it("fully scans BTC variants and values Cosmos Hub hits even when a different chain fails", async () => {
    const addresses = mnemonicToAddresses(mnemonic);
    const evm = vi.spyOn(evmScan, "scanEvmChain").mockImplementation(async (address, cfg) => {
      if (cfg.key === "bsc") throw new Error(mnemonic);
      return result(address, "eth");
    });
    const btc = vi.spyOn(btcScan, "scanBtc").mockImplementation(async address => result(address, "btc"));
    const sol = vi.spyOn(solScan, "scanSol").mockImplementation(async address => result(address, "sol"));
    const cosmos = vi.spyOn(cosmosScan, "scanCosmos").mockImplementation(async address => result(address, "cosmos", 3));
    const price = vi.spyOn(prices, "getPrices").mockResolvedValue(new Map([["coingecko:cosmos", 2]]));
    try {
      const [candidate] = await parse();
      const response = await request("/api/ingest/probe", {
        ids: [candidate.id], accounts: 1, mode: "full", chains: ["ethereum"],
      });
      expect(response.status).toBe(200);
      checkPublic(response);
      expect(JSON.parse(response.body).results[0]).toMatchObject({
        hasMoney: true, totalUsd: 6,
        hits: [{ address: addresses.cosmos, index: 0, variant: "cosmos", chain: "cosmos", symbol: "ATOM", amount: 3, usd: 6 }],
        errors: expect.arrayContaining([expect.objectContaining({ chain: "bsc" })]),
      });
      expect(btc.mock.calls.map(([address]) => address)).toEqual(expect.arrayContaining([
        addresses.btcSegwit, addresses.btcNested, addresses.btcTaproot, addresses.btcLegacy,
      ]));
    } finally {
      evm.mockRestore();
      btc.mockRestore();
      sol.mockRestore();
      cosmos.mockRestore();
      price.mockRestore();
    }
  });

  it("requires confirmation, honors the CLI lock, and writes a deduplicated encrypted wallet", async () => {
    const [candidate] = await parse();
    const items = [{ id: candidate.id, label: "BIP39 test" }, { id: candidate.id }];
    expect((await request("/api/ingest/import", { items })).status).toBe(400);
    expect(existsSync(vaultPath)).toBe(false);

    mkdirSync(vaultPath + ".ingest.lock");
    try {
      expect((await request("/api/ingest/import", { items, confirm: true })).status).toBe(409);
      expect(existsSync(vaultPath)).toBe(false);
    } finally {
      rmdirSync(vaultPath + ".ingest.lock");
    }

    const imported = await request("/api/ingest/import", { items, confirm: true });
    expect(imported.status).toBe(200);
    checkPublic(imported);
    expect(JSON.parse(imported.body)).toMatchObject({ written: 1, writtenLabels: ["BIP39 test"], skipped: 1 });
    expect(readFileSync(vaultPath, "utf8").includes(mnemonic)).toBe(false);
    const saved = openVault(vaultPath, password).wallets;
    expect(saved).toHaveLength(1);
    expect(saved[0].secret === mnemonic).toBe(true);
    expect(saved[0].addresses).toEqual(candidate.addresses);

    const vault = await request("/api/vault");
    expect(vault.status).toBe(200);
    checkPublic(vault);
    expect(JSON.parse(vault.body).wallets).toEqual([
      { id: saved[0].id, label: "BIP39 test", kind: "mnemonic", addresses: candidate.addresses },
    ]);

    const exported = await request("/api/vault/addresses");
    expect(exported.status).toBe(200);
    checkPublic(exported);
    expect(JSON.parse(exported.body)).toEqual({ labels: ["BIP39 test"], addresses: Object.values(candidate.addresses) });
  });

  it("renames an existing wallet through the vault lock and serves only public fields", async () => {
    const [candidate] = await parse("legal winner thank year wave sausage worth useful legal winner thank yellow");
    const imported = await request("/api/ingest/import", { items: [{ id: candidate.id, label: "待改名" }], confirm: true });
    expect(imported.status).toBe(200);
    const wallet = JSON.parse(imported.body).wallets.find((w: { label: string }) => w.label === "待改名");
    const { id } = wallet;
    expect((await request("/api/vault/rename", { id: "missing", label: "测试备注A" })).status).toBe(404);
    for (const label of ["   ", "a".repeat(161), mnemonic, "name\u0000", "name\n"]) {
      const rejected = await request("/api/vault/rename", { id, label });
      expect(rejected.status).toBe(400);
      checkPublic(rejected);
    }
    mkdirSync(vaultPath + ".ingest.lock");
    try {
      expect((await request("/api/vault/rename", { id, label: "测试备注A" })).status).toBe(409);
    } finally {
      rmdirSync(vaultPath + ".ingest.lock");
    }
    expect((await request("/api/vault/rename", { id, label: "测试备注A" }, { "x-reclaim-token": "" })).status).toBe(403);
    const renamed = await request("/api/vault/rename", { id, label: "  测试备注A  " });
    const listed = await request("/api/vault");
    for (const response of [renamed, listed]) {
      expect(response.status).toBe(200);
      checkPublic(response);
      expect(JSON.parse(response.body).wallets.find((w: { id: string }) => w.id === id))
        .toEqual({ ...wallet, label: "测试备注A" });
    }
  });

  it("creates exactly one gas station and returns its public address on retries", async () => {
    const first = await request("/api/gas/create", {});
    const second = await request("/api/gas/create", {});
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    expect(JSON.parse(first.body)).toEqual(JSON.parse(second.body));
    const stations = openVault(vaultPath, password).wallets.filter(wallet => wallet.label === "gas-station");
    expect(stations).toHaveLength(1);
    expect(stations[0].secret.split(" ")).toHaveLength(12);
    expect(first.body.includes(stations[0].secret)).toBe(false);
    expect(JSON.parse(first.body)).toEqual({ address: stations[0].addresses.eth, label: "gas-station" });
    const renamed = await request("/api/vault/rename", { id: stations[0].id, label: "应急 Gas" });
    expect(renamed.status).toBe(200);
    expect(JSON.parse(renamed.body).wallets.find((w: { gasStation?: true }) => w.gasStation))
      .toMatchObject({ id: stations[0].id, label: "应急 Gas" });
    const afterRename = await request("/api/gas/create", {});
    expect(JSON.parse(afterRename.body)).toEqual({ address: stations[0].addresses.eth, label: "应急 Gas" });
  });
});
