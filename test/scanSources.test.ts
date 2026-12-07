import { createServer, type Server } from "node:http";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { scanBtc } from "../src/scan/bitcoin.js";
import { scanCosmos } from "../src/scan/cosmos.js";
import { scanSol } from "../src/scan/solana.js";
import * as http from "../src/net/http.js";

const get = http.httpJson;
const post = http.httpPostJson;
const address = "public-test-address";
const btcBalance = { chain_stats: { funded_txo_sum: 200_000_000, spent_txo_sum: 100_000_000 } };
const solBalance = { result: { value: 2_000_000_000 } };

const sources: Record<string, string> = {
  "blockstream.info": "blockstream",
  "mempool.space": "mempool",
  "solana-rpc.publicnode.com": "sol-publicnode",
  "api.mainnet-beta.solana.com": "sol-mainnet",
  "cosmos-rest.publicnode.com": "cosmos-publicnode",
  "cosmos-api.polkachu.com": "cosmos-polkachu",
};

describe("scan source fallback", () => {
  let server: Server;
  let base: string;
  let calls: string[];
  let responses: Record<string, number | object | "timeout">;

  beforeEach(async () => {
    for (const env of ["BUTLER_PROXY", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
      "BTC_API_URL", "SOL_RPC_URL", "COSMOS_REST_URL"]) vi.stubEnv(env, undefined);
    calls = [];
    responses = {};
    server = createServer((req, res) => {
      const source = req.url!.split("/")[1];
      calls.push(source);
      const response = responses[source] ?? 500;
      req.resume();
      if (response === "timeout") return;
      res.writeHead(typeof response === "number" ? response : 200, { "content-type": "application/json" });
      res.end(JSON.stringify(response));
    });
    await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
    const bound = server.address();
    if (!bound || typeof bound === "string") throw new Error("failed to bind fake HTTP sources");
    base = `http://127.0.0.1:${bound.port}`;

    // Route every production host through the fake HTTP server, preserving real status and timeout handling.
    const local = (input: string) => {
      const url = new URL(input);
      if (url.origin === base) return input;
      const source = sources[url.hostname];
      if (!source) throw new Error("unexpected scan source");
      return base + "/" + source + url.pathname + url.search;
    };
    vi.spyOn(http, "httpJson").mockImplementation((url, timeout) => get(local(url), timeout));
    vi.spyOn(http, "httpPostJson").mockImplementation((url, body, timeout) => post(local(url), body, timeout));
  });

  afterEach(async () => {
    server.closeAllConnections();
    await new Promise<void>(resolve => server.close(() => resolve()));
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
  });

  it("uses a custom BTC prefix with trailing slashes", async () => {
    vi.stubEnv("BTC_API_URL", base + "/custom/address//");
    responses.custom = btcBalance;
    expect((await scanBtc(address)).balances[0].amount).toBe(1);
    expect(http.httpJson).toHaveBeenCalledWith(base + "/custom/address/" + address, 10_000);
    expect(calls).toEqual(["custom"]);
  });

  it.each([500, "timeout"] as const)("falls back from Blockstream (%s) to mempool", async failure => {
    responses.blockstream = failure;
    responses.mempool = btcBalance;
    const result = await scanBtc(address, 200);
    expect(result.error).toBeUndefined();
    expect(result.balances[0].amount).toBe(1);
    expect(calls).toEqual(["blockstream", "mempool"]);
  });

  it("reports when both BTC sources fail", async () => {
    expect(await scanBtc(address)).toMatchObject({ balances: [], error: expect.stringContaining("不可达") });
    expect(calls).toEqual(["blockstream", "mempool"]);
  });

  it.each([500, "timeout", { result: {} }, { error: { message: "rate limited" } }] as const)(
    "falls back from publicnode (%j) to Solana mainnet", async failure => {
      responses["sol-publicnode"] = failure;
      responses["sol-mainnet"] = solBalance;
      const result = await scanSol(address, 200);
      expect(result.error).toBeUndefined();
      expect(result.balances[0].amount).toBe(2);
      expect(calls).toEqual(["sol-publicnode", "sol-mainnet"]);
    },
  );

  it("tries the custom SOL RPC first and reports when all RPCs fail", async () => {
    vi.stubEnv("SOL_RPC_URL", base + "/custom");
    expect(await scanSol(address)).toMatchObject({ balances: [], error: expect.stringContaining("不可达") });
    expect(calls).toEqual(["custom", "sol-publicnode", "sol-mainnet"]);
  });

  it("falls back across Cosmos endpoints in order", async () => {
    vi.stubEnv("COSMOS_REST_URL", base + "/custom/");
    responses["cosmos-polkachu"] = { balance: { amount: "25720000" } };
    expect((await scanCosmos(address, 1000)).balances[0].amount).toBe(25.72);
    expect(calls).toEqual(["custom", "cosmos-publicnode", "cosmos-polkachu"]);
  });
});
