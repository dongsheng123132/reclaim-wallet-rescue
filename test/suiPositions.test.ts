import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { bcs } from "@mysten/sui/bcs";
import type { SuiGrpcClient } from "@mysten/sui/grpc";
import { normalizeStructTag } from "@mysten/sui/utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { classifySuiObject, parseSuiPositionAddresses, scanSuiPositions, summarizeSuiPositions } from "../src/scan/suiPositions.js";
import { listScallopObligations } from "../src/sweep/suiDeFi.js";
import { getPrices } from "../src/valuation/prices.js";
import { httpJson } from "../src/net/http.js";

vi.mock("../src/sweep/suiDeFi.js", () => ({ listScallopObligations: vi.fn() }));
vi.mock("../src/valuation/prices.js", () => ({ getPrices: vi.fn(), NATIVE_LLAMA_ID: { SUI: "coingecko:sui" } }));
vi.mock("../src/net/http.js", () => ({ httpJson: vi.fn() }));

const a = "0x" + "ab".repeat(32);
const b = "0x" + "32".repeat(32);
const lp = "0xf1b901d93cc3652ee26e8d88fff8dc7b9402b2b2e71a59b244f938a140affc5e::af_lp::AF_LP";
const proof = "0x8f16cb934fa0c4ad403ac3fddaab8585a642f2073a47a32215a77448c3e353c6::fountain_core::StakeProof";
const scallop = "0x4e37a91331f3ca0aa8ffe06df6caa715b28311cc960d77fbac0b4443bac2088c::liquid::Scallop";
const usdc = "0xdba34672e30cb065b1f93e3ab55318768fd6fef66c15942c9f7cb846e2f900e7::usdc::USDC";
const usdcMint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";

beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(listScallopObligations).mockResolvedValue({ address: a, obligations: [], totalSupplyUsd: 0, totalBorrowUsd: 0 });
  vi.mocked(getPrices).mockResolvedValue(new Map([["coingecko:sui", 2]]));
});

describe("Sui 地址和仓位类型", () => {
  it("合并重复地址与 CRLF 清单，支持空行、注释和末行没有换行", async () => {
    const dir = mkdtempSync(join(tmpdir(), "sui-positions-"));
    try {
      const file = join(dir, "addresses.txt");
      writeFileSync(file, `# 地址\r\n\r\n${a}\r\n ${b} `);
      await expect(parseSuiPositionAddresses(["0x" + "AB".repeat(32)], file)).resolves.toEqual([a, b]);
      writeFileSync(file, `${a}\nprivate-input`);
      await expect(parseSuiPositionAddresses([], file)).rejects.toThrow("--file 第 2 行");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("拒绝空地址清单与任何非法 --address", async () => {
    await expect(parseSuiPositionAddresses([])).rejects.toThrow("至少");
    await expect(parseSuiPositionAddresses([a, "0x2"])).rejects.toThrow("--address");
  });

  it.each([
    [scallop, "Scallop", "liquid::Scallop"],
    ["0x03eaab9934de0f87eac356394a5e49c55079b6f0c08af8752ce3a1d3600b8c26::ScallopGift::SCALLOPGIFT_TICKET", "Scallop", "ScallopGift"],
    ["0xa653f8b58d59c14596011927175185d9f3063aa02293e63e1650a93762446ca2::scallop_box::ScallopBox", "Scallop", "ScallopBox"],
    ["0xefe8b36d5b2e43728cc323298626b83177803521d195cfb11e15b910e892fddf::obligation::ObligationKey", "Scallop", "ObligationKey"],
    [`${proof}<${lp}, 0x2::sui::SUI>`, "Aftermath", "StakeProof"],
    [lp, "Aftermath", "AF_LP"],
    [`0x2::coin::Coin<${lp}>`, "Aftermath", "AF_LP"],
    ["0x3::staking_pool::StakedSui", "Sui", "StakedSui"],
    ["0x3::staking_pool::FungibleStakedSui", "Sui", "FungibleStakedSui"],
  ])("分类 %s", (type, protocol, kind) => {
    expect(classifySuiObject(type)).toMatchObject({ protocol, kind });
  });

  it("不同包的同名对象和无效币包装无法冒充已知仓位", () => {
    expect(classifySuiObject("0x123::liquid::Scallop")).toBeNull();
    expect(classifySuiObject("0x2::coin::Coin<oops>")).toBeNull();
  });
});

describe("只读盘点", () => {
  it("保持已知小计、未知项与失败的区别", () => {
    expect(summarizeSuiPositions([{ usd: 10 }, { usd: -3 }, { usd: 1, valuationIncomplete: true }, null], [
      { query: "objects", message: "timeout" },
    ])).toEqual({ knownTotalUsd: 8, unknownItems: 2, incomplete: true });
    expect(summarizeSuiPositions([], [])).toEqual({ knownTotalUsd: 0, unknownItems: 0, incomplete: false });
    expect(summarizeSuiPositions([], [{ query: "balances", message: "timeout" }]).knownTotalUsd).toBeNull();
  });

  it("保留部分结果，查询失败和合法空余额分别使用 null 和 0", async () => {
    const listBalances = vi.fn()
      .mockRejectedValueOnce(new Error("余额超时"))
      .mockResolvedValueOnce({ balances: [], hasNextPage: false });
    const listOwnedObjects = vi.fn()
      .mockResolvedValueOnce({ objects: [{ objectId: b, type: scallop, json: {} }], hasNextPage: false })
      .mockRejectedValueOnce(new Error("对象超时"));
    vi.mocked(listScallopObligations).mockRejectedValueOnce(new Error("SDK 不可用"));
    const client = { core: { listBalances, listOwnedObjects } } as unknown as SuiGrpcClient;
    const [partial, zero] = await scanSuiPositions(client, [a, b]);
    expect(partial).toMatchObject({
      failed: false, sui: null, tokens: null, scallopObligations: null, receipts: [{ kind: "liquid::Scallop" }],
      errors: expect.arrayContaining([{ query: "自由余额", message: "余额超时" }, { query: "Scallop obligation", message: "SDK 不可用" }]),
    });
    expect(zero).toMatchObject({ failed: false, sui: { amount: "0", usd: 0 }, receipts: null, summary: { incomplete: true } });
  });

  it("全部查询失败时保留错误，合计保持未知", async () => {
    const offline = vi.fn().mockRejectedValue(new Error("offline"));
    vi.mocked(listScallopObligations).mockRejectedValue(new Error("offline"));
    const client = { core: { listBalances: offline, listOwnedObjects: offline } } as unknown as SuiGrpcClient;
    const [wallet] = await scanSuiPositions(client, [a]);
    expect(wallet).toMatchObject({ failed: true, sui: null, tokens: null, receipts: null, summary: { knownTotalUsd: null } });
    expect(wallet.errors).toHaveLength(3);
  });

  it("分页、按 coinType 估值，并用两期汇率计算原生质押奖励", async () => {
    const stakeType = normalizeStructTag("0x3::staking_pool::StakedSui");
    const rate = bcs.tuple([bcs.u64(), bcs.u64()]);
    vi.mocked(httpJson).mockResolvedValue({ [usdcMint]: { usdPrice: 0.99 } });
    const listBalances = vi.fn()
      .mockResolvedValueOnce({ balances: [{ coinType: "0x2::sui::SUI", balance: "1000000000" }], hasNextPage: true, cursor: "page-2" })
      .mockResolvedValueOnce({ balances: [{ coinType: usdc, balance: "2000000" }], hasNextPage: false });
    const client = {
      core: {
        listBalances,
        getCoinMetadata: vi.fn().mockResolvedValue({ coinMetadata: { symbol: "USDC", decimals: 6 } }),
        listOwnedObjects: vi.fn().mockResolvedValue({ hasNextPage: false, objects: [
          { objectId: b, type: stakeType, json: { pool_id: a, principal: "1000000000", stake_activation_epoch: "4" } },
          { objectId: a, type: "0x3::staking_pool::FungibleStakedSui", json: { pool_id: a, value: "999" } },
        ] }),
        getDynamicField: vi.fn()
          .mockResolvedValueOnce({ dynamicField: { value: { bcs: rate.serialize([10n, 10n]).toBytes() } } })
          .mockResolvedValueOnce({ dynamicField: { value: { bcs: rate.serialize([11n, 10n]).toBytes() } } }),
      },
      ledgerService: {
        getEpoch: vi.fn().mockResolvedValue({ response: { epoch: { epoch: 5n, systemState: { validators: {
          activeValidators: [{ address: b, name: "Validator", stakingPool: { id: a, exchangeRates: { id: b }, rewardsPool: 200000000n } }],
        } } } } }),
      },
    } as unknown as SuiGrpcClient;
    const [wallet] = await scanSuiPositions(client, [a]);
    expect(listBalances).toHaveBeenLastCalledWith(expect.objectContaining({ cursor: "page-2" }));
    expect(wallet).toMatchObject({
      sui: { amount: "1", usd: 2 },
      tokens: [{ coinType: usdc, amount: "2", usd: 1.98 }],
      stakes: [{ principal: "1", rewards: "0.1", validator: { address: b }, usd: 2.2 }],
      fungibleStakes: [{ shares: "999", usd: null }],
      summary: { unknownItems: 1, incomplete: true }, errors: [],
    });
    expect(wallet.summary.knownTotalUsd).toBeCloseTo(6.18);
  });
});

it.each([
  [[], "至少"],
  [["--address", a, "--address"], "--address"],
  [["--file"], "--file"],
  [["--address", a, "--broadcast"], "未知选项 --broadcast"],
])("CLI 参数无效时在联网之前拒绝 %j", (args, error) => {
  const run = spawnSync(process.execPath, ["node_modules/tsx/dist/cli.mjs", "src/cli.ts", "sui-positions", ...args], {
    encoding: "utf8", timeout: 15_000, env: { ...process.env, SUI_GRPC_URL: "http://127.0.0.1:1" },
  });
  expect(run.status).toBe(1);
  expect(run.stderr).toContain(error);
  expect(run.stdout).toBe("");
});
