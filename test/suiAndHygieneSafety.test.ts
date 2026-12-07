// 联合审查回归测试：Sui 质押/对象扫描 + photos iCloud 队列隔离 + partial 报告无绿勾。
import { describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { scanSuiDetailed } from "../src/scan/sui.js";
import { scanPhotos, renderPhotoScan } from "../src/hygiene/photos.js";
import { renderFindings, type ScanStats } from "../src/hygiene/report.js";
import { renderScanWithValue } from "../src/hygiene/scanWithValue.js";

const VALID_SUI_ADDR = "0x" + "1".repeat(64);

describe("Sui GraphQL 质押与对象扫描（离线 mock）", () => {
  it("仅有 StakedSui（自由余额为 0）→ 必须报出质押本金且 hasAnyDetectedPosition=true", async () => {
    const postJson = async <T>(): Promise<T> =>
      ({
        data: {
          address: {
            balances: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } },
            stakes: {
              nodes: [
                {
                  address: "0xstake1",
                  contents: { json: { principal: "5000000000", pool_id: "0xpool", stake_activation_epoch: "123" } },
                },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
            fungibleStakes: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } },
            objects: { nodes: [{ address: "0xstake1" }], pageInfo: { hasNextPage: false, endCursor: null } },
          },
        },
      }) as T;

    const d = await scanSuiDetailed(VALID_SUI_ADDR, { postJson });
    expect(d.error).toBeUndefined();
    expect(d.suiMist).toBe(0n);
    expect(d.stakedPrincipalMist).toBe(5_000_000_000n);
    expect(d.stakes).toHaveLength(1);
    expect(d.hasAnyDetectedPosition).toBe(true);
  });

  it("FungibleStakedSui 记录池份额但不错误累加到 SUI MIST；规范化 SUI coinType 正确识别", async () => {
    const postJson = async <T>(): Promise<T> =>
      ({
        data: {
          address: {
            balances: {
              nodes: [
                {
                  coinType: { repr: "0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI" },
                  totalBalance: "2500000000",
                },
                { coinType: { repr: "0xabc::usdc::USDC" }, totalBalance: "1000000" },
              ],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
            stakes: { nodes: [], pageInfo: { hasNextPage: false, endCursor: null } },
            fungibleStakes: {
              nodes: [{ address: "0xfstake1", contents: { json: { value: "999999999", pool_id: "0xpool2" } } }],
              pageInfo: { hasNextPage: false, endCursor: null },
            },
            objects: { nodes: [{ address: "0xobj1" }], pageInfo: { hasNextPage: true, endCursor: "cur1" } },
          },
        },
      }) as T;

    const d = await scanSuiDetailed(VALID_SUI_ADDR, { postJson });
    expect(d.suiMist).toBe(2_500_000_000n);
    expect(d.otherCoins).toHaveLength(1);
    expect(d.fungibleStakes).toEqual([{ objectId: "0xfstake1", value: "999999999", poolId: "0xpool2" }]);
    expect(d.ownedObjectsTruncated).toBe(true);
    expect(d.hasAnyDetectedPosition).toBe(true);
  });

  it("缺少 data.address 时必须报错，绝不用 ?? '0' 伪装成空钱包", async () => {
    const postJson = async <T>(): Promise<T> => ({ data: {} }) as T;
    const d = await scanSuiDetailed(VALID_SUI_ADDR, { postJson });
    expect(d.error).toContain("data.address");
  });
});

describe("照片库 iCloud dataless 队列隔离与 partial 报告无绿勾", () => {
  it("全量 iCloud 云端图必须移出 OCR 队列、onStart.toScan=0、scanState=partial 且报告无 ✅", async () => {
    const base = mkdtempSync(join(tmpdir(), "photo-icloud-"));
    try {
      const originals = join(base, "Photos Library.photoslibrary", "originals");
      mkdirSync(originals, { recursive: true });
      const p1 = join(originals, "a.png");
      const p2 = join(originals, "b.png");
      writeFileSync(p1, "fake-png-1");
      writeFileSync(p2, "fake-png-2");

      let startToScan = -1;
      const res = await scanPhotos({
        library: originals,
        cache: null,
        datalessProbe: (paths) => new Map(paths.map((p) => [p, true])),
        onStart: (info) => {
          startToScan = info.toScan;
        },
      });
      expect(startToScan).toBe(0);
      expect(res.stats.iCloudOnlyImages).toBe(2);
      expect(res.stats.imagesScanned).toBe(0);
      expect(res.scanState).toBe("partial");
      const text = renderPhotoScan(res);
      expect(text).toContain("iCloud 云端");
      expect(text).not.toContain("✅");
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });

  it("renderFindings / renderScanWithValue 在 partial 且 0 命中时不打绿色 ✅，且警告排在结论前", () => {
    const stats: ScanStats = {
      filesScanned: 1,
      filesSkipped: 1,
      bytesRead: 100,
      truncatedFiles: 0,
      binarySkipped: 0,
      durationMs: 10,
      lowConfidenceSkipped: 0,
      scanState: "partial",
      rootCount: 2,
      validRootCount: 1,
    };
    const report = renderFindings([], stats, []);
    expect(report).not.toContain("✅");
    expect(report).toContain("不完整");
    expect(report.indexOf("不完整")).toBeLessThan(report.indexOf("没有发现"));

    const linked = renderScanWithValue({ results: [], stats, skipped: [], scanState: "partial" }, { valued: false });
    expect(linked).not.toContain("✅");
    expect(linked).toContain("不完整");
    expect(linked.indexOf("不完整")).toBeLessThan(linked.indexOf("没有发现"));
  });
});
