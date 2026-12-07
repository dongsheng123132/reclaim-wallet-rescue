// M2a 备份扫描回归：dataless 识别 / 默认不下载 / 文件名预警 / 三态口径 / 参数严格。
//
// 用稀疏文件（ftruncate 造出 size>0 且 blocks===0）模拟 iCloud dataless：
// 判据与真实 iCloud 占位文件完全一致（st.blocks === 0 && st.size > 0），
// 但不会产生任何网络流量，也不碰用户真实的 105k 文件。

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  closeSync,
  ftruncateSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import {
  discoverBackupSources,
  isDatalessFile,
  isDatalessStat,
  renderBackupScan,
  scanBackups,
  suspiciousNameKeyword,
  type BackupSource,
} from "../src/hygiene/backups.js";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const TSX = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));

function run(args: string[], env: Record<string, string> = {}) {
  const r = spawnSync(process.execPath, [TSX, CLI, ...args], {
    cwd: REPO,
    encoding: "utf8",
    timeout: 30000,
    env: { ...process.env, NO_COLOR: "1", ...env },
  });
  if (r.error) throw r.error;
  return r;
}

/** 造一个 size>0 但 blocks===0 的稀疏文件 —— 等价于 iCloud dataless 占位 */
function makeSparse(path: string, size: number): void {
  const fd = openSync(path, "w");
  try {
    ftruncateSync(fd, size);
  } finally {
    closeSync(fd);
  }
}

// 纯假值：64 位 hex + 高置信上下文，只用来验证"本地文件会被读"
const FAKE_HEX = "ab".repeat(32);

let base: string;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), "backups-test-"));
});

afterEach(() => {
  rmSync(base, { recursive: true, force: true });
});

function sourceOf(label: string, root: string, kind: BackupSource["kind"] = "volumes"): BackupSource {
  return { kind, label, displayPath: root, roots: [root], found: true };
}

function absentSource(kind: BackupSource["kind"], label: string): BackupSource {
  return { kind, label, displayPath: `/nonexistent/${label}`, roots: [], found: false };
}

// ─────────────────────────── P3 dataless 判据 ───────────────────────────

/**
 * 测试用 dataless 判据：夹具文件名里带 cloud / dataless 的视为云端未下载。
 * 生产判据读 BSD flags，测试环境造不出真的 iCloud 占位文件，
 * 所以必须注入 —— 用 makeSparse 造假 sparse 文件再让真实判据去认，测的是两件不同的事。
 */
const fakeProbe = (paths: string[]): Map<string, boolean> =>
  // 夹具约定：basename 含 "local" 的视为本地已下载，其余（含稀疏夹具）都当云端未下载。
  // 只匹配 basename：Windows 临时目录在 AppData\Local 下，匹配全路径会把所有夹具误判成本地。
  new Map(paths.map((p) => [p, !/local/i.test(basename(p))]));

const IS_WIN = process.platform === "win32";

/** 统一包装：没显式传 datalessProbe 时用 fakeProbe */
function scanBackupsT(opts: Parameters<typeof scanBackups>[0] = {}) {
  return scanBackups({ datalessProbe: fakeProbe, ...opts });
}

describe("P3 dataless 判据：blocks === 0 && size > 0", () => {
  it.skipIf(IS_WIN)("稀疏文件（size>0, blocks=0）判为 dataless；普通文件与空文件不判", () => {
    const sparse = join(base, "cloud.txt");
    makeSparse(sparse, 4096);
    const normal = join(base, "local.txt");
    writeFileSync(normal, "hello");
    const empty = join(base, "empty.txt");
    writeFileSync(empty, "");

    expect(statSync(sparse).blocks).toBe(0);
    expect(isDatalessFile(sparse)).toBe(true);
    expect(isDatalessFile(normal)).toBe(false);
    // size 0 不是 dataless（没有内容可下载，也不该算"云端未下载"）
    expect(isDatalessFile(empty)).toBe(false);
  });

  it("isDatalessStat 的边界：blocks>0 或 size=0 都不算", () => {
    expect(isDatalessStat({ blocks: 0, size: 1 })).toBe(true);
    expect(isDatalessStat({ blocks: 0, size: 0 })).toBe(false);
    expect(isDatalessStat({ blocks: 8, size: 4096 })).toBe(false);
    expect(isDatalessStat({ blocks: 8, size: 0 })).toBe(false);
  });
});

// ─────────────────────── P3/P4/P5 编排：分类 / 不读 / partial ───────────────────────

describe("P4/P5 默认跳过 dataless、必致 partial", () => {
  it.skipIf(IS_WIN)("本地文件被读、云端文件被跳过；datalessSkipped>0 → partial，且不读云端内容", async () => {
    const dir = join(base, "icloud");
    mkdirSync(dir);
    // 文件名带 local：fakeProbe 约定里唯一"本地已下载"的夹具
    writeFileSync(join(dir, "local-notes.txt"), `私钥：${FAKE_HEX}`);
    const cloud = join(dir, "云端笔记.txt");
    makeSparse(cloud, 515);
    const before = statSync(cloud);

    const res = await scanBackupsT({ sources: [sourceOf("iCloud Drive", dir, "icloud")] });

    expect(res.stats.totalFiles).toBe(2);
    expect(res.stats.localFiles).toBe(1);
    expect(res.stats.datalessSkipped).toBe(1);
    expect(res.scanState).toBe("partial"); // P5：绝不能是 scanned
    expect(res.stats.scanState).toBe("partial");
    // 只读了本地那个文件；云端那个连 open 都没发生
    expect(res.stats.filesScanned).toBe(1);
    expect(res.stats.filesRead).toBe(1);
    expect(res.stats.binarySkipped).toBe(0);
    expect(res.findings.length).toBe(1);

    // P4：默认模式没有触发读取，块分配保持不变
    const after = statSync(cloud);
    expect(after.blocks).toBe(before.blocks);
    expect(after.blocks).toBe(0);
  });

  it("全是 dataless 时也必须是 partial（不能因 0 个可读文件就报干净）", async () => {
    const dir = join(base, "all-cloud");
    mkdirSync(dir);
    makeSparse(join(dir, "a.bin"), 1024);
    makeSparse(join(dir, "b.dat"), 2048);

    const res = await scanBackupsT({ sources: [sourceOf("iCloud", dir, "icloud")] });
    expect(res.stats.totalFiles).toBe(2);
    expect(res.stats.filesScanned).toBe(0);
    expect(res.scanState).toBe("partial");
    expect(res.findings).toEqual([]);
    const text = renderBackupScan(res);
    expect(text).toContain("有 2 个文件在云端未下载");
    expect(text).toContain("这不等于干净");
  });
});

// ─────────────────────────── P6 文件名预警 ───────────────────────────

describe("P6 仅凭文件名预警（不读内容）", () => {
  it("中英文关键词都能命中，无关文件名不误报；清单里有名字和大小", async () => {
    const dir = join(base, "names");
    mkdirSync(dir);
    makeSparse(join(dir, "玩客云密钥.txt"), 515);
    makeSparse(join(dir, "MyPRIVATEKEY.bak"), 1024);
    makeSparse(join(dir, "holiday.jpg"), 2048);
    makeSparse(join(dir, "wallet-seed.txt"), 300);

    const res = await scanBackupsT({ sources: [sourceOf("iCloud", dir, "icloud")] });
    const names = res.suspicious.map((s) => s.name);

    expect(names).toContain("玩客云密钥.txt");
    expect(names).toContain("MyPRIVATEKEY.bak"); // 大小写不敏感
    expect(names).toContain("wallet-seed.txt");
    expect(names).not.toContain("holiday.jpg");
    expect(res.suspicious.find((s) => s.name === "玩客云密钥.txt")?.keyword).toBe("密钥");

    const text = renderBackupScan(res);
    expect(text).toContain("未下载但文件名可疑");
    expect(text).toContain("玩客云密钥.txt");
    expect(text).toContain("仅按文件名匹配，未读取任何内容");
  });

  it("suspiciousNameKeyword 覆盖 spec 列出的关键词", () => {
    for (const name of ["seed.txt", "mnemonic.txt", "private_key.json", "privkey", "keystore.json", "wallet.dat", "password.txt", "passwd", "私钥.txt", "助记词.png", "密语", "钱包备份", "口令.txt", "密码.txt"]) {
      expect(suspiciousNameKeyword(name), name).not.toBeNull();
    }
    expect(suspiciousNameKeyword("photo.jpg")).toBeNull();
  });
});

// ─────────────────────────── P7 源状态如实报告 ───────────────────────────

describe("P7 备份源发现与状态（不存在的源不能静默省略）", () => {
  it.skipIf(IS_WIN)("发现：iCloud/App 容器/TM/iOS/外置盘全部出现，启动盘与 TM 卷分类正确", () => {
    const home = join(base, "home");
    const cloud = join(home, "Library", "Mobile Documents", "com~apple~CloudDocs");
    mkdirSync(cloud, { recursive: true });
    writeFileSync(join(cloud, "note.txt"), "普通文本");
    mkdirSync(join(home, "Library", "Mobile Documents", "ABCDE12345~com.whatsapp.WhatsApp"), { recursive: true });
    mkdirSync(join(home, "Library", "Application Support", "MobileSync", "Backup"), { recursive: true });

    const volumes = join(base, "Volumes");
    mkdirSync(volumes);
    symlinkSync("/", join(volumes, "Macintosh HD")); // 启动盘应被排除
    mkdirSync(join(volumes, "TM", "Backups.backupdb"), { recursive: true });
    mkdirSync(join(volumes, "USB", "photos"), { recursive: true });

    const sources = discoverBackupSources({ home, volumesRoot: volumes });

    expect(sources.find((s) => s.label === "iCloud Drive")?.found).toBe(true);
    expect(sources.find((s) => s.label.startsWith("iCloud App 容器"))?.found).toBe(true);
    expect(sources.find((s) => s.kind === "tm")?.label).toContain("Time Machine");
    expect(sources.some((s) => s.kind === "volumes" && s.label.includes("USB"))).toBe(true);
    // 启动盘不得被当成外置盘
    expect(sources.some((s) => s.label.includes("Macintosh HD"))).toBe(false);
  });

  it("报告里空/缺失/已扫描三种状态都如实写出", async () => {
    const home = join(base, "home2");
    const cloud = join(home, "Library", "Mobile Documents", "com~apple~CloudDocs");
    mkdirSync(cloud, { recursive: true });
    writeFileSync(join(cloud, "note.txt"), "普通文本");
    mkdirSync(join(home, "Library", "Application Support", "MobileSync", "Backup"), { recursive: true });

    const sources = discoverBackupSources({ home, volumesRoot: join(base, "no-volumes") });
    const res = await scanBackupsT({ sources });

    const drive = res.sources.find((s) => s.label === "iCloud Drive");
    const ios = res.sources.find((s) => s.kind === "ios");
    const tm = res.sources.find((s) => s.kind === "tm");
    expect(drive?.status).toBe("scanned");
    expect(ios?.status).toBe("empty"); // 存在但为空 ≠ 未找到
    expect(tm?.status).toBe("absent");

    const text = renderBackupScan(res);
    expect(text).toContain("备份源状态");
    expect(text).toContain("Time Machine — 未找到");
    expect(text).toContain("iOS 备份 — 存在但为空");
  });
});

// ─────────────────────────── P8 全找不到 → nothing-to-scan ───────────────────────────

describe("P8 一个源都没找到 → nothing-to-scan，绝不输出『没有发现』", () => {
  it("库层：absent 源 → scanState nothing-to-scan", async () => {
    const res = await scanBackupsT({
      sources: [absentSource("icloud", "iCloud Drive"), absentSource("tm", "Time Machine")],
    });
    expect(res.scanState).toBe("nothing-to-scan");
    expect(res.stats.validRootCount).toBe(0);
    const text = renderBackupScan(res);
    expect(text).toContain("无法扫描");
    expect(text).not.toContain("没有发现");
    expect(text).not.toContain("✅");
  });

  it("CLI：全不存在的源 → 退出码 6", () => {
    const emptyHome = join(base, "empty-home");
    mkdirSync(emptyHome);
    const r = run(["scan-backups", "--only", "icloud"], { HOME: emptyHome });
    expect(r.status).toBe(6);
    expect(r.stdout).toContain("无法扫描");
    expect(r.stdout).not.toContain("没有发现");
    expect(r.stderr).toContain("退出码 6");
  });
});

// ─────────────────────────── P9 参数严格 ───────────────────────────

describe("P9 参数严格：数值非法/开关吞目录/非法 --only 都硬失败", () => {
  const cases: { args: string[]; stderr: string }[] = [
    { args: ["scan-backups", "--download-max-mb", "0"], stderr: "--download-max-mb 需要一个正整数" },
    { args: ["scan-backups", "--download-max-mb", "abc"], stderr: "--download-max-mb 需要一个正整数" },
    { args: ["scan-backups", "--download-max-mb", "-1"], stderr: "--download-max-mb 需要一个正整数" },
  ];
  for (const c of cases) {
    it(`${c.args.slice(1).join(" ")} → exit 1`, () => {
      const r = run(c.args);
      expect(r.status).toBe(1);
      expect(r.stderr).toContain(c.stderr);
      expect(r.stdout).not.toContain("没有发现");
    });
  }

  it("布尔开关不许吞目录：scan-backups --json <目录> → exit 1", () => {
    const r = run(["scan-backups", "--json", base]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--json 是开关");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("scan-backups --download <目录> → exit 1（目录不能被当成开关值）", () => {
    const r = run(["scan-backups", "--download", base]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--download 是开关");
  });

  it("多余的位置参数（目录）→ exit 1，不静默忽略", () => {
    const r = run(["scan-backups", base]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("不接受目录参数");
  });

  it("--only 非法值 → exit 1", () => {
    const r = run(["scan-backups", "--only", "dropbox"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--only 只接受");
  });
});

// ─────────────────────────── --download 受上限约束 ───────────────────────────

describe("--download：显式同意才读，且受 --download-max-mb 约束", () => {
  it("预算内：云端文件被读取，datalessSkipped 归零", async () => {
    const dir = join(base, "dl-ok");
    mkdirSync(dir);
    makeSparse(join(dir, "small.txt"), 256);

    const res = await scanBackupsT({
      sources: [sourceOf("iCloud", dir, "icloud")],
      download: true,
      downloadMaxMb: 1,
    });
    expect(res.download.enabled).toBe(true);
    expect(res.download.filesRead).toBe(1);
    expect(res.download.aborted).toBe(false);
    expect(res.stats.datalessSkipped).toBe(0);
    expect(res.scanState).toBe("scanned");
  });

  it("超出预算：一个都不下载、标记 aborted，仍是 partial 并说明代价", async () => {
    const dir = join(base, "dl-big");
    mkdirSync(dir);
    makeSparse(join(dir, "big.txt"), 2 * 1024 * 1024); // 2MB，上限 1MB

    const res = await scanBackupsT({
      sources: [sourceOf("iCloud", dir, "icloud")],
      download: true,
      downloadMaxMb: 1,
    });
    expect(res.download.enabled).toBe(true);
    expect(res.download.filesRead).toBe(0);
    expect(res.download.aborted).toBe(true);
    expect(res.download.blockedFiles).toBe(1);
    expect(res.stats.datalessSkipped).toBe(1);
    expect(res.scanState).toBe("partial");

    const text = renderBackupScan(res);
    expect(text).toContain("--download-max-mb 1 上限");
    expect(text).toContain("提前停止");
  });

  it("beforeDownload 回调拿到准确的代价（文件数与字节数）", async () => {
    const dir = join(base, "dl-plan");
    mkdirSync(dir);
    makeSparse(join(dir, "a.txt"), 1000);
    makeSparse(join(dir, "b.txt"), 2000);

    let plan: { files: number; bytes: number; limitMb: number } | undefined;
    await scanBackupsT({
      sources: [sourceOf("iCloud", dir, "icloud")],
      download: true,
      downloadMaxMb: 10,
      beforeDownload: (p) => {
        plan = p;
      },
    });
    expect(plan).toEqual({ files: 2, bytes: 3000, limitMb: 10 });
  });
});

// ─────────────────────────── 渲染与 JSON ───────────────────────────

describe("报告/JSON：状态、预警与统计字段都进得去", () => {
  it("--json 输出含 scanState/datalessSkipped/sources/suspicious", async () => {
    const dir = join(base, "json");
    mkdirSync(dir);
    makeSparse(join(dir, "私钥.txt"), 128);
    const res = await scanBackupsT({ sources: [sourceOf("iCloud", dir, "icloud")] });
    const { renderBackupScanJson } = await import("../src/hygiene/backups.js");
    const parsed = JSON.parse(renderBackupScanJson(res)) as {
      scanState: string;
      stats: { datalessSkipped: number; scanState: string };
      sources: { kind: string }[];
      suspicious: { name: string }[];
    };
    expect(parsed.scanState).toBe("partial");
    expect(parsed.stats.scanState).toBe("partial");
    expect(parsed.stats.datalessSkipped).toBe(1);
    expect(parsed.sources.length).toBe(1);
    expect(parsed.suspicious[0]?.name).toBe("私钥.txt");
  });
});
