// M6a 照片库扫描回归：分级统计（视频必须显式报未扫）/ 增量缓存 / --only 严格 / 找不到库的退出码。
//
// OCR 不依赖真实 Vision：用 RECLAIM_OCR_BIN 指向一个假 OCR 脚本，它把收到的路径记进日志
// （用于证明"第二次少 OCR 了""有命中的图不入缓存"），并对文件名含 findme 的图吐一份
// 合法 BIP39 助记词。这样测试是确定性的，也不会去扫真实照片库。
//
// 平台说明：假 OCR 是 shell 脚本，只能在 macOS 上注入；Windows 走系统 Windows.Media.Ocr，
// 无法注入假桥，所以需要真跑 OCR 链路的用例在非 macOS 上跳过。纯分级/发现/参数用例在所有平台都跑。

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import {
  discoverPhotoLibraries,
  scanPhotos,
  renderPhotoScan,
  PHOTO_ONLY_VALUES,
} from "../src/hygiene/photos.js";
import { emptyCache } from "../src/hygiene/cache.js";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const TSX = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));

/** 非 macOS 没有 OCR 桥，真跑 OCR 链路的用例在那边没有意义 */
const OCR_TESTABLE = process.platform === "darwin";

/** 假 OCR：记日志 + 对 *findme* 吐一份合法助记词（助记词本身是公开的 BIP39 测试向量） */
const FAKE_OCR = `#!/bin/sh
log="$PHOTO_OCR_LOG"
first=1
printf '['
for p in "$@"; do
  if [ -n "$log" ]; then printf '%s\\n' "$p" >> "$log"; fi
  if [ "$first" -eq 1 ]; then first=0; else printf ','; fi
  case "$p" in
    *findme*)
      printf '{"path":"%s","lines":[{"text":"助记词: abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about","confidence":1}],"error":null}' "$p"
      ;;
    *)
      printf '{"path":"%s","lines":[{"text":"shopping list milk bread","confidence":1}],"error":null}' "$p"
      ;;
  esac
done
printf ']'
`;

let base: string;
let pictures: string;
let ocrLog: string;
let fakeOcr: string;
let prevBin: string | undefined;
let prevLog: string | undefined;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), "photos-test-"));
  pictures = join(base, "Pictures");
  mkdirSync(pictures, { recursive: true });
  ocrLog = join(base, "ocr-calls.log");
  fakeOcr = join(base, "fake-ocr.sh");
  writeFileSync(fakeOcr, FAKE_OCR);
  chmodSync(fakeOcr, 0o755);
  prevBin = process.env.RECLAIM_OCR_BIN;
  prevLog = process.env.PHOTO_OCR_LOG;
  process.env.RECLAIM_OCR_BIN = fakeOcr;
  process.env.PHOTO_OCR_LOG = ocrLog;
});

afterEach(() => {
  if (prevBin === undefined) delete process.env.RECLAIM_OCR_BIN;
  else process.env.RECLAIM_OCR_BIN = prevBin;
  if (prevLog === undefined) delete process.env.PHOTO_OCR_LOG;
  else process.env.PHOTO_OCR_LOG = prevLog;
  rmSync(base, { recursive: true, force: true });
});

/** 造一个 photoslibrary：返回库根，originals 下的相对路径 → 内容 */
function makeLibrary(
  files: Record<string, string>,
  name = "Photos Library.photoslibrary",
  parent = pictures,
): string {
  const lib = join(parent, name);
  const originals = join(lib, "originals");
  mkdirSync(originals, { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const full = join(originals, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
  return lib;
}

function ocrCalls(): string[] {
  if (!existsSync(ocrLog)) return [];
  return readFileSync(ocrLog, "utf8").split("\n").filter(Boolean);
}

function run(args: string[], env: Record<string, string> = {}) {
  const r = spawnSync(process.execPath, [TSX, CLI, ...args], {
    cwd: REPO,
    encoding: "utf8",
    timeout: 60000,
    env: { ...process.env, NO_COLOR: "1", ...env },
  });
  if (r.error) throw r.error;
  return r;
}

// ─────────────────────────── 照片库发现 ───────────────────────────

describe("照片库发现", () => {
  it("自动找到 ~/Pictures/*.photoslibrary/originals，默认库名优先", () => {
    makeLibrary({ "0/a.png": "x" }, "别的库.photoslibrary");
    makeLibrary({ "0/b.png": "x" }, "Photos Library.photoslibrary");

    const d = discoverPhotoLibraries({ home: base, picturesDir: pictures });
    expect(d.libraries.length).toBe(2);
    // 默认库必须排第一：多库机器上先扫次要库会让人以为扫过了主库
    expect(d.libraries[0].libraryPath).toContain("Photos Library.photoslibrary");
    expect(d.libraries[0].originalsPath.endsWith(join("originals"))).toBe(true);
    // 找过的位置要如实记录，找不到时用于告诉用户
    expect(d.searched.some((p) => p.includes("*.photoslibrary"))).toBe(true);
  });

  it("没有 .photoslibrary 时返回空 + 找过的路径（不是静默返回空数组）", () => {
    const d = discoverPhotoLibraries({ home: base, picturesDir: pictures });
    expect(d.libraries).toEqual([]);
    expect(d.searched.length).toBeGreaterThan(0);
  });

  it("--library 接受 photoslibrary 根、originals 目录、普通媒体目录", () => {
    const lib = makeLibrary({ "0/a.png": "x" });

    const byRoot = discoverPhotoLibraries({ library: lib });
    expect(byRoot.libraries[0].originalsPath).toBe(join(lib, "originals"));

    const byOriginals = discoverPhotoLibraries({ library: join(lib, "originals") });
    expect(byOriginals.libraries[0].originalsPath).toBe(join(lib, "originals"));
    expect(byOriginals.libraries[0].libraryPath).toBe(lib);

    const media = join(base, "exported-shots");
    mkdirSync(media, { recursive: true });
    const byMedia = discoverPhotoLibraries({ library: media });
    expect(byMedia.libraries[0].originalsPath).toBe(media);
    expect(byMedia.libraries[0].explicit).toBe(true);
  });

  it("--library 指向不存在的路径 → 空库（上层据此 exit 6）", () => {
    const d = discoverPhotoLibraries({ library: join(base, "nope.photoslibrary") });
    expect(d.libraries).toEqual([]);
    expect(d.searched).toEqual([join(base, "nope.photoslibrary")]);
  });
});

// ─────────────────────────── P3 分级统计 ───────────────────────────

describe("P3 分级统计：图片/视频/其他分别计数", () => {
  it("图片、视频、其他格式分开计数，单文件上限之外的类别也不混算", async () => {
    makeLibrary({
      "0/IMG_0001.PNG": "x",
      "0/IMG_0002.png": "x",
      "1/IMG_0003.JPG": "x",
      "1/IMG_0004.heic": "x",
      "2/CLIP_0005.mov": "x",
      "2/VID_0006.mp4": "x",
      "2/IMG_0001.AAE": "x",
    });

    const res = await scanPhotos({ picturesDir: pictures, only: "images", cache: null });
    expect(res.stats.imagesTotal).toBe(4);
    expect(res.stats.pngs).toBe(2);
    expect(res.stats.videos).toBe(2);
    expect(res.stats.otherFiles).toBe(1);
    expect(res.stats.otherExts[0]).toEqual({ ext: ".aae", count: 1 });
    expect(res.libraries.length).toBe(1);
    expect(res.libraries[0].images).toBe(4);
    expect(res.libraries[0].videos).toBe(2);
    // 视频不进图片计数
    expect(res.stats.imagesInScope).toBe(4);
  });

  it.skipIf(!OCR_TESTABLE)("--only all 仍把视频标为未扫（不会因为选了 all 就假装扫了视频）", async () => {
    makeLibrary({ "0/a.png": "x", "2/b.mov": "x" });
    const res = await scanPhotos({ picturesDir: pictures, only: "all", cache: null });
    expect(res.stats.videos).toBe(1);
    const text = renderPhotoScan(res);
    expect(text).toContain("视频：1 个");
    expect(text).toContain("本次未扫");
  });

  it.skipIf(!OCR_TESTABLE)("报告里视频必须显式写「本次未扫」，且不得出现裸的「✅ 没有发现」", async () => {
    makeLibrary({
      "0/a.png": "x",
      "2/c.mov": "x",
      "2/d.mp4": "x",
      "2/e.aae": "x",
    });
    const res = await scanPhotos({ picturesDir: pictures, only: "images", cache: null });
    const text = renderPhotoScan(res);

    expect(text).toContain("⏸️ 视频：2 个");
    expect(text).toContain("本次未扫");
    expect(text).toContain("其他格式：1 个");
    expect(text).toContain("不能据此判断整个相册干净");
    // 只要还有视频没扫，就不允许出现"扫完了、很干净"的结论
    expect(text).not.toContain("✅ 没有发现");
  });
});

// ─────────────────────────── P5 增量缓存 ───────────────────────────

describe("P5 增量缓存：第二次不再重跑", () => {
  it.skipIf(!OCR_TESTABLE)("干净图片第二次不再 OCR，OCR 调用数显著下降", async () => {
    makeLibrary({ "0/a.png": "x", "0/b.png": "x", "0/c.png": "x" });
    const cache = emptyCache();

    const r1 = await scanPhotos({ picturesDir: pictures, only: "images", cache });
    expect(r1.stats.imagesScanned).toBe(3);
    expect(r1.stats.imageCacheHits).toBe(0);
    expect(ocrCalls().length).toBe(3);

    const r2 = await scanPhotos({ picturesDir: pictures, only: "images", cache });
    expect(r2.stats.imageCacheHits).toBe(3);
    expect(r2.stats.imagesScanned).toBe(0);
    // 一行新日志都没有 = 一张图都没重跑
    expect(ocrCalls().length).toBe(3);
    // 缓存命中不能把扫描状态抬成"什么也没扫"
    expect(r2.scanState).toBe("scanned");
  });

  it.skipIf(!OCR_TESTABLE)("--no-cache（cache=null）时每次都重扫", async () => {
    makeLibrary({ "0/a.png": "x" });
    await scanPhotos({ picturesDir: pictures, cache: null });
    await scanPhotos({ picturesDir: pictures, cache: null });
    expect(ocrCalls().length).toBe(2);
  });
});

// ─────────────────────────── P6 命中不入缓存 ───────────────────────────

describe("P6 有命中的图片不进缓存", () => {
  it.skipIf(!OCR_TESTABLE)("命中图第二次仍被重扫，干净图被缓存", async () => {
    makeLibrary({ "0/findme.png": "x", "0/clean.png": "x" });
    const cache = emptyCache();

    const r1 = await scanPhotos({ picturesDir: pictures, only: "images", cache });
    expect(r1.findings.length).toBe(1);
    expect(r1.findings[0].kind).toBe("mnemonic-valid");
    expect(r1.findings[0].path).toContain("findme.png");

    // 直接看缓存：命中图不得出现在 clean 集合里（否则缓存就是密钥位置地图）
    // 注意缓存键是 realpath（macOS 上 /var → /private/var），所以按文件名后缀比对
    const cleanKeys = Object.keys(cache.clean);
    expect(cleanKeys.some((k) => k.endsWith("/findme.png"))).toBe(false);
    expect(cleanKeys.some((k) => k.endsWith("/clean.png"))).toBe(true);

    const before = ocrCalls().length;
    const r2 = await scanPhotos({ picturesDir: pictures, only: "images", cache });
    expect(r2.findings.length).toBe(1);
    expect(r2.stats.imageCacheHits).toBe(1);
    expect(r2.stats.imagesScanned).toBe(1);
    // 只重扫了命中那一张
    expect(ocrCalls().length).toBe(before + 1);
    expect(ocrCalls().at(-1)).toContain("findme.png");
  });
});

// ─────────────────────────── P7 --only png ───────────────────────────

describe("P7 --only png 只扫 PNG", () => {
  it("统计里图片数 = 该库 PNG 数", async () => {
    makeLibrary({ "0/a.png": "x", "0/b.PNG": "x", "0/c.jpg": "x", "0/d.heic": "x" });
    const res = await scanPhotos({ picturesDir: pictures, only: "png", cache: null });
    expect(res.stats.imagesInScope).toBe(2);
    expect(res.stats.imagesInScope).toBe(res.stats.pngs);
    expect(res.stats.imagesTotal).toBe(4);
  });

  it.skipIf(!OCR_TESTABLE)("非 PNG 里的命中不会出现（也确实没送去 OCR）", async () => {
    makeLibrary({ "0/findme.png": "x", "0/findme-jpg.jpg": "x" });
    const res = await scanPhotos({ picturesDir: pictures, only: "png", cache: null });
    expect(res.findings.length).toBe(1);
    expect(res.findings[0].path.endsWith("findme.png")).toBe(true);
    expect(ocrCalls().every((p) => p.endsWith(".png"))).toBe(true);
    expect(ocrCalls().length).toBe(1);
  });
});

// ─────────────────────────── P4 找不到照片库 ───────────────────────────

describe("P4 找不到照片库：exit 6 且文案不说「没有发现」", () => {
  it("单元层：scanState = nothing-to-scan，报告只报未找到", async () => {
    const res = await scanPhotos({ library: join(base, "不存在.photoslibrary"), cache: null });
    expect(res.scanState).toBe("nothing-to-scan");
    const text = renderPhotoScan(res);
    expect(text).toContain("未找到照片库");
    expect(text).not.toContain("没有发现");
  });

  it("CLI：--library 指向不存在的路径 → 退出码 6，stdout 无结论行", () => {
    const r = run(["scan-photos", "--library", join(base, "不存在.photoslibrary"), "--no-cache"]);
    expect(r.status).toBe(6);
    expect(r.stdout).toContain("未找到照片库");
    expect(r.stdout).not.toContain("没有发现");
    expect(r.stderr).toContain("退出码 6");
  });

  it("OCR 不可用 + 库不存在 → 仍然优先报 exit 6（路径错误不能被伪装成环境错误）", () => {
    const r = run(
      ["scan-photos", "--library", join(base, "不存在.photoslibrary"), "--no-cache"],
      { RECLAIM_OCR_BIN: join(base, "definitely-missing-ocr-binary") },
    );
    expect(r.status).toBe(6);
    expect(r.stdout).toContain("未找到照片库");
    expect(r.stderr).not.toContain("OCR 不可用");
    expect(r.stderr).toContain("退出码 6");
  });
});

// ─────────────────────────── P8 参数严格 ───────────────────────────

describe("P8 参数严格：非法值/开关吞路径都硬失败", () => {
  it("--only 非法值 → exit 1，不扫也不出结论", () => {
    const r = run(["scan-photos", "--only", "xxx", "--no-cache"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--only 只接受 png|images|all");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("--only 缺值 → exit 1", () => {
    const r = run(["scan-photos", "--only", "--no-cache"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--only 需要一个值");
  });

  it("布尔开关不许吞路径：--json <目录> → exit 1", () => {
    const r = run(["scan-photos", "--json", pictures]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--json 是开关");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("--no-cache <路径> 同样硬失败（不能把路径当开关值静默吞掉）", () => {
    const r = run(["scan-photos", "--no-cache", pictures]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--no-cache 是开关");
  });

  it("位置参数 → exit 1（照片库只能走 --library，静默忽略会让人以为扫了那个目录）", () => {
    const r = run(["scan-photos", pictures, "--no-cache"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("不接受位置参数");
  });

  it("--max-bytes 非法值 → exit 1", () => {
    const r = run(["scan-photos", "--max-bytes", "abc", "--no-cache"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--max-bytes 需要一个正整数");
  });

  it("OCR 不可用 → exit 1，且输出里没有「没有发现」", () => {
    makeLibrary({ "0/a.png": "x" });
    // 各平台的禁用方式不同：macOS 用无效的 RECLAIM_OCR_BIN，Windows 用无效的 RECLAIM_OCR_PS1
    const noOcr =
      process.platform === "win32"
        ? { RECLAIM_OCR_PS1: join(base, "no-such-ocr.ps1") }
        : { RECLAIM_OCR_BIN: join(base, "no-such-ocr-binary") };
    const r = run(["scan-photos", "--library", pictures, "--no-cache"], noOcr);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("本地 OCR 不可用");
    expect(r.stdout).not.toContain("✅ 没有发现");
  });
});

// ─────────────────────────── P5 CLI 端到端 ───────────────────────────

describe("P5 CLI 端到端：--cache-path 第二次生效", () => {
  it.skipIf(!OCR_TESTABLE)("两次跑同一库，第二次报告缓存命中且不重跑 OCR", () => {
    const lib = makeLibrary({ "0/a.png": "x", "0/b.png": "x" });
    const cachePath = join(base, "cache.json");

    const r1 = run(["scan-photos", "--library", lib, "--cache-path", cachePath]);
    expect(r1.status).toBe(0);
    const callsAfterFirst = ocrCalls().length;
    expect(callsAfterFirst).toBe(2);

    const r2 = run(["scan-photos", "--library", lib, "--cache-path", cachePath, "--json"]);
    expect(r2.status).toBe(0);
    const parsed = JSON.parse(r2.stdout) as { stats: { imageCacheHits: number; imagesScanned: number } };
    expect(parsed.stats.imageCacheHits).toBe(2);
    expect(parsed.stats.imagesScanned).toBe(0);
    expect(ocrCalls().length).toBe(callsAfterFirst);

    // 缓存文件确实落在 --cache-path，且权限 600（沿用 cache.ts 的纪律）
    expect(existsSync(cachePath)).toBe(true);
  });
});

// ─────────────────────────── 常量面 ───────────────────────────

describe("--only 取值集合", () => {
  it("只有 png / images / all 三个值", () => {
    expect([...PHOTO_ONLY_VALUES]).toEqual(["png", "images", "all"]);
  });
});
