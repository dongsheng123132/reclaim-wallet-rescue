// M1 本地密钥扫描 —— 四条红线测试 + 功能测试
//
// 红线（来自多模型会审，任何一条破了都不许发版）：
//   1. symlink 越界必须被拒（R3）
//   2. 超大文件必须跳过（压缩炸弹 / 误读大二进制防护）
//   3. 报告里不得出现明文（R2，只出指纹）
//   4. Buffer 必须真的被清零（R2）

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, writeFileSync, symlinkSync, mkdirSync, rmSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { isWithin, walkFiles } from "../src/hygiene/paths.js";
import { zeroBuffer, looksBinary } from "../src/hygiene/readKeyOnce.js";
import { detectInText, fingerprintOf } from "../src/hygiene/detectInText.js";
import { scanFileSecrets } from "../src/hygiene/index.js";

const VALID_MNEMONIC =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
const HEX_KEY = "abcdef".repeat(10) + "0123"; // 64 位 hex，纯假值
const XPRV =
  "xprv" + "a".repeat(100); // 假 xprv，非真实密钥

let root: string;
let outside: string;

beforeEach(() => {
  const base = mkdtempSync(join(tmpdir(), "hygiene-test-"));
  root = join(base, "root");
  outside = join(base, "outside");
  mkdirSync(root);
  mkdirSync(outside);
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
  rmSync(outside, { recursive: true, force: true });
});

describe("红线 1：symlink 越界必须被拒", () => {
  it("isWithin 只认自己在内", () => {
    const r = realpathSync(root);
    expect(isWithin(r, r)).toBe(true);
    expect(isWithin(r, join(r, "a/b"))).toBe(true);
    // 前缀相同但不是子目录，不能算在内
    expect(isWithin(r, r + "-evil")).toBe(false);
    expect(isWithin(r, "/etc/passwd")).toBe(false);
  });

  it("指向外部的 symlink 默认不跟随", () => {
    writeFileSync(join(outside, "secret.txt"), VALID_MNEMONIC);
    symlinkSync(join(outside, "secret.txt"), join(root, "link.txt"));
    const res = walkFiles([root]);
    expect(res.files.find((f) => f.given.endsWith("link.txt"))).toBeUndefined();
    expect(res.skipped.some((s) => s.reason.includes("symlink 未跟随"))).toBe(true);
  });

  it("即使显式跟随，越界也被标出来", () => {
    writeFileSync(join(outside, "secret.txt"), VALID_MNEMONIC);
    symlinkSync(join(outside, "secret.txt"), join(root, "link.txt"));
    const res = walkFiles([root], { followSymlinks: true });
    expect(res.files.find((f) => f.given.endsWith("link.txt"))).toBeUndefined();
    expect(res.skipped.some((s) => s.reason.includes("越界"))).toBe(true);
  });

  it("目录 symlink 越界也不进", () => {
    writeFileSync(join(outside, "a.txt"), "hello");
    symlinkSync(outside, join(root, "outdir"));
    const res = walkFiles([root], { followSymlinks: true });
    expect(res.files.some((f) => f.realPath.includes("outside"))).toBe(false);
    expect(res.skipped.some((s) => s.reason.includes("越界"))).toBe(true);
  });
});

describe("红线 2：超大文件直接跳过", () => {
  it("超过 maxFileBytes 的文件不读内容", () => {
    writeFileSync(join(root, "big.txt"), "x".repeat(500));
    const res = walkFiles([root], { maxFileBytes: 100 });
    expect(res.files.length).toBe(0);
    expect(res.skipped.some((s) => s.reason.includes("超过单文件上限"))).toBe(true);
  });
});

describe("红线 3：报告不含明文", () => {
  it("检测结果只有指纹和说明", () => {
    const hits = detectInText(`我的备份：${VALID_MNEMONIC} 请勿外传`);
    expect(hits.length).toBeGreaterThanOrEqual(1);
    const hit = hits.find((h) => h.kind === "mnemonic-valid");
    expect(hit).toBeDefined();
    expect(hit!.fingerprint).toHaveLength(12);
    // 整个结果序列化成 JSON 后不得出现任何明文字符
    const dumped = JSON.stringify(hits);
    expect(dumped).not.toContain("legal");
    expect(dumped).not.toContain("winner");
    expect(dumped).not.toContain("yellow");
  });

  it("指纹稳定且可跨文件比对", () => {
    const a = fingerprintOf("mnemonic-valid", VALID_MNEMONIC);
    const b = fingerprintOf("mnemonic-valid", VALID_MNEMONIC);
    const c = fingerprintOf("mnemonic-valid", VALID_MNEMONIC + " extra");
    expect(a).toBe(b);
    expect(a).not.toBe(c);
  });

  it("端到端扫描报告里没有私钥明文", async () => {
    writeFileSync(join(root, "notes.txt"), `私钥是 ${HEX_KEY} 别弄丢了`);
    const res = await scanFileSecrets({ roots: [root] });
    expect(res.findings.length).toBe(1);
    const dumped = JSON.stringify(res);
    expect(dumped).not.toContain(HEX_KEY);
    expect(dumped).not.toContain(HEX_KEY.slice(0, 8));
  });
});

describe("红线 4：Buffer 必须真的清零", () => {
  it("zeroBuffer 清零并自证", () => {
    const buf = Buffer.from("super secret mnemonic words");
    zeroBuffer(buf);
    expect(buf.every((b) => b === 0)).toBe(true);
  });

  it("二进制识别：含 NUL 即视为二进制", () => {
    expect(looksBinary(Buffer.from([0x61, 0x62, 0x00, 0x63]))).toBe(true);
    expect(looksBinary(Buffer.from("plain text"))).toBe(false);
  });
});

describe("检测能力", () => {
  it("识别 64 位 hex 私钥（带 0x 也认）", () => {
    expect(detectInText(`k=${HEX_KEY}`)[0]?.kind).toBe("privkey-hex");
    expect(detectInText(`k=0x${HEX_KEY}`)[0]?.kind).toBe("privkey-hex");
  });

  it("识别扩展私钥 xprv", () => {
    const hits = detectInText(`wallet ${XPRV}`);
    expect(hits.some((h) => h.kind === "xprv")).toBe(true);
  });

  it("识别 Bitcoin WIF 私钥", () => {
    const wif = "K" + "a".repeat(51); // 假 WIF，非真实密钥
    expect(detectInText(`wif ${wif}`).some((h) => h.kind === "privkey-wif")).toBe(true);
  });

  it("识别 keystore JSON 特征", () => {
    // 真实 keystore 的 ciphertext 是长十六进制密文（这里合成 64 位，不是真实密钥）
    const json = `{"version":3,"crypto":{"ciphertext":"${"ab".repeat(32)}","kdf":"scrypt"}}`;
    expect(detectInText(json).some((h) => h.kind === "keystore-json")).toBe(true);
  });

  it("源码/文档里引用 ciphertext 与 kdf 两个词不算 keystore（不能把检测器自己的代码报成密钥）", () => {
    const code = 'if (text.includes("ciphertext") && text.includes("kdf")) { return true; }';
    expect(detectInText(code).some((h) => h.kind === "keystore-json")).toBe(false);
  });

  it("普通英文文案不误报", () => {
    const prose =
      "The legal winner must thank the year and wave a sausage worth of useful effort.";
    expect(detectInText(prose).length).toBe(0);
  });
});

describe("端到端：行号与目录策略", () => {
  it("命中行号正确", async () => {
    writeFileSync(
      join(root, "multi.txt"),
      ["第一行", "第二行", `${VALID_MNEMONIC}`, "第四行"].join("\n"),
    );
    const res = await scanFileSecrets({ roots: [root] });
    expect(res.findings.length).toBe(1);
    expect(res.findings[0].line).toBe(3);
  });

  it("默认跳过 node_modules", async () => {
    mkdirSync(join(root, "node_modules", "pkg"), { recursive: true });
    writeFileSync(join(root, "node_modules", "pkg", "x.txt"), VALID_MNEMONIC);
    writeFileSync(join(root, "keep.txt"), "nothing here");
    const res = await scanFileSecrets({ roots: [root] });
    expect(res.findings.length).toBe(0);
    expect(res.skipped.some((s) => s.reason.includes("按策略跳过目录"))).toBe(true);
  });

  it("同一份密钥散落在两个文件 -> 两处都报", async () => {
    writeFileSync(join(root, "a.txt"), VALID_MNEMONIC);
    writeFileSync(join(root, "b.txt"), `备份：${VALID_MNEMONIC}`);
    const res = await scanFileSecrets({ roots: [root] });
    expect(res.findings.length).toBe(2);
    expect(res.findings[0].fingerprint).toBe(res.findings[1].fingerprint);
  });
});

describe("置信度：误报降噪（文件扫描的生命线）", () => {
  it("sha256 字段里的 64hex 被判为低置信", () => {
    const text = `"sha256": "${"a".repeat(64)}"`;
    const hit = detectInText(text)[0];
    expect(hit.kind).toBe("privkey-hex");
    expect(hit.confidence).toBe("low");
  });

  it("有「私钥」上下文的 64hex 被判为高置信", () => {
    const text = `我的私钥：${"b".repeat(64)}`;
    expect(detectInText(text)[0].confidence).toBe("high");
  });

  it("PRIVATE_KEY= 形式的 env 变量算高置信", () => {
    const text = `PRIVATE_KEY=${"c".repeat(64)}`;
    expect(detectInText(text)[0].confidence).toBe("high");
  });

  it("助记词不受上下文影响，恒为高置信", () => {
    expect(detectInText(VALID_MNEMONIC)[0].confidence).toBe("high");
  });

  it("默认扫描隐藏低置信，并交出计数", async () => {
    writeFileSync(join(root, "hashes.json"), `{"sha256":"${"d".repeat(64)}"}`);
    const res = await scanFileSecrets({ roots: [root] });
    expect(res.findings.length).toBe(0);
    expect(res.stats.lowConfidenceSkipped).toBe(1);
  });

  it("--all 时低置信也返回并带标记", async () => {
    writeFileSync(join(root, "hashes.json"), `{"sha256":"${"e".repeat(64)}"}`);
    const res = await scanFileSecrets({ roots: [root], includeLowConfidence: true });
    expect(res.findings.length).toBe(1);
    expect(res.findings[0].confidence).toBe("low");
  });
});

describe("助记词的词间连续性（防代码列表误报）", () => {
  it("带冒号标签的助记词仍能识别", () => {
    expect(detectInText(`助记词：${VALID_MNEMONIC}`)[0]?.kind).toBe("mnemonic-valid");
  });

  it("代码里的字符串列表不算助记词（引号/逗号造成断裂）", () => {
    // rich/box.py、kornia 一类文件里就是这种形态，曾被误报成助记词
    const code = 'boxes = ["top", "bottom", "left", "right", "width", "height", "title", "panel", "border", "shadow", "style", "theme", "level", "width"]';
    const mnemonics = detectInText(code).filter((h) => h.kind === "mnemonic-valid");
    expect(mnemonics).toEqual([]);
  });
});

// ── 真实样本集暴露的两个漏报（2026-11-29，桌面 18 个样本实测）──
describe("漏报修复：JSON 里的助记词 / 无上下文的孤立私钥", () => {
  it("JSON 字段里的助记词必须命中（引号不能把整串判成断裂）", () => {
    const json = `{\n  "wallet": "old",\n  "mnemonic": "${VALID_MNEMONIC}",\n  "note": "x"\n}`;
    const hits = detectInText(json);
    expect(hits.some((h) => h.kind === "mnemonic-valid")).toBe(true);
  });

  it("带中文冒号前缀仍命中", () => {
    expect(detectInText(`助记词：${VALID_MNEMONIC}`)[0]?.kind).toBe("mnemonic-valid");
  });

  it("孤立的裸 hex 私钥必须是高置信（用户就这么存）", () => {
    // 一个 txt 里只有一串 hex，什么标注都没有 —— 这是最典型的私钥存法
    const hits = detectInText(`0x${"0".repeat(63)}1`);
    expect(hits[0].kind).toBe("privkey-hex");
    expect(hits[0].confidence).toBe("high");
  });

  it("孤立的 WIF 私钥也必须是高置信", () => {
    const hits = detectInText("K" + "a".repeat(51));
    expect(hits[0].kind).toBe("privkey-wif");
    expect(hits[0].confidence).toBe("high");
  });

  it("但带 sha256 字样的裸 hex 仍降为低置信（避免哈希噪音）", () => {
    const hits = detectInText(`"sha256": "${"a".repeat(64)}"`);
    expect(hits[0].confidence).toBe("low");
  });

  it("代码里的字符串列表仍然不算助记词", () => {
    const code = 'boxes = ["top", "bottom", "left", "right", "width", "height", "title", "panel"]';
    expect(detectInText(code).filter((h) => h.kind === "mnemonic-valid")).toEqual([]);
  });
});
