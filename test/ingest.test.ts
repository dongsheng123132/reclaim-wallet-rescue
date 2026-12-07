import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { entropyToMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import {
  createIngestParser, findIngestDuplicate, ingestFingerprint, ingestLabel,
  type IngestCandidate, type IngestResult,
} from "../src/core/ingest.js";
import { emptyVault, openVault, writeVault } from "../src/core/vault.js";
import type { VaultWallet } from "../src/core/types.js";
import { recoverMnemonic } from "../src/core/recover.js";

// Public test vectors. NEVER FUND.
const A = `${"abandon ".repeat(11)}about`;
const B = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const KEY = "1".padStart(64, "0");
const WIF = "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf";
const ETH = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94";

function parse(...parts: string[]): IngestResult[] {
  const results: IngestResult[] = [];
  const parser = createIngestParser((result) => results.push(result));
  for (const part of parts) parser.write(part);
  parser.finish();
  return results;
}

function candidates(...parts: string[]): IngestCandidate[] {
  return parse(...parts).flatMap((result) => "candidate" in result ? [result.candidate] : []);
}

describe("离线摄入候选", () => {
  it("识别单条助记词、带标注多条笔记、十六进制和 WIF", () => {
    expect(candidates(A).map((row) => row.secret)).toEqual([A]);
    const parsed = candidates(`Seed phrase: ${A} 旧钱包\n\n${B}\n私钥: 0x${KEY}\nWIF: ${WIF}`);
    expect(parsed.map((row) => row.secret)).toEqual([A, B, `0x${KEY}`, WIF]);
    expect(parsed[0].addresses.eth).toBe(ETH);
    expect(parsed[2].addresses.eth).toBe(parsed[3].addresses.eth);
    expect(parsed[2].addresses.btcLegacy).not.toBe(parsed[3].addresses.btcLegacy);
  });

  it("切块、长行、跨行和编号块均能提取", () => {
    const [first, second] = [A.split(" ").slice(0, 6).join(" "), A.split(" ").slice(6).join(" ")];
    const numbered = B.split(" ").map((word, i) => `${i + 1}.${word}`).reverse().join("\n");
    const text = `${"z".repeat(90_000)} ${first}\n${second}\n\n${numbered}\n\n私钥:${KEY}`;
    const parts = text.match(/[\s\S]{1,67}/g)!;
    expect(candidates(...parts).map((row) => row.secret)).toEqual([A, B, KEY]);
  });

  it("保留编号缺失或分行的两栏 OCR 词序供分栏还原", () => {
    const w = B.split(" ");
    const lines = [w[0], w[2], w[4], `7 ${w[6]}`, "9", w[8], "11 |", w[10],
      "2 |", w[1], "4 |", w[3], "6 |", w[5], w[7], "10 |", w[9], "12", w[11]];
    const results: unknown[] = [];
    const parser = createIngestParser(result => {
      if ("candidate" in result) results.push(result.candidate);
    }, { keepScrambled: true });
    for (const line of lines) parser.write(line + "\n");
    parser.finish();
    const columnOrder = [0, 2, 4, 6, 8, 10, 1, 3, 5, 7, 9, 11].map(i => w[i]).join(" ");
    expect(results).toMatchObject([{ secret: columnOrder }]);
    expect(recoverMnemonic(columnOrder, { deriveAddress: false })).toContainEqual(expect.objectContaining({
      mnemonic: B, label: expect.stringMatching(/^interleave\(2\)/),
    }));
  });

  it("保留第一栏编号全丢的 24 词 OCR 候选", () => {
    const seed = entropyToMnemonic(Uint8Array.from({ length: 32 }, (_, i) => i), wordlist);
    const words = seed.split(" ");
    const columns = [words.filter((_, i) => i % 2 === 0), words.filter((_, i) => i % 2 === 1)];
    const parsed: string[] = [];
    const parser = createIngestParser(result => {
      if ("candidate" in result) parsed.push(result.candidate.secret);
    }, { keepScrambled: true, keepFragments: true });
    parser.write([...columns[0], ...columns[1].map((word, i) => `${2 * i + 2} |\n${word}`)].join("\n"));
    parser.finish();
    expect(parsed).toEqual([columns.flat().join(" ")]);
    expect(recoverMnemonic(parsed[0], { deriveAddress: false })).toContainEqual(expect.objectContaining({
      mnemonic: seed, label: expect.stringMatching(/^interleave\(2\)/),
    }));
  });

  it("对乱序同行编号排序，重复编号保留首次出现的词", () => {
    const w = B.split(" ");
    const lines = [
      `8|${w[7].toUpperCase()} 1 ${w[0]} 4、${w[3]} 11)${w[10]}`,
      `2 - ${w[1]} 9:${w[8]} 5.${w[4]} 3 ${w[2]} 1 apple`,
      `12 ${w[11]} 7 ${w[6]} 10 ${w[9]} 6 ${w[5]}`,
    ];
    expect(candidates(lines.join("\n")).map(row => row.secret)).toEqual([B]);
  });

  it("24 词编号块在前 12 词后重复编号 1 时仍保留首次出现的词", () => {
    const seed = `${"abandon ".repeat(23)}art`;
    const numbered = seed.split(" ").map((word, i) => `${i + 1}. ${word}`);
    numbered.splice(12, 0, "1 apple");
    expect(candidates(numbered.join("\n")).map(row => row.secret)).toEqual([seed]);
  });

  it("支持两个没有空行分隔的完整编号块", () => {
    const numbered = (seed: string) => seed.split(" ").map((word, i) => `${i + 1}.${word}`).join("\n");
    expect(candidates(numbered(A) + "\n" + numbered(B)).map(row => row.secret)).toEqual([A, B]);
  });

  it("网页保留纯词表分片，同时保留跨行滑窗命中", () => {
    const fingerprints: string[] = [];
    const parser = createIngestParser(result => {
      if ("candidate" in result) fingerprints.push(result.candidate.fingerprint);
    }, { keepScrambled: true, keepFragments: true });
    const [first, second] = [A.split(" ").slice(0, 6).join(" "), A.split(" ").slice(6).join(" ")];
    parser.write(`about\n${first}\n${second}`);
    parser.finish();
    expect(fingerprints).toEqual([ingestFingerprint("about " + A), ingestFingerprint(A)]);
  });

  it("普通文字、重复编号和编号有缺口的列表不会当作助记词", () => {
    const text = ["第1步 apple", "1 apple", ...Array(12).fill("2 apple"), "第三步，检查设置"].join("\n");
    expect(parse(text)).toEqual([]);
    const missing = B.split(" ").map((word, i) => `${i === 11 ? 13 : i + 1} ${word}`).join("\n");
    expect(parse(missing)).toEqual([]);
  });

  it("一次提交含两条助记词和中文备注的多行粘贴", () => {
    const pasted = `我的钱包备份\n助记词：${A}\n这是第一个钱包的备注\n恢复短语：${B}\n这是第二个钱包的备注`;
    expect(candidates(pasted).map((row) => row.fingerprint)).toEqual([ingestFingerprint(A), ingestFingerprint(B)]);
  });

  it("从含词表词的 OCR 标题下提取跨行助记词", () => {
    const lines = B.match(/(?:\S+ +){3}\S+/g)!;
    expect(candidates(["Seed phrase backup", ...lines].join("\n")).map(row => row.secret)).toEqual([B]);
  });

  it("滑窗跳过无法组成有效词序的段首注释词", () => {
    const lines = A.match(/(?:\S+ +){3}\S+/g)!;
    expect(candidates(["about (OCR annotation)", ...lines].join("\n")).map(row => row.secret)).toEqual([A]);
  });

  it("从独立中文标题下提取单行助记词", () => {
    expect(candidates(`助记词：\n${B}`).map(row => row.secret)).toEqual([B]);
  });

  it("跨行段落超过 25 词时先查已有窗口，只输出一次", () => {
    const phrase = `${"abandon ".repeat(23)}art`;
    const lines = phrase.match(/(?:\S+ +){3}\S+/g)!;
    expect(candidates([...lines, "zoo abandon"].join("\n")).map(row => row.secret)).toEqual([phrase]);
  });

  it("只接受唯一还原，歧义和无效私钥仅返回安全信息", () => {
    const reverse = (phrase: string) => phrase.split(" ").reverse().join(" ");
    expect(candidates(reverse(A))[0]).toMatchObject({ secret: A, recoveredBy: expect.any(String) });
    expect(parse(reverse(B), "\n", "0".repeat(64))).toEqual([
      { error: "需要人工确认", fingerprint: ingestFingerprint(reverse(B)) },
      { error: "无法校验或派生地址", fingerprint: ingestFingerprint("0".repeat(64)) },
    ]);
  });

  it("按原文或任一主地址去重，SOL 保持大小写", () => {
    const [row] = candidates(A);
    const wallet: VaultWallet = { ...row, id: "old", label: "旧钱包", createdAt: "" };
    expect(findIngestDuplicate(row, [{ ...wallet, addresses: {} }])?.id).toBe("old");
    for (const chain of ["eth", "sol", "cosmos"] as const) {
      const address = row.addresses[chain]!;
      expect(findIngestDuplicate(row, [{
        ...wallet, secret: B, addresses: { [chain]: chain === "sol" ? address : address.toUpperCase() },
      }])?.id).toBe("old");
    }
    expect(findIngestDuplicate(row, [{ ...wallet, secret: B, addresses: { sol: row.addresses.sol!.toLowerCase() } }]))
      .toBeUndefined();
  });

  it("按前缀或日期生成序号标签", () => {
    const date = new Date("2026-12-02T00:00:00Z");
    expect(ingestLabel(undefined, 2, date)).toBe("import-20261202-2");
    expect(ingestLabel("旧钱包", 3, date)).toBe("旧钱包-3");
  });
});

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const TSX = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
const PW = "test-pw";
const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

function fixture(createVault = true) {
  const root = mkdtempSync(join(tmpdir(), "reclaim-ingest-test-"));
  roots.push(root);
  const vault = createVault ? join(root, "vault.json") : join(root, "missing", "vault.json");
  const inbox = join(root, "inbox");
  mkdirSync(inbox);
  if (createVault) writeVault(vault, emptyVault(), PW);
  const run = (...args: string[]) => spawnSync(process.execPath, [TSX, CLI, "vault", "ingest", vault, ...args], {
    encoding: "utf8", env: { ...process.env, BUTLER_PASSWORD: PW }, timeout: 15_000,
  });
  return { inbox, vault, run };
}

describe("vault ingest CLI", () => {
  it("拒绝命令行密码并且不回显值", () => {
    const { run } = fixture(false);
    const password = "argv-test-password-marker";
    for (const args of [["--password", password], [`--password=${password}`]]) {
      const result = run(...args);
      expect(result.status).toBe(1);
      const output = result.stdout + result.stderr;
      expect(output).toContain("请用 BUTLER_PASSWORD 环境变量或隐藏输入");
      expect(output).not.toContain(password);
    }
  });

  it("金库及其父目录不存在时提示初始化命令", () => {
    const { run, vault } = fixture(false);
    for (const createParent of [false, true]) {
      if (createParent) mkdirSync(dirname(vault));
      const result = run();
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("butler vault init");
      expect(result.stderr.trim().split("\n")).toHaveLength(1);
    }
  });

  it("等待确认时金库被外部写入，合并后保留两个钱包", async () => {
    const { inbox, vault } = fixture();
    writeFileSync(join(inbox, "note.txt"), A);
    const old = openVault(vault, PW);
    const [external] = candidates(B);
    // 通过管道驱动 CLI 的终端确认，避免依赖系统的伪终端工具。
    const tty = "data:text/javascript,Object.defineProperty(process.stdin,'isTTY',{value:true})";
    const child = spawn(process.execPath, ["--import", "tsx", "--import", tty, CLI, "vault", "ingest", vault,
      "--dir", inbox, "--label", "导入"], {
      env: { ...process.env, BUTLER_PASSWORD: PW },
      timeout: 15_000,
    });
    const done = once(child, "close");
    child.stdout.resume();
    child.stderr.setEncoding("utf8");
    let stderr = "";
    let confirmed = false;
    for await (const chunk of child.stderr) {
      stderr += chunk;
      if (confirmed || !stderr.includes("写入金库？")) continue;
      writeVault(vault, {
        ...old,
        wallets: [{ ...external, id: "external", label: "外部新增", createdAt: "" }],
      }, PW);
      child.stdin.end("y\n");
      confirmed = true;
    }
    expect(confirmed).toBe(true);
    expect((await done)[0]).toBe(0);
    const { wallets } = openVault(vault, PW);
    expect(wallets.map(({ label }) => label)).toEqual(["外部新增", "导入-1"]);
    expect(wallets.map(({ secret }) => ingestFingerprint(secret))).toEqual([
      ingestFingerprint(B), ingestFingerprint(A),
    ]);
  }, 20_000);

  it("dry-run 的 JSON 只含指纹、地址与统计，文件保持不变", () => {
    const { inbox, vault, run } = fixture();
    const source = join(inbox, `${KEY}.txt`);
    writeFileSync(source, `${A}\n0x${KEY}`);
    const before = readFileSync(vault);
    const result = run("--dir", inbox, "--dry-run", "--shred", "--json");
    expect(result.status).toBe(0);
    expect(result.stdout + result.stderr).not.toContain(A);
    expect(result.stdout + result.stderr).not.toContain(KEY);
    expect(JSON.parse(result.stdout)).toMatchObject({
      written: 0, previewed: 2, filesRead: 1,
      candidates: [{ fingerprint: ingestFingerprint(A), addresses: { eth: ETH } }, { fingerprint: ingestFingerprint(`0x${KEY}`) }],
    });
    expect(readFileSync(vault)).toEqual(before);
    expect(existsSync(source)).toBe(true);
  }, 20_000);

  it("写入后重复导入返回 0，且同地址异编码也跳过", () => {
    const { inbox, vault, run } = fixture();
    const source = join(inbox, "a.txt");
    writeFileSync(source, `${A}\n${KEY}\n${WIF}`);
    const first = run("--dir", inbox, "--yes", "--label", "测试");
    expect(first.status).toBe(0);
    expect(first.stdout).toContain("写入 2 条，跳过 1 条");
    expect(openVault(vault, PW).wallets.map((w) => w.label)).toEqual(["测试-1", "测试-2"]);
    const snapshot = readFileSync(vault);
    const second = run("--dir", inbox, "--yes");
    expect(second.status).toBe(0);
    expect(second.stdout).toContain("写入 0 条，跳过 3 条");
    expect(second.stdout + second.stderr).not.toContain(WIF);
    expect(readFileSync(vault)).toEqual(snapshot);
  }, 20_000);

  it("参数错误返回 1，目录不可读或没有可读文件返回 6", () => {
    const { inbox, run } = fixture();
    const invalid = run("--dir", inbox, "--yes", KEY);
    expect(invalid.status).toBe(1);
    expect(invalid.stdout + invalid.stderr).not.toContain(KEY);
    const rejected = run("--secret", A);
    expect(rejected.status).toBe(1);
    expect(rejected.stdout + rejected.stderr).not.toContain(A);
    expect(run("--dir", join(inbox, "missing"), "--dry-run").status).toBe(6);
    const nested = join(inbox, "nested");
    mkdirSync(nested);
    writeFileSync(join(nested, "note.txt"), A);
    expect(run("--dir", inbox, "--dry-run").status).toBe(6);
    const recursive = run("--dir", inbox, "--recursive", "--dry-run");
    expect(recursive.status).toBe(0);
    expect(recursive.stdout).toContain("预览 1 条");
  }, 25_000);
});
