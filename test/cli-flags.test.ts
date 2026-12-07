// F1 / F4 回归：参数解析不能再把非法值静默降级成"扫了 0 个文件 · 没有发现"。
//
// 这两条都是"安全假阴性"：用户看到 ✅ 就以为扫干净了。所以测试直接跑真实 CLI 子进程，
// 断言退出码、stderr 中文提示，以及**没有**输出任何结论行。

import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runPool } from "../src/hygiene/index.js";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const TSX = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));

function run(args: string[]) {
  const r = spawnSync(process.execPath, [TSX, CLI, ...args], {
    cwd: REPO,
    encoding: "utf8",
    timeout: 30000,
    env: { ...process.env, NO_COLOR: "1" },
  });
  if (r.error) throw r.error;
  return r;
}

let emptyDir: string;

beforeAll(() => {
  emptyDir = mkdtempSync(join(tmpdir(), "cli-flags-"));
});

afterAll(() => {
  rmSync(emptyDir, { recursive: true, force: true });
});

describe("F1 --jobs 必须是正整数", () => {
  for (const bad of ["0", "abc", "-1"]) {
    it(`--jobs ${bad} → 退出码非零、中文报错、不出结论行`, () => {
      const r = run(["scan-linked", emptyDir, "--jobs", bad, "--no-cache", "--no-value"]);
      expect(r.status).toBe(1);
      expect(r.stderr).toContain("--jobs 需要一个正整数");
      // 关键：不能出现"没有发现"或"扫描 N 个文件"这类让人放心的结论
      expect(r.stdout).not.toContain("没有发现");
      expect(r.stdout).not.toContain("扫描位置");
    });
  }

  it("--max-bytes 在 scan-linked 与 scan-files 口径一致：非法值硬失败", () => {
    const r = run(["scan-linked", emptyDir, "--max-bytes", "abc", "--no-cache", "--no-value"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--max-bytes 需要一个正整数");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("合法 --jobs 3 仍可正常跑完（防止校验误伤）", () => {
    const r = run(["scan-linked", emptyDir, "--jobs", "3", "--no-cache", "--no-value"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("没有发现");
  });
});

describe("F1 runPool 防线：非法并发数直接抛错", () => {
  for (const bad of [Number.NaN, 0, -1, Number.POSITIVE_INFINITY]) {
    it(`limit=${String(bad)} → 抛错，且一个任务都不执行`, async () => {
      let ran = 0;
      await expect(
        runPool([1, 2, 3], bad, async () => {
          ran++;
        }),
      ).rejects.toThrow(/并发数非法/);
      expect(ran).toBe(0);
    });
  }

  it("合法并发数正常跑完全部任务", async () => {
    const seen: number[] = [];
    await runPool([1, 2, 3, 4], 2, async (n) => {
      seen.push(n);
    });
    expect(seen.sort((a, b) => a - b)).toEqual([1, 2, 3, 4]);
  });
});

describe("F4 布尔开关：false/0/no 真的关闭，其它字符串报错", () => {
  it("--no-value false 进入联网查余额模式（不再当 true）", () => {
    const r = run(["scan-linked", emptyDir, "--no-value", "false", "--no-cache"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("扫完只把地址发给公开节点查余额");
    expect(r.stdout).not.toContain("只出地址（--no-value");
  });

  it("--no-value 收到其它字符串 → 报错，不静默吞也不当目录", () => {
    const r = run(["scan-linked", "--no-value", "maybe"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--no-value 是开关");
    expect(r.stdout).not.toContain("没有发现");
  });
});

describe("sol-stake CLI 参数校验", () => {
  const wallet = "5zKCCy28ExEWrEySqFWjroht3VCt2nkHSceWu8ioaihg";
  it.each([
    { args: ["list", "--address", "invalid"], error: "--address 需要有效的 Solana base58 公钥" },
    { args: ["withdraw", "--secret-file", "unused"], error: "--to 需要有效的 Solana base58 公钥" },
    { args: ["withdraw", "--to", "invalid", "--secret-file", "unused"], error: "--to 需要有效的 Solana base58 公钥" },
    { args: ["deactivate", "--index", "-1", "--secret-file", "unused"], error: "--index 需要" },
    { args: ["deactivate", "--index", "2147483648", "--secret-file", "unused"], error: "--index 需要" },
    { args: ["deactivate", "--broadcast", "--secret-file", "unused"], error: "请加 --yes 并在管道里输入 YES" },
    { args: ["withdraw", "--to", wallet], error: "请使用 --secret-file" },
  ])("$args", ({ args, error }) => {
    const r = run(["sol-stake", ...args]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain(error);
    expect(r.stdout).toBe("");
  });
});
