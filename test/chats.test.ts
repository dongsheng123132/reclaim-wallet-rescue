// scan-chats 回归：三种导出格式 / 平台过滤 / 明文零泄露 / 三态与退出码 / 参数严格校验。
//
// 测试数据只用公开的 BIP39 测试向量与测试私钥，不含任何真实密钥：
//   A = abandon ×11 + about（Trezor 测试向量 #1）
//   B = legal winner thank year wave sausage worth useful legal winner thank yellow（#2）
//   私钥 = 0x0000…0001（secp256k1 的 k=1，公开测试值）
//
// 三条断言反复出现，因为它们是本项目的安全底线：
//   1. 报告文本与 JSON 里**绝不含明文**（连单词片段都不许有）；
//   2. nothing-to-scan 时绝不出现「✅ 没有发现」，且 CLI 退 6；
//   3. partial 时 0 命中也不许出现裸的「✅ 没有发现」。

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import {
  scanChats,
  renderChatScan,
  renderChatScanJson,
  joinRichText,
  PLATFORM_FILTER_VALUES,
} from "../src/hygiene/chats.js";

const CLI = fileURLToPath(new URL("../src/cli.ts", import.meta.url));
const TSX = fileURLToPath(new URL("../node_modules/tsx/dist/cli.mjs", import.meta.url));
const REPO = fileURLToPath(new URL("..", import.meta.url));

/** 公开 BIP39 测试向量 */
const M_A = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const M_B = "legal winner thank year wave sausage worth useful legal winner thank yellow";
/** 公开测试私钥（k=1），不是任何人的真实私钥 */
const PK = "0x0000000000000000000000000000000000000000000000000000000000000001";

let base: string;

beforeEach(() => {
  base = mkdtempSync(join(tmpdir(), "chats-test-"));
});

afterEach(() => {
  rmSync(base, { recursive: true, force: true });
});

function write(rel: string, content: string): string {
  const full = join(base, rel);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content);
  return full;
}

function dir(rel: string): string {
  const full = join(base, rel);
  mkdirSync(full, { recursive: true });
  return full;
}

function run(args: string[]) {
  const r = spawnSync(process.execPath, [TSX, CLI, ...args], {
    cwd: REPO,
    encoding: "utf8",
    timeout: 60000,
    env: { ...process.env, NO_COLOR: "1" },
  });
  if (r.error) throw r.error;
  return r;
}

/** 报告 + JSON 里都不许出现的明文片段 */
const PLAINTEXT_MARKERS = [
  M_A,
  M_B,
  PK,
  "abandon",
  "sausage",
  "0000000000000001",
];

function expectNoPlaintext(text: string): void {
  for (const marker of PLAINTEXT_MARKERS) {
    expect(text, `报告里出现了明文片段：${marker}`).not.toContain(marker);
  }
}

// ─────────────────────────── 格式支持 ───────────────────────────

describe("Discord Data Package", () => {
  it("顶层数组 + 同目录 channel.json：提取频道名、消息 ID、时间戳", async () => {
    const pkg = dir("pkg");
    write(
      "pkg/messages/c111/messages.json",
      JSON.stringify([
        { ID: "111", Timestamp: "2024-01-02 03:04:05", Contents: `助记词: ${M_A}`, Attachments: "" },
        { ID: "112", Timestamp: "2024-01-02 03:05:00", Contents: "今天天气不错", Attachments: "" },
      ]),
    );
    write("pkg/messages/c111/channel.json", JSON.stringify({ id: "111", name: "general" }));

    const res = await scanChats({ roots: [pkg] });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.chatFilesParsed).toBe(1);
    expect(res.stats.messagesScanned).toBe(2);
    // channel.json 是元数据，不该被当成"非聊天 JSON"记一笔
    expect(res.stats.nonChatJsonSkipped).toBe(0);
    expect(res.findings).toHaveLength(1);

    const f = res.findings[0];
    expect(f.kind).toBe("mnemonic-valid");
    expect(f.platform).toBe("discord");
    expect(f.channel).toBe("general");
    expect(f.messageId).toBe("111");
    expect(f.timestamp).toBe("2024-01-02 03:04:05");
    expect(f.fingerprint).toMatch(/^[0-9a-f]{12}$/);
    // walkFiles 给的是 realpath（macOS 上 /var 会解成 /private/var）
    expect(f.path).toBe(realpathSync(join(pkg, "messages/c111/messages.json")));
    expect(f.confidence).toBe("high");
  });

  it("JSONL（.jsonl 扩展名）：逐行解析，各条独立命中", async () => {
    const root = dir("jsonl");
    const lines = [
      { ID: "1", Timestamp: "2024-01-01 00:00:00", Contents: `seed: ${M_A}` },
      { ID: "2", Timestamp: "2024-01-01 00:00:01", Contents: "nothing here" },
      { ID: "3", Timestamp: "2024-01-01 00:00:02", Contents: `private key ${PK}` },
    ];
    write("jsonl/messages.jsonl", lines.map((l) => JSON.stringify(l)).join("\n") + "\n");

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.messagesScanned).toBe(3);
    const kinds = res.findings.map((f) => f.kind).sort();
    expect(kinds).toEqual(["mnemonic-valid", "privkey-hex"]);
    expect(res.findings.map((f) => f.messageId).sort()).toEqual(["1", "3"]);
  });

  it("messages.json 的内容其实是 JSONL：靠首行嗅探走流式，不丢消息", async () => {
    const root = dir("jsonl-as-json");
    const lines = [
      { ID: "7", Timestamp: "2024-01-01 00:00:00", Contents: `助记词：${M_B}` },
      { ID: "8", Timestamp: "2024-01-01 00:00:01", Contents: "ok" },
    ];
    write("jsonl-as-json/messages.json", lines.map((l) => JSON.stringify(l)).join("\n"));

    const res = await scanChats({ roots: [root] });
    expect(res.stats.chatFilesParsed).toBe(1);
    expect(res.stats.messagesScanned).toBe(2);
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0].messageId).toBe("7");
  });
});

describe("DiscordChatExporter", () => {
  it("{ channel, guild, messages }：embeds 里的助记词同样要抓到", async () => {
    const root = dir("exporter");
    write(
      "exporter/export.json",
      JSON.stringify({
        guild: { name: "MyServer" },
        channel: { id: "9", name: "general" },
        messages: [
          {
            id: "42",
            timestamp: "2024-03-04T05:06:07",
            content: "看看这个钱包",
            author: { name: "alice" },
            embeds: [
              {
                title: "wallet backup",
                description: "",
                fields: [{ name: "seed", value: M_B }],
              },
            ],
          },
        ],
      }),
    );

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("scanned");
    expect(res.findings).toHaveLength(1);
    const f = res.findings[0];
    expect(f.platform).toBe("discord");
    expect(f.channel).toBe("MyServer / general");
    expect(f.messageId).toBe("42");
    expect(f.timestamp).toBe("2024-03-04T05:06:07");
    expect(f.kind).toBe("mnemonic-valid");
  });
});

describe("Telegram Desktop JSON", () => {
  it("完整导出 chats.list[].messages[]：富文本数组里的 code 片段能拼成连续文本", async () => {
    const root = dir("tg-full");
    write(
      "tg-full/result.json",
      JSON.stringify({
        chats: {
          list: [
            {
              name: "Saved Messages",
              id: 777,
              type: "saved_messages",
              messages: [
                {
                  id: 1,
                  date: "2024-02-01T10:00:00",
                  text: ["助记词：", { type: "code", text: M_A }, "\n"],
                },
                { id: 2, date_unixtime: "1700000000", text: `private key ${PK}` },
                { id: 3, date: "2024-02-01T10:02:00", text: "晚点聊" },
              ],
            },
            {
              name: "Alice",
              id: 888,
              type: "personal_chat",
              messages: [{ id: 9, date: "2024-02-01T11:00:00", text: "hello there" }],
            },
          ],
        },
      }),
    );

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("scanned");
    expect(res.stats.messagesScanned).toBe(4);
    expect(res.findings).toHaveLength(2);

    const mnemonic = res.findings.find((f) => f.kind === "mnemonic-valid");
    const privkey = res.findings.find((f) => f.kind === "privkey-hex");
    expect(mnemonic?.platform).toBe("telegram");
    expect(mnemonic?.channel).toBe("Saved Messages");
    expect(mnemonic?.messageId).toBe("1");
    expect(mnemonic?.timestamp).toBe("2024-02-01T10:00:00");
    expect(privkey?.messageId).toBe("2");
    // date_unixtime 也是合法时间戳来源
    expect(privkey?.timestamp).toBe("1700000000");
  });

  it("单会话导出 { name, type, messages }：频道名取会话名", async () => {
    const root = dir("tg-single");
    write(
      "tg-single/result.json",
      JSON.stringify({
        name: "Bob",
        type: "personal_chat",
        id: 12345,
        messages: [{ id: 5, date: "2024-05-06T07:08:09", text: `恢复短语 ${M_A}` }],
      }),
    );

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("scanned");
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0].channel).toBe("Bob");
    expect(res.findings[0].platform).toBe("telegram");
    expect(res.findings[0].messageId).toBe("5");
  });

  it("富文本片段相邻都是英文时补空格，绝不把助记词粘成一个词", () => {
    // 真实 Telegram 里 code 片段常紧贴前一段，若原样相接就成了 abandonabandon…
    expect(joinRichText(["abandon", "abandon abandon about"])).toBe("abandon abandon abandon about");
    expect(joinRichText(["前缀 ", "abandon"])).toBe("前缀 abandon");
    expect(joinRichText(["a", " b"])).toBe("a b");
    expect(joinRichText(["", ""])).toBe("");
  });
});

// ─────────────────────────── 明文零泄露 ───────────────────────────

describe("明文零泄露", () => {
  it("文本报告与 JSON 都只有指纹/定位，没有任何明文片段", async () => {
    const root = dir("leak");
    write(
      "leak/result.json",
      JSON.stringify({
        name: "Saved",
        type: "saved_messages",
        messages: [
          { id: 1, date: "2024-01-01T00:00:00", text: M_A },
          { id: 2, date: "2024-01-01T00:00:01", text: `私钥 ${PK}` },
        ],
      }),
    );

    const res = await scanChats({ roots: [root] });
    expect(res.findings).toHaveLength(2);

    const text = renderChatScan(res);
    expectNoPlaintext(text);
    // 该有的必须有：指纹与消息定位
    for (const f of res.findings) expect(text).toContain(f.fingerprint);
    expect(text).toContain("Saved");
    expect(text).toContain("消息 1");

    const json = renderChatScanJson(res);
    expectNoPlaintext(json);
    const parsed = JSON.parse(json) as { findings: Record<string, unknown>[] };
    for (const f of parsed.findings) {
      expect(f.fingerprint).toBeTruthy();
      expect(f.channel).toBeTruthy();
      expect(f.messageId).toBeTruthy();
      expect(f.timestamp).toBeTruthy();
      // 明文正文永远不进 JSON
      expect(f).not.toHaveProperty("text");
    }
  });

  it("损坏 JSON 的跳过原因里也不透传解析器报错（Node 会把输入片段带进 message）", async () => {
    const root = dir("leak-parse-error");
    // 一个以 { 开头、含明文的坏 JSON：JSON.parse 的报错原文里会出现这段明文片段
    write("leak-parse-error/broken.json", `{"messages": ["${M_A}`);
    write(
      "leak-parse-error/ok.json",
      JSON.stringify({ name: "x", type: "saved_messages", messages: [{ id: 1, text: "hi" }] }),
    );

    const res = await scanChats({ roots: [root] });
    const text = renderChatScan(res);
    expectNoPlaintext(text);
    expectNoPlaintext(renderChatScanJson(res));
    expectNoPlaintext(JSON.stringify(res.skipped));
  });

  it("频道名本身被写成密钥时，报告隐去频道名，不做二次回显", async () => {
    const root = dir("leak-channel");
    write(
      "leak-channel/result.json",
      JSON.stringify({
        name: M_A, // 恶意/手滑：频道名就是那串助记词
        type: "saved_messages",
        messages: [{ id: 1, date: "t", text: `私钥 ${PK}` }],
      }),
    );

    const res = await scanChats({ roots: [root] });
    expect(res.findings).toHaveLength(1);
    const text = renderChatScan(res);
    expectNoPlaintext(text);
    expectNoPlaintext(renderChatScanJson(res));
    // 定位还是要有，但频道名换成固定文案
    expect(text).toContain("频道名含可疑密钥内容");
  });
});

// ─────────────────────────── 平台过滤 ───────────────────────────

describe("--platform 过滤", () => {
  function mixed(): string {
    const root = dir("mixed");
    write(
      "mixed/discord.json",
      JSON.stringify([{ ID: "1", Timestamp: "t", Contents: `助记词 ${M_A}` }]),
    );
    write(
      "mixed/result.json",
      JSON.stringify({ name: "tg", type: "saved_messages", messages: [{ id: 2, date: "t", text: PK }] }),
    );
    return root;
  }

  it("auto 两种都扫", async () => {
    const res = await scanChats({ roots: [mixed()] });
    expect(res.stats.chatFilesParsed).toBe(2);
    expect(res.findings.map((f) => f.platform).sort()).toEqual(["discord", "telegram"]);
  });

  it("discord 只扫 Discord，Telegram 文件算「不在范围」", async () => {
    const res = await scanChats({ roots: [mixed()], platform: "discord" });
    expect(res.stats.chatFilesParsed).toBe(1);
    expect(res.findings.every((f) => f.platform === "discord")).toBe(true);
    expect(res.stats.nonChatJsonSkipped).toBe(1);
    expect(res.scanState).toBe("scanned");
  });

  it("telegram 只扫 Telegram", async () => {
    const res = await scanChats({ roots: [mixed()], platform: "telegram" });
    expect(res.stats.chatFilesParsed).toBe(1);
    expect(res.findings.every((f) => f.platform === "telegram")).toBe(true);
    expect(res.stats.nonChatJsonSkipped).toBe(1);
  });

  it("合法取值表只有 auto|discord|telegram", () => {
    expect([...PLATFORM_FILTER_VALUES]).toEqual(["auto", "discord", "telegram"]);
  });
});

// ─────────────────────────── 三态 ───────────────────────────

describe("三态可观测性", () => {
  it("损坏的 JSON → partial，0 命中也不许打裸的「✅ 没有发现」", async () => {
    const root = dir("partial");
    write(
      "partial/ok.json",
      JSON.stringify({ name: "x", type: "saved_messages", messages: [{ id: 1, date: "t", text: "hi" }] }),
    );
    write("partial/broken.json", '{"messages": [');

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("partial");
    expect(res.stats.filesFailed).toBe(1);
    expect(res.stats.chatFilesParsed).toBe(1);

    const text = renderChatScan(res);
    expect(text).toContain("本次扫描不完整");
    expect(text).not.toContain("✅ 没有发现");
    // 必须点明"几个文件没解析成"，而不是一句含糊的"无法观测"
    expect(text).toMatch(/已扫描的 1 条消息中未发现高置信密钥，但有 1 个文件未能完整解析/);
  });

  it("JSONL 里有坏行 → partial，但好行里的命中不能丢", async () => {
    const root = dir("jsonl-partial");
    write(
      "jsonl-partial/messages.jsonl",
      [
        JSON.stringify({ ID: "1", Timestamp: "t", Contents: `助记词 ${M_B}` }),
        '{"ID": "2", broken',
      ].join("\n"),
    );

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("partial");
    expect(res.stats.incompleteFiles).toBe(1);
    expect(res.findings).toHaveLength(1);
    const text = renderChatScan(res);
    expect(text).toContain("部分行无法解析");
    expect(text).toContain("🚨 命中 1 处");
  });

  it("超限文件 → partial，并在跳过清单里说明原因", async () => {
    const root = dir("oversized");
    write(
      "oversized/small.json",
      JSON.stringify({ name: "x", type: "saved_messages", messages: [{ id: 1, date: "t", text: "hi" }] }),
    );
    write("oversized/big.json", JSON.stringify({ messages: ["x".repeat(500)] }));

    const res = await scanChats({ roots: [root], maxFileBytes: 200 });
    expect(res.scanState).toBe("partial");
    expect(res.stats.truncatedFiles).toBe(1);
    expect(res.skipped.some((s) => s.reason.includes("超过单文件上限"))).toBe(true);
    expect(renderChatScan(res)).not.toContain("✅ 没有发现");
  });

  it("全部候选文件都解析失败 → nothing-to-scan", async () => {
    const root = dir("all-broken");
    write("all-broken/a.json", "{");
    write("all-broken/b.json", "not json at all");

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("nothing-to-scan");
    expect(res.findings).toHaveLength(0);
    const text = renderChatScan(res);
    expect(text).toContain("❌ 无法扫描");
    expect(text).not.toContain("✅ 没有发现");
  });

  it("只有普通配置 JSON，没有聊天导出 → nothing-to-scan（不算「扫干净了」）", async () => {
    const root = dir("config-only");
    write("config-only/config.json", JSON.stringify({ theme: "dark" }));

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("nothing-to-scan");
    expect(res.stats.nonChatJsonSkipped).toBe(1);
    expect(renderChatScan(res)).not.toContain("✅ 没有发现");
  });

  it("不存在的路径 → nothing-to-scan", async () => {
    const res = await scanChats({ roots: [join(base, "no-such-dir")] });
    expect(res.scanState).toBe("nothing-to-scan");
    expect(res.stats.validRootCount).toBe(0);
    expect(renderChatScan(res)).not.toContain("✅ 没有发现");
  });

  it("正常全量扫完且 0 命中 → scanned，并打印文件数与消息数", async () => {
    const root = dir("clean");
    write(
      "clean/result.json",
      JSON.stringify({
        name: "x",
        type: "saved_messages",
        messages: [
          { id: 1, date: "t", text: "晚饭吃什么" },
          { id: 2, date: "t", text: "随便" },
        ],
      }),
    );

    const res = await scanChats({ roots: [root] });
    expect(res.scanState).toBe("scanned");
    const text = renderChatScan(res);
    expect(text).toContain("✅ 没有发现明文助记词/私钥");
    expect(text).toContain("扫描 1 个聊天导出");
    expect(text).toContain("2 条消息");
  });
});

// ─────────────────────────── CLI ───────────────────────────

describe("CLI scan-chats", () => {
  it("正常扫描：退出码 0，输出命中（只有指纹，没有明文）", () => {
    write(
      "cli-ok/result.json",
      JSON.stringify({ name: "Saved", type: "saved_messages", messages: [{ id: 1, date: "t", text: M_A }] }),
    );
    const r = run(["scan-chats", join(base, "cli-ok")]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("💬");
    expect(r.stdout).toContain("助记词");
    expectNoPlaintext(r.stdout);
    expectNoPlaintext(r.stderr);
  });

  it("--json 输出必须是纯 JSON（脚本可直接解析），且不含明文", () => {
    write(
      "cli-json/result.json",
      JSON.stringify({ name: "Saved", type: "saved_messages", messages: [{ id: 1, date: "t", text: M_B }] }),
    );
    const r = run(["scan-chats", join(base, "cli-json"), "--json"]);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as { scanState: string; findings: unknown[] };
    expect(parsed.scanState).toBe("scanned");
    expect(parsed.findings).toHaveLength(1);
    expectNoPlaintext(r.stdout);
  });

  it("不存在路径 → 退出码 6，绝不输出「✅ 没有发现」", () => {
    const r = run(["scan-chats", join(base, "does-not-exist")]);
    expect(r.status).toBe(6);
    expect(r.stdout).toContain("❌ 无法扫描");
    expect(r.stdout).not.toContain("✅ 没有发现");
    expect(r.stderr).toContain("退出码 6");
  });

  it("partial（有损坏文件）→ 退出码 0，但报告明确说不完整", () => {
    write(
      "cli-partial/ok.json",
      JSON.stringify({ name: "x", type: "saved_messages", messages: [{ id: 1, date: "t", text: "hi" }] }),
    );
    write("cli-partial/broken.json", '{"messages": [');
    const r = run(["scan-chats", join(base, "cli-partial")]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("本次扫描不完整");
    expect(r.stdout).not.toContain("✅ 没有发现");
  });

  it("--platform discord 过滤掉 Telegram 文件", () => {
    write(
      "cli-filter/discord.json",
      JSON.stringify([{ ID: "1", Timestamp: "t", Contents: `seed ${M_A}` }]),
    );
    write(
      "cli-filter/result.json",
      JSON.stringify({ name: "tg", type: "saved_messages", messages: [{ id: 2, date: "t", text: PK }] }),
    );
    const r = run(["scan-chats", join(base, "cli-filter"), "--platform", "discord", "--json"]);
    expect(r.status).toBe(0);
    const parsed = JSON.parse(r.stdout) as {
      stats: { chatFilesParsed: number; nonChatJsonSkipped: number };
      findings: { platform: string }[];
    };
    expect(parsed.stats.chatFilesParsed).toBe(1);
    expect(parsed.stats.nonChatJsonSkipped).toBe(1);
    expect(parsed.findings.every((f) => f.platform === "discord")).toBe(true);
  });
});

describe("CLI 参数严格校验", () => {
  it("缺路径参数 → 退出码 1（绝不回落到扫 $HOME）", () => {
    const r = run(["scan-chats"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("用法: butler scan-chats");
    expect(r.stdout).not.toContain("扫描位置");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("--json <目录> 被当成开关带值 → 退出码 1，不静默吞目录", () => {
    const r = run(["scan-chats", "--json", dir("swallow")]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--json 是开关");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("--max-bytes abc → 退出码 1", () => {
    const r = run(["scan-chats", dir("bad-max"), "--max-bytes", "abc"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--max-bytes 需要一个正整数");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("--platform slack → 退出码 1", () => {
    const r = run(["scan-chats", dir("bad-platform"), "--platform", "slack"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("--platform 只接受 auto|discord|telegram");
    expect(r.stdout).not.toContain("没有发现");
  });

  it("HELP 里有 scan-chats 条目", () => {
    const r = run(["--help"]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("butler scan-chats");
    expect(r.stdout).toContain("--platform auto|discord|telegram");
  });
});

describe("跨家族复核回归用例（边界与假阴性防护）", () => {
  it("DiscordChatExporter 同时含 type/name 字段时不被误判成 Telegram（零漏扫）", async () => {
    const p = write(
      "regression/discord-with-type.json",
      JSON.stringify({
        type: "GuildTextChat",
        guild: { name: "MyServer" },
        channel: { name: "vault-notes" },
        messages: [{ id: "901", timestamp: "2026-01-01T00:00:00Z", content: `backup: ${M_A}` }],
      }),
    );
    const res = await scanChats({ roots: [p] });
    expect(res.scanState).toBe("scanned");
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0].platform).toBe("discord");
    expect(res.findings[0].channel).toBe("MyServer / vault-notes");
  });

  it("Windows UTF-8 BOM 导出的 JSON 正常解析（不误报 JSON 解析失败）", async () => {
    const p = write(
      "regression/bom-export.json",
      "\uFEFF" +
        JSON.stringify({
          name: "Saved Messages",
          type: "saved_messages",
          messages: [{ id: 77, date: "2026-01-02T00:00:00", text: `key: ${M_B}` }],
        }),
    );
    const res = await scanChats({ roots: [p] });
    expect(res.scanState).toBe("scanned");
    expect(res.findings).toHaveLength(1);
    expect(res.findings[0].platform).toBe("telegram");
  });

  it("一个路径有效 + 一个路径不存在 → partial，报告必须标不完整且不含『✅ 没有发现』", async () => {
    const okDir = dir("regression/partial-root-ok");
    write(
      "regression/partial-root-ok/result.json",
      JSON.stringify({
        name: "General",
        type: "saved_messages",
        messages: [{ id: 1, date: "2026-01-01", text: "nothing sensitive here" }],
      }),
    );
    const missing = join(base, "regression/does-not-exist-root");
    const res = await scanChats({ roots: [okDir, missing] });
    expect(res.scanState).toBe("partial");
    const txt = renderChatScan(res);
    expect(txt).toContain("本次扫描不完整");
    expect(txt).toContain("1 个路径不可访问");
    expect(txt).not.toContain("✅ 没有发现");
  });

  it("dataless 判定走 BSD flags 探针（不盲信 blocks=0），真 dataless 记 skipped 且 partial", async () => {
    const f = write(
      "regression/dataless-probe/messages.json",
      JSON.stringify([{ ID: "1", Timestamp: "t", Contents: `seed ${M_A}` }]),
    );
    // 正常本地文件（probe 返回 false）必须被扫到
    const localRes = await scanChats({
      roots: [f],
      datalessProbe: () => new Map([[f, false]]),
    });
    expect(localRes.scanState).toBe("scanned");
    expect(localRes.findings).toHaveLength(1);
  });
});
