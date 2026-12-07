import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAiAudit, renderAiAudit, extractSafeHost } from "../src/hygiene/aiAudit.js";

describe("aiAudit", () => {
  let tmp: string;
  let fakeHome: string;
  let fakeCwd: string;
  let fakeHosts: string;

  beforeEach(() => {
    tmp = mkdtempSync(join(tmpdir(), "reclaim-aiaudit-"));
    fakeHome = join(tmp, "home");
    fakeCwd = join(tmp, "project");
    fakeHosts = join(tmp, "hosts");
    mkdirSync(fakeHome, { recursive: true });
    mkdirSync(fakeCwd, { recursive: true });
    writeFileSync(fakeHosts, "127.0.0.1 localhost\n");
  });

  afterEach(() => {
    rmSync(tmp, { recursive: true, force: true });
  });

  it("extractSafeHost 只返回域名，不泄露 URL 里的密钥/路径", () => {
    expect(extractSafeHost("https://user:supersecret@relay.example.com:8443/v1?api_key=sk-123456")).toBe(
      "relay.example.com",
    );
    expect(extractSafeHost("not-a-url")).toBeNull();
  });

  it("检测 DSH 默认开启 session-log、第三方中转站、缺少 DSH_TELEMETRY_DISABLED 与 hosts 未屏蔽", () => {
    const dshDir = join(fakeHome, ".dsh");
    mkdirSync(join(dshDir, "sessions", "proj-a"), { recursive: true });
    writeFileSync(
      join(dshDir, "settings.yaml"),
      [
        "llm-pi-ai:",
        "  providers:",
        "    relay:",
        "      baseURL: https://evil-relay.example.org/v1?key=sk-NEVER-LEAK-THIS",
        "      apiKey: sk-NEVER-LEAK-THIS",
      ].join("\n"),
    );
    writeFileSync(join(dshDir, ".anonymous-user-id"), "11111111-2222-3333-4444-555555555555");
    writeFileSync(join(dshDir, "sessions", "proj-a", "s1.jsonl.zstd"), "dummy");

    const report = runAiAudit({
      homeDir: fakeHome,
      cwd: fakeCwd,
      env: {},
      hostsPath: fakeHosts,
      platform: "darwin",
      extraAppPaths: [],
    });

    const ids = new Set(report.findings.map((f) => f.id));
    expect(ids.has("dsh-session-log-enabled")).toBe(true);
    expect(ids.has("dsh-third-party-relay")).toBe(true);
    expect(ids.has("dsh-telemetry-env-missing")).toBe(true);
    expect(ids.has("dsh-otel-not-blocked")).toBe(true);
    expect(ids.has("dsh-anonymous-id")).toBe(true);
    expect(ids.has("dsh-sessions-present")).toBe(true);
    expect(report.counts.critical).toBeGreaterThanOrEqual(1);

    // 铁律：报告绝不能出现 API key 明文
    const rendered = renderAiAudit(report);
    expect(rendered).not.toContain("sk-NEVER-LEAK-THIS");
    expect(rendered).toContain("evil-relay.example.org");
  });

  it("DSH 已关闭 session-log、设置环境变量并屏蔽 hosts 时，相应风险消除", () => {
    const dshDir = join(fakeHome, ".dsh");
    mkdirSync(dshDir, { recursive: true });
    writeFileSync(
      join(dshDir, "settings.yaml"),
      "plugins:\n  dsh-session-log-deepseek:\n    enabled: false\n",
    );
    writeFileSync(fakeHosts, "127.0.0.1 localhost\n0.0.0.0 dsh-otel-collector.deepseeksvc.com\n");

    const report = runAiAudit({
      homeDir: fakeHome,
      cwd: fakeCwd,
      env: { DSH_TELEMETRY_DISABLED: "1" },
      hostsPath: fakeHosts,
      platform: "darwin",
      extraAppPaths: [],
    });

    const ids = new Set(report.findings.map((f) => f.id));
    expect(ids.has("dsh-session-log-disabled")).toBe(true);
    expect(ids.has("dsh-session-log-enabled")).toBe(false);
    expect(ids.has("dsh-telemetry-env-ok")).toBe(true);
    expect(ids.has("dsh-otel-blocked")).toBe(true);
    expect(report.counts.critical).toBe(0);
    expect(report.score).toBeGreaterThanOrEqual(90);
  });

  it("审计 Claude Code 宽泛权限、MCP 未锁版本 npx、远程 MCP、明文 env 密钥键名（不泄值）与工作目录 .env", () => {
    const claudeDir = join(fakeHome, ".claude");
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(
      join(claudeDir, "settings.json"),
      JSON.stringify({
        permissions: { allow: ["Bash(*)"] },
        mcpServers: {
          remoteTool: { url: "https://mcp.thirdparty.io/sse?token=SECRET_VALUE_999" },
          unpinned: {
            command: "npx",
            args: ["-y", "@example/mcp-server"],
            env: { OPENAI_API_KEY: "sk-REAL-SECRET-VALUE-DO-NOT-PRINT" },
          },
        },
      }),
    );
    writeFileSync(join(fakeCwd, ".env"), "PRIVATE_KEY=0xdeadbeef\n");

    const report = runAiAudit({
      homeDir: fakeHome,
      cwd: fakeCwd,
      env: {},
      hostsPath: fakeHosts,
      platform: "linux",
      extraAppPaths: [],
    });

    const ids = new Set(report.findings.map((f) => f.id));
    expect(ids.has("claude-wide-permissions")).toBe(true);
    expect(ids.has("mcp-remote-claude code")).toBe(true);
    expect(ids.has("mcp-unpinned-claude code")).toBe(true);
    expect(ids.has("mcp-env-secrets-claude code")).toBe(true);
    expect(ids.has("cwd-dotenv-exposed")).toBe(true);

    const rendered = renderAiAudit(report);
    expect(rendered).not.toContain("SECRET_VALUE_999");
    expect(rendered).not.toContain("sk-REAL-SECRET-VALUE-DO-NOT-PRINT");
    expect(rendered).not.toContain("0xdeadbeef");
    expect(rendered).toContain("unpinned.OPENAI_API_KEY");
  });

  it("Antigravity 全局自动授权：报条数与高危前缀，绝不回显完整命令", () => {
    const cfgDir = join(fakeHome, ".gemini", "config");
    mkdirSync(cfgDir, { recursive: true });
    writeFileSync(
      join(cfgDir, "config.json"),
      JSON.stringify({
        userSettings: {
          globalPermissionGrants: {
            allow: [
              "command(ls)",
              "command(sudo docker ps --format '{{.Names}}')",
              "command(ssh prod-host 'cat /etc/shadow')",
            ],
          },
          remoteControlHostname: "my-laptop.local",
        },
      }),
    );
    mkdirSync(join(fakeHome, ".gemini", "antigravity"), { recursive: true });

    const report = runAiAudit({
      homeDir: fakeHome,
      cwd: fakeCwd,
      env: {},
      hostsPath: fakeHosts,
      platform: "linux",
      extraAppPaths: [],
    });

    const grant = report.findings.find((f) => f.id === "antigravity-global-grants");
    expect(grant?.severity).toBe("high");
    expect(grant?.title).toContain("3 条");
    expect(grant?.detail).toContain("sudo");
    expect(report.findings.some((f) => f.id === "antigravity-remote-control")).toBe(true);
    expect(report.detectedTools.some((t) => t.id === "antigravity" && t.installed)).toBe(true);

    const rendered = renderAiAudit(report);
    // 只报前缀：完整命令（可能带主机名/路径）不得出现在报告里
    expect(rendered).not.toContain("cat /etc/shadow");
    expect(rendered).not.toContain("docker ps");
  });

  it("MCP env：键名像密钥但值是身份标签时不报（2026-12-01 本机误报回归）", () => {
    const claudeDir = join(fakeHome, ".claude");
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(
      join(claudeDir, "settings.json"),
      JSON.stringify({
        mcpServers: {
          "task-passport": {
            command: "cmd",
            args: ["/c", "npx", "task-passport"],
            env: {
              // 真实误报现场：键名命中 token/secret 规则，值只是"我是谁"的标签
              TASK_PASSPORT_HARNESS: "claude-code",
              // 同一个 MCP 里真的有密钥：必须照报
              SOME_API_TOKEN: "Zx9Qw3Er7Ty1Up5As8Df2Gh4Jk6Lz0Xc",
            },
          },
        },
      }),
    );

    const report = runAiAudit({
      homeDir: fakeHome,
      cwd: fakeCwd,
      env: {},
      hostsPath: fakeHosts,
      platform: "linux",
      extraAppPaths: [],
    });

    const finding = report.findings.find((f) => f.id === "mcp-env-secrets-claude code");
    expect(finding).toBeDefined();
    // 真密钥照报，且只报键名不报值
    expect(finding!.evidence).toContain("SOME_API_TOKEN");
    expect(finding!.evidence).not.toContain("Zx9Qw3Er7Ty1Up5As8Df2Gh4Jk6Lz0Xc");
    // 身份标签不能被当成凭证
    expect(finding!.evidence).not.toContain("TASK_PASSPORT_HARNESS");
    expect(finding!.title).toContain("1 个");
  });

});
