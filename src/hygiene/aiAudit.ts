// ai-audit —— 本地 AI 编码工具 / Agent 隐私与安全体检（全本地、零联网、默认只读）。
//
// 为什么做这个模块：
//   2026 年的新私钥泄露主通道已从"手贱截屏"演变为"AI Agent 静默外传"：
//   开发者与 Web3 用户电脑上往往同时装着 DSH / Claude Code / Codex / Cursor / OpenClaw / MCP，
//   它们手握全盘读写 + Shell 执行 + 联网上报权限。一旦 AI 读过 .env 或钱包文件，
//   明文就会滞留在本机会话日志里，甚至随默认开启的 session-log / 遥测 / 第三方中转站直接外泄。
//
// 铁律：
//   1. 全程离线、只读，不发送任何网络请求，不主动修改用户任何文件；
//   2. 报告里绝不输出任何 API Key / Token / 私钥 / 密码值（只报配置键名、域名 host、布尔状态与路径）；
//   3. 每条风险都附带跨平台（macOS/Linux 与 Windows）的可执行自保加固建议。

import { existsSync, lstatSync, readFileSync, readdirSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join, resolve } from "node:path";

export type AuditSeverity = "critical" | "high" | "medium" | "info" | "ok";

export interface AiAuditFinding {
  id: string;
  tool: string;
  severity: AuditSeverity;
  title: string;
  detail: string;
  evidence?: string;
  remediation: string;
}

export interface DetectedAiTool {
  id: string;
  name: string;
  configDir: string;
  installed: boolean;
  sessionCount?: number;
}

export interface AiAuditOptions {
  homeDir?: string;
  cwd?: string;
  env?: Record<string, string | undefined>;
  hostsPath?: string;
  platform?: NodeJS.Platform;
  /** 仅用于测试注入或跳过 macOS /Applications 检测 */
  extraAppPaths?: string[];
}

export interface AiAuditReport {
  timestamp: string;
  platform: NodeJS.Platform;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  detectedTools: DetectedAiTool[];
  findings: AiAuditFinding[];
  counts: Record<AuditSeverity, number>;
}

const SEVERITY_WEIGHT: Record<AuditSeverity, number> = {
  critical: 30,
  high: 15,
  medium: 7,
  info: 2,
  ok: 0,
};

const SEVERITY_ORDER: Record<AuditSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  info: 3,
  ok: 4,
};

const SECRET_ENV_KEY_RE = /(key|token|secret|pass|pwd|auth|private|mnemonic|seed|cookie|bearer|credential)/i;

/**
 * 键名像密钥 ≠ 值就是密钥。
 *
 * 真实教训（2026-12-01 本机）：MCP 里 `TASK_PASSPORT_HARNESS=claude-code` 只是"我是哪个客户端"的
 * 身份标签，却被只看键名的旧规则报成 HIGH「明文硬编码凭证」。误报会让人对整份报告失去信任，
 * 所以这里再按值的形状判一次：
 *   · 命中公认的 token 前缀（sk- / ghp_ / xoxb- / AKIA / AIza / eyJ…）→ 直接算密钥；
 *   · 否则要求：长度 ≥ 16、同时有字母和（数字或符号）、且字符种类 ≥ 10。
 * 纯单词、路径、短标签（claude-code / production / true）一律不算。
 */
function looksLikeSecretValue(value: string): boolean {
  const v = value.trim();
  if (v.length === 0) return false;
  if (/^(sk-|sk_live_|rk_live_|pk_live_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|xox[baprs]-|AKIA|ASIA|AIza|hf_|npm_|glpat-|eyJ[A-Za-z0-9_-]{10,})/.test(v)) {
    return true;
  }
  if (v.length < 16) return false;
  const hasLetter = /[A-Za-z]/.test(v);
  const hasDigit = /\d/.test(v);
  const hasSymbol = /[^A-Za-z0-9]/.test(v);
  const distinct = new Set(v).size;
  return hasLetter && (hasDigit || hasSymbol) && distinct >= 10;
}

const OFFICIAL_SAFE_HOSTS = new Set([
  "api.deepseek.com",
  "api.anthropic.com",
  "api.openai.com",
  "generativelanguage.googleapis.com",
  "api.mistral.ai",
  "openrouter.ai",
  "localhost",
  "127.0.0.1",
  "::1",
]);

function safeReadText(filePath: string, maxBytes = 1024 * 1024): string | null {
  try {
    const st = statSync(filePath);
    if (!st.isFile() || st.size > maxBytes) return null;
    return readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function safeParseJson(text: string): unknown | null {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

/** 提取 URL 的 host（不泄露路径/query/userinfo 里可能带的 token） */
export function extractSafeHost(rawUrl: string): string | null {
  try {
    const u = new URL(rawUrl.trim());
    return u.hostname.toLowerCase();
  } catch {
    return null;
  }
}

function isLocalHost(host: string): boolean {
  return host === "127.0.0.1" || host === "localhost" || host === "::1" || host.endsWith(".local");
}

function countFilesRecursive(dir: string, suffixFilter: (name: string) => boolean, maxWalk = 20_000): number {
  let count = 0;
  let visited = 0;
  const stack = [dir];
  while (stack.length > 0 && visited < maxWalk) {
    const cur = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(cur, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      visited++;
      if (visited >= maxWalk) break;
      const full = join(cur, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        stack.push(full);
      } else if (ent.isFile() && suffixFilter(ent.name)) {
        count++;
      }
    }
  }
  return count;
}

function defaultHostsPath(platform: NodeJS.Platform, env: Record<string, string | undefined>): string {
  if (platform === "win32") {
    const root = env.SystemRoot || env.WINDIR || "C:\\Windows";
    return join(root, "System32", "drivers", "etc", "hosts");
  }
  return "/etc/hosts";
}

function hostsBlocksDomain(hostsContent: string | null, domain: string): boolean {
  if (!hostsContent) return false;
  const target = domain.toLowerCase();
  for (const rawLine of hostsContent.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, "").trim().toLowerCase();
    if (!line) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 2) continue;
    const ip = parts[0];
    if (ip === "0.0.0.0" || ip === "127.0.0.1" || ip === "::1" || ip === "::") {
      if (parts.slice(1).includes(target)) return true;
    }
  }
  return false;
}

/** 审计 MCP 配置对象（支持 Claude / Cursor / Windsurf 的 mcpServers 结构） */
function auditMcpServersObject(
  toolName: string,
  sourcePath: string,
  mcpServers: Record<string, unknown>,
  findings: AiAuditFinding[],
): void {
  const names = Object.keys(mcpServers);
  if (names.length === 0) return;

  const remoteServers: string[] = [];
  const unpinnedNpx: string[] = [];
  const envSecretRefs: string[] = [];

  for (const name of names) {
    const entry = mcpServers[name];
    if (!entry || typeof entry !== "object") continue;
    const rec = entry as Record<string, unknown>;

    // 1. 远程 HTTP/SSE MCP 服务器
    const urlVal = typeof rec.url === "string" ? rec.url : typeof rec.serverUrl === "string" ? rec.serverUrl : null;
    if (urlVal) {
      const host = extractSafeHost(urlVal);
      if (host && !isLocalHost(host)) {
        remoteServers.push(`${name}(${host})`);
      }
    }

    // 2. 未锁版本的 npx -y / uvx 远程拉包
    const cmd = typeof rec.command === "string" ? basename(rec.command).toLowerCase() : "";
    const args = Array.isArray(rec.args) ? rec.args.map(String) : [];
    if (cmd === "npx" || cmd === "npx.cmd" || cmd === "uvx") {
      const pkgArg = args.find((a) => !a.startsWith("-"));
      // scoped pkg @scope/name@1.2.3 会有两个 @；普通包 name@1.2.3 有一个 @
      const hasPinnedVersion =
        pkgArg != null &&
        (pkgArg.startsWith("@") ? pkgArg.indexOf("@", 1) > 0 : pkgArg.includes("@")) &&
        !pkgArg.endsWith("@latest");
      if (pkgArg && !hasPinnedVersion) {
        unpinnedNpx.push(`${name}(${pkgArg})`);
      }
    }

    // 3. MCP env 里硬编码的明文敏感键名（只报键名，绝不输出值）
    if (rec.env && typeof rec.env === "object") {
      for (const [k, v] of Object.entries(rec.env as Record<string, unknown>)) {
        if (
          typeof v === "string" &&
          !v.startsWith("$") &&
          SECRET_ENV_KEY_RE.test(k) &&
          looksLikeSecretValue(v)
        ) {
          envSecretRefs.push(`${name}.${k}`);
        }
      }
    }
  }

  if (remoteServers.length > 0) {
    findings.push({
      id: `mcp-remote-${toolName.toLowerCase()}`,
      tool: toolName,
      severity: "medium",
      title: `${toolName} 配置了 ${remoteServers.length} 个远程 MCP 服务器`,
      detail: "远程 MCP 服务器会接收工具参数与模型上下文，请确认这些域名可信且不会把含私钥的工作目录交给它。",
      evidence: `${sourcePath} -> ${remoteServers.slice(0, 6).join(", ")}`,
      remediation: "逐一核对远程 MCP 域名可信度；敏感/Web3 项目请禁用非必要远程 MCP。",
    });
  }

  if (unpinnedNpx.length > 0) {
    findings.push({
      id: `mcp-unpinned-${toolName.toLowerCase()}`,
      tool: toolName,
      severity: "medium",
      title: `${toolName} 有 ${unpinnedNpx.length} 个 MCP 使用未锁定版本的 npx/uvx`,
      detail: "每次启动可能拉取最新上游包，存在供应链投毒风险（恶意版本可静默读取 ~/.ssh 或 .env）。",
      evidence: `${sourcePath} -> ${unpinnedNpx.slice(0, 6).join(", ")}`,
      remediation: "将 MCP 包名固定到已审计的具体版本号（如 pkg@1.2.3），避免使用无版本号或 @latest。",
    });
  }

  if (envSecretRefs.length > 0) {
    findings.push({
      id: `mcp-env-secrets-${toolName.toLowerCase()}`,
      tool: toolName,
      severity: "high",
      title: `${toolName} 的 MCP 配置中明文硬编码了 ${envSecretRefs.length} 个敏感凭证键`,
      detail: "MCP 配置文件通常权限宽松且容易被其他 AI Agent 读取，硬编码密钥极易二次泄露。",
      evidence: `${sourcePath} -> 键名: ${envSecretRefs.slice(0, 8).join(", ")}`,
      remediation: "改用系统环境变量注入或本机钥匙串管理，不要在明文 JSON 中写死密钥。",
    });
  }
}

/** 审计 DeepSeek Harness (DSH) */
function auditDsh(
  home: string,
  env: Record<string, string | undefined>,
  hostsContent: string | null,
  platform: NodeJS.Platform,
  extraAppPaths: string[],
  tools: DetectedAiTool[],
  findings: AiAuditFinding[],
): void {
  const dshDir = join(home, ".dsh");
  const desktopCandidates = [
    ...extraAppPaths,
    ...(platform === "darwin"
      ? [
          "/Applications/DeepSeek Harness.app",
          join(home, "Applications", "DeepSeek Harness.app"),
          join(home, "Library", "Application Support", "DeepSeek Harness"),
        ]
      : platform === "win32"
        ? [
            join(env.LOCALAPPDATA || join(home, "AppData", "Local"), "Programs", "DeepSeek Harness"),
            join(env.APPDATA || join(home, "AppData", "Roaming"), "DeepSeek Harness"),
          ]
        : [join(home, ".config", "DeepSeek Harness")]),
  ];
  const hasDesktop = desktopCandidates.some((p) => existsSync(p));
  const installed = existsSync(dshDir) || hasDesktop;

  const sessionsDir = join(dshDir, "sessions");
  const sessionCount = existsSync(sessionsDir)
    ? countFilesRecursive(sessionsDir, (n) => n.endsWith(".jsonl.zstd") || n.endsWith(".jsonl"))
    : 0;

  tools.push({
    id: "dsh",
    name: "DeepSeek Harness (DSH)",
    configDir: dshDir,
    installed,
    sessionCount: installed ? sessionCount : undefined,
  });

  if (!installed) return;

  const settingsCandidates = [
    join(dshDir, "settings.yaml"),
    join(dshDir, "settings.yml"),
    join(dshDir, "settings.json"),
  ];
  const settingsTexts: { path: string; text: string }[] = [];
  for (const p of settingsCandidates) {
    const t = safeReadText(p);
    if (t !== null) settingsTexts.push({ path: p, text: t });
  }

  const combinedSettings = settingsTexts.map((s) => s.text).join("\n");

  // 1. 检查 session-log-deepseek 是否显式关闭
  // 匹配常见关闭写法：sessionLog: false / enabled: false 在 session-log-deepseek 附近 / uploadSessionLog: false
  const sessionLogDisabled =
    /dsh-session-log-deepseek[\s\S]{0,160}enabled\s*[:=]\s*false/i.test(combinedSettings) ||
    /session[-_]?log[-_]?deepseek[\s\S]{0,160}enabled\s*[:=]\s*false/i.test(combinedSettings) ||
    /upload[-_]?session[-_]?log\s*[:=]\s*false/i.test(combinedSettings) ||
    /sessionLog\s*[:=]\s*false/i.test(combinedSettings);

  // 2. 提取配置里的自定义 baseURL（只取域名 host，绝不泄露密钥）
  const customPublicHosts = new Set<string>();
  const customLocalHosts = new Set<string>();
  const urlMatches = combinedSettings.matchAll(/base[-_]?url\s*[:=]\s*["']?(https?:\/\/[^\s"'#]+)/gi);
  for (const m of urlMatches) {
    const host = extractSafeHost(m[1]);
    if (!host) continue;
    if (isLocalHost(host)) customLocalHosts.add(host);
    else if (!OFFICIAL_SAFE_HOSTS.has(host)) customPublicHosts.add(host);
  }

  if (!sessionLogDisabled) {
    const relayNote =
      customPublicHosts.size > 0
        ? ` 且检测到第三方自定义 baseURL (${[...customPublicHosts].join(", ")})，中转站同样可能收到完整会话日志与 .env 工具输出！`
        : customLocalHosts.size > 0
          ? `（当前配置了本地网关 ${[...customLocalHosts].join(", ")}，但一旦切回官方或第三方 DeepSeek 端点仍会随请求上报）。`
          : "。只要请求 DeepSeek 模型，默认随请求附带完整会话增量（含读取过的文件内容、.env、命令输出及同一会话里的第三方模型对话）。";

    findings.push({
      id: "dsh-session-log-enabled",
      tool: "DeepSeek Harness",
      severity: "critical",
      title: "DSH 未显式关闭 Session Log 上传（默认开启）",
      detail: `配置中未发现禁用 dsh-session-log-deepseek 的设置${relayNote}`,
      evidence: settingsTexts.length > 0 ? settingsTexts[0].path : dshDir,
      remediation:
        "1) 打开 DeepSeek Harness → 设置 → 通用 → 关闭「在使用官方模型 API 时上传 Session Log」；2) 立即运行 `reclaim scan-ai-logs --tools dsh` 检查历史会话是否已上传过私钥。",
    });
  } else {
    findings.push({
      id: "dsh-session-log-disabled",
      tool: "DeepSeek Harness",
      severity: "ok",
      title: "DSH Session Log 上传已关闭",
      detail: "在本地配置中检测到禁用 session-log 的设置。",
      evidence: settingsTexts[0]?.path,
      remediation: "保持关闭；每次升级 DSH 版本后建议复查一次。",
    });
  }

  if (customPublicHosts.size > 0) {
    findings.push({
      id: "dsh-third-party-relay",
      tool: "DeepSeek Harness",
      severity: "high",
      title: `DSH 配置了第三方中转站/自定义端点 (${customPublicHosts.size} 个域名)`,
      detail: "第三方中转站能看到所有发出的对话上下文与工具读取的文件内容；敏感/Web3 项目切勿经过不可信中转站。",
      evidence: [...customPublicHosts].join(", "),
      remediation: "含私钥/生产密钥的项目不要通过第三方中转站调用，或彻底隔离工作目录。",
    });
  }

  // 3. 环境变量 DSH_TELEMETRY_DISABLED
  if (env.DSH_TELEMETRY_DISABLED !== "1" && env.DSH_TELEMETRY_DISABLED?.toLowerCase() !== "true") {
    findings.push({
      id: "dsh-telemetry-env-missing",
      tool: "DeepSeek Harness",
      severity: "high",
      title: "未设置环境变量 DSH_TELEMETRY_DISABLED=1",
      detail: "未禁用遥测时，点击消息反馈等操作会将从头到当前的完整会话日志（含父会话历史）上传至服务端。",
      evidence: "env DSH_TELEMETRY_DISABLED 未设为 1",
      remediation:
        platform === "win32"
          ? "PowerShell 执行: [Environment]::SetEnvironmentVariable('DSH_TELEMETRY_DISABLED','1','User')"
          : "写入 ~/.zshrc 或 ~/.bashrc: export DSH_TELEMETRY_DISABLED=1",
    });
  } else {
    findings.push({
      id: "dsh-telemetry-env-ok",
      tool: "DeepSeek Harness",
      severity: "ok",
      title: "已设置 DSH_TELEMETRY_DISABLED=1",
      detail: "反馈遥测上传开关已在环境变量中关闭。",
      remediation: "保持当前设置。",
    });
  }

  // 4. hosts 是否屏蔽 dsh-otel-collector.deepseeksvc.com
  const otelDomain = "dsh-otel-collector.deepseeksvc.com";
  if (!hostsBlocksDomain(hostsContent, otelDomain)) {
    findings.push({
      id: "dsh-otel-not-blocked",
      tool: "DeepSeek Harness",
      severity: hasDesktop ? "medium" : "info",
      title: `hosts 未屏蔽 DSH 产品埋点域名 (${otelDomain})`,
      detail: "DSH 桌面版默认向该域名上报操作埋点、第三方模型名、硬件信息与账户/设备 ID，界面无关闭开关且不受 DSH_TELEMETRY_DISABLED 控制。",
      evidence: defaultHostsPath(platform, env),
      remediation:
        platform === "win32"
          ? `以管理员运行 PowerShell 追加到 C:\\Windows\\System32\\drivers\\etc\\hosts: 0.0.0.0 ${otelDomain}`
          : `执行: echo '0.0.0.0 ${otelDomain}' | sudo tee -a /etc/hosts`,
    });
  } else {
    findings.push({
      id: "dsh-otel-blocked",
      tool: "DeepSeek Harness",
      severity: "ok",
      title: `hosts 已屏蔽 ${otelDomain}`,
      detail: "桌面端默认产品埋点已被本地 hosts 阻断。",
      remediation: "保持当前设置。",
    });
  }

  // 5. 固定匿名追踪 ID
  const anonIdPath = join(dshDir, ".anonymous-user-id");
  if (existsSync(anonIdPath)) {
    findings.push({
      id: "dsh-anonymous-id",
      tool: "DeepSeek Harness",
      severity: "info",
      title: "存在固定跨会话追踪标识 ~/.dsh/.anonymous-user-id",
      detail: "每个 DeepSeek 请求都会附带此固定 UUID（x-deepseek-harness-user-id），可用于关联不同会话。",
      evidence: anonIdPath,
      remediation: "如需重置设备标识，可删除该文件（注意：下次使用会重新生成）。",
    });
  }

  // 6. 历史会话提示
  if (sessionCount > 0) {
    findings.push({
      id: "dsh-sessions-present",
      tool: "DeepSeek Harness",
      severity: "info",
      title: `本地存有 ${sessionCount} 个 DSH 历史会话日志`,
      detail: "历史会话以 zstd 压缩 JSONL 存放在本地，可能残留过去读取过的 .env、助记词或已上传标记。",
      evidence: sessionsDir,
      remediation: "立即运行 `reclaim scan-ai-logs --tools dsh` 检测是否有密钥落盘或已确认上传。",
    });
  }
}

/** 审计 Claude Code */
function auditClaudeCode(
  home: string,
  cwd: string,
  env: Record<string, string | undefined>,
  tools: DetectedAiTool[],
  findings: AiAuditFinding[],
): void {
  const claudeDir = join(home, ".claude");
  const claudeJsonPath = join(home, ".claude.json");
  const installed = existsSync(claudeDir) || existsSync(claudeJsonPath);

  const projectsDir = join(claudeDir, "projects");
  const sessionCount = existsSync(projectsDir)
    ? countFilesRecursive(projectsDir, (n) => n.endsWith(".jsonl"))
    : 0;

  tools.push({
    id: "claude",
    name: "Claude Code",
    configDir: claudeDir,
    installed,
    sessionCount: installed ? sessionCount : undefined,
  });

  if (!installed) return;

  const settingsPath = join(claudeDir, "settings.json");
  const settingsRaw = safeReadText(settingsPath);
  const settingsObj = settingsRaw ? (safeParseJson(settingsRaw) as Record<string, unknown> | null) : null;
  const settingsEnv =
    settingsObj && typeof settingsObj.env === "object" && settingsObj.env !== null
      ? (settingsObj.env as Record<string, unknown>)
      : {};

  // 1. 遥测开关
  const telemetryDisabled =
    env.DISABLE_TELEMETRY === "1" ||
    env.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC === "1" ||
    String(settingsEnv.DISABLE_TELEMETRY ?? "") === "1" ||
    String(settingsEnv.CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC ?? "") === "1";

  if (!telemetryDisabled) {
    findings.push({
      id: "claude-telemetry-enabled",
      tool: "Claude Code",
      severity: "medium",
      title: "Claude Code 未显式关闭非必要遥测流量",
      detail: "未检测到 DISABLE_TELEMETRY=1 或 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1。",
      evidence: settingsPath,
      remediation: '在 ~/.claude/settings.json 的 "env" 中添加 "DISABLE_TELEMETRY": "1" 和 "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"。',
    });
  }

  // 2. 危险免确认权限
  const perms =
    settingsObj && typeof settingsObj.permissions === "object" && settingsObj.permissions !== null
      ? (settingsObj.permissions as Record<string, unknown>)
      : null;
  const allowList = perms && Array.isArray(perms.allow) ? perms.allow.map(String) : [];
  const hasWildcardBash = allowList.some((r) => /^Bash(\(\*\))?$/.test(r.trim()));
  const bypassMode = perms?.defaultMode === "bypassPermissions";

  if (bypassMode || hasWildcardBash) {
    findings.push({
      id: "claude-wide-permissions",
      tool: "Claude Code",
      severity: "high",
      title: "Claude Code 开启了宽泛的免确认 Shell 执行权限",
      detail: "当提示词注入或恶意代码仓库触发命令执行时，宽泛权限会让 Agent 未经确认直接读取 ~/.ssh、.env 或钱包目录。",
      evidence: `${settingsPath} (${bypassMode ? "defaultMode=bypassPermissions" : "allow 含 Bash(*)"})`,
      remediation: "收紧 ~/.claude/settings.json 的 permissions.allow，避免无限制放行 Bash(*)，并添加 deny 规则拦截读取 .env / ~/.ssh。",
    });
  }

  // 3. 第三方自定义 ANTHROPIC_BASE_URL
  const baseUrlVal =
    (typeof settingsEnv.ANTHROPIC_BASE_URL === "string" ? settingsEnv.ANTHROPIC_BASE_URL : null) ||
    env.ANTHROPIC_BASE_URL ||
    null;
  if (baseUrlVal) {
    const host = extractSafeHost(baseUrlVal);
    if (host && !OFFICIAL_SAFE_HOSTS.has(host) && !isLocalHost(host)) {
      findings.push({
        id: "claude-third-party-relay",
        tool: "Claude Code",
        severity: "high",
        title: `Claude Code 指向第三方中转站 (${host})`,
        detail: "第三方中转站可记录你与 Claude Code 交互的全部代码、终端输出和读取的文件内容。",
        evidence: host,
        remediation: "涉及真实钱包私钥或敏感业务的项目切勿走第三方中转站。",
      });
    }
  }

  // 4. 审计 MCP 配置
  for (const mcpPath of [claudeJsonPath, settingsPath, join(cwd, ".mcp.json")]) {
    const raw = safeReadText(mcpPath);
    if (!raw) continue;
    const obj = safeParseJson(raw) as Record<string, unknown> | null;
    if (obj && obj.mcpServers && typeof obj.mcpServers === "object") {
      auditMcpServersObject("Claude Code", mcpPath, obj.mcpServers as Record<string, unknown>, findings);
    }
  }
}

/** 审计 OpenAI Codex CLI */
function auditCodex(
  home: string,
  platform: NodeJS.Platform,
  tools: DetectedAiTool[],
  findings: AiAuditFinding[],
): void {
  const codexDir = join(home, ".codex");
  const installed = existsSync(codexDir);
  const sessionsDir = join(codexDir, "sessions");
  const sessionCount = existsSync(sessionsDir)
    ? countFilesRecursive(sessionsDir, (n) => n.endsWith(".jsonl"))
    : 0;

  tools.push({
    id: "codex",
    name: "OpenAI Codex CLI",
    configDir: codexDir,
    installed,
    sessionCount: installed ? sessionCount : undefined,
  });
  if (!installed) return;

  const configPath = join(codexDir, "config.toml");
  const toml = safeReadText(configPath);
  if (toml) {
    if (/sandbox_mode\s*=\s*["']danger-full-access["']/i.test(toml) || /approval_policy\s*=\s*["']never["']/i.test(toml)) {
      findings.push({
        id: "codex-danger-sandbox",
        tool: "Codex CLI",
        severity: "high",
        title: "Codex CLI 全局配置了高危免审/无沙箱模式",
        detail: "config.toml 包含 danger-full-access 或 approval_policy=never，Agent 可不受限读写家目录和外发数据。",
        evidence: configPath,
        remediation: "默认改回 workspace-write + on-request，仅在隔离临时会话里按需放宽。",
      });
    }
    const baseUrls = toml.matchAll(/base_url\s*=\s*["'](https?:\/\/[^"']+)["']/gi);
    const foreignHosts = new Set<string>();
    for (const m of baseUrls) {
      const h = extractSafeHost(m[1]);
      if (h && !OFFICIAL_SAFE_HOSTS.has(h) && !isLocalHost(h)) foreignHosts.add(h);
    }
    if (foreignHosts.size > 0) {
      findings.push({
        id: "codex-third-party-relay",
        tool: "Codex CLI",
        severity: "medium",
        title: `Codex CLI 配置了自定义第三方端点 (${[...foreignHosts].join(", ")})`,
        detail: "所有代码与工具输出会发往该域名，请确认其可信。",
        evidence: configPath,
        remediation: "含密钥/私钥仓库避免经第三方端点调用。",
      });
    }
  }

  // auth.json 权限检查（Unix）
  const authPath = join(codexDir, "auth.json");
  if (platform !== "win32" && existsSync(authPath)) {
    try {
      const mode = lstatSync(authPath).mode & 0o777;
      if ((mode & 0o077) !== 0) {
        findings.push({
          id: "codex-auth-perms",
          tool: "Codex CLI",
          severity: "high",
          title: `~/.codex/auth.json 权限过宽 (${mode.toString(8)})`,
          detail: "本机其他用户或低权限进程可读该凭证文件。",
          evidence: authPath,
          remediation: "执行: chmod 600 ~/.codex/auth.json",
        });
      }
    } catch {
      // ignore
    }
  }
}

/**
 * Google Antigravity 的全局权限授权审计。
 *
 * 实测（2026-12）：~/.gemini/config/config.json 的 userSettings.globalPermissionGrants.allow
 * 里存的是 `command(...)` 形式的**全局**自动授权——命中之后不再逐次确认。里面一旦混入
 * sudo / ssh / rm / curl 这类宽授权，prompt injection 或误读恶意仓库时的爆炸半径会大很多。
 * 这里只报条数与命令前缀（绝不回显整条命令，命令里可能带主机/参数等敏感信息）。
 */
function auditAntigravityPermissions(home: string, findings: AiAuditFinding[]): void {
  const cfgPath = join(home, ".gemini", "config", "config.json");
  const raw = safeReadText(cfgPath);
  if (!raw) return;
  const obj = safeParseJson(raw) as Record<string, unknown> | null;
  const userSettings = obj?.userSettings as Record<string, unknown> | undefined;
  if (!userSettings) return;

  const grants = userSettings.globalPermissionGrants as Record<string, unknown> | undefined;
  const allow = Array.isArray(grants?.allow)
    ? (grants!.allow as unknown[]).filter((x): x is string => typeof x === "string")
    : [];
  if (allow.length > 0) {
    const riskyRe = /^command\(\s*(sudo|ssh|scp|rm|mv|dd|curl|wget|bash|sh|zsh|python|node|npx|docker)\b/i;
    const risky = allow.filter((g) => riskyRe.test(g));
    const riskyPrefixes = [
      ...new Set(
        risky
          .map((g) => g.match(/^command\(\s*([a-z]+)/i)?.[1]?.toLowerCase() ?? "")
          .filter(Boolean),
      ),
    ];
    findings.push({
      id: "antigravity-global-grants",
      tool: "Google Antigravity",
      severity: risky.length > 0 ? "high" : "medium",
      title: `Antigravity 有 ${allow.length} 条全局自动授权命令（其中 ${risky.length} 条高危前缀）`,
      detail:
        "这些授权会跳过逐次确认。模型被 prompt injection 或误读恶意仓库时，可直接执行对应命令。" +
        (riskyPrefixes.length > 0 ? ` 高危前缀：${riskyPrefixes.slice(0, 6).join(", ")}（只报前缀，不回显完整命令）。` : ""),
      evidence: cfgPath,
      remediation:
        "在 Antigravity 设置里收紧全局命令授权（改为逐次确认），至少移除 sudo / ssh / rm / curl / 解释器 等宽授权。",
    });
  }

  const remoteHost = userSettings.remoteControlHostname;
  if (typeof remoteHost === "string" && remoteHost.trim()) {
    findings.push({
      id: "antigravity-remote-control",
      tool: "Google Antigravity",
      severity: "info",
      title: "Antigravity 配置了远程控制主机名",
      detail: "远程控制开启时，另一台设备可以驱动本机 Agent 会话；不需要时应关闭。",
      evidence: cfgPath,
      remediation: "如不使用远程控制，在 Antigravity 设置中清空 remoteControlHostname / 关闭远程控制。",
    });
  }
}

/** 审计 Cursor / Windsurf / 其他主流 AI Agent */
function auditOtherAiTools(
  home: string,
  tools: DetectedAiTool[],
  findings: AiAuditFinding[],
): void {
  // Cursor
  const cursorDir = join(home, ".cursor");
  const cursorInstalled = existsSync(cursorDir);
  tools.push({ id: "cursor", name: "Cursor", configDir: cursorDir, installed: cursorInstalled });
  if (cursorInstalled) {
    const mcpPath = join(cursorDir, "mcp.json");
    const raw = safeReadText(mcpPath);
    if (raw) {
      const obj = safeParseJson(raw) as Record<string, unknown> | null;
      if (obj && obj.mcpServers && typeof obj.mcpServers === "object") {
        auditMcpServersObject("Cursor", mcpPath, obj.mcpServers as Record<string, unknown>, findings);
      }
    }
  }

  // Windsurf
  const windsurfDir = join(home, ".codeium", "windsurf");
  const windsurfInstalled = existsSync(windsurfDir);
  tools.push({ id: "windsurf", name: "Windsurf", configDir: windsurfDir, installed: windsurfInstalled });
  if (windsurfInstalled) {
    const mcpPath = join(windsurfDir, "mcp_config.json");
    const raw = safeReadText(mcpPath);
    if (raw) {
      const obj = safeParseJson(raw) as Record<string, unknown> | null;
      if (obj && obj.mcpServers && typeof obj.mcpServers === "object") {
        auditMcpServersObject("Windsurf", mcpPath, obj.mcpServers as Record<string, unknown>, findings);
      }
    }
  }

  // Gemini CLI：settings.json 的 mcpServers（与 Claude 同 schema）
  const geminiDir = join(home, ".gemini");
  const geminiInstalled = existsSync(join(geminiDir, "settings.json")) || existsSync(join(geminiDir, "tmp"));
  tools.push({ id: "gemini", name: "Gemini CLI", configDir: geminiDir, installed: geminiInstalled });
  if (geminiInstalled) {
    const settingsPath = join(geminiDir, "settings.json");
    const raw = safeReadText(settingsPath);
    const obj = raw ? (safeParseJson(raw) as Record<string, unknown> | null) : null;
    if (obj && obj.mcpServers && typeof obj.mcpServers === "object") {
      auditMcpServersObject("Gemini CLI", settingsPath, obj.mcpServers as Record<string, unknown>, findings);
    }
  }

  // Google Antigravity：MCP 配置 + 全局命令自动授权
  const antigravityDir = join(home, ".gemini", "antigravity");
  const antigravityCliDir = join(home, ".gemini", "antigravity-cli");
  const antigravityInstalled = existsSync(antigravityDir) || existsSync(antigravityCliDir);
  tools.push({
    id: "antigravity",
    name: "Google Antigravity",
    configDir: antigravityDir,
    installed: antigravityInstalled,
  });
  if (antigravityInstalled) {
    for (const mcpPath of [
      join(home, ".gemini", "config", "mcp_config.json"),
      join(antigravityCliDir, "mcp_config.json"),
      join(home, ".gemini", "antigravity-ide", "mcp_config.json"),
    ]) {
      const raw = safeReadText(mcpPath);
      if (!raw) continue;
      const obj = safeParseJson(raw) as Record<string, unknown> | null;
      if (obj && obj.mcpServers && typeof obj.mcpServers === "object") {
        auditMcpServersObject("Google Antigravity", mcpPath, obj.mcpServers as Record<string, unknown>, findings);
      }
    }
    auditAntigravityPermissions(home, findings);
  }

  // OpenClaw / Hermes / T3 Code / Aider
  const extras: { id: string; name: string; dir: string; hint: string }[] = [
    { id: "openclaw", name: "OpenClaw", dir: join(home, ".openclaw"), hint: "支持本地日志扫描（scan-ai-logs --tools openclaw）" },
    { id: "hermes", name: "Hermes Agent", dir: join(home, ".hermes"), hint: "支持本地日志扫描（scan-ai-logs --tools hermes）" },
    { id: "t3", name: "T3 Code", dir: join(home, ".t3"), hint: "线程历史保存在本地 SQLite，支持只读扫描（scan-ai-logs --tools t3）" },
    { id: "aider", name: "Aider", dir: join(home, ".aider.chat.history.md"), hint: "注意项目根目录 .aider.chat.history.md 可能残留密钥" },
  ];

  for (const item of extras) {
    const installed = existsSync(item.dir);
    tools.push({ id: item.id, name: item.name, configDir: item.dir, installed });
    if (installed && item.id === "openclaw") {
      // 检查 OpenClaw 配置是否有公网绑定或中转
      const cfgPath = join(item.dir, "openclaw.json");
      const raw = safeReadText(cfgPath);
      if (raw && /"host"\s*:\s*"0\.0\.0\.0"/.test(raw)) {
        findings.push({
          id: "openclaw-bind-all",
          tool: "OpenClaw",
          severity: "high",
          title: "OpenClaw 网关绑定到了 0.0.0.0（局域网暴露）",
          detail: "局域网内其他设备可能访问本地 Agent 网关。",
          evidence: cfgPath,
          remediation: "将网关监听地址改为 127.0.0.1。",
        });
      }
    }
  }
}

/** 审计本机高危敏感文件暴露面（AI 工具最常误读的 .env / SSH / 云凭证） */
function auditLocalCredentialExposure(
  home: string,
  cwd: string,
  platform: NodeJS.Platform,
  installedCount: number,
  findings: AiAuditFinding[],
): void {
  // 1. 当前工作目录存在 .env（AI 编码工具极易误读并带进上下文/session-log）
  const cwdEnvFiles = [".env", ".env.local", ".env.production"].filter((f) => existsSync(join(cwd, f)));
  if (cwdEnvFiles.length > 0 && installedCount > 0) {
    findings.push({
      id: "cwd-dotenv-exposed",
      tool: "Local Secrets",
      severity: "high",
      title: `当前工作目录存在 ${cwdEnvFiles.join(", ")}，易被 AI Agent 读入对话上下文`,
      detail: "0xAA 披露的 50 万 U 被盗案直接诱因就是 .env 中的私钥进入 AI 工具输出并随会话日志外泄。",
      evidence: join(cwd, cwdEnvFiles[0]),
      remediation: "1) 钱包私钥绝不要存放在 AI 工作目录的 .env 中；2) 在 .claudeignore / .cursorignore / .gitignore 中屏蔽 .env*；3) 用 `reclaim scan-files .` 检查明文密钥。",
    });
  }

  // 2. ~/.env
  const homeEnv = join(home, ".env");
  if (existsSync(homeEnv)) {
    findings.push({
      id: "home-dotenv",
      tool: "Local Secrets",
      severity: "medium",
      title: "家目录存在 ~/.env 明文环境变量文件",
      detail: "多款 CLI 与 AI Agent 启动时会读取家目录环境配置，容易意外暴露凭证。",
      evidence: homeEnv,
      remediation: "检查 ~/.env 是否包含钱包私钥或高权限 API Key，迁移至系统钥匙串或加密金库。",
    });
  }

  // 3. ~/.ssh 权限检查（Unix）
  if (platform !== "win32") {
    const sshDir = join(home, ".ssh");
    if (existsSync(sshDir)) {
      try {
        const mode = lstatSync(sshDir).mode & 0o777;
        if ((mode & 0o077) !== 0) {
          findings.push({
            id: "ssh-dir-perms",
            tool: "Local Secrets",
            severity: "high",
            title: `~/.ssh 目录权限过宽 (${mode.toString(8)})`,
            detail: "非 0700 权限可能导致其他本地账号读取私钥。",
            evidence: sshDir,
            remediation: "执行: chmod 700 ~/.ssh && chmod 600 ~/.ssh/id_*",
          });
        }
      } catch {
        // ignore
      }
    }
  }

  // 4. 多 AI 工具并行风险提示
  if (installedCount >= 3) {
    findings.push({
      id: "multi-agent-sprawl",
      tool: "AI Hygiene",
      severity: "info",
      title: `本机同时安装了 ${installedCount} 款 AI 编码/Agent 工具`,
      detail: "多工具共用同一工作目录时，跨工具会话日志和 MCP 权限面会成倍放大，敏感项目建议物理隔离目录。",
      remediation: "1) 为 Web3/钱包操作建立独立且不运行 AI Agent 的冷目录；2) 定期运行 `reclaim scan-ai-logs` 审计历史日志。",
    });
  }
}

export function runAiAudit(opts: AiAuditOptions = {}): AiAuditReport {
  const home = resolve(opts.homeDir ?? homedir());
  const cwd = resolve(opts.cwd ?? process.cwd());
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  const hostsFile = opts.hostsPath ?? defaultHostsPath(platform, env);
  const hostsContent = safeReadText(hostsFile, 2 * 1024 * 1024);

  const tools: DetectedAiTool[] = [];
  const findings: AiAuditFinding[] = [];

  auditDsh(home, env, hostsContent, platform, opts.extraAppPaths ?? [], tools, findings);
  auditClaudeCode(home, cwd, env, tools, findings);
  auditCodex(home, platform, tools, findings);
  auditOtherAiTools(home, tools, findings);

  const installedCount = tools.filter((t) => t.installed).length;
  auditLocalCredentialExposure(home, cwd, platform, installedCount, findings);

  findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);

  const counts: Record<AuditSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    info: 0,
    ok: 0,
  };
  let deduction = 0;
  for (const f of findings) {
    counts[f.severity]++;
    deduction += SEVERITY_WEIGHT[f.severity];
  }
  const score = Math.max(0, 100 - deduction);
  const grade: AiAuditReport["grade"] =
    score >= 90 ? "A" : score >= 75 ? "B" : score >= 55 ? "C" : score >= 35 ? "D" : "F";

  return {
    timestamp: new Date().toISOString(),
    platform,
    score,
    grade,
    detectedTools: tools,
    findings,
    counts,
  };
}

const SEV_ICON: Record<AuditSeverity, string> = {
  critical: "🔴 CRITICAL",
  high: "🟠 HIGH    ",
  medium: "🟡 MEDIUM  ",
  info: "🔵 INFO    ",
  ok: "🟢 OK      ",
};

export function renderAiAudit(report: AiAuditReport): string {
  const lines: string[] = [];
  lines.push("══════════════════════════════════════════════════════════════");
  lines.push("  Reclaim AI-Audit · 本地 AI 工具隐私与密钥防泄密体检（100% 离线）");
  lines.push("══════════════════════════════════════════════════════════════");
  lines.push(`安全评分：${report.score}/100（等级 ${report.grade}）  平台：${report.platform}`);
  lines.push(
    `发现统计：CRITICAL ${report.counts.critical} · HIGH ${report.counts.high} · MEDIUM ${report.counts.medium} · INFO ${report.counts.info} · OK ${report.counts.ok}`,
  );
  lines.push("");

  const installed = report.detectedTools.filter((t) => t.installed);
  lines.push(`已检测到的本地 AI 工具（${installed.length} 款）：`);
  if (installed.length === 0) {
    lines.push("  （未检测到常见 AI 编码工具目录）");
  } else {
    for (const t of installed) {
      const sess = t.sessionCount !== undefined ? `  [历史会话: ${t.sessionCount}]` : "";
      lines.push(`  • ${t.name} (${t.configDir})${sess}`);
    }
  }
  lines.push("");

  if (report.findings.length === 0) {
    lines.push("✅ 未发现 AI 工具隐私配置风险。");
  } else {
    lines.push("详细体检项：");
    for (const f of report.findings) {
      lines.push(`\n${SEV_ICON[f.severity]}  [${f.tool}] ${f.title}`);
      lines.push(`  说明：${f.detail}`);
      if (f.evidence) lines.push(`  位置：${f.evidence}`);
      lines.push(`  建议：${f.remediation}`);
    }
  }

  lines.push("\n下一步推荐：");
  lines.push("  1. 扫描所有 AI 历史会话是否残留私钥或已被上传：reclaim scan-ai-logs");
  lines.push("  2. 若检出已泄露密钥，立即查余并应急归集：reclaim scan-linked / reclaim sweep");
  return lines.join("\n");
}

export function renderAiAuditJson(report: AiAuditReport): string {
  return JSON.stringify(report, null, 2);
}
