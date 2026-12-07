import { chainCfg } from "../scan/evm.js";
import { inventoryAssetKey, type InventoryAsset, type InventoryError, type WalletInventory } from "./vaultInventory.js";

export interface SweepDestinations {
  evm?: string;
  atom?: string;
  sol?: string;
  doge?: string;
  vaultPath?: string;
}

interface PlanAsset extends InventoryAsset {
  label: string;
}

interface PlanCommand extends PlanAsset {
  destination: string;
  seedCommand: string;
  command: string;
}

export interface InventorySweepPlan {
  commands: PlanCommand[];
  manual: (PlanAsset & { reason: string })[];
  errors: (InventoryError & { label: string })[];
  skippedDust: number;
  totalUsd: number;
}

// Double-quoted shell literals keep labels readable while preventing expansion.
function quote(value: string): string {
  if (/[!\r\n]/.test(value)) {
    const escaped = value.replace(/[\\'\r\n]/g, char => ({ "\r": "\\r", "\n": "\\n" })[char] ?? `\\${char}`);
    return `$'${escaped}'`;
  }
  return `"${value.replace(/["\\$`]/g, "\\$&")}"`;
}

function commandFor(asset: InventoryAsset, destinations: SweepDestinations): { args: string; to?: string } | undefined {
  const index = asset.index ?? 0;
  if (chainCfg(asset.chain)) {
    const select = asset.contract ? `--only-token ${quote(asset.contract)} --token-only` : "--native-only";
    return { args: `sweep --chain ${quote(asset.chain)} --index ${index} --variant ${asset.variant ?? "standard"} ${select}`, to: destinations.evm };
  }
  if (asset.chain === "cosmos") return { args: `sweep-cosmos --index ${index}`, to: destinations.atom };
  if (asset.chain === "sol") {
    const action = asset.mint ? `sweep-spl --mint ${quote(asset.mint)}` : "sweep-sol";
    return { args: `${action} --index ${index}`, to: destinations.sol };
  }
  if (asset.chain === "doge") return { args: `sweep-doge --account ${index}`, to: destinations.doge };
  return undefined;
}

export function buildSweepPlan(
  inventory: readonly WalletInventory[], destinations: SweepDestinations, minUsd: number,
): InventorySweepPlan {
  const plan: InventorySweepPlan = { commands: [], manual: [], errors: [], skippedDust: 0, totalUsd: 0 };
  const seen = new Set<string>();
  for (const wallet of inventory) {
    plan.errors.push(...wallet.errors.map(error => ({ ...error, label: wallet.label })));
    for (const asset of wallet.assets) {
      const key = inventoryAssetKey(asset);
      if (key && seen.has(key)) continue;
      if (key) seen.add(key);
      const entry = { ...asset, label: wallet.label };
      if (asset.usd !== undefined && (asset.usd < minUsd || (asset.chain === "doge" && asset.amount < 0.5))) {
        plan.skippedDust++;
        continue;
      }

      const sweep = commandFor(asset, destinations);
      let reason: string | undefined;
      if (asset.usd === undefined) reason = "USD 未知";
      else if (asset.token2022) reason = "sweep-spl 仅支持标准 SPL Token Program";
      else if (asset.frozen) reason = "SPL 持仓含冻结的代币账户";
      else if (!sweep) reason = "未配置此链的归集命令或收款地址";
      else if (!sweep.to) reason = "未配置收款地址";
      else if (asset.address && (chainCfg(asset.chain) ? asset.address.toLowerCase() === sweep.to.toLowerCase() : asset.address === sweep.to)) {
        reason = "收款地址与源地址相同";
      } else if (/[\u0000-\u001f\u007f]/.test(wallet.label)) reason = "钱包标签包含控制字符";

      if (reason || !sweep?.to || asset.usd === undefined) {
        plan.manual.push({ ...entry, reason: reason ?? "缺少归集参数" });
        continue;
      }
      const walletId = wallet.id ? ` --id ${quote(wallet.id)}` : "";
      const vault = destinations.vaultPath ? ` --vault ${quote(destinations.vaultPath)}` : "";
      const seedArgs = wallet.label.startsWith("-")
        ? `--exact${walletId}${vault} -- ${quote(wallet.label)}`
        : `${quote(wallet.label)} --exact${walletId}${vault}`;
      plan.commands.push({
        ...entry, destination: sweep.to,
        seedCommand: `node node_modules/tsx/dist/cli.mjs scripts/seedfile.ts ${seedArgs}`,
        command: `butler ${sweep.args} --to ${quote(sweep.to)} --secret-file "$seed_file" --broadcast`,
      });
      plan.totalUsd += asset.usd;
    }
  }
  // The same source may occur under multiple wallet labels; finish token transfers first.
  plan.commands.sort((a, b) => Number(!!(b.contract || b.mint)) - Number(!!(a.contract || a.mint)));
  return plan;
}

function display(value: string): string {
  return value.replace(/[\x00-\x1f\x7f]/g, " ").replace(/[<>&|`*_\[\]\\]/g, char => `&#${char.charCodeAt(0)};`);
}

export function renderSweepPlan(plan: InventorySweepPlan): string {
  const lines = [
    "# 金库归集计划", "",
    `共 ${plan.commands.length} 条命令 / 预计回收 $${plan.totalUsd.toFixed(2)} / 跳过 ${plan.skippedDust} 条尘量`,
    "", "预计回收按盘点时的估值计算，未扣手续费。逐条检查源地址、收款地址和预演，再确认广播。",
    "先完成同地址同链的代币归集，再执行本币归集。若有待确认资产或查询失败，执行本币归集前先确认所需 gas。",
    '在仓库根目录运行。若终端没有 `butler`，先执行 `butler() { node node_modules/tsx/dist/cli.mjs src/cli.ts "$@"; }`。用完临时密钥文件后删除它。', "",
  ];
  for (const step of plan.commands) {
    lines.push(`## ${display(step.label)} · ${display(step.chain)} · ${display(step.symbol)}`, "",
      `${step.amount}（$${step.usd!.toFixed(2)}）${step.address ? ` · 源地址 ${step.address}` : ""}`, "",
      "```bash", `seed_file=$(${step.seedCommand}) &&`, step.command, "```", "");
  }
  if (plan.manual.length) {
    lines.push("## 需要人工确认", "");
    for (const entry of plan.manual) lines.push(
      `- ${display(entry.label)} · ${display(entry.chain)} · ${display(entry.symbol)} ${entry.amount}${entry.address ? ` · ${entry.address}` : ""} · ${entry.reason}`,
    );
    lines.push("");
  }
  if (plan.errors.length) {
    lines.push("## 盘点未完成的查询", "");
    for (const failure of plan.errors) lines.push(
      `- ${display(failure.label)} · ${display(failure.chain)} · ${display(failure.query)}${failure.address ? ` · ${display(failure.address)}` : ""} · ${display(failure.message)}`,
    );
    lines.push("");
  }
  return lines.join("\n");
}
