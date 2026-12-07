// 归集战役中控台 —— 构建、记账、渲染
//
// 只读快照：输入是扫描结果（只含公开地址与余额），输出是 JSON 状态 + 单文件 HTML。
// 私钥/助记词永远不进这个模块。

import { readFileSync, writeFileSync } from "node:fs";
import type { Campaign, WalletEntry, AssetCell, TxRecord } from "./types.js";

export * from "./types.js";

/** 各链原生币参考价（仅用于估算，可在构建时覆盖） */
export const DEFAULT_PRICES: Record<string, number> = {
  ethereum: 1669.92, arbitrum: 1669.92, base: 1669.92, optimism: 1669.92,
  zksync: 1669.92, linea: 1669.92, scroll: 1669.92, unichain: 1669.92,
  polygon: 0.075, bsc: 567.93, avalanche: 6.473, celo: 0.0582, gnosis: 1, mantle: 0.6,
};

export interface ScanJson {
  addrs: number;
  out: Record<string, { addr: string; bal: number; sym: string }[]>;
}

/** 从一次只读扫描结果构建战役状态（同名地址合并到一行） */
export function buildFromScan(scan: ScanJson, opts: { destination: string; name?: string; prices?: Record<string, number> }): Campaign {
  const prices = opts.prices ?? DEFAULT_PRICES;
  const byAddr = new Map<string, WalletEntry>();
  const chainSet = new Set<string>();

  for (const [chain, hits] of Object.entries(scan.out)) {
    chainSet.add(chain);
    for (const h of hits) {
      const addr = h.addr.toLowerCase();
      let w = byAddr.get(addr);
      if (!w) { w = { label: "", address: addr, cells: [] }; byAddr.set(addr, w); }
      const usd = h.bal * (prices[chain] ?? 0);
      w.cells.push({
        chain, symbol: h.sym, initial: String(h.bal), initialUsd: usd,
        status: usd < 0.5 ? "dust" : "todo", txs: [],
      });
    }
  }

  const wallets = [...byAddr.values()].map((w, i) => ({ ...w, label: `W${String(i + 1).padStart(3, "0")}` }));
  walletIndex(wallets);
  return {
    version: 1, name: opts.name ?? "归集战役", destination: opts.destination,
    createdAt: new Date().toISOString(), updatedAt: new Date().toISOString(),
    wallets, monitor: [], notes: [`扫描覆盖 ${chainSet.size} 条链 / ${wallets.length} 个地址`],
  };
}

let _idx: Map<string, WalletEntry> = new Map();
function walletIndex(wallets: WalletEntry[]) {
  _idx = new Map(wallets.map((w) => [w.address.toLowerCase(), w]));
}

export function loadCampaign(path: string): Campaign {
  const c = JSON.parse(readFileSync(path, "utf8")) as Campaign;
  walletIndex(c.wallets);
  return c;
}

export function saveCampaign(path: string, c: Campaign) {
  c.updatedAt = new Date().toISOString();
  writeFileSync(path, JSON.stringify(c, null, 2) + "\n");
}

/** 记一笔已广播的交易：把对应 cell 标成 swept，并累加 tx */
export function recordTx(c: Campaign, p: { address: string; chain: string; hash: string; amount: string; at?: string; note?: string }): boolean {
  const w = _idx.get(p.address.toLowerCase()) ?? c.wallets.find((x) => x.address.toLowerCase() === p.address.toLowerCase());
  if (!w) return false;
  let cell = w.cells.find((x) => x.chain === p.chain);
  if (!cell) {
    cell = { chain: p.chain, symbol: "", initial: "0", status: "swept", txs: [] };
    w.cells.push(cell);
  }
  const tx: TxRecord = { hash: p.hash, amount: p.amount, at: p.at ?? new Date().toISOString(), to: c.destination };
  cell.txs.push(tx);
  cell.status = "swept";
  cell.remaining = "0";
  if (p.note) cell.note = p.note;
  return true;
}

const usd = (n: number) => "$" + (n >= 100 ? n.toFixed(0) : n.toFixed(2));

export function summarize(c: Campaign) {
  let totalUsd = 0, sweptUsd = 0, todoUsd = 0, dustUsd = 0, cells = 0, sweptCells = 0;
  for (const w of c.wallets) for (const cell of w.cells) {
    const v = cell.initialUsd ?? 0;
    totalUsd += v; cells++;
    if (cell.status === "swept") { sweptUsd += v; sweptCells++; }
    else if (cell.status === "dust") dustUsd += v;
    else todoUsd += v;
  }
  return { totalUsd, sweptUsd, todoUsd, dustUsd, cells, sweptCells, wallets: c.wallets.length };
}

/** 单文件 HTML 快照：浅色、单蓝强调、可直接双击打开 */
export function renderHtml(c: Campaign): string {
  const s = summarize(c);
  const pct = s.totalUsd > 0 ? (s.sweptUsd / s.totalUsd) * 100 : 0;
  const chains = [...new Set(c.wallets.flatMap((w) => w.cells.map((x) => x.chain)))].sort();
  const chainRows = chains.map((ch) => {
    const cells = c.wallets.flatMap((w) => w.cells.filter((x) => x.chain === ch));
    const t = cells.reduce((a, x) => a + (x.initialUsd ?? 0), 0);
    const sw = cells.filter((x) => x.status === "swept").reduce((a, x) => a + (x.initialUsd ?? 0), 0);
    const done = cells.filter((x) => x.status === "swept").length;
    return `<tr><td>${ch}</td><td class="n">${cells.length}</td><td class="n">${usd(t)}</td><td class="n">${usd(sw)}</td><td class="n">${done}/${cells.length}</td></tr>`;
  }).join("");

  const walletRows = c.wallets.map((w) => {
    const t = w.cells.reduce((a, x) => a + (x.initialUsd ?? 0), 0);
    const sw = w.cells.filter((x) => x.status === "swept").reduce((a, x) => a + (x.initialUsd ?? 0), 0);
    const st = w.cells.every((x) => x.status === "swept" || x.status === "empty") ? "已完成" : "待处理";
    const cls = st === "已完成" ? "ok" : "todo";
    const txCount = w.cells.reduce((a, x) => a + x.txs.length, 0);
    const name = w.label ? `<div class="lbl">${w.label}</div>` : "";
    return `<tr><td>${name}<span class="mono">${w.address.slice(0, 8)}…${w.address.slice(-4)}</span></td><td class="n">${w.cells.length}</td><td class="n">${usd(t)}</td><td class="n">${usd(sw)}</td><td><span class="tag ${cls}">${st}</span></td><td class="n">${txCount}</td></tr>`;
  }).join("");

  const txRows = c.wallets.flatMap((w) => w.cells.flatMap((cell) => cell.txs.map((t) => ({ w, cell, t }))))
    .map(({ w, cell, t }) => `<tr><td class="mono">${w.address.slice(0, 10)}…</td><td>${cell.chain}</td><td class="n">${t.amount} ${cell.symbol}</td><td class="mono"><a href="#" title="${t.hash}">${t.hash.slice(0, 12)}…</a></td><td>${t.at.slice(0, 19).replace("T", " ")}</td></tr>`).join("");

  return `<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>${c.name} · 中控台</title>
<style>
:root{--ink:#1a1d21;--muted:#6b7280;--line:#e5e7eb;--accent:#1d4ed8;--ok:#0f7b3f;--bg:#f7f8fa}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.6 -apple-system,"PingFang SC",system-ui,sans-serif}
.wrap{max-width:1080px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:15px;margin:32px 0 10px;color:#111}
.sub{color:var(--muted);font-size:13px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}
.card{background:#fff;border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.card .k{color:var(--muted);font-size:12px}.card .v{font-size:22px;font-weight:600;margin-top:2px}
.bar{height:8px;background:#e8eaee;border-radius:99px;overflow:hidden;margin-top:14px}
.bar i{display:block;height:100%;background:var(--accent);width:${pct.toFixed(1)}%}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{padding:9px 12px;text-align:left;border-bottom:1px solid var(--line);font-size:13px}
th{background:#fbfbfc;color:var(--muted);font-weight:500}
tr:last-child td{border-bottom:0}
.n{text-align:right;font-variant-numeric:tabular-nums}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px}
.tag{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px}
.tag.ok{background:#e7f5ec;color:var(--ok)}.tag.todo{background:#eef2ff;color:var(--accent)}
.note{color:var(--muted);font-size:12px;margin-top:8px}.lbl{font-weight:600;margin-bottom:1px}
</style>
<div class="wrap">
<h1>${c.name}</h1>
<div class="sub">收款地址 <span class="mono">${c.destination}</span> · 更新于 ${c.updatedAt.slice(0, 19).replace("T", " ")}</div>
<div class="cards">
<div class="card"><div class="k">初始总额</div><div class="v">${usd(s.totalUsd)}</div></div>
<div class="card"><div class="k">已归集</div><div class="v">${usd(s.sweptUsd)}</div></div>
<div class="card"><div class="k">待处理</div><div class="v">${usd(s.todoUsd)}</div></div>
<div class="card"><div class="k">进度</div><div class="v">${pct.toFixed(1)}%</div></div>
</div>
<div class="bar"><i></i></div>
<div class="note">${s.wallets} 个地址 · ${s.cells} 个「地址×链」单元 · 已完成 ${s.sweptCells} 个；尘量 ${usd(s.dustUsd)} 建议放弃</div>

<h2>按链</h2>
<table><tr><th>链</th><th class="n">地址数</th><th class="n">金额</th><th class="n">已归集</th><th class="n">完成</th></tr>${chainRows}</table>

<h2>按地址</h2>
<table><tr><th>地址</th><th class="n">链数</th><th class="n">金额</th><th class="n">已归集</th><th>状态</th><th class="n">交易</th></tr>${walletRows}</table>

<h2>已广播交易</h2>
${txRows ? `<table><tr><th>地址</th><th>链</th><th class="n">数量</th><th>txhash</th><th>时间</th></tr>${txRows}</table>` : `<div class="note">暂无</div>`}
<div class="note">${(c.notes ?? []).join(" · ")}</div>
</div></html>`;
}

export function renderText(c: Campaign): string {
  const s = summarize(c);
  const lines = [
    `${c.name}  →  ${c.destination}`,
    `初始 ${usd(s.totalUsd)} · 已归集 ${usd(s.sweptUsd)} · 待处理 ${usd(s.todoUsd)} · 尘量 ${usd(s.dustUsd)}`,
    `${s.wallets} 地址 / ${s.cells} 单元 / 已完成 ${s.sweptCells}`,
    "",
  ];
  for (const [ch] of Object.entries(c.wallets.flatMap((w) => w.cells).reduce((m: any, x) => (m[x.chain] = 1, m), {}))) {
    const cells = c.wallets.flatMap((w) => w.cells.filter((x) => x.chain === ch));
    const t = cells.reduce((a, x) => a + (x.initialUsd ?? 0), 0);
    const done = cells.filter((x) => x.status === "swept").length;
    lines.push(`  ${ch.padEnd(10)} ${String(cells.length).padStart(3)} 地址  ${usd(t).padStart(8)}  ${done}/${cells.length}`);
  }
  return lines.join("\n");
}
