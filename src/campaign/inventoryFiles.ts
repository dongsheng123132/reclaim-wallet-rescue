import { randomUUID } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import type { WalletInventory } from "./vaultInventory.js";

export function writeInventoryOutput(path: string, contents: string, protectedPaths: string[]) {
  const output = lstatSync(path, { throwIfNoEntry: false });
  if (output && !output.isFile()) throw new Error("--out 需要普通文件路径");
  for (const input of protectedPaths) {
    const source = statSync(input, { throwIfNoEntry: false });
    if (resolve(path) === resolve(input) || (source && output && source.dev === output.dev && source.ino === output.ino)) {
      throw new Error("--out 不能覆盖金库或盘点输入文件");
    }
  }
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const temp = resolve(dirname(path), `.reclaim-${randomUUID()}.tmp`);
  try {
    writeFileSync(temp, contents, { flag: "wx", mode: 0o600 });
    renameSync(temp, path);
  } finally {
    rmSync(temp, { force: true });
  }
}

const evmAddress = /^0x[0-9a-fA-F]{40}$/;
const publicAddress = /^[a-zA-Z0-9]{1,100}$/;
const text = (value: unknown): value is string => typeof value === "string";
const index = (value: unknown) => typeof value === "number" && Number.isInteger(value) && value >= 0 && value < 20;
const quantity = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value) && value >= 0;
const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

export function readInventory(path: string): WalletInventory[] {
  const raw = readFileSync(path, "utf8");
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    throw new Error("--inventory 需要有效的 JSON 盘点文件");
  }
  const valid = record(data) && Array.isArray(data.inventory) && data.inventory.every(wallet =>
    record(wallet) && text(wallet.label) &&
    (wallet.id === undefined || text(wallet.id) && /^[a-zA-Z0-9-]+$/.test(wallet.id)) &&
    Array.isArray(wallet.accounts) && Array.isArray(wallet.errors) && wallet.errors.every(error =>
      record(error) && text(error.chain) && text(error.query) && text(error.message) &&
      (error.address === undefined || text(error.address) && publicAddress.test(error.address))) &&
    Array.isArray(wallet.assets) && wallet.assets.every(asset =>
      record(asset) && text(asset.chain) && /^[a-z0-9-]+$/.test(asset.chain) && text(asset.symbol) &&
      quantity(asset.amount) && asset.amount > 0 &&
      (asset.usd === undefined || quantity(asset.usd)) &&
      (asset.contract === undefined || text(asset.contract) && evmAddress.test(asset.contract)) &&
      (asset.mint === undefined || text(asset.mint) && /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(asset.mint)) &&
      (asset.index === undefined || index(asset.index)) &&
      (asset.token2022 === undefined || typeof asset.token2022 === "boolean") &&
      (asset.frozen === undefined || typeof asset.frozen === "boolean") &&
      (asset.variant === undefined || asset.variant === "standard" || asset.variant === "ledger") &&
      (asset.address === undefined || text(asset.address) && publicAddress.test(asset.address))),
  );
  if (!valid) throw new Error("--inventory 文件格式无效，请使用 vault scan 输出的 JSON");
  // Read only the public fields used by the planner.
  return (data as { inventory: WalletInventory[] }).inventory.map(wallet => ({
    label: wallet.label, id: wallet.id, accounts: [],
    errors: wallet.errors.map(({ chain, query, message, address }) => ({ chain, query, message, address })),
    assets: wallet.assets.map(({ chain, symbol, amount, usd, contract, mint, address, index, variant, token2022, frozen }) =>
      ({ chain, symbol, amount, usd, contract, mint, address, index, variant, token2022, frozen })),
  }));
}
