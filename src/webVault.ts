import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { lstatSync, mkdirSync, rmdirSync, type BigIntStats } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { generateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english";
import { emptyVault, encryptVault, openVault, saveVaultFile } from "./core/vault.js";
import { findIngestDuplicate, ingestFingerprint, ingestLabel, prepareIngestCandidate, safeIngestDisplay } from "./core/ingest.js";
import type { VaultData, VaultWallet } from "./core/types.js";

export class WebIngestError extends Error {
  constructor(public readonly status: number, message: string) {
    super(message);
  }
}

function vaultPath() {
  return process.env.BUTLER_VAULT || join(homedir(), ".reclaim", "vault.json");
}

function vaultPassword(): string {
  if (process.env.BUTLER_PASSWORD) return process.env.BUTLER_PASSWORD;
  if (process.platform === "darwin") {
    try {
      const password = execFileSync("security", ["find-generic-password", "-s", "reclaim-vault", "-a", "dsh", "-w"], {
        encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000,
      }).trim();
      if (password) return password;
    } catch {
      // Do not expose child process output or arguments.
    }
  }
  throw new WebIngestError(400, "先设置 BUTLER_PASSWORD 或钥匙串");
}

function fileState(path: string) {
  const stat = lstatSync(path, { bigint: true, throwIfNoEntry: false });
  if (stat && !stat.isFile()) throw new WebIngestError(400, "金库不是常规文件");
  return stat;
}

function sameFile(a?: BigIntStats, b?: BigIntStats) {
  if (!a || !b) return a === b;
  return a.dev === b.dev && a.ino === b.ino && a.size === b.size && a.ctimeNs === b.ctimeNs;
}

function unlock(path: string, password: string): VaultData {
  try {
    return openVault(path, password);
  } catch {
    throw new WebIngestError(400, "无法打开金库，请检查主密码和金库文件");
  }
}

export function readWebVault(): VaultData {
  const path = vaultPath();
  return fileState(path) ? unlock(path, vaultPassword()) : emptyVault();
}

export const GAS_LABEL = "gas-station";
export const GAS_NOTE = "以后扫到多余 gas 时往这里补一点，留作应急";

export function findGasStation(wallets: readonly VaultWallet[]) {
  return wallets.find((wallet) => wallet.gasStation) ?? wallets.find((wallet) => wallet.label === GAS_LABEL);
}

export function vaultViews(wallets: readonly VaultWallet[]) {
  const gas = findGasStation(wallets);
  return wallets.map(({ id, label, kind, addresses }) => ({
    id, label: safeIngestDisplay(label), kind, addresses, ...(id === gas?.id ? { gasStation: true } : {}),
  }));
}

function updateVault<T>(update: (vault: VaultData) => { result: T; changed: boolean }): T {
  const path = vaultPath();
  const password = vaultPassword();
  const lock = path + ".ingest.lock";
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  try {
    mkdirSync(lock, { mode: 0o700 });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "EEXIST") {
      throw new WebIngestError(409, "另一个导入正在进行");
    }
    throw error;
  }
  try {
    for (let attempt = 0; attempt < 5; attempt++) {
      const before = fileState(path);
      const vault = before ? unlock(path, password) : emptyVault();
      const { result, changed } = update(vault);
      const encrypted = changed ? encryptVault(vault, password) : undefined;
      if (!sameFile(before, fileState(path))) continue;
      if (encrypted) {
        saveVaultFile(path, encrypted);
        const saved = fileState(path);
        const reopened = openVault(path, password);
        if (!sameFile(saved, fileState(path)) || reopened.wallets.length !== vault.wallets.length ||
            reopened.wallets.some((wallet, index) => wallet.id !== vault.wallets[index].id ||
              wallet.label !== vault.wallets[index].label ||
              wallet.gasStation !== vault.wallets[index].gasStation ||
              ingestFingerprint(wallet.secret) !== ingestFingerprint(vault.wallets[index].secret))) {
          throw new WebIngestError(500, "金库写后校验失败");
        }
      }
      return result;
    }
    throw new WebIngestError(409, "金库正在被其他进程修改，请重试");
  } finally {
    rmdirSync(lock);
  }
}

type WalletMaterial = Pick<VaultWallet, "secret" | "kind" | "addresses" | "recoveredBy">;

function makeWallet({ secret, kind, addresses, recoveredBy }: WalletMaterial, label: string, date: Date): VaultWallet {
  return { id: randomUUID(), label, kind, secret, addresses, recoveredBy, createdAt: date.toISOString() };
}

export function importWebWallets(items: { candidate: WalletMaterial; label?: string }[]) {
  const now = new Date();
  return updateVault((vault) => {
    const writtenLabels: string[] = [];
    for (const { candidate, label } of items) {
      if (findIngestDuplicate(candidate, vault.wallets)) continue;
      const safeLabel = label && safeIngestDisplay(label);
      const name = safeLabel || ingestLabel(undefined, vault.wallets.length + 1, now);
      vault.wallets.push(makeWallet(candidate, name, now));
      writtenLabels.push(name);
    }
    const written = writtenLabels.length;
    return { result: { written, writtenLabels, skipped: items.length - written, wallets: vaultViews(vault.wallets) }, changed: written > 0 };
  });
}

export function renameWebWallet(id: unknown, rawLabel: unknown) {
  if (typeof id !== "string" || !id) throw new WebIngestError(400, "请提供钱包 ID");
  if (typeof rawLabel !== "string" || !rawLabel.trim() || rawLabel.trim().length > 160 ||
      safeIngestDisplay(rawLabel) !== rawLabel) {
    throw new WebIngestError(400, "请填写 1–160 个字符的备注，不含密钥或控制字符");
  }
  const label = rawLabel.trim();
  return updateVault((vault) => {
    const wallet = vault.wallets.find((entry) => entry.id === id);
    if (!wallet) throw new WebIngestError(404, "钱包不存在");
    const changed = wallet.label !== label;
    if (changed && wallet === findGasStation(vault.wallets)) wallet.gasStation = true;
    wallet.label = label;
    return { result: { wallets: vaultViews(vault.wallets) }, changed };
  });
}

export function createGasStation() {
  return updateVault((vault) => {
    const existing = findGasStation(vault.wallets);
    if (existing) {
      if (!existing.addresses.eth) throw new WebIngestError(409, "gas-station 缺少 EVM 地址");
      return { result: { address: existing.addresses.eth, label: safeIngestDisplay(existing.label) }, changed: false };
    }
    const prepared = prepareIngestCandidate(generateMnemonic(wordlist, 128));
    if (!prepared || !("candidate" in prepared)) throw new WebIngestError(500, "无法生成 gas 站地址");
    const address = prepared.candidate.addresses.eth!;
    vault.wallets.push({ ...makeWallet(prepared.candidate, GAS_LABEL, new Date()), gasStation: true });
    return { result: { address, label: GAS_LABEL }, changed: true };
  });
}
