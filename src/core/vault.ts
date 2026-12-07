// 本地加密金库 —— 冷侧，永不联网
//
// 用 Node 内置 crypto：scrypt 从主密码派生 32 字节密钥，AES-256-GCM 加密整个金库 JSON。
// 落盘文件只含 salt/iv/authTag/密文，无明文。金库文件已在 .gitignore 里，绝不进仓库。

import { scryptSync, randomBytes, createCipheriv, createDecipheriv } from "node:crypto";
import { readFileSync, writeFileSync, existsSync, renameSync } from "node:fs";
import type { EncryptedVaultFile, VaultData } from "./types.js";

// 长期存多钱包助记词的金库，抗暴力破解优先：N=2^17（OWASP 推荐档），解锁仍 <1s。
// KDF 参数随文件存储，旧金库用旧参数照常解密，仅新金库用更强参数（向后兼容）。
const SCRYPT = { N: 1 << 17, r: 8, p: 1, keyLen: 32 } as const; // N=131072
// scrypt 需要 128*N*r ≈ 128MB，放宽 maxmem 到 192MB
const MAXMEM = 192 * 1024 * 1024;

function deriveKey(password: string, salt: Buffer): Buffer {
  return scryptSync(password, salt, SCRYPT.keyLen, { N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, maxmem: MAXMEM });
}

/** 加密：明文数据 -> 落盘文件结构 */
export function encryptVault(data: VaultData, password: string): EncryptedVaultFile {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const key = deriveKey(password, salt);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const plaintext = Buffer.from(JSON.stringify(data), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    version: 1,
    kdf: "scrypt",
    params: { ...SCRYPT },
    salt: salt.toString("base64"),
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  };
}

/** 解密：落盘文件结构 -> 明文数据；密码错会抛错（GCM 认证失败） */
export function decryptVault(file: EncryptedVaultFile, password: string): VaultData {
  const salt = Buffer.from(file.salt, "base64");
  const iv = Buffer.from(file.iv, "base64");
  const key = scryptSync(password, salt, file.params.keyLen, {
    N: file.params.N,
    r: file.params.r,
    p: file.params.p,
    maxmem: MAXMEM,
  });
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(Buffer.from(file.authTag, "base64"));
  const ciphertext = Buffer.from(file.ciphertext, "base64");
  let plaintext: Buffer;
  try {
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  } catch {
    throw new Error("解密失败：主密码错误或文件已损坏");
  }
  return JSON.parse(plaintext.toString("utf8")) as VaultData;
}

// ---- 文件读写（原子写：先写临时文件再 rename，避免写一半损坏）----

export function loadVaultFile(path: string): EncryptedVaultFile {
  const txt = readFileSync(path, "utf8");
  return JSON.parse(txt) as EncryptedVaultFile;
}

export function saveVaultFile(path: string, file: EncryptedVaultFile): void {
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, JSON.stringify(file, null, 2), { encoding: "utf8", mode: 0o600 });
  renameSync(tmp, path);
}

export function vaultExists(path: string): boolean {
  return existsSync(path);
}

/** 打开金库（读文件 + 解密） */
export function openVault(path: string, password: string): VaultData {
  return decryptVault(loadVaultFile(path), password);
}

/** 保存金库（加密 + 原子写） */
export function writeVault(path: string, data: VaultData, password: string): void {
  saveVaultFile(path, encryptVault(data, password));
}

export function emptyVault(): VaultData {
  return { version: 1, wallets: [] };
}
