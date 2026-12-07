import { describe, it, expect, afterEach } from "vitest";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { randomUUID } from "node:crypto";
import { existsSync, rmSync, readFileSync } from "node:fs";
import {
  encryptVault,
  decryptVault,
  writeVault,
  openVault,
  emptyVault,
} from "../src/core/vault.js";
import type { VaultData } from "../src/core/types.js";

const created: string[] = [];
function tmpPath() {
  const p = join(tmpdir(), `butler-test-${randomUUID()}.json`);
  created.push(p);
  return p;
}
afterEach(() => {
  for (const p of created) if (existsSync(p)) rmSync(p);
  created.length = 0;
});

const sample: VaultData = {
  version: 1,
  wallets: [
    {
      id: "w1",
      label: "旧钱包A",
      kind: "mnemonic",
      secret: "legal winner thank year wave sausage worth useful legal winner thank yellow",
      addresses: { eth: "0xabc" },
      createdAt: "2026-07-17T00:00:00Z",
    },
  ],
};

describe("加密金库", () => {
  it("加密->解密 往返一致", () => {
    const enc = encryptVault(sample, "correct horse battery staple");
    const dec = decryptVault(enc, "correct horse battery staple");
    expect(dec).toEqual(sample);
  });

  it("密码错误应抛错", () => {
    const enc = encryptVault(sample, "right-pw");
    expect(() => decryptVault(enc, "wrong-pw")).toThrow();
  });

  it("密文被篡改应抛错（GCM 认证）", () => {
    const enc = encryptVault(sample, "pw");
    const tampered = { ...enc, ciphertext: Buffer.from("deadbeef").toString("base64") };
    expect(() => decryptVault(tampered, "pw")).toThrow();
  });

  it("落盘文件不含明文秘密", () => {
    const enc = encryptVault(sample, "pw");
    const serialized = JSON.stringify(enc);
    expect(serialized).not.toContain("legal winner");
    expect(serialized).not.toContain("旧钱包A");
  });

  it("写盘 + 读盘 往返一致", () => {
    const p = tmpPath();
    writeVault(p, sample, "pw");
    const loaded = openVault(p, "pw");
    expect(loaded).toEqual(sample);
    // 落盘文件里不该出现明文助记词
    expect(readFileSync(p, "utf8")).not.toContain("legal winner");
  });

  it("空金库可创建", () => {
    const p = tmpPath();
    writeVault(p, emptyVault(), "pw");
    expect(openVault(p, "pw").wallets.length).toBe(0);
  });
});
