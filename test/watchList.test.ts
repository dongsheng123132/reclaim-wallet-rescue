// 观察清单冷侧模块的离线单测 —— 不联网，全部用公开 BIP39 测试向量。
import { describe, it, expect, afterEach } from "vitest";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildWatchList,
  findWatchEntryByAddress,
  renderWatchListCsv,
  saveWatchListFile,
} from "../src/core/watchList.js";
import { mnemonicToAddresses } from "../src/core/derive.js";
import { writeVault } from "../src/core/vault.js";
import type { VaultData, VaultWallet, WatchListEntry, WatchListFile } from "../src/core/types.js";

// BIP39 官方公开测试向量（abandon ×11 + about），不是任何人的真实钱包。
const TEST_MNEMONIC =
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
// 另一条公开向量，用来构造「导出的地址对不上」的钱包。
const OTHER_MNEMONIC =
  "legal winner thank year wave sausage worth useful legal winner thank yellow";
// 公开格式的测试私钥（32 字节），同样不是真实资产。
const TEST_PRIVKEY = `0x${"11".repeat(32)}`;

const createdDirs: string[] = [];
function tmpDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "reclaim-watchlist-"));
  createdDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of createdDirs) if (existsSync(dir)) rmSync(dir, { recursive: true, force: true });
  createdDirs.length = 0;
});

function wallet(overrides: Partial<VaultWallet> & Pick<VaultWallet, "id">): VaultWallet {
  return {
    label: overrides.id,
    kind: "mnemonic",
    secret: TEST_MNEMONIC,
    addresses: {},
    createdAt: "2026-12-01T00:00:00.000Z",
    ...overrides,
  };
}

function vaultOf(...wallets: VaultWallet[]): VaultData {
  return { version: 1, wallets };
}

function entry(overrides: Partial<WatchListEntry> & Pick<WatchListEntry, "id">): WatchListEntry {
  return {
    label: overrides.id,
    status: "active",
    airdropWatch: true,
    addresses: {},
    createdAt: "2026-12-01T00:00:00.000Z",
    ...overrides,
  };
}

/** 极简 RFC4180 解析器（处理引号、双引号转义、引号内换行），用于校验 CSV 不破损 */
function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += c;
      }
    } else if (c === '"') {
      inQuotes = true;
    } else if (c === ",") {
      row.push(field);
      field = "";
    } else if (c === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else if (c !== "\r") {
      field += c;
    }
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

describe("buildWatchList · 向后兼容", () => {
  it("旧版 v1 钱包（无新增可选字段）无损生成观察清单", () => {
    // 故意用非标准格式的假地址，确保不会触发本地补全逻辑
    const vault = vaultOf(
      wallet({ id: "w1", label: "1# metamask", addresses: { eth: "0xabc" }, notes: "交易所提现" }),
      wallet({
        id: "w2",
        label: "旧 gas 站",
        kind: "privkey",
        secret: TEST_PRIVKEY,
        addresses: { eth: "0xdef" },
        gasStation: true,
        notes: undefined,
      }),
    );

    const list = buildWatchList(vault);

    expect(list.version).toBe(1);
    expect(list.generatedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(list.entries).toEqual([
      {
        id: "w1",
        label: "1# metamask",
        status: "active",
        airdropWatch: true,
        addresses: { eth: "0xabc" },
        notes: "交易所提现",
        createdAt: "2026-12-01T00:00:00.000Z",
      },
      {
        id: "w2",
        label: "旧 gas 站",
        // 旧记录的 gasStation: true 继续被识别为 gas 站
        status: "gas-station",
        airdropWatch: true,
        addresses: { eth: "0xdef" },
        createdAt: "2026-12-01T00:00:00.000Z",
      },
    ]);
    // 任何密钥相关的字段都不该出现
    for (const e of list.entries) {
      expect(Object.keys(e)).not.toContain("secret");
      expect(Object.keys(e)).not.toContain("recoveredBy");
      expect(Object.keys(e)).not.toContain("kind");
    }
  });

  it("新增可选字段被完整保留（status / airdropWatch / sourceTag / activeSubAccounts）", () => {
    const vault = vaultOf(
      wallet({
        id: "w9",
        label: "9# 已暴露",
        status: "retired-exposed",
        airdropWatch: false,
        sourceTag: "  9# okx  ",
        addresses: { eth: "0xabc" },
        notes: "已退役，只观察空投",
        activeSubAccounts: [
          { chain: "sui", index: 0, address: `0x${"ab".repeat(32)}`, note: "Scallop 旧仓" },
          { chain: "doge", index: 1, address: "D7Y55duLzXZz9r3mZpYfAq1sV6HjK8nQ2w" },
        ],
      }),
    );

    const [e] = buildWatchList(vault).entries;
    expect(e.status).toBe("retired-exposed");
    expect(e.airdropWatch).toBe(false);
    expect(e.sourceTag).toBe("9# okx");
    expect(e.notes).toBe("已退役，只观察空投");
    expect(e.activeSubAccounts).toEqual([
      { chain: "sui", index: 0, address: `0x${"ab".repeat(32)}`, note: "Scallop 旧仓" },
      { chain: "doge", index: 1, address: "D7Y55duLzXZz9r3mZpYfAq1sV6HjK8nQ2w" },
    ]);
  });

  it("不修改输入金库，也不把 secret / kind 带进输出", () => {
    const vault = vaultOf(wallet({ id: "w1", addresses: { eth: "0xabc" } }));
    const snapshot = JSON.parse(JSON.stringify(vault)) as VaultData;

    const list = buildWatchList(vault);

    expect(vault).toEqual(snapshot);
    const serialized = JSON.stringify(list);
    expect(serialized).not.toContain(TEST_MNEMONIC);
    expect(serialized).not.toContain('"secret"');
    expect(serialized).not.toContain(TEST_PRIVKEY);
  });
});

describe("buildWatchList · 纯本地地址补全", () => {
  it("地址全空的钱包按本地推导补齐多链地址（与 derive 结果一致）", () => {
    const derived = mnemonicToAddresses(TEST_MNEMONIC);
    const list = buildWatchList(vaultOf(wallet({ id: "w-empty", addresses: {} })));

    const [e] = list.entries;
    expect(e.addresses).toEqual({
      eth: derived.eth,
      btcSegwit: derived.btcSegwit,
      btcNested: derived.btcNested,
      btcTaproot: derived.btcTaproot,
      btcLegacy: derived.btcLegacy,
      sol: derived.sol,
      cosmos: derived.cosmos,
    });
  });

  it("只记录了 eth 且与默认账户一致时，补齐其余链；对不上则原样保留", () => {
    const derived = mnemonicToAddresses(TEST_MNEMONIC);
    const aligned = buildWatchList(
      vaultOf(wallet({ id: "aligned", addresses: { eth: derived.eth.toLowerCase() } })),
    ).entries[0];
    expect(aligned.addresses.eth).toBe(derived.eth.toLowerCase()); // 已记录的写法优先
    expect(aligned.addresses.sol).toBe(derived.sol);
    expect(aligned.addresses.cosmos).toBe(derived.cosmos);
    expect(aligned.addresses.btcSegwit).toBe(derived.btcSegwit);

    // 记录的是别的账户（这里用另一条公开向量的地址），不能硬塞 index 0 的地址
    const mismatchEth = mnemonicToAddresses(OTHER_MNEMONIC).eth;
    const mismatched = buildWatchList(
      vaultOf(wallet({ id: "mismatched", addresses: { eth: mismatchEth } })),
    ).entries[0];
    expect(mismatched.addresses).toEqual({ eth: mismatchEth });
  });

  it("私钥钱包同样只做本地推导，非法秘密不抛错", () => {
    const list = buildWatchList(
      vaultOf(
        wallet({ id: "pk", kind: "privkey", secret: TEST_PRIVKEY, addresses: {} }),
        wallet({ id: "bad", kind: "mnemonic", secret: "not a valid mnemonic at all", addresses: {} }),
      ),
    );
    expect(list.entries[0].addresses.eth).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(list.entries[0].addresses.sol).toBeUndefined(); // 私钥推不出 SOL
    expect(list.entries[1].addresses).toEqual({});
  });
});

describe("安全红线", () => {
  const vault = vaultOf(
    wallet({ id: "m", label: "助记词钱包", addresses: { eth: "0xabc" } }),
    wallet({ id: "p", label: "私钥钱包", kind: "privkey", secret: TEST_PRIVKEY, addresses: { eth: "0xdef" } }),
  );

  it("buildWatchList 输出绝不含 secret 字段或助记词/私钥原文", () => {
    const list = buildWatchList(vault);
    const serialized = JSON.stringify(list, null, 2);

    expect(serialized).not.toContain(TEST_MNEMONIC);
    expect(serialized).not.toContain(TEST_PRIVKEY);
    expect(serialized).not.toMatch(/"secret"\s*:/);
    expect(serialized).not.toMatch(/"mnemonic"\s*:/);
    expect(serialized).not.toMatch(/"privkey"\s*:/);
    for (const e of list.entries) {
      expect(e).not.toHaveProperty("secret");
      expect(e).not.toHaveProperty("kind");
    }
  });

  it("saveWatchListFile 落盘内容不含秘密原文，且权限 0600、不留 .tmp", () => {
    const path = join(tmpDir(), "watch.json");
    saveWatchListFile(path, buildWatchList(vault));

    const text = readFileSync(path, "utf8");
    expect(text).not.toContain(TEST_MNEMONIC);
    expect(text).not.toContain(TEST_PRIVKEY);
    expect(text).not.toMatch(/"secret"\s*:/);
    expect(text).not.toMatch(/"mnemonic"\s*:/);
    expect(statSync(path).mode & 0o777).toBe(0o600);
    expect(existsSync(`${path}.tmp`)).toBe(false);
  });

  it("saveWatchListFile 检测到敏感键时拒绝写盘", () => {
    const path = join(tmpDir(), "watch.json");
    const poisoned = {
      version: 1,
      generatedAt: "2026-12-06T00:00:00.000Z",
      entries: [
        {
          id: "x",
          label: "x",
          status: "active",
          airdropWatch: true,
          addresses: { eth: "0xabc" },
          createdAt: "",
          secret: TEST_MNEMONIC, // 模拟误传：有人把金库对象直接扔进来
        },
      ],
    } as unknown as WatchListFile;

    expect(() => saveWatchListFile(path, poisoned)).toThrow(/敏感字段/);
    expect(existsSync(path)).toBe(false);
    expect(existsSync(`${path}.tmp`)).toBe(false);

    // 嵌套（子账户数组里的）敏感键同样要挡住
    const nested = {
      version: 1,
      generatedAt: "2026-12-06T00:00:00.000Z",
      entries: [
        {
          id: "x",
          label: "x",
          status: "active",
          airdropWatch: true,
          addresses: { eth: "0xabc" },
          activeSubAccounts: [{ chain: "sui", index: 0, address: "0xabc", mnemonic: TEST_MNEMONIC }],
          createdAt: "",
        },
      ],
    } as unknown as WatchListFile;

    expect(() => saveWatchListFile(path, nested)).toThrow(/敏感字段/);
    expect(existsSync(path)).toBe(false);
  });
});

describe("merge 额外观察条目", () => {
  it("按地址去重（EVM 大小写不敏感），新地址正常合并", () => {
    const base = `0x${"ab".repeat(20)}`; // 0x + 40 hex
    const vault = vaultOf(wallet({ id: "w1", addresses: { eth: base } }));

    const list = buildWatchList(vault, [
      // 与金库条目重复（大写形式），应被跳过
      entry({ id: "dup", label: "重复", addresses: { eth: base.toUpperCase().replace("0X", "0x") } }),
      entry({
        id: "ext",
        label: "外部观察",
        sourceTag: "watch-only",
        airdropWatch: false,
        addresses: { sol: "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin" },
      }),
      // 没有任何地址的额外条目无从查询，直接丢弃
      entry({ id: "empty", addresses: {} }),
    ]);

    expect(list.entries.map((e) => e.id)).toEqual(["w1", "ext"]);
    expect(list.entries[1].sourceTag).toBe("watch-only");
    expect(list.entries[1].airdropWatch).toBe(false);
  });
});

describe("findWatchEntryByAddress", () => {
  const evm = `0x${"AbC".padEnd(40, "0")}`;
  const sol = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
  const btc = "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh";
  const sui = `0x${"1b81f16c".repeat(8)}`; // Sui 是 0x+64 hex，不是 EVM
  const doge = "D7Y55duLzXZz9r3mZpYfAq1sV6HjK8nQ2w";

  const list: WatchListFile = {
    version: 1,
    generatedAt: "2026-12-06T00:00:00.000Z",
    entries: [
      entry({ id: "evm-wallet", label: "EVM 钱包", addresses: { eth: evm } }),
      entry({
        id: "multi",
        label: "多链",
        addresses: { btcSegwit: btc, sol, sui },
        activeSubAccounts: [
          { chain: "sui", index: 0, address: sui, note: "scallop" },
          { chain: "doge", index: 3, address: doge },
        ],
      }),
    ],
  };

  it("EVM 地址大小写不敏感，且允许首尾空格", () => {
    const lower = evm.toLowerCase();
    expect(findWatchEntryByAddress(list, lower)).toMatchObject({
      matchedField: "addresses.eth",
      entry: { id: "evm-wallet" },
    });
    expect(findWatchEntryByAddress(list, `  ${evm.toUpperCase().replace("0X", "0x")}  `)).toMatchObject({
      matchedField: "addresses.eth",
    });
  });

  it("BTC / SOL / Sui / DOGE 精确匹配（trim 后）", () => {
    expect(findWatchEntryByAddress(list, ` ${btc} `)?.matchedField).toBe("addresses.btcSegwit");
    expect(findWatchEntryByAddress(list, sol)?.matchedField).toBe("addresses.sol");
    expect(findWatchEntryByAddress(list, sui)?.matchedField).toBe("addresses.sui");
  });

  it("支持 activeSubAccounts 反查", () => {
    expect(findWatchEntryByAddress(list, doge)).toMatchObject({
      matchedField: "activeSubAccounts[1].address",
      entry: { id: "multi" },
    });
  });

  it("大小写不同的 base58 地址不匹配；未知地址返回 null", () => {
    expect(findWatchEntryByAddress(list, sol.toLowerCase())).toBeNull();
    expect(findWatchEntryByAddress(list, `0x${"99".repeat(20)}`)).toBeNull();
    expect(findWatchEntryByAddress(list, "   ")).toBeNull();
  });
});

describe("renderWatchListCsv", () => {
  it("转义逗号 / 引号 / 换行并挡住公式注入，行宽恒定", () => {
    const note = '备注, 含 "引号"\n和换行';
    const subNote = '"纯引号"';
    const list: WatchListFile = {
      version: 1,
      generatedAt: "2026-12-06T00:00:00.000Z",
      entries: [
        entry({
          id: "a",
          label: "=SUM(A1)",
          status: "retired-exposed",
          sourceTag: "来源,A",
          addresses: { eth: `0x${"ab".repeat(20)}` },
          notes: note,
          activeSubAccounts: [{ chain: "sui", index: 3, address: `0x${"cd".repeat(32)}`, note: subNote }],
        }),
      ],
    };

    const csv = renderWatchListCsv(list);
    expect(csv.startsWith('label,status,sourceTag,chain,index,address,note\n')).toBe(true);

    const rows = parseCsv(csv);
    expect(rows[0]).toEqual(["label", "status", "sourceTag", "chain", "index", "address", "note"]);
    expect(rows).toHaveLength(3);

    // 顶层地址：index 留空；备注里的逗号/引号/换行必须完整还原
    expect(rows[1]).toEqual([
      "'=SUM(A1)", // 公式被 ': 前缀废掉
      "retired-exposed",
      "来源,A",
      "eth",
      "",
      `0x${"ab".repeat(20)}`,
      note,
    ]);
    // 子账户：带账户序号与自己的备注
    expect(rows[2]).toEqual([
      "'=SUM(A1)",
      "retired-exposed",
      "来源,A",
      "sui",
      "3",
      `0x${"cd".repeat(32)}`,
      subNote,
    ]);
  });

  it("没有备注时备注列为空，且行尾有换行", () => {
    const csv = renderWatchListCsv({
      version: 1,
      generatedAt: "2026-12-06T00:00:00.000Z",
      entries: [entry({ id: "a", addresses: { sol: "abc123" } })],
    });
    expect(csv.endsWith("\n")).toBe(true);
    expect(parseCsv(csv)[1]).toEqual(["a", "active", "", "sol", "", "abc123", ""]);
  });
});

describe("CLI · vault watch-export / watch-find（端到端，全程离线）", () => {
  const repoRoot = fileURLToPath(new URL("..", import.meta.url));
  const PASSWORD = "test-password";

  function runCli(args: string[], extraEnv: Record<string, string> = {}) {
    const env: NodeJS.ProcessEnv = { ...process.env, ...extraEnv };
    if (!("BUTLER_PASSWORD" in extraEnv)) delete env.BUTLER_PASSWORD;
    return spawnSync(process.execPath, ["node_modules/tsx/dist/cli.mjs", "src/cli.ts", ...args], {
      cwd: repoRoot, encoding: "utf8", timeout: 30000, env,
    });
  }

  function setup() {
    const dir = tmpDir();
    const vaultPath = join(dir, "vault.json");
    writeVault(vaultPath, vaultOf(wallet({
      id: "w1",
      label: "1# 测试钱包",
      status: "retired-exposed",
      sourceTag: "1# okx",
      notes: "空投观察",
      addresses: {},
    })), PASSWORD);
    return { dir, vaultPath };
  }

  function exportList(): { out: string; csv: string; list: WatchListFile } {
    const { dir, vaultPath } = setup();
    const out = join(dir, "watch.json");
    const csv = join(dir, "watch.csv");
    const exported = runCli(["vault", "watch-export", vaultPath, "--out", out, "--csv", csv], { BUTLER_PASSWORD: PASSWORD });
    expect(exported.status).toBe(0);
    return { out, csv, list: JSON.parse(readFileSync(out, "utf8")) as WatchListFile };
  }

  it("vault watch-export 写出 0600 的 JSON + CSV，且不含任何秘密", () => {
    const { out, csv, list } = exportList();

    const text = readFileSync(out, "utf8");
    expect(text).not.toContain(TEST_MNEMONIC);
    expect(text).not.toMatch(/"(?:secret|mnemonic|privkey)"\s*:/);
    expect(list.version).toBe(1);
    expect(list.entries).toHaveLength(1);
    expect(list.entries[0]).toMatchObject({
      id: "w1", label: "1# 测试钱包", status: "retired-exposed", sourceTag: "1# okx", notes: "空投观察",
    });
    // 地址由公开测试向量在本地推导补全
    const derived = mnemonicToAddresses(TEST_MNEMONIC);
    expect(list.entries[0].addresses.eth).toBe(derived.eth);
    expect(list.entries[0].addresses.sol).toBe(derived.sol);

    const csvText = readFileSync(csv, "utf8");
    expect(csvText.startsWith("label,status,sourceTag,chain,index,address,note\n")).toBe(true);
    expect(csvText).toContain("1# 测试钱包");
    expect(csvText).not.toContain(TEST_MNEMONIC);

    expect(statSync(out).mode & 0o777).toBe(0o600);
    expect(statSync(csv).mode & 0o777).toBe(0o600);
    expect(existsSync(`${out}.tmp`)).toBe(false);
    expect(existsSync(`${csv}.tmp`)).toBe(false);

    // stdout 只有条目数 / 路径 / 安全提示
    const cli = runCli(["vault", "watch-export", join(tmpDir(), "never.json"), "--out", join(tmpDir(), "x.json")]);
    expect(cli.status).not.toBe(0); // 金库不存在：失败而不是空成功
  });

  it("拒绝把主密码放进命令行参数", () => {
    const { dir, vaultPath } = setup();
    const passwordFlag = "--" + ["pass", "word"].join("");
    const cli = runCli(
      ["vault", "watch-export", vaultPath, passwordFlag, PASSWORD, "--out", join(dir, "watch.json")],
      { BUTLER_PASSWORD: PASSWORD },
    );
    expect(cli.status).toBe(1);
    expect(cli.stderr).toContain("不接受明文主密码");
    expect(existsSync(join(dir, "watch.json"))).toBe(false);
  });

  it("watch-find 命中时输出 label/status/sourceTag/matchedField/notes（含 --json）", () => {
    const { out, list } = exportList();
    const eth = list.entries[0].addresses.eth;
    const upper = eth.toUpperCase().replace("0X", "0x");

    // 不带任何密码环境变量：纯只读命令，不碰金库
    const json = runCli(["watch-find", out, upper, "--json"]);
    expect(json.stderr).toBe("");
    expect(json.status).toBe(0);
    expect(JSON.parse(json.stdout)).toMatchObject({
      found: true,
      matchedField: "addresses.eth",
      entry: {
        id: "w1", label: "1# 测试钱包", status: "retired-exposed",
        sourceTag: "1# okx", notes: "空投观察",
      },
    });

    const plain = runCli(["watch-find", out, eth]);
    expect(plain.status).toBe(0);
    expect(plain.stdout).toContain("命中: 1# 测试钱包");
    expect(plain.stdout).toContain("状态: retired-exposed");
    expect(plain.stdout).toContain("来源: 1# okx");
    expect(plain.stdout).toContain("匹配字段: addresses.eth");
    expect(plain.stdout).toContain("备注: 空投观察");
  });

  it("watch-find 未命中时给出清晰提示并以退出码 1 结束", () => {
    const { out } = exportList();
    const unknown = `0x${"99".repeat(20)}`;

    const json = runCli(["watch-find", out, unknown, "--json"]);
    expect(json.status).toBe(1);
    expect(JSON.parse(json.stdout)).toEqual({ found: false, address: unknown });

    const plain = runCli(["watch-find", out, unknown]);
    expect(plain.status).toBe(1);
    expect(plain.stderr).toContain("未在观察清单中找到地址");
    expect(plain.stdout).toBe("");
  });
});
