#!/usr/bin/env node
// Reclaim (crypto-wallet-cleaner) CLI —— 全本地。冷侧命令(vault/derive/recover/scan-files/scan-chats)不联网；scan 才联网。
//
// 用法：
//   butler detect "<助记词或私钥>"
//   butler recover "<被打乱/倒序的助记词>"
//   butler derive  "<助记词或私钥>"
//   butler vault init      <vault.json>
//   butler vault add       <vault.json> --label "旧钱包A" --secret "<助记词/私钥>"
//   butler vault list      <vault.json>
//   butler vault addresses <vault.json>      # 只导出地址(watch-only)，冷热分离
//   butler scan <address>
//
// 主密码来源优先级：--password 参数 > BUTLER_PASSWORD 环境变量 > 交互式输入

import { createInterface } from "node:readline";
import { execFileSync } from "node:child_process";
import { homedir } from "node:os";
import { bech32 } from "@scure/base";
import { randomFillSync, randomUUID } from "node:crypto";
import { Writable } from "node:stream";
import { setTimeout as delay } from "node:timers/promises";
import {
  chmodSync, closeSync, constants as fsConstants, existsSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync,
  readdirSync, readFileSync, rmdirSync, statSync, unlinkSync, writeFileSync, writeSync, type BigIntStats,
} from "node:fs";
import { basename, dirname, extname, join, resolve } from "node:path";
import { detect, extractMnemonicFromText, extractMnemonicsFromNote } from "./core/format.js";
import { recoverMnemonic } from "./core/recover.js";
import {
  createIngestParser, findIngestDuplicate, ingestFingerprint, ingestLabel, safeIngestDisplay,
  summarizeIngest, type IngestResult, type IngestSummary,
} from "./core/ingest.js";
import { readOnceStreaming } from "./hygiene/readKeyOnce.js";
import {
  stitchMnemonics,
  matchExpectedAddress,
  type AddressKind,
  type StitchPart,
} from "./core/stitch.js";
import { stitchNoteTexts, type NoteInput } from "./core/notes.js";
import { ocrAvailability, ocrImages } from "./hygiene/ocr/index.js";
import {
  mnemonicToAddresses,
  mnemonicToSolKey,
  solAddressFromSeed,
  mnemonicAccounts,
  privkeyToAddresses,
  hexPrivkeyToBytes,
  wifToBytes,
} from "./core/derive.js";
import {
  openVault,
  encryptVault,
  saveVaultFile,
  writeVault,
  vaultExists,
  emptyVault,
} from "./core/vault.js";
import type { VaultData, VaultWallet, DerivedAddresses, WatchListFile } from "./core/types.js";
import { chainCfg, scanEvmAllChains } from "./scan/evm.js";
import { dotAccountsFromMnemonic, initPolkadot, dotPublicKeyFromAddress, ss58Variants, formatDot, addressFromPolkadotKeystore } from "./core/polkadot.js";
import { fetchDotBalance, DOT_DECIMALS, type DotBalance } from "./scan/polkadot.js";
import { runSweepBtc, renderSweepBtc } from "./sweep/btcSweep.js";
import { dogeAddressFromPrivkey, dogeAccountsFromMnemonic } from "./core/doge.js";
import { suiAccountsFromMnemonic, isSuiAddress } from "./core/sui.js";
import {
  buildDogeSweepTx,
  dogePrivkeyFromMnemonic,
  dogeAddressToScript,
  DOGE_DEFAULT_FEE_RATE,
  DOGE_MIN_FEE_RATE,
} from "./sweep/dogeSigner.js";
import { fetchDogeUtxos, fetchDogeRawTx, broadcastDoge } from "./scan/dogechain.js";
import { scanDoge } from "./scan/doge.js";
import { scanSuiDetailed, SUI_DECIMALS, type SuiAccountDetail } from "./scan/sui.js";
import { scanAndValue } from "./scan/index.js";
import { parseSinceSpec, scanFileSecrets, writeSkippedJsonl } from "./hygiene/index.js";
import { defaultCachePath, defaultPhotoCachePath, loadCache, saveCache } from "./hygiene/cache.js";
import { scanImageSecrets, IMAGE_EXTENSIONS } from "./hygiene/scanImages.js";
import { walkFiles } from "./hygiene/paths.js";
import {
  scanPhotos,
  renderPhotoScan,
  renderPhotoScanJson,
  PHOTO_ONLY_VALUES,
  type PhotoOnly,
} from "./hygiene/photos.js";
import {
  scanBackups,
  renderBackupScan,
  renderBackupScanJson,
  BACKUP_SOURCE_KINDS,
  type BackupSourceKind,
} from "./hygiene/backups.js";
import {
  scanChats,
  renderChatScan,
  renderChatScanJson,
  PLATFORM_FILTER_VALUES,
  type PlatformFilter,
} from "./hygiene/chats.js";
import { runAiAudit, renderAiAudit, renderAiAuditJson } from "./hygiene/aiAudit.js";
import {
  scanAiLogs,
  renderAiLogScan,
  renderAiLogScanJson,
  AI_LOG_TOOL_VALUES,
  type AiLogTool,
} from "./hygiene/aiLogs.js";
import { scanWithValue, renderScanWithValue, renderScanWithValueJson } from "./hygiene/scanWithValue.js";
import { renderFindings, renderFindingsJson, summarizeSkipped, humanBytes, KIND_LABEL } from "./hygiene/report.js";
import {
  buildBaseline,
  compareBaseline,
  baselineKey,
  loadBaseline,
  saveBaseline,
  type BaselineDiff,
} from "./hygiene/aiLogsBaseline.js";
import { sweepWallet, broadcastSignedSweep, parseGasWallet } from "./sweep/index.js";
import { formatUnits } from "viem";
import { suiSweep } from "./sweep/suiSweep.js";
import { buildFromScan, loadCampaign, saveCampaign, recordTx, renderHtml, renderText } from "./campaign/index.js";
import { applyScanToWorkspace } from "./core/patrol.js";
import { detectAddressChain } from "./scan/address.js";
import {
  loadWorkspace,
  saveWorkspace,
  workspaceExists,
  emptyWorkspace,
  newWallet,
  findWallet,
  buildRetireCard,
} from "./core/workspace.js";
import { applyEvent, statusLabel, canMark, ALL_STATUSES, type LifecycleStatus } from "./core/lifecycle.js";

// ---------- 参数解析 ----------
interface Flags {
  _: string[];
  [k: string]: string | boolean | string[];
}
function parseArgs(argv: string[], repeatAddress = false): Flags {
  const flags: Flags = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (repeatAddress && key === "address") {
        const addresses = Array.isArray(flags.address) ? flags.address : [];
        if (next === undefined || next.startsWith("--")) {
          addresses.push("");
        } else {
          addresses.push(next);
          i++;
        }
        flags.address = addresses;
      } else if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else flags[key] = true;
    } else (flags._ as string[]).push(a);
  }
  return flags;
}

/**
 * 布尔开关读取器 —— 三个扫描命令共用。
 *
 * 为什么必须共用且必须严格：`parseArgs` 遇到 `--flag value` 会把 value 当成 flag 的值。
 * 于是 `scan-files --no-cache ~/Desktop` 里的 `~/Desktop` 会被 `--no-cache` 吃掉，
 * roots 变空 → 回落到扫 `$HOME` —— **用户以为扫了 Desktop，实际扫了整个家目录**。
 * 这种"目标被静默改变"比扫不到更危险，所以布尔开关必须显式拒绝非布尔值。
 */
function makeBoolFlag(flags: Flags): (name: string) => boolean {
  return (name: string): boolean => {
    const v = flags[name];
    if (typeof v === "string") {
      delete flags[name];
      const lower = v.toLowerCase();
      if (lower === "false" || lower === "0" || lower === "no") return false;
      throw new Error(
        `--${name} 是开关，不收参数；收到「${v}」。若这是目录，请写在命令后面（如 scan-files <目录> --${name}）`,
      );
    }
    return v === true;
  };
}

/**
 * 数值开关必须是正整数。非法值直接抛错（main 捕获后 exit 1），
 * 绝不回落到默认值继续跑：`Number("abc")` = NaN 会让并发池起 0 个 worker，
 * 最终输出"扫描 0 个文件 · ✅ 没有发现" —— 把"一个文件都没读"伪装成"扫干净了"。
 */
function positiveIntFlag(flags: Flags, name: string): number | undefined {
  const v = flags[name];
  if (v === undefined) return undefined;
  if (typeof v !== "string") throw new Error(`--${name} 需要一个正整数`);
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1) {
    throw new Error(`--${name} 需要一个正整数，收到「${v}」`);
  }
  return n;
}

/** 非负整数开关（账户序号从 0 开始，0 合法） */
function nonNegativeIntFlag(flags: Flags, name: string): number | undefined {
  const v = flags[name];
  if (v === undefined) return undefined;
  if (typeof v !== "string") throw new Error(`--${name} 需要一个非负整数`);
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0) {
    throw new Error(`--${name} 需要一个非负整数，收到「${v}」`);
  }
  return n;
}

/**
 * 取值开关（--since / --skipped-out）必须真的带值。
 *
 * `parseArgs` 把裸开关解析成 `true`：`scan-files --skipped-out` 若不拦，
 * 就会去写一个名叫 `true` 的文件；`--since` 若不拦，字符串 "true" 会被当成时间窗，
 * 报出一句让人摸不着头脑的错。两种都会让用户以为参数生效了，所以这里硬失败、退出码 1。
 */
function stringFlag(flags: Flags, name: string, hint: string): string | undefined {
  const v = flags[name];
  if (v === undefined || v === false) return undefined;
  if (typeof v !== "string" || v.trim().length === 0) {
    throw new Error(`--${name} 需要一个值：${hint}`);
  }
  return v;
}

async function getPassword(flags: Flags, confirm = false, read = prompt): Promise<string> {
  if (typeof flags.password === "string") return flags.password;
  if (process.env.BUTLER_PASSWORD) return process.env.BUTLER_PASSWORD;
  const pw = await read("请输入主密码: ", true);
  if (confirm) {
    const pw2 = await read("再次输入确认: ", true);
    if (pw !== pw2) throw new Error("两次密码不一致");
  }
  return pw;
}

function prompt(question: string, muted = false, output: NodeJS.WriteStream = process.stdout): Promise<string> {
  const rl = createInterface({ input: process.stdin, output, terminal: muted ? process.stdin.isTTY : undefined });
  if (muted) {
    // 隐藏输入回显
    const out = output as unknown as { write: (s: string) => boolean };
    (rl as unknown as { _writeToOutput: (s: string) => void })._writeToOutput = (s: string) => {
      if (s.includes(question)) out.write(question);
    };
  }
  return new Promise((resolve) => {
    rl.question(question, (ans) => {
      rl.close();
      if (muted) output.write("\n");
      resolve(ans);
    });
  });
}

/**
 * 安全获取助记词/私钥：优先 --secret-file 或隐藏交互输入；
 * --secret 明文参数会进入 shell 历史与进程列表，保留但强烈警告。
 */
async function readSecret(flags: Flags, label = "助记词/私钥"): Promise<string> {
  if (typeof flags["secret-file"] === "string") {
    return readFileSync(String(flags["secret-file"]), "utf8").trim();
  }
  if (typeof flags.secret === "string") {
    console.error("⚠️  --secret 明文参数会进入 shell 历史与进程列表；更安全的做法：--secret-file <文件> 或直接回车用隐藏输入");
    return flags.secret.trim();
  }
  return (await prompt(`请输入${label}（不回显）: `, true)).trim();
}

// ---------- 推导辅助 ----------
function addressesFromSecret(secret: string): { kind: "mnemonic" | "privkey"; addresses: Partial<DerivedAddresses> } {
  const d = detect(secret);
  if (d.kind === "mnemonic-valid") {
    return { kind: "mnemonic", addresses: mnemonicToAddresses(secret) };
  }
  if (d.kind === "privkey-hex") {
    return { kind: "privkey", addresses: privkeyToAddresses(hexPrivkeyToBytes(secret)) };
  }
  if (d.kind === "privkey-wif") {
    return { kind: "privkey", addresses: privkeyToAddresses(wifToBytes(secret)) };
  }
  if (d.kind === "mnemonic-scrambled") {
    throw new Error("助记词顺序可能被打乱，请先用 `butler recover` 还原");
  }
  throw new Error(`无法识别的秘密：${d.note}`);
}

// ---------- 命令 ----------
async function cmdDetect(flags: Flags) {
  const input = (flags._ as string[])[0];
  if (!input) throw new Error("用法: butler detect \"<助记词或私钥>\"");
  const d = detect(input);
  console.log(`类型: ${d.kind}`);
  console.log(`说明: ${d.note}`);
}

async function cmdRecover(flags: Flags) {
  const input = (flags._ as string[])[0];
  if (!input) {
    throw new Error("用法: butler recover \"<被打乱的助记词>\" [--expect <已知地址>] [--max-index N]");
  }
  const expect = stringFlag(flags, "expect", "已知地址，如 0x... / cosmos1... / bc1q...");
  const maxIndex = nonNegativeIntFlag(flags, "max-index") ?? 0;
  const results = recoverMnemonic(input, { deriveAddress: !expect });
  if (results.length === 0) {
    console.log("❌ 没试出任何通过 BIP39 校验的顺序。可能不是英文助记词，或有单词拼错。");
    return;
  }
  let filtered = results;
  if (expect) {
    filtered = results.filter((r) =>
      Boolean(matchExpectedAddress(r.mnemonic, expect, { maxAccountIndex: maxIndex })),
    );
    if (filtered.length === 0) {
      console.log(`❌ ${results.length} 个通过校验的候选都对不上地址 ${expect}（已查账户 0..${maxIndex}）。`);
      console.log("   提示：确认地址来自哪条链/哪种地址类型；Keplr 第 N 个账户用 --max-index N-1。");
      process.exitCode = 1;
      return;
    }
  }
  console.log(`✅ 找到 ${filtered.length} 个通过校验的候选${expect ? "（已用地址核对）" : ""}：\n`);
  for (const r of filtered) {
    console.log(`  变换: ${r.label}`);
    console.log(`  助记词: ${r.mnemonic}`);
    if (r.ethAddress) console.log(`  ETH 地址: ${r.ethAddress}  ← 认得出是自己的那个就是它`);
    if (expect) console.log(`  地址匹配: ${expect}`);
    console.log("");
  }
  if (expect) console.log("⚠️ 明文只显示在终端；别截图、别贴到聊天工具。");
}

const ADDRESS_KIND_LABEL: Record<AddressKind, string> = {
  eth: "ETH",
  btcSegwit: "BTC segwit bc1q",
  btcNested: "BTC nested 3...",
  btcTaproot: "BTC taproot bc1p",
  btcLegacy: "BTC legacy 1...",
  sol: "SOL",
  cosmos: "COSMOS",
};

async function cmdStitch(flags: Flags) {
  const asJson = makeBoolFlag(flags)("json");
  const dir = stringFlag(flags, "dir", "包含 .txt/.md 分段文件的目录");
  const expect = stringFlag(flags, "expect", "已知地址，如 0x... / cosmos1... / bc1q...");
  const maxIndex = nonNegativeIntFlag(flags, "max-index") ?? 0;
  const passphrase = stringFlag(flags, "passphrase", "BIP39 passphrase（没设过就不填）");

  const parts: StitchPart[] = [];
  (flags._ as string[]).forEach((text, i) => parts.push({ label: `参数${i + 1}`, text }));
  if (dir) {
    let names: string[];
    try {
      names = readdirSync(dir)
        .filter((f) => /\.(txt|md)$/i.test(f))
        .sort();
    } catch {
      throw new Error(`目录读不了: ${dir}`);
    }
    if (names.length === 0) throw new Error(`目录里没有 .txt/.md 分段文件: ${dir}`);
    for (const name of names) {
      parts.push({ label: name, text: readFileSync(join(dir, name), "utf8") });
    }
  }
  if (parts.length === 0) {
    throw new Error(
      "用法: butler stitch \"<分段1>\" \"<分段2>\" [--expect <地址>] [--max-index N] [--json]\n" +
        "  或: butler stitch --dir <分段目录> --expect <地址>",
    );
  }

  const res = stitchMnemonics(parts, { expect, passphrase, maxAccountIndex: maxIndex });
  if (asJson) {
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  console.log(
    `分段：${res.parts.map((p) => `${p.label}(${p.wordCount}词)`).join(" + ")} = ${res.totalWords} 词`,
  );
  console.log(`通过 BIP39 校验的组合：${res.validCount} 个${res.truncated ? "（报告只列前 20 个）" : ""}`);

  if (res.matches.length > 0) {
    for (const m of res.matches) {
      const match = m.match!;
      console.log(
        `\n✅ 地址匹配：${match.address}  (${ADDRESS_KIND_LABEL[match.addressKind]} · account index ${match.accountIndex})`,
      );
      console.log(`   排列：${m.order} / ${m.transform}`);
      console.log(`   助记词：${m.mnemonic}`);
    }
    console.log("\n⚠️ 明文只显示在终端；别截图、别贴到聊天工具。");
    return;
  }

  if (expect) {
    console.log(`\n❌ 没有组合能派生出 ${expect}（已派生比对 ${res.derivations} 次）。`);
    console.log("   建议：确认地址来自哪条链/哪种地址类型；Keplr 第 N 个账户用 --max-index N-1。");
    if (res.candidates.length > 0) {
      console.log("   通过校验但地址不符的组合（可能是别的钱包）：");
      for (const c of res.candidates) console.log(`   • ${c.order} / ${c.transform}`);
    }
    process.exitCode = 1;
    return;
  }

  if (res.candidates.length === 0) {
    console.log("\n❌ 没有组合通过 BIP39 校验。");
    process.exitCode = 1;
    return;
  }
  console.log("");
  for (const c of res.candidates) {
    console.log(`• ${c.order} / ${c.transform}`);
    console.log(`  ${c.mnemonic}`);
    console.log("");
  }
  console.log("提示：加上 --expect <你钱包里的地址> 可以用地址反查唯一组合。");
}

async function cmdOcr(flags: Flags) {
  const asJson = makeBoolFlag(flags)("json");
  const inputs = flags._ as string[];
  if (inputs.length === 0) {
    throw new Error(
      "用法: butler ocr <图片或目录...> [--json]\n" +
        "  本地识别（macOS Vision / Windows 自带 Windows.Media.Ocr），图片不出本机",
    );
  }

  const walk = walkFiles(inputs, { maxFileBytes: 50 * 1024 * 1024 });
  const images = walk.files.filter((f) => IMAGE_EXTENSIONS.has(extname(f.realPath).toLowerCase()));
  if (images.length === 0) {
    const reasons = walk.skipped.slice(0, 5).map((s) => `${s.path}（${s.reason}）`).join("；");
    throw new Error(`没有找到可识别的图片${reasons ? `：${reasons}` : ""}`);
  }

  const avail = ocrAvailability();
  if (!avail.available) {
    throw new Error(`${avail.reason ?? "本地 OCR 不可用"}${avail.hint ? `\n${avail.hint}` : ""}`);
  }

  const results = await ocrImages(images.map((f) => f.realPath));
  if (asJson) {
    console.log(JSON.stringify({ ocrAvailable: true, files: results }, null, 2));
  } else {
    for (const r of results) {
      console.log(`\n=== ${r.path} ===`);
      if (r.error) {
        console.error(`OCR 失败: ${r.error}`);
        continue;
      }
      if (r.lines.length === 0) {
        console.log("（没有识别到文字）");
        continue;
      }
      for (const l of r.lines) console.log(l.text);
    }
  }

  const failed = results.filter((r) => r.error).length;
  if (failed > 0) {
    console.error(`\n⚠️ ${failed}/${results.length} 张图 OCR 失败（失败不等于没有密钥）`);
    if (failed === results.length) process.exitCode = 1;
  }
  if (!asJson) {
    console.error("\n⚠️ OCR 文本可能包含助记词/私钥明文：只在本机终端看，别截图、别贴聊天工具、别上传。");
  }
}

async function cmdStitchNotes(flags: Flags) {
  const asJson = makeBoolFlag(flags)("json");
  const noOcr = makeBoolFlag(flags)("no-ocr");
  const dir = stringFlag(flags, "dir", "包含笔记/截图的目录");
  const maxIndex = nonNegativeIntFlag(flags, "max-index") ?? 0;
  const passphrase = stringFlag(flags, "passphrase", "BIP39 passphrase（没设过就不填）");
  const minWords = nonNegativeIntFlag(flags, "min-words") ?? 3;

  const inputs = [...(flags._ as string[])];
  if (dir) inputs.push(dir);
  if (inputs.length === 0) {
    throw new Error(
      "用法: butler stitch-notes <笔记.txt|截图.png|目录...> [--max-index N] [--json]\n" +
        "  笔记里要有地址 + 半段助记词，另一半放在别的笔记里；会自动 OCR 图片。\n" +
        "  Keplr 第 N 个账户用 --max-index N-1；不会把地址对不上的组合当结果。",
    );
  }

  const walk = walkFiles(inputs, { maxFileBytes: 50 * 1024 * 1024 });
  const notes: NoteInput[] = [];
  const images: string[] = [];
  const labelSeen = new Map<string, number>();
  const uniqueLabel = (path: string): string => {
    const base = basename(path);
    const n = (labelSeen.get(base) ?? 0) + 1;
    labelSeen.set(base, n);
    return n === 1 ? base : `${base}#${n}`;
  };

  for (const f of walk.files) {
    const ext = extname(f.realPath).toLowerCase();
    if (IMAGE_EXTENSIONS.has(ext)) images.push(f.realPath);
    else if (ext === ".txt" || ext === ".md") {
      notes.push({ label: uniqueLabel(f.realPath), text: readFileSync(f.realPath, "utf8") });
    }
  }

  const ocrFailures: { path: string; error: string }[] = [];
  if (images.length > 0) {
    if (noOcr) {
      console.error(`⚠️ 按 --no-ocr 跳过了 ${images.length} 张图片（它们未参与配对，不等于没有密钥）`);
    } else {
      const avail = ocrAvailability();
      if (!avail.available) {
        throw new Error(`${avail.reason ?? "本地 OCR 不可用"}${avail.hint ? `\n${avail.hint}` : ""}`);
      }
      const results = await ocrImages(images);
      for (const r of results) {
        if (r.error) {
          ocrFailures.push({ path: r.path, error: r.error });
          continue;
        }
        notes.push({ label: uniqueLabel(r.path), text: r.lines.map((l) => l.text).join("\n") });
      }
    }
  }

  if (notes.length === 0) {
    const detail =
      ocrFailures.length > 0
        ? `；OCR 失败：${ocrFailures.map((f) => `${f.path}（${f.error}）`).join("，")}`
        : "";
    throw new Error(`没有可解析的笔记${detail}`);
  }

  const res = stitchNoteTexts(notes, { maxAccountIndex: maxIndex, passphrase, minWords });

  if (asJson) {
    console.log(
      JSON.stringify(
        {
          notes: notes.map((n) => n.label),
          ocrFailures,
          skipped: walk.skipped,
          ...res,
        },
        null,
        2,
      ),
    );
    if (res.matches.length === 0) process.exitCode = 1;
    return;
  }

  console.log(
    `笔记：${notes.map((n) => n.label).join("、")}（共 ${res.fragments.length} 段词、${res.addresses.length} 个地址）`,
  );
  if (ocrFailures.length > 0) {
    console.error(`⚠️ ${ocrFailures.length} 张图 OCR 失败：${ocrFailures.map((f) => f.path).join("，")}`);
  }
  console.log(`配对尝试：${res.pairsTried} 组${res.truncated ? "（已达上限，未穷尽）" : ""}`);

  if (res.matches.length === 0) {
    console.log("\n❌ 没有组合能派生出笔记里的地址。");
    console.log("   常见原因：另一半还没找到/没识别成功；地址来自别的链或别的地址类型；Keplr 账户序号未覆盖。");
    if (maxIndex === 0) console.log("   排查：Keplr 第 N 个账户用 --max-index N-1 再试。");
    process.exitCode = 1;
    return;
  }

  console.log(`\n✅ ${res.matches.length} 个组合被地址命中：`);
  for (const m of res.matches) {
    console.log(
      `\n● ${m.match.address}  (${ADDRESS_KIND_LABEL[m.match.addressKind]} · account index ${m.match.accountIndex})`,
    );
    console.log(
      `  来源：${m.parts.map((p) => `${p.noteLabel}#${p.index}(${p.wordCount}词)`).join(" + ")}`,
    );
    console.log(`  助记词：${m.mnemonic}`);
  }
  console.log("\n⚠️ 明文只显示在终端；别截图、别贴到聊天工具。");
}

async function cmdDerive(flags: Flags) {
  const input = (flags._ as string[])[0];
  if (!input) throw new Error("用法: butler derive \"<助记词或私钥>\"");
  const d = detect(input);
  if (d.kind === "mnemonic-valid") {
    const count = Number(flags.count) || 5;
    // 波卡：同一助记词走 sr25519，和 ETH/BTC 那套 secp256k1 地址完全无关
    await initPolkadot();
    const dots = dotAccountsFromMnemonic(input, Math.min(count, 20));
    const doges = dogeAccountsFromMnemonic(input, Math.min(count, 20));
    console.log(`同一助记词派生的前 ${count} 个账户（MetaMask 里的 Account 1..${count}）：\n`);
    for (const r of mnemonicAccounts(input, count)) {
      console.log(`● Account ${r.index + 1}  (index ${r.index})`);
      console.log(`  ETH           : ${r.eth}`);
      console.log(`  ETH(Ledger)   : ${r.ethLedger}`);
      console.log(`  BTC(segwit)   : ${r.btcSegwit}`);
      console.log(`  BTC(nested)   : ${r.btcNested}`);
      console.log(`  BTC(taproot)  : ${r.btcTaproot}`);
      console.log(`  BTC(legacy)   : ${r.btcLegacy}`);
      console.log(`  SOL           : ${r.sol}`);
      console.log(`  COSMOS        : ${r.cosmos}   (Keplr 默认路径)`);
      const dot = dots[r.index];
      if (dot) {
        console.log(`  DOT (Polkadot): ${dot.dot}   (sr25519，${dot.path === "" ? "助记词本身" : "派生路径 " + dot.path})`);
        console.log(`  KSM (Kusama)  : ${dot.kusama}   (同一把钥匙，网络不同)`);
      }
      const doge = doges[r.index];
      if (doge) console.log(`  DOGE          : ${doge.address}   (${doge.path})`);
      console.log("");
    }
    console.log("认出你自己的地址后：扫描它看余额；秒集时用 --index <序号> 指定该账户。");
    return;
  }
  const { kind, addresses } = addressesFromSecret(input);
  console.log(`来源: ${kind}`);
  printAddresses(addresses);
}

function printAddresses(a: Partial<DerivedAddresses>) {
  if (a.eth) console.log(`  ETH     : ${a.eth}`);
  if (a.btcSegwit) console.log(`  BTC     : ${a.btcSegwit}  (segwit bc1q)`);
  if (a.btcNested) console.log(`  BTC     : ${a.btcNested}  (nested 3...)`);
  if (a.btcTaproot) console.log(`  BTC     : ${a.btcTaproot}  (taproot bc1p)`);
  if (a.btcLegacy) console.log(`  BTC     : ${a.btcLegacy}  (legacy 1...)`);
  if (a.sol) console.log(`  SOL     : ${a.sol}`);
  if (a.cosmos) console.log(`  COSMOS  : ${a.cosmos}`);
}

/**
 * Polkadot / 波卡：助记词 → DOT 地址（sr25519）→ 查余额 + 质押。
 *
 * 只做两件事：本地推导地址、把地址发出去查余额。助记词本身不出本机、不联网。
 * 地址同时给出三种 SS58 编码（Polkadot / Kusama / Substrate 通用），
 * 因为同一把钥匙在不同钱包里显示的地址长得不一样，用户要能对得上。
 *
 * 输入来源（优先级从高到低）：
 *   1. `--secret-file <文件>`：一行一条（空行和 # 开头的注释跳过）——**批量查最安全**，
 *      助记词不进 shell 历史、不进进程列表、不贴聊天框；
 *   2. 位置参数：单条助记词或地址（⚠️ 会进 shell 历史）；
 *   3. 都没给：隐藏输入（不回显）。
 */
async function cmdDot(flags: Flags) {
  const positions = ((flags._ as unknown[]) ?? []).filter((x): x is string => typeof x === "string" && x.length > 0);
  const secretFile = typeof flags["secret-file"] === "string" ? String(flags["secret-file"]) : undefined;

  let secrets: string[];
  if (secretFile) {
    if (positions.length > 0) {
      throw new Error("--secret-file 已经给了文件，就不要再跟位置参数（避免把助记词又写进 shell 历史）");
    }
    if (!existsSync(secretFile)) throw new Error(`--secret-file 指向的文件不存在: ${secretFile}`);
    {
      const text = readFileSync(secretFile, "utf8");
      const fromNote = extractMnemonicsFromNote(text);
      secrets =
        fromNote.length > 0
          ? fromNote
          : text
              .split(/\r?\n/)
              .map((l) => l.trim())
              .filter((l) => l.length > 0 && !l.startsWith("#"))
              .map((l) => extractMnemonicFromText(l) ?? l)
              .filter((l, i, arr) => arr.indexOf(l) === i);
    }
    if (secrets.length === 0) throw new Error(`--secret-file 里没有任何内容（一行一条助记词或地址）: ${secretFile}`);
  } else if (positions.length > 0) {
    secrets = positions;
  } else {
    secrets = [await readSecret(flags)];
  }

  let count = 3;
  if (flags.accounts !== undefined) {
    if (typeof flags.accounts === "boolean") throw new Error("--accounts 需要跟一个数字，例如 --accounts 5");
    const n = Number(flags.accounts);
    if (!Number.isInteger(n) || n < 1 || n > 200) {
      throw new Error(`--accounts 必须是 1..200 的整数，收到「${String(flags.accounts)}」`);
    }
    count = n;
  }
  if (flags.rpc !== undefined && typeof flags.rpc === "boolean") {
    throw new Error("--rpc 需要跟一个 URL，例如 --rpc https://rpc.polkadot.io");
  }
  const rpcUrls = typeof flags.rpc === "string" ? [flags.rpc] : undefined;
  const asJson = Boolean(flags.json);

  await initPolkadot();

  interface Target {
    label: string;
    dot: string;
    kusama: string;
    generic: string;
  }

  /** 一条输入 → 要查的地址列表（助记词出多个账户；地址出它自己） */
  function targetsFor(secret: string): Target[] {
    // Polkadot.js 导出的 .json keystore：内容被 scrypt 加密，但 address 字段是公开的，
    // 查余额根本不需要密码——这一步专门对付"用户手里只有 keystore 文件"的场景。
    if (/\.json$/i.test(secret.trim()) && existsSync(secret.trim())) {
      const ks = addressFromPolkadotKeystore(readFileSync(secret.trim(), "utf8"));
      if (ks) {
        const v = ss58Variants(dotPublicKeyFromAddress(ks.address));
        return [
          {
            label: ks.encrypted
              ? "Polkadot.js keystore（加密文件；地址可直接查，转账要密码）"
              : "Polkadot.js keystore（未加密；地址可直接查）",
            dot: v.dot,
            kusama: v.kusama,
            generic: v.generic,
          },
        ];
      }
    }

    const d = detect(secret);
    if (d.kind === "mnemonic-valid") {
      return dotAccountsFromMnemonic(secret, count).map((a) => ({
        label: a.index === null ? "账户 1（助记词本身）" : `账户 ${a.index + 2}（派生路径 ${a.path}）`,
        dot: a.dot,
        kusama: a.kusama,
        generic: a.generic,
      }));
    }
    // 不是助记词：当成地址。SS58 编码合法就查它。
    let pub: Uint8Array;
    try {
      pub = dotPublicKeyFromAddress(secret);
    } catch {
      throw new Error(`第 ${secrets.indexOf(secret) + 1} 条既不是合法助记词，也不是合法的 Polkadot/Substrate 地址（SS58 解码失败）`);
    }
    const v = ss58Variants(pub);
    return [{ label: "地址", dot: v.dot, kusama: v.kusama, generic: v.generic }];
  }

  type Row = { group: number; groupTotal: number; target: Target; balance?: DotBalance; error?: string };
  const rows: Row[] = [];
  for (let gi = 0; gi < secrets.length; gi++) {
    let targets: Target[];
    try {
      targets = targetsFor(secrets[gi]);
    } catch (e) {
      rows.push({
        group: gi + 1,
        groupTotal: secrets.length,
        target: { label: "（无法识别）", dot: "-", kusama: "-", generic: "-" },
        error: e instanceof Error ? e.message : String(e),
      });
      continue;
    }
    for (const t of targets) {
      try {
        rows.push({ group: gi + 1, groupTotal: secrets.length, target: t, balance: await fetchDotBalance(t.dot, { rpcUrls }) });
      } catch (e) {
        rows.push({ group: gi + 1, groupTotal: secrets.length, target: t, error: e instanceof Error ? e.message : String(e) });
      }
    }
  }

  if (asJson) {
    console.log(
      JSON.stringify(
        rows.map((r) => ({
          secretIndex: r.group,
          label: r.target.label,
          address: r.target.dot,
          kusama: r.target.kusama,
          generic: r.target.generic,
          error: r.error,
          balance: r.balance
            ? {
                free: r.balance.free.toString(),
                reserved: r.balance.reserved.toString(),
                frozen: r.balance.frozen.toString(),
                staked: r.balance.staked.toString(),
                stakedActive: r.balance.stakedActive.toString(),
                controller: r.balance.controller,
                accountExists: r.balance.accountExists,
                stakingChecked: r.balance.stakingChecked,
                rpc: r.balance.rpc,
              }
            : undefined,
        })),
        null,
        2,
      ),
    );
  } else {
    console.log("🟣 Polkadot / 波卡余额（只把地址发出去，助记词不出本机）\n");
    let lastGroup = 0;
    for (const r of rows) {
      if (r.group !== lastGroup) {
        lastGroup = r.group;
        if (r.groupTotal > 1) console.log(`━━ 第 ${r.group}/${r.groupTotal} 条 ━━`);
      }
      console.log(`● ${r.target.label}`);
      if (r.target.dot !== "-") {
        console.log(`  DOT (Polkadot) : ${r.target.dot}`);
        console.log(`  Kusama         : ${r.target.kusama}   (同一把钥匙，Kusama 网络)`);
        console.log(`  Substrate 通用 : ${r.target.generic}   (交易所/开发链常见形态)`);
      }
      if (r.error) {
        console.log(`  ⚠️ 查询失败：${r.error.split("\n")[0]}`);
      } else if (r.balance) {
        const b = r.balance;
        if (!b.accountExists) {
          console.log("  余额：0 —— 链上没有这个账户（从未收到过 DOT）");
        } else {
          const parts = [
            `可用 ${formatDot(b.free, DOT_DECIMALS)}`,
            `预留 ${formatDot(b.reserved, DOT_DECIMALS)}`,
            `冻结 ${formatDot(b.frozen, DOT_DECIMALS)}`,
          ];
          const staking = b.stakingChecked
            ? b.staked > 0n
              ? `质押 ${formatDot(b.staked, DOT_DECIMALS)}（active ${formatDot(b.stakedActive, DOT_DECIMALS)}，controller ${b.controller ?? "-"}）`
              : "无质押"
            : "⚠️ 质押未能确认";
          console.log(`  余额：${formatDot(b.free + b.reserved, DOT_DECIMALS)} DOT  （${parts.join(" / ")}；${staking}）`);
        }
      }
      console.log("");
    }
  }

  // 一个都没查成就 exit 6：无法观测，不能报成"没钱"
  if (rows.length > 0 && rows.every((r) => r.error)) process.exitCode = 6;
}

/**
 * Dogecoin：助记词 → DOGE 地址（m/44'/3'/0'/0/i，P2PKH D 开头）→ 查余额。
 *
 * 为什么单独一条命令：DOGE 不在 ETH/BTC/SOL/COSMOS 那套派生里，用户的钱包确实会漏。
 * 只把地址发出去查余额，助记词不出本机。
 */
async function cmdDoge(flags: Flags) {
  const positions = ((flags._ as unknown[]) ?? []).filter((x): x is string => typeof x === "string" && x.length > 0);
  const secretFile = typeof flags["secret-file"] === "string" ? String(flags["secret-file"]) : undefined;

  let secrets: string[];
  if (secretFile) {
    if (positions.length > 0) throw new Error("--secret-file 已给文件，就不要再跟位置参数（避免助记词进 shell 历史）");
    if (!existsSync(secretFile)) throw new Error(`--secret-file 指向的文件不存在: ${secretFile}`);
    {
      const text = readFileSync(secretFile, "utf8");
      const fromNote = extractMnemonicsFromNote(text);
      secrets =
        fromNote.length > 0
          ? fromNote
          : text
              .split(/\r?\n/)
              .map((l) => l.trim())
              .filter((l) => l.length > 0 && !l.startsWith("#"))
              .map((l) => extractMnemonicFromText(l) ?? l)
              .filter((l, i, arr) => arr.indexOf(l) === i);
    }
    if (secrets.length === 0) throw new Error(`--secret-file 里没有内容（一行一条助记词或地址）: ${secretFile}`);
  } else if (positions.length > 0) {
    secrets = [positions[0]];
  } else {
    secrets = [await readSecret(flags, "助记词或 DOGE 地址")];
  }

  let count = 5;
  if (flags.accounts !== undefined) {
    if (typeof flags.accounts === "boolean") throw new Error("--accounts 需要跟一个数字，例如 --accounts 5");
    const n = Number(flags.accounts);
    if (!Number.isInteger(n) || n < 1 || n > 200) {
      throw new Error(`--accounts 必须是 1..200 的整数，收到「${String(flags.accounts)}」`);
    }
    count = n;
  }

  const rows: { group: number; label: string; address: string; amount?: number; error?: string }[] = [];
  for (let gi = 0; gi < secrets.length; gi++) {
    const secret = secrets[gi];
    const d = detect(secret);
    const targets: { label: string; address: string }[] = [];
    if (d.kind === "mnemonic-valid") {
      for (const a of dogeAccountsFromMnemonic(secret, count)) {
        targets.push({ label: `账户 ${a.index + 1}（${a.path}）`, address: a.address });
      }
    } else if (/^[DnA][1-9A-HJ-NP-Za-km-z]{25,39}$/.test(secret.trim())) {
      targets.push({ label: "地址", address: secret.trim() });
    } else {
      rows.push({ group: gi + 1, label: "（无法识别）", address: "-", error: `第 ${gi + 1} 条既不是助记词，也不像 DOGE 地址` });
      continue;
    }
    for (const t of targets) {
      const res = await scanDoge(t.address);
      if (res.error) rows.push({ group: gi + 1, label: t.label, address: t.address, error: res.error });
      else rows.push({ group: gi + 1, label: t.label, address: t.address, amount: res.balances.find((b) => b.symbol === "DOGE")?.amount ?? 0 });
    }
  }

  if (flags.json) {
    console.log(JSON.stringify(rows, null, 2));
  } else {
    console.log("🐕 Dogecoin 余额（只把地址发出去，助记词不出本机）\n");
    let lastGroup = 0;
    for (const r of rows) {
      if (r.group !== lastGroup) {
        lastGroup = r.group;
        if (secrets.length > 1) console.log(`━━ 第 ${r.group}/${secrets.length} 条 ━━`);
      }
      console.log(`● ${r.label}`);
      if (r.address !== "-") console.log(`  ${r.address}`);
      if (r.error) console.log(`  ⚠️ 查询失败：${r.error.split("\n")[0]}\n`);
      else console.log(`  ${r.amount && r.amount > 0 ? `余额：${r.amount} DOGE  ⬅️ 有钱` : "余额：0 DOGE"}\n`);
    }
  }

  if (rows.length > 0 && rows.every((r) => r.error)) process.exitCode = 6;
}

/**
 * BTC 归集（UTXO 模型）。默认只构造不广播；--broadcast 还要再输一次 YES 才动真钱。
 */
async function cmdSweepBtc(flags: Flags) {
  const boolFlag = makeBoolFlag(flags);
  const allowUnverifiedTaproot = boolFlag("allow-unverified-taproot");
  const wantBroadcast = boolFlag("broadcast");
  const asJson = boolFlag("json");
  const str = (v: unknown) => (v === undefined || typeof v === "boolean" ? undefined : String(v));
  const res = await runSweepBtc(
    {
      to: str(flags.to),
      secretFile: str(flags["secret-file"]),
      secret: str(flags.secret),
      index: str(flags.index),
      type: str(flags.type),
      network: str(flags.network),
      feeRate: str(flags["fee-rate"]),
      minSats: str(flags["min-sats"]),
      maxFeeRatio: str(flags["max-fee-ratio"]),
      protectBelowSats: str(flags["protect-below"]),
      excludeUtxos: str(flags["exclude-utxo"]),
      allowUnverifiedTaproot,
      broadcast: wantBroadcast,
      json: asJson,
    },
    {
      secret: () => prompt("请输入助记词（不回显）: ", true),
      confirmBroadcast: async (summary) => {
        console.log("\n" + summary + "\n");
        const a = await prompt("确认广播？输入 YES 继续（其它任何输入都会取消）: ");
        return a.trim() === "YES";
      },
    },
  );
  if (asJson) console.log(JSON.stringify(res, null, 2));
  else console.log(renderSweepBtc(res));
}

/**
 * Sui：助记词 → 0x 地址（ed25519 / m/44'/784'）→ 查 SUI 余额。
 * 与 BTC/ETH 的 secp256k1 是两套密码学，地址互不相关；Sui 地址是 blake2b256(0x00 || pubkey)。
 */
async function cmdSui(flags: Flags) {
  const positions = ((flags._ as unknown[]) ?? []).filter((x): x is string => typeof x === "string" && x.length > 0);
  const secretFile = typeof flags["secret-file"] === "string" ? String(flags["secret-file"]) : undefined;

  let secrets: string[];
  if (secretFile) {
    const text = readFileSync(secretFile, "utf8");
    const fromNote = extractMnemonicsFromNote(text);
    secrets =
      fromNote.length > 0
        ? fromNote
        : text
            .split(/\r?\n/)
            .map((l) => l.trim())
            .filter((l) => l.length > 0 && !l.startsWith("#"));
  } else if (positions.length > 0) {
    secrets = [positions[0]];
  } else {
    secrets = [await readSecret(flags, "助记词或 Sui 地址")];
  }

  let count = 5;
  if (flags.accounts !== undefined) {
    if (typeof flags.accounts === "boolean") throw new Error("--accounts 需要跟一个数字");
    const n = Number(flags.accounts);
    if (!Number.isInteger(n) || n < 1 || n > 200) throw new Error(`--accounts 必须是 1..200，收到「${String(flags.accounts)}」`);
    count = n;
  }

  const rows: { group: number; label: string; address: string; detail?: SuiAccountDetail; error?: string }[] = [];
  for (let gi = 0; gi < secrets.length; gi++) {
    const secret = secrets[gi];
    const d = detect(secret);
    const targets: { label: string; address: string }[] = [];
    if (d.kind === "mnemonic-valid") {
      for (const a of suiAccountsFromMnemonic(secret, count)) {
        targets.push({ label: `账户 ${a.index + 1}（${a.path}）`, address: a.address });
      }
    } else if (isSuiAddress(secret)) {
      targets.push({ label: "地址", address: secret.trim() });
    } else {
      rows.push({
        group: gi + 1,
        label: "（无法识别）",
        address: "-",
        error: `第 ${gi + 1} 条既不是合法助记词，也不是合法 Sui 地址`,
      });
      continue;
    }
    for (const t of targets) {
      const detail = await scanSuiDetailed(t.address);
      if (detail.error) rows.push({ group: gi + 1, label: t.label, address: t.address, error: detail.error });
      else rows.push({ group: gi + 1, label: t.label, address: t.address, detail });
    }
  }

  if (flags.json) {
    console.log(
      JSON.stringify(
        rows.map((r) => ({
          group: r.group,
          label: r.label,
          address: r.address,
          error: r.error,
          detail: r.detail
            ? {
                suiMist: r.detail.suiMist.toString(),
                suiAmount: r.detail.suiAmount,
                otherCoins: r.detail.otherCoins,
                balancesTruncated: r.detail.balancesTruncated,
                stakes: r.detail.stakes.map((s) => ({
                  ...s,
                  principalMist: s.principalMist.toString(),
                })),
                stakedPrincipalMist: r.detail.stakedPrincipalMist.toString(),
                stakesTruncated: r.detail.stakesTruncated,
                fungibleStakes: r.detail.fungibleStakes,
                fungibleStakesTruncated: r.detail.fungibleStakesTruncated,
                ownedObjectCount: r.detail.ownedObjectCount,
                ownedObjectsTruncated: r.detail.ownedObjectsTruncated,
                hasAnyDetectedPosition: r.detail.hasAnyDetectedPosition,
              }
            : undefined,
        })),
        null,
        2,
      ),
    );
  } else {
    console.log("🌊 Sui 资产与质押（只把地址发出去，助记词不出本机）\n");
    let last = 0;
    for (const r of rows) {
      if (r.group !== last) {
        last = r.group;
        if (secrets.length > 1) console.log(`━━ 第 ${r.group}/${secrets.length} 条 ━━`);
      }
      console.log(`● ${r.label}\n  ${r.address}`);
      if (r.error) {
        console.log(`  ⚠️ 查询失败：${r.error.split("\n")[0]}\n`);
      } else if (r.detail) {
        const dt = r.detail;
        const freeStr = dt.suiMist > 0n ? `${dt.suiAmount} SUI  ⬅️ 有自由余额` : "0 SUI";
        console.log(`  自由余额：${freeStr}`);
        if (dt.otherCoins.length > 0) {
          const prefix = dt.balancesTruncated ? "至少 " : "";
          console.log(`  其他 Coin：${prefix}${dt.otherCoins.length} 种（${dt.otherCoins.slice(0, 3).map((c) => c.coinType.split("::").pop()).join(", ")}）`);
        }
        if (dt.stakes.length > 0) {
          const stakedSui = Number(dt.stakedPrincipalMist) / 10 ** SUI_DECIMALS;
          const prefix = dt.stakesTruncated ? "至少 " : "";
          console.log(`  🔒 原生质押：${prefix}${dt.stakes.length} 笔，本金 ${stakedSui} SUI（不含待领奖励；需先 unstake 等 1 epoch ≈24h）`);
        }
        if (dt.fungibleStakes.length > 0) {
          const prefix = dt.fungibleStakesTruncated ? "至少 " : "";
          console.log(`  🔒 FungibleStakedSui：${prefix}${dt.fungibleStakes.length} 个（池份额，非直接 MIST，需按协议赎回）`);
        }
        if (dt.ownedObjectCount > 0) {
          const prefix = dt.ownedObjectsTruncated ? "至少 " : "";
          console.log(`  📦 自有对象：${prefix}${dt.ownedObjectCount} 个（可能含 NFT / 协议凭证）`);
        }
        if (!dt.hasAnyDetectedPosition) {
          console.log("  状态：未发现已覆盖类型的资产（DeFi 共享对象覆盖不完整，切勿据此丢弃助记词）");
        }
        console.log("");
      }
    }
    console.log("提示：仅覆盖自由余额、StakedSui/FungibleStakedSui 与自有对象；Scallop/NAVI/Suilend 等共享对象借贷仓位需在对应协议核对。");
  }
  // 没有任何有效查询或全部失败 → 退出码 6（无法观测，不能静默 exit 0）
  if (rows.length === 0 || rows.every((r) => r.error)) process.exitCode = 6;
}

/**
 * DOGE 归集：助记词 → 地址 → UTXO → 拉取前序 rawTx 校验 → 构造签名 → （可选）广播。
 * 默认只预演；--broadcast 需要再输入 YES。推荐 --to 填新建多链自托管安全钱包（如 OKX Web3）而非直充交易所。
 */
async function cmdSweepDoge(flags: Flags) {
  const to = typeof flags.to === "string" ? flags.to : undefined;
  if (!to) throw new Error("用法: butler sweep-doge --to <DOGE 地址> [--secret-file <文件>] [--index N | --account N] [--fee-rate N] [--max-fee-ratio 0.25] [--max-fee-doge 1] [--broadcast]");
  // 目标地址先校验（错的地址不能进构造）
  dogeAddressToScript(to);
  const account = nonNegativeIntFlag(flags, "account");
  if (account !== undefined && (account >= 200 || flags.index !== undefined)) {
    throw new Error("--account 需要 0..199 的账户序号，且不能与 --index 同用");
  }

  const secretFile = typeof flags["secret-file"] === "string" ? String(flags["secret-file"]) : undefined;
  let secrets: string[];
  if (secretFile && account !== undefined) {
    let secret: string | undefined;
    const parser = createIngestParser(result => {
      if (secret || !("candidate" in result)) {
        throw new Error("--secret-file 需要一条可用的助记词或私钥");
      }
      secret = result.candidate.secret;
    });
    const read = await readOnceStreaming(secretFile, parser.write, { maxBytes: 4096, chunkBytes: 512, overlapChars: 0 });
    if (read.truncated || read.binary) throw new Error("--secret-file 需要一条可用的助记词或私钥");
    parser.finish();
    if (!secret) throw new Error("--secret-file 需要一条可用的助记词或私钥");
    secrets = [secret];
  } else if (secretFile) {
    const text = readFileSync(secretFile, "utf8");
    const parsed = extractMnemonicsFromNote(text);
    if (parsed.length === 0) throw new Error(`--secret-file 里没有解析出助记词: ${secretFile}`);
    secrets = parsed;
  } else if (typeof flags.secret === "string") {
    console.error("⚠️  --secret 明文会进 shell 历史；建议用 --secret-file");
    secrets = [flags.secret.trim()];
  } else {
    secrets = [(await readSecret(flags, "助记词")).trim()];
  }

  const exactSecretKind = account !== undefined ? detect(secrets[0]).kind : undefined;
  if (exactSecretKind && !["mnemonic-valid", "privkey-hex", "privkey-wif"].includes(exactSecretKind)) {
    throw new Error("--account 需要有效的助记词或私钥");
  }
  if (account && (exactSecretKind === "privkey-hex" || exactSecretKind === "privkey-wif")) {
    throw new Error("DOGE 私钥只有账户 0");
  }
  const maxIndex = account === undefined ? Number(flags.index ?? 5) : account + 1;
  if (!Number.isInteger(maxIndex) || maxIndex < 1 || maxIndex > 200) throw new Error(`--index 必须是 1..200，收到「${String(flags.index)}」`);
  // Dogecoin 的 minRelayTxFee 是 100 koinu/B（标准 1000 koinu/B）。
  const feeRateRaw = flags["fee-rate"] === undefined ? DOGE_DEFAULT_FEE_RATE : Number(flags["fee-rate"]);
  if (!Number.isFinite(feeRateRaw) || !(feeRateRaw > 0)) throw new Error(`--fee-rate 必须为正（koinu/vB），收到「${String(flags["fee-rate"])}」`);
  const feeRate = Math.max(DOGE_MIN_FEE_RATE, feeRateRaw);
  if (feeRate !== feeRateRaw) console.error(`⚠️  --fee-rate ${feeRateRaw} 低于 Dogecoin 最小中继费率，已按 ${DOGE_MIN_FEE_RATE} koinu/vB 处理`);
  const minDoge = flags["min-doge"] === undefined ? 0.01 : Number(flags["min-doge"]);
  if (!Number.isFinite(minDoge) || minDoge < 0) throw new Error(`--min-doge 必须是非负数，收到「${String(flags["min-doge"])}」`);
  const minKoinu = Math.round(minDoge * 1e8);
  const maxFeeRatio = flags["max-fee-ratio"] === undefined ? 0.25 : Number(flags["max-fee-ratio"]);
  if (!Number.isFinite(maxFeeRatio) || maxFeeRatio <= 0 || maxFeeRatio > 10) {
    throw new Error(`--max-fee-ratio 必须是 (0, 10] 的小数，收到「${String(flags["max-fee-ratio"])}」`);
  }
  const maxFeeDoge = flags["max-fee-doge"] === undefined ? 1 : Number(flags["max-fee-doge"]);
  if (!Number.isFinite(maxFeeDoge) || maxFeeDoge <= 0) {
    throw new Error(`--max-fee-doge 必须是正数，收到「${String(flags["max-fee-doge"])}」`);
  }
  const maxFeeKoinu = BigInt(Math.round(maxFeeDoge * 1e8));

  const rawTxCache = new Map<string, string>();
  const plans: { mi: number; index: number; address: string; utxos: number; totalIn: number; fee: number; send: number; txid: string; hex: string; error?: string }[] = [];
  for (let mi = 0; mi < secrets.length; mi++) {
    for (let i = account ?? 0; i < maxIndex; i++) {
      let address: string;
      let priv: Uint8Array;
      try {
        const secret = secrets[mi];
        const kind = exactSecretKind;
        if (kind === "privkey-hex" || kind === "privkey-wif") {
          priv = kind === "privkey-hex" ? hexPrivkeyToBytes(secret) : wifToBytes(secret);
          address = dogeAddressFromPrivkey(priv);
        } else {
          address = dogeAccountsFromMnemonic(secret, i + 1)[i].address;
          priv = dogePrivkeyFromMnemonic(secret, i);
        }
      } catch {
        continue;
      }
      let us;
      try {
        // BlockCypher 免费档 3 req/s、100 req/hr：串行 + 1.1s 间隔，429 退避重试一次
        await new Promise((r) => setTimeout(r, 1100));
        us = await fetchDogeUtxos(address);
      } catch {
        try {
          await new Promise((r) => setTimeout(r, 4000));
          us = await fetchDogeUtxos(address);
        } catch (e2) {
          plans.push({ mi: mi + 1, index: i, address, utxos: 0, totalIn: 0, fee: 0, send: 0, txid: "", hex: "", error: `UTXO 查询失败：${e2 instanceof Error ? e2.message : String(e2)}` });
          priv.fill(0);
          continue;
        }
      }
      if (us.length === 0) continue;
      const totalIn = us.reduce((s2, u) => s2 + u.value, 0);
      if (totalIn < minKoinu) {
        priv.fill(0);
        continue;
      }
      try {
        // 逐个拉取前序原始交易（同 txid 内存去重），关闭 allowLegacyWitnessUtxo，杜绝第三方 API 虚报金额
        const utxosWithRaw = [];
        for (const u of us) {
          let rawTx = rawTxCache.get(u.txid);
          if (!rawTx) {
            try {
              await new Promise((r) => setTimeout(r, 1100));
              rawTx = await fetchDogeRawTx(u.txid, { cache: rawTxCache });
            } catch {
              await new Promise((r) => setTimeout(r, 4000));
              rawTx = await fetchDogeRawTx(u.txid, { cache: rawTxCache });
            }
          }
          utxosWithRaw.push({ txid: u.txid, vout: u.vout, value: u.value, rawTx });
        }
        const tx = buildDogeSweepTx({
          privkey: priv,
          utxos: utxosWithRaw,
          sourceAddress: address,
          to,
          feeRate,
          maxFeeKoinu,
          maxFeeRatio,
        });
        plans.push({ mi: mi + 1, index: i, address, utxos: us.length, totalIn, fee: tx.fee, send: tx.sendAmount, txid: tx.txid, hex: tx.hex });
      } catch (e) {
        plans.push({ mi: mi + 1, index: i, address, utxos: us.length, totalIn, fee: 0, send: 0, txid: "", hex: "", error: `构造失败：${e instanceof Error ? e.message : String(e)}` });
      } finally {
        priv.fill(0);
      }
    }
  }

  const ok = plans.filter((p) => !p.error);
  const send = ok.reduce((s2, p) => s2 + p.send, 0);
  const fee = ok.reduce((s2, p) => s2 + p.fee, 0);

  if (!flags.json) {
    console.log(`🐕 DOGE 归集（${flags.broadcast === true ? "广播" : "预演"}）目标 ${to}，费率 ${feeRate} koinu/vB`);
    console.log("   提示：目标地址推荐新建多链自托管安全钱包（如 OKX Web3），不建议直接填交易所充值地址。\n");
    for (const p of plans) {
      console.log(`● #${p.mi} index=${p.index}  ${p.address}`);
      if (p.error) console.log(`  ⚠️ ${p.error}`);
      else
        console.log(
          `  输入 ${p.utxos}/${p.totalIn} koinu（${(p.totalIn / 1e8).toFixed(8)} DOGE）→ 发送 ${(p.send / 1e8).toFixed(8)} DOGE，手续费 ${p.fee} koinu（本地 txid: ${p.txid}）`,
        );
      console.log("");
    }
    console.log(`合计 ${ok.length} 笔：发送 ${(send / 1e8).toFixed(8)} DOGE，手续费 ${(fee / 1e8).toFixed(8)} DOGE`);
  }

  if (flags.broadcast !== true) {
    if (flags.json) console.log(JSON.stringify({ to, feeRate, broadcast: false, plans, broadcastTxs: [] }, null, 2));
    else console.log("确认无误后加 --broadcast 才会真的发出去。");
    return;
  }
  if (ok.length === 0) {
    if (flags.json) console.log(JSON.stringify({ to, feeRate, broadcast: false, plans, broadcastTxs: [] }, null, 2));
    return;
  }

  const summary = `即将广播 ${ok.length} 笔 DOGE，合计发送 ${(send / 1e8).toFixed(8)} DOGE，手续费 ${(fee / 1e8).toFixed(8)} DOGE，目标 ${to}`;
  console.error("\n" + summary + "\n");
  const answer = await prompt("确认广播？输入 YES 继续（其它输入取消）: ");
  if (answer.trim() !== "YES") throw new Error("已取消：没有广播任何 DOGE 交易");

  const broadcastTxs: { mi: number; index: number; address: string; txid: string; status: string }[] = [];
  for (const p of ok) {
    try {
      const txid = await broadcastDoge(p.hex);
      broadcastTxs.push({ mi: p.mi, index: p.index, address: p.address, txid, status: "已广播" });
      if (!flags.json) console.log(`  ✅ #${p.mi} index=${p.index} → ${txid}`);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      const status = `⚠️ 广播结果未知/失败：${msg.slice(0, 160)}（本地 txid=${p.txid}，请先在区块浏览器确认是否已上链，切勿直接重建重播）`;
      broadcastTxs.push({ mi: p.mi, index: p.index, address: p.address, txid: p.txid, status });
      if (!flags.json) console.log(`  ❌ #${p.mi} index=${p.index} ${status}`);
    }
  }
  if (flags.json) {
    console.log(JSON.stringify({ to, feeRate, broadcast: true, plans, broadcastTxs }, null, 2));
  }
}

const INGEST_MAX_BYTES = 8 * 1024 * 1024;
const INGEST_PASTE_MAX_BYTES = 20 * 1024 * 1024;
const INGEST_PASTE_MAX_LINES = 2000;
const INGEST_TEXT_EXT = new Set(["", ".txt", ".text", ".md", ".markdown", ".log", ".csv", ".tsv",
  ".json", ".jsonl", ".yml", ".yaml", ".toml", ".ini", ".env"]);
const INGEST_IMAGE_EXT = new Set([".png", ".jpg", ".jpeg", ".webp", ".heic"]);

function ingestPrompt(
  question: string,
  stop: AbortController,
  submit: (line: string) => boolean = () => true,
): Promise<string | undefined> {
  if (stop.signal.aborted || !process.stdin.isTTY) return Promise.resolve(undefined);
  // Readline handles editing in raw terminal mode. Its output sink never echoes typed text.
  const output = new Writable({ write(_chunk, _encoding, done) { done(); } });
  const rl = createInterface({ input: process.stdin, output, terminal: true, historySize: 0 });
  process.stderr.write(question);
  return new Promise((resolveAnswer) => {
    let answer: string | undefined;
    const close = () => rl.close();
    stop.signal.addEventListener("abort", close, { once: true });
    rl.once("SIGINT", () => stop.abort());
    const onLine = (line: string) => {
      if (!submit(line)) return;
      answer = line;
      close();
    };
    rl.on("line", onLine);
    rl.once("close", () => {
      rl.off("line", onLine);
      stop.signal.removeEventListener("abort", close);
      process.stderr.write("\r\x1b[2K");
      resolveAnswer(answer);
    });
  });
}

function ingestFileKey(stat: BigIntStats): string {
  return `${stat.dev}:${stat.ino}:${stat.mtimeNs}`;
}

function sameIngestFile(a: BigIntStats, b: BigIntStats): boolean {
  return b.isFile() && ingestFileKey(a) === ingestFileKey(b) && a.size === b.size && a.ctimeNs === b.ctimeNs;
}

async function readIngestFile(file: string, stat: BigIntStats): Promise<IngestResult[]> {
  if (stat.size > INGEST_MAX_BYTES) throw new Error("文件超过 8 MB 上限");
  const results: IngestResult[] = [];
  const parser = createIngestParser((result) => results.push(result));
  if (INGEST_IMAGE_EXT.has(extname(file).toLowerCase())) {
    if (!ocrAvailability().available) throw new Error("本机 OCR 不可用");
    const [image] = await ocrImages([file]);
    if (!image || image.error) throw new Error("本机 OCR 失败");
    for (const { text } of image.lines) {
      parser.write(text);
      parser.write("\n");
    }
  } else {
    const read = await readOnceStreaming(file, parser.write, { maxBytes: INGEST_MAX_BYTES, overlapChars: 0 });
    if (read.binary || read.truncated) throw new Error("文件为二进制或超过 8 MB 上限");
  }
  if (!sameIngestFile(stat, lstatSync(file, { bigint: true }))) throw new Error("读取期间文件已变化");
  parser.finish();
  return results;
}

async function readIngestPaste(stop: AbortController): Promise<IngestResult[] | undefined> {
  const lines: string[] = [];
  let bytes = 0;
  let oversized = false;
  const submission = await ingestPrompt(
    "粘贴助记词/私钥/整篇笔记（空行提交，:q 退出，:file <路径> 读文件） ",
    stop,
    (line) => {
      if (!line.trim() || line.trim() === ":q") return true;
      if (oversized) return false;
      if (!lines.length && line.trimStart().startsWith(":file ")) return true;
      bytes += Buffer.byteLength(line) + 1;
      if (lines.length >= INGEST_PASTE_MAX_LINES || bytes > INGEST_PASTE_MAX_BYTES) {
        oversized = true;
        lines.length = 0;
      } else lines.push(line);
      return false;
    },
  );
  if (submission === undefined || submission.trim() === ":q" || stop.signal.aborted) return;
  if (oversized) {
    process.stderr.write("粘贴超过 2000 行或 20 MiB 上限，请分批粘贴\n");
    return [];
  }
  if (submission.trimStart().startsWith(":file ")) {
    try {
      const file = resolve(submission.trimStart().slice(6).trim());
      const stat = lstatSync(file, { bigint: true });
      if (!stat.isFile()) throw new Error("需要常规文件");
      return await readIngestFile(file, stat);
    } catch {
      process.stderr.write("无法读取或解析源文件\n");
      return [];
    }
  }
  const results: IngestResult[] = [];
  const parser = createIngestParser((result) => results.push(result));
  for (const line of lines) {
    parser.write(line);
    parser.write("\n");
  }
  parser.finish();
  return results;
}

function shredIngestFile(file: string, original: BigIntStats) {
  const fd = openSync(file, fsConstants.O_WRONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
  const buffer = Buffer.alloc(64 * 1024);
  try {
    const current = fstatSync(fd, { bigint: true });
    if (!sameIngestFile(original, current) || current.nlink !== 1n) throw new Error("源文件已变化或存在硬链接");
    for (let offset = 0; offset < Number(original.size);) {
      const size = Math.min(buffer.length, Number(original.size) - offset);
      randomFillSync(buffer, 0, size);
      const written = writeSync(fd, buffer, 0, size, offset);
      if (written <= 0) throw new Error("覆写未完成");
      offset += written;
    }
    fsyncSync(fd);
    if (!sameIngestFile(fstatSync(fd, { bigint: true }), lstatSync(file, { bigint: true }))) {
      throw new Error("源文件路径已变化");
    }
    unlinkSync(file);
  } finally {
    buffer.fill(0);
    closeSync(fd);
  }
}

async function cmdVaultIngest(flags: Flags, path: string | undefined) {
  const switches = ["recursive", "watch", "shred", "yes", "dry-run", "json"];
  if (Object.keys(flags).some((key) => key === "password" || key.startsWith("password="))) {
    throw new Error("vault ingest 拒绝 --password，请用 BUTLER_PASSWORD 环境变量或隐藏输入");
  }
  const allowed = new Set(["_", "dir", "label", ...switches]);
  if (!path || flags._.length !== 2 || Object.keys(flags).some((key) => !allowed.has(key))) {
    throw new Error("用法：butler vault ingest <vault.json> [--dir <目录>] [--label <前缀>] [--yes] [--dry-run] [--json]");
  }
  const dir = stringFlag(flags, "dir", "目录路径");
  const prefix = stringFlag(flags, "label", "标签前缀");
  if (prefix && safeIngestDisplay(prefix) !== prefix) throw new Error("标签前缀含密钥样式或控制字符");
  for (const name of switches) {
    const value = flags[name];
    if (typeof value === "string" && !["false", "0", "no"].includes(value.toLowerCase())) {
      throw new Error(`--${name} 是开关，不收参数`);
    }
  }
  const bool = makeBoolFlag(flags);
  const [recursive, watch, shred, yes, dryRun, json] = switches.map(bool);
  if (!dir && (recursive || watch || shred)) throw new Error("--recursive、--watch 和 --shred 需要 --dir");
  const vaultPath = resolve(path);
  let vaultStat: BigIntStats;
  try {
    vaultStat = lstatSync(vaultPath, { bigint: true });
  } catch {
    throw new Error("无法找到或访问金库，请确认父目录存在，再用 butler vault init <路径> 创建金库");
  }
  if (!vaultStat.isFile()) throw new Error("无法打开金库，请检查文件与主密码");
  if (!process.stdin.isTTY) {
    if (!dir) throw new Error("交互摄入需要终端，请使用 --dir 批量导入");
    if (shred && !dryRun) throw new Error("擦除源文件需要终端确认");
  }

  const stop = new AbortController();
  const interrupt = () => stop.abort();
  process.on("SIGINT", interrupt);
  const ask = (question: string) => ingestPrompt(question, stop);
  const report = (message: string) => { if (!json) console.log(message); };
  const seen = new Set<string>();
  let sequence = 0;
  let candidateNumber = 0;
  let filesObserved = 0;
  let all = yes;
  try {
    let password: string;
    let vault: VaultData;
    try {
      password = await getPassword(flags, false, async (question) => {
        const answer = await ask(question);
        if (answer === undefined) throw new Error("主密码输入已取消");
        return answer;
      });
      vault = openVault(vaultPath, password);
    } catch {
      if (stop.signal.aborted) return;
      throw new Error("无法打开金库，请检查文件与主密码");
    }

    if (!dir) process.stderr.write("终端回滚区和系统剪贴板不会被清除，导入完可自行清理\n");

    do {
      const summary: IngestSummary = { written: 0, skipped: 0, failed: 0, previewed: 0, filesRead: 0, shredded: 0 };
      const rows: { fingerprint: string; addresses?: Partial<DerivedAddresses> }[] = [];
      const pending: VaultWallet[] = [];
      const shredFiles: { file: string; stat: BigIntStats; wallets: VaultWallet[] }[] = [];
      let rootReadable = true;
      const date = new Date();

      const processResults = async (results: IngestResult[], source?: string) => {
        for (const result of results) {
          if (stop.signal.aborted) break;
          const number = ++candidateNumber;
          if ("error" in result) {
            summary.failed++;
            rows.push({ fingerprint: result.fingerprint });
            report(`#${number}${source ? ` · ${source}` : ""} · [${result.fingerprint}] ${result.error}`);
            continue;
          }
          const { candidate } = result;
          const { fingerprint, addresses, format, wordCount, recoveredBy, ...secretFields } = candidate;
          rows.push({ fingerprint, addresses });
          report(`#${number} ${format}${wordCount ? ` · ${wordCount} 词` : ""}${source ? ` · ${source}` : ""} · [${fingerprint}]${recoveredBy ? " · 已自动还原顺序" : ""}`);
          if (!json) printAddresses(addresses);
          const duplicate = findIngestDuplicate(candidate, vault.wallets) ?? findIngestDuplicate(candidate, pending);
          if (duplicate) {
            summary.skipped++;
            report(`已在金库「${safeIngestDisplay(duplicate.label)}」`);
            continue;
          }
          if (dryRun) summary.previewed++;
          else if (!all) {
            if (!process.stdin.isTTY) throw new Error("批量写入需要终端确认或 --yes");
            const answer = (await ask("写入金库？[y/N/a=全部] "))?.trim().toLowerCase();
            if (answer === "a") all = true;
            else if (answer !== "y") {
              summary.skipped++;
              continue;
            }
          }
          let label: string;
          do {
            label = ingestLabel(prefix, ++sequence, date);
          } while (vault.wallets.some((wallet) => wallet.label === label));
          if (!dryRun && !yes && !prefix && !stop.signal.aborted) {
            const answer = (await ask(`标签（回车采用 ${label}） `))?.trim();
            if (answer && safeIngestDisplay(answer) === answer) label = answer;
          }
          pending.push({ ...secretFields, addresses, recoveredBy, label, id: randomUUID(), createdAt: date.toISOString() });
        }
      };

      if (dir) {
        const stack = [resolve(dir)];
        while (stack.length && !stop.signal.aborted) {
          const folder = stack.pop()!;
          let entries;
          try {
            entries = readdirSync(folder, { withFileTypes: true });
          } catch {
            if (folder === resolve(dir)) rootReadable = false;
            summary.failed++;
            report("无法读取目录");
            continue;
          }
          for (const entry of entries) {
            if (stop.signal.aborted) break;
            const file = join(folder, entry.name);
            if (entry.isDirectory() && recursive) stack.push(file);
            if (!entry.isFile() || file === vaultPath || file === `${vaultPath}.tmp`) continue;
            const ext = extname(file).toLowerCase();
            if (!INGEST_TEXT_EXT.has(ext) && !INGEST_IMAGE_EXT.has(ext)) continue;
            let stat: BigIntStats;
            let results: IngestResult[];
            const source = safeIngestDisplay(entry.name);
            try {
              stat = lstatSync(file, { bigint: true });
              if (!stat.isFile() || (stat.dev === vaultStat.dev && stat.ino === vaultStat.ino)) continue;
              if (watch && seen.has(ingestFileKey(stat))) continue;
              results = await readIngestFile(file, stat);
              if (watch) seen.add(ingestFileKey(stat));
              summary.filesRead++;
              filesObserved++;
            } catch {
              summary.failed++;
              report(`无法读取或解析源文件「${source}」`);
              continue;
            }
            const before = pending.length;
            await processResults(results, source);
            if (shred && !dryRun && results.length && pending.length - before === results.length) {
              shredFiles.push({ file, stat, wallets: pending.slice(before) });
            }
          }
        }
      } else {
        while (!stop.signal.aborted) {
          const results = await readIngestPaste(stop);
          if (!results || stop.signal.aborted) return;
          await processResults(results);
          if (results.some((result) => "candidate" in result)) break;
          process.stderr.write("没识别到助记词或私钥\n");
        }
      }

      if (pending.length && !dryRun && !stop.signal.aborted) {
        const lock = `${vaultPath}.ingest.lock`;
        let accepted = pending;
        try {
          mkdirSync(lock, { mode: 0o700 });
          try {
            while (true) {
              const current = lstatSync(vaultPath, { bigint: true });
              if (!current.isFile()) throw new Error("金库不是常规文件");
              if (!sameIngestFile(vaultStat, current)) {
                vault = openVault(vaultPath, password);
                vaultStat = current;
                accepted = pending.filter((wallet) => !findIngestDuplicate(wallet, vault.wallets));
              }
              const data: VaultData = { ...vault, wallets: [...vault.wallets, ...accepted] };
              const encrypted = accepted.length ? encryptVault(data, password) : undefined;
              // 加密期间外部命令也可能写入，落盘前再核对文件身份。
              if (!sameIngestFile(vaultStat, lstatSync(vaultPath, { bigint: true }))) continue;
              if (encrypted) {
                saveVaultFile(vaultPath, encrypted);
                vaultStat = lstatSync(vaultPath, { bigint: true });
                const verified = openVault(vaultPath, password);
                if (!sameIngestFile(vaultStat, lstatSync(vaultPath, { bigint: true })) ||
                    verified.wallets.length !== data.wallets.length || verified.wallets.some((wallet, i) =>
                      wallet.id !== data.wallets[i].id ||
                      ingestFingerprint(wallet.secret) !== ingestFingerprint(data.wallets[i].secret)
                    )) throw new Error("金库校验失败");
                vault = verified;
              }
              summary.written = accepted.length;
              summary.skipped += pending.length - accepted.length;
              break;
            }
          } finally {
            rmdirSync(lock);
          }
        } catch {
          throw new Error("金库写入或重开校验失败，源文件已保留");
        }
        const writtenWallets = new Set(accepted);
        const confirmedFiles = shredFiles.filter(({ wallets }) => wallets.every((wallet) => writtenWallets.has(wallet)));
        if (confirmedFiles.length && !stop.signal.aborted) {
          process.stderr.write("SSD 上不保证物理擦除\n");
          if ((await ask(`覆写并删除 ${confirmedFiles.length} 个源文件（不可逆），请输入 YES 确认：`))?.trim() === "YES") {
            for (const { file, stat } of confirmedFiles) {
              try {
                shredIngestFile(file, stat);
                summary.shredded++;
              } catch {
                summary.failed++;
                report("源文件擦除未完成");
              }
            }
          }
        }
      }

      if (!watch || summary.filesRead || summary.failed || !rootReadable) {
        if (json) console.log(JSON.stringify({ ...summary, candidates: rows }));
        else report(summarizeIngest(summary));
      }
      if (dir && !stop.signal.aborted && (!rootReadable || (!watch && !summary.filesRead))) {
        if (!json) console.error("目录不可读或未读取到任何文件");
        process.exitCode = 6;
        return;
      }
      if (watch && !stop.signal.aborted) await delay(2000, undefined, { signal: stop.signal }).catch(() => {});
    } while (watch && !stop.signal.aborted);
    if (dir && !filesObserved) process.exitCode = 6;
  } finally {
    process.off("SIGINT", interrupt);
  }
}

function inventoryVaultFlags(flags: Flags, sub: string, allowed: string[]) {
  if (flags._.length !== 2) throw new Error(`用法: butler vault ${sub} <vault.json>`);
  for (const key of Object.keys(flags)) {
    if (key !== "_" && !allowed.includes(key)) throw new Error(`vault ${sub} 不支持 --${key}`);
  }
  return makeBoolFlag(flags)("json");
}

function keychainPassword(): string | undefined {
  if (process.platform !== "darwin") return undefined;
  try {
    return execFileSync("security", ["find-generic-password", "-s", "reclaim-vault", "-a", "dsh", "-w"], {
      encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: 3000,
    }).trim() || undefined;
  } catch {
    return undefined;
  }
}

async function cmdVaultScan(flags: Flags, path: string) {
  const asJson = inventoryVaultFlags(flags, "scan", ["accounts", "chains", "json", "out", "password"]);
  const count = positiveIntFlag(flags, "accounts") ?? 3;
  if (count > 20) throw new Error("--accounts 必须是 1..20 的整数");
  stringFlag(flags, "password", "主密码");
  const { inventoryChains, scanVaultInventory } = await import("./campaign/vaultInventory.js");
  const chains = inventoryChains(stringFlag(flags, "chains", "逗号分隔的链名"));
  const defaultDir = join(homedir(), ".reclaim");
  const out = stringFlag(flags, "out", "盘点输出路径") ?? join(defaultDir, "inventory.json");
  const { writeInventoryOutput } = await import("./campaign/inventoryFiles.js");
  const { statSync } = await import("node:fs");
  let data: ReturnType<typeof openVault>;
  try {
    if (!statSync(path).isFile()) throw new Error();
    const password = await getPassword(flags, false, async (question, muted) => {
      const saved = keychainPassword();
      if (saved) return saved;
      if (!process.stdin.isTTY) throw new Error();
      return prompt(question, muted, process.stderr);
    });
    data = openVault(path, password);
    if (!Array.isArray(data.wallets)) throw new Error();
  } catch {
    const error = "无法打开金库，请检查文件路径与主密码";
    if (asJson) console.log(JSON.stringify({ inventory: [], totalUsd: 0, unknownUsd: 0, scannedWallets: 0, error }));
    else console.error(error);
    process.exitCode = 6;
    return;
  }

  const report = await scanVaultInventory(data.wallets, count, chains, asJson ? undefined :
    (done, wallet) => console.error(`扫描 ${done}/${data.wallets.length} 钱包 … ${tableCell(wallet.label)}`));
  const json = JSON.stringify(report, null, 2);
  writeInventoryOutput(out, json + "\n", [path, join(defaultDir, "vault.json")]);
  if (asJson) console.log(json);
  else {
    console.log("钱包\t链\t资产\t数量\tUSD");
    for (const wallet of report.inventory) {
      for (const asset of wallet.assets) {
        console.log([tableCell(wallet.label), asset.chain, tableCell(asset.symbol), asset.amount,
          asset.usd === undefined ? "未知" : `$${asset.usd.toFixed(2)}`].join("\t"));
      }
    }
    const failures = report.inventory.reduce((sum, wallet) => sum + wallet.errors.length, 0);
    if (failures) {
      console.log(`\n查询失败或覆盖不全（${failures} 项）：`);
      for (const wallet of report.inventory) {
        for (const error of wallet.errors) {
          console.log(`- ${tableCell(wallet.label)} / ${error.chain} / ${error.query}${error.address ? ` / ${error.address}` : ""}：${tableCell(error.message)}`);
        }
      }
    }
    console.log(`\n总计 已知估值 $${report.totalUsd.toFixed(2)} · USD 未知 ${report.unknownUsd} 项 · 扫到 ${report.scannedWallets}/${report.inventory.length} 个钱包`);
  }
  if (!report.scannedWallets) process.exitCode = 6;
}

function tableCell(value: string): string {
  return value.replace(/[\x00-\x1f\x7f]/g, " ");
}

/**
 * 藏起来的仓位体检：vault scan 看不到 Solana stake account（独立账户，lamports 不在钱包余额里），
 * 这里按每条助记词派生前 N 个 SOL 地址去查 getProgramAccounts。
 * 只读：不签名、不广播；任何地址查不到都算「结果不完整」，退出码 6。
 */
async function cmdVaultDefiScan(flags: Flags, path: string) {
  const asJson = inventoryVaultFlags(flags, "defi-scan", ["accounts", "json", "out", "password"]);
  const count = positiveIntFlag(flags, "accounts") ?? 1;
  if (count > 20) throw new Error("--accounts 必须是 1..20 的整数");
  stringFlag(flags, "password", "主密码");
  const defaultDir = join(homedir(), ".reclaim");
  const out = stringFlag(flags, "out", "仓位体检输出路径") ?? join(defaultDir, "defi-scan.json");
  const {
    buildSolStakeTargets, scanSolStakePositions, defaultSolStakeScanDeps,
    renderDefiStakeReport, defiStakeReportJson, defiScanExitCode,
  } = await import("./campaign/defiPositions.js");
  const { writeInventoryOutput } = await import("./campaign/inventoryFiles.js");
  const { statSync } = await import("node:fs");
  let data: VaultData;
  try {
    if (!statSync(path).isFile()) throw new Error();
    // 主密码来源与 vault scan 完全一致：--password / BUTLER_PASSWORD / 钥匙串 / 隐藏输入，无新增口子。
    const password = await getPassword(flags, false, async (question, muted) => {
      const saved = keychainPassword();
      if (saved) return saved;
      if (!process.stdin.isTTY) throw new Error();
      return prompt(question, muted, process.stderr);
    });
    data = openVault(path, password);
    if (!Array.isArray(data.wallets)) throw new Error();
  } catch {
    // 打不开金库 ≠ 没有仓位：空结果也要带一条失败，并让退出码说清楚。
    const error = "无法打开金库，请检查文件路径与主密码";
    if (asJson) {
      console.log(JSON.stringify({
        checked: 0, failures: [{ walletId: "-", index: 0, address: "-", message: error }],
        totalStakeLamports: "0", totalIdleLamports: "0", wallets: [], error,
      }, null, 2));
    } else console.error(error);
    process.exitCode = 6;
    return;
  }

  const { targets, notes } = buildSolStakeTargets(data.wallets, count);
  for (const note of notes) console.error(note);
  console.error(`金库 ${data.wallets.length} 把，SOL 地址 ${targets.length} 个（每把前 ${count} 个账户），开始查 stake account …`);
  if (!targets.length) console.error("没有可查的 SOL 地址：结果为空，不能据此判断「没有质押」。");

  const report = await scanSolStakePositions(targets, {
    ...defaultSolStakeScanDeps(),
    onProgress: (done, total) => {
      if (done % 10 === 0 || done === total) console.error(`  已查 ${done}/${total} …`);
    },
  });
  // --out 默认写 ~/.reclaim/defi-scan.json（0600），并禁止覆盖金库/输入文件。
  const json = JSON.stringify(defiStakeReportJson(report), null, 2);
  writeInventoryOutput(out, json + "\n", [path, join(defaultDir, "vault.json")]);
  if (asJson) console.log(json);
  else console.log(renderDefiStakeReport(report));
  const code = defiScanExitCode(report);
  if (code !== undefined) process.exitCode = code;
}

async function cmdVaultSweepPlan(flags: Flags, path: string) {
  const asJson = inventoryVaultFlags(flags, "sweep-plan", ["inventory", "min-usd", "out", "json", "evm-to", "atom-to", "sol-to", "doge-to"]);
  const inventoryPath = stringFlag(flags, "inventory", "盘点 JSON 文件");
  if (!inventoryPath) throw new Error("缺少 --inventory <file>");
  const threshold = stringFlag(flags, "min-usd", "非负十进制金额") ?? "0.5";
  const minUsd = Number(threshold);
  if (!/^(?:\d+(?:\.\d+)?|\.\d+)$/.test(threshold.trim()) || !Number.isFinite(minUsd)) {
    throw new Error("--min-usd 需要有限的非负十进制金额");
  }
  // 开源仓库里不允许任何内置默认收款地址：目标必须由用户显式给出。
  // 一个都没给就直接失败，绝不静默把资金指到某个硬编码地址上。
  const destination = (flag: string, env: string): string | undefined => {
    const value = (stringFlag(flags, flag, "收款地址") ?? process.env[env])?.trim();
    return value ? value : undefined;
  };
  const evm = destination("evm-to", "EVM_TO");
  const atom = destination("atom-to", "ATOM_TO");
  const sol = destination("sol-to", "SOL_TO");
  const doge = destination("doge-to", "DOGE_TO");
  if (!evm && !atom && !sol && !doge) {
    throw new Error(
      "缺少收款地址：至少指定 --evm-to / --atom-to / --sol-to / --doge-to 之一" +
      "（或环境变量 EVM_TO / ATOM_TO / SOL_TO / DOGE_TO）；本工具没有任何默认收款地址",
    );
  }
  if (evm && (!/^0x[0-9a-f]{40}$/i.test(evm) || /^0x0{40}$/i.test(evm))) throw new Error("--evm-to 需要合法的 EVM 地址");
  if (atom) {
    try {
      if (!atom.startsWith("cosmos1")) throw new Error();
      const decoded = bech32.decode(atom as `cosmos1${string}`);
      if (decoded.prefix !== "cosmos" || bech32.fromWords(decoded.words).length !== 20) throw new Error();
    } catch {
      throw new Error("--atom-to 需要合法的 Cosmos Hub 地址");
    }
  }
  if (sol) {
    const { parseSolAddress } = await import("./sweep/solSweep.js");
    parseSolAddress(sol, "sol-to");
  }
  if (doge) {
    if (!doge.startsWith("D")) throw new Error("--doge-to 需要 D 开头的主网地址");
    dogeAddressToScript(doge);
  }

  const { readInventory, writeInventoryOutput } = await import("./campaign/inventoryFiles.js");
  const { buildSweepPlan, renderSweepPlan } = await import("./campaign/inventoryPlan.js");
  const inventory = readInventory(inventoryPath);
  const plan = buildSweepPlan(inventory, { evm, atom, sol, doge, vaultPath: resolve(path) }, minUsd);
  const markdown = renderSweepPlan(plan);
  const defaultDir = join(homedir(), ".reclaim");
  const out = stringFlag(flags, "out", "计划输出路径") ?? join(defaultDir, "sweep-plan.md");
  writeInventoryOutput(out, markdown, [path, join(defaultDir, "vault.json"), inventoryPath]);
  console.log(asJson ? JSON.stringify(plan, null, 2) : markdown);
}

/**
 * 观察清单输出前的路径守卫：不能覆盖金库、也不能覆盖本次的另一个输出
 * （软/硬链接指向同一个 inode 也算，避免 `--csv` 把刚写好的 JSON 顶掉）。
 */
function assertWatchOutputAllowed(target: string, protectedPaths: string[], flag: string) {
  const targetStat = lstatSync(target, { throwIfNoEntry: false });
  if (targetStat && !targetStat.isFile()) throw new Error(`${flag} 需要普通文件路径`);
  for (const input of protectedPaths) {
    const source = statSync(input, { throwIfNoEntry: false });
    if (resolve(target) === resolve(input) ||
        (source && targetStat && source.dev === targetStat.dev && source.ino === targetStat.ino)) {
      throw new Error(`${flag} 不能覆盖金库或本次的另一个输出文件`);
    }
  }
}

/**
 * 导出无密钥观察清单（冷侧，纯本地）。
 *
 * 只把「标签 / 状态 / 公开地址 / 备注」落盘，任何助记词、私钥、kind 都不出境；
 * 落盘前由 saveWatchListFile 再做一次敏感键断言。CSV 同样 0600。
 */
async function cmdVaultWatchExport(flags: Flags, path: string) {
  if (!path) throw new Error("用法: butler vault watch-export <vault.json> [--out <watch-list.json>] [--csv <watch-list.csv>]");
  for (const key of Object.keys(flags)) {
    if (key === "_") continue;
    if (key === "password") {
      throw new Error(
        "vault watch-export 不接受明文主密码参数（会留在 shell 历史与进程列表里）；" +
        "请用 BUTLER_PASSWORD 环境变量或交互式隐藏输入",
      );
    }
    if (!["out", "csv", "json"].includes(key)) throw new Error(`vault watch-export 不支持 --${key}`);
  }
  const asJson = makeBoolFlag(flags)("json");
  const outPath = resolve(stringFlag(flags, "out", "观察清单输出路径") ?? join(homedir(), ".reclaim", "watch-list.json"));
  const csvRaw = stringFlag(flags, "csv", "观察清单 CSV 输出路径");
  const csvPath = csvRaw ? resolve(csvRaw) : undefined;
  if (csvPath && csvPath === outPath) throw new Error("--csv 与 --out 不能是同一个文件");
  assertWatchOutputAllowed(outPath, [path], "--out");
  if (!existsSync(path)) throw new Error(`金库不存在或不可读: ${path}`);

  const pw = await getPassword(flags);
  const data = openVault(path, pw);
  const { buildWatchList, renderWatchListCsv, saveWatchListFile } = await import("./core/watchList.js");
  const list = buildWatchList(data);
  mkdirSync(dirname(outPath), { recursive: true, mode: 0o700 });
  saveWatchListFile(outPath, list);

  if (csvPath) {
    assertWatchOutputAllowed(csvPath, [path, outPath], "--csv");
    mkdirSync(dirname(csvPath), { recursive: true, mode: 0o700 });
    writeFileSync(csvPath, renderWatchListCsv(list), { encoding: "utf8", mode: 0o600 });
    chmodSync(csvPath, 0o600); // 已存在的文件不会因 mode 参数被收紧
  }

  const addressCount = list.entries.reduce(
    (total, entry) => total + Object.keys(entry.addresses).length + (entry.activeSubAccounts?.length ?? 0), 0,
  );
  if (asJson) {
    console.log(JSON.stringify({
      entries: list.entries.length, addresses: addressCount, out: outPath, csv: csvPath ?? null,
    }, null, 2));
    return;
  }
  console.log(`✅ 观察清单已写入: ${outPath}`);
  console.log(`   条目 ${list.entries.length} 条 / 公开地址 ${addressCount} 个`);
  if (csvPath) console.log(`   CSV: ${csvPath}`);
  console.log("   安全提示: 清单只含标签、状态、公开地址与备注，不含任何助记词/私钥；仍请勿上传到不可信的服务。");
}

/**
 * 只读离线反查：这个地址属于哪个退休钱包。
 * 完全不碰金库、不需要主密码 —— 只读用户指定的观察清单 JSON。
 */
async function cmdWatchFind(flags: Flags) {
  const asJson = makeBoolFlag(flags)("json");
  for (const key of Object.keys(flags)) {
    if (key !== "_" && key !== "json") throw new Error(`watch-find 不支持 --${key}`);
  }
  const args = flags._ as string[];
  if (args.length !== 2) throw new Error("用法: butler watch-find <watch-list.json> <地址> [--json]");
  const [file, address] = args;

  let list: WatchListFile;
  try {
    list = JSON.parse(readFileSync(file, "utf8")) as WatchListFile;
  } catch {
    throw new Error(`无法读取观察清单: ${file}`);
  }
  if (!list || typeof list !== "object" || !Array.isArray(list.entries)) {
    throw new Error(`不是有效的观察清单（缺少 entries 数组）: ${file}`);
  }

  const { findWatchEntryByAddress } = await import("./core/watchList.js");
  const found = findWatchEntryByAddress(list, address);
  if (!found) {
    if (asJson) console.log(JSON.stringify({ found: false, address }, null, 2));
    else console.error(`未在观察清单中找到地址: ${address}`);
    process.exitCode = 1;
    return;
  }

  const { entry, matchedField } = found;
  if (asJson) {
    console.log(JSON.stringify({
      found: true,
      matchedField,
      entry: {
        id: entry.id,
        label: entry.label,
        status: entry.status,
        airdropWatch: entry.airdropWatch,
        ...(entry.sourceTag ? { sourceTag: entry.sourceTag } : {}),
        ...(entry.notes !== undefined ? { notes: entry.notes } : {}),
      },
    }, null, 2));
    return;
  }
  console.log(`✅ 命中: ${entry.label}`);
  console.log(`   状态: ${entry.status}${entry.airdropWatch ? "" : "（不参与空投观察）"}`);
  if (entry.sourceTag) console.log(`   来源: ${entry.sourceTag}`);
  console.log(`   匹配字段: ${matchedField}`);
  if (entry.notes) console.log(`   备注: ${entry.notes}`);
}

async function cmdVault(flags: Flags) {
  const sub = (flags._ as string[])[0];
  const path = (flags._ as string[])[1];
  switch (sub) {
    case "init": {
      if (!path) throw new Error("用法: butler vault init <vault.json>");
      if (vaultExists(path)) throw new Error(`金库已存在: ${path}`);
      const pw = await getPassword(flags, true);
      writeVault(path, emptyVault(), pw);
      console.log(`✅ 已创建加密金库: ${path}`);
      break;
    }
    case "add": {
      if (!path) throw new Error("用法: butler vault add <vault.json> --label <名称> --secret <助记词/私钥>");
      const label = String(flags.label ?? "未命名钱包");
      const secret = await readSecret(flags);
      if (!secret) throw new Error("未提供助记词/私钥");
      const pw = await getPassword(flags);
      const data = openVault(path, pw);
      const { kind, addresses } = addressesFromSecret(secret);
      const wallet: VaultWallet = {
        id: randomUUID(),
        label,
        kind,
        secret,
        addresses,
        notes: typeof flags.notes === "string" ? flags.notes : undefined,
        createdAt: new Date().toISOString(),
      };
      data.wallets.push(wallet);
      writeVault(path, data, pw);
      console.log(`✅ 已加入「${label}」(${kind})`);
      printAddresses(addresses);
      break;
    }
    case "ingest": await cmdVaultIngest(flags, path); break;
    case "scan": await cmdVaultScan(flags, path); break;
    case "defi-scan": await cmdVaultDefiScan(flags, path); break;
    case "sweep-plan": await cmdVaultSweepPlan(flags, path); break;
    case "watch-export": await cmdVaultWatchExport(flags, path); break;
    case "list": {
      if (!path) throw new Error("用法: butler vault list <vault.json>");
      const pw = await getPassword(flags);
      const data = openVault(path, pw);
      console.log(`金库共 ${data.wallets.length} 个钱包:\n`);
      for (const w of data.wallets) {
        console.log(`● ${w.label}  [${w.kind}]  ${w.id.slice(0, 8)}`);
        printAddresses(w.addresses);
        if (w.notes) console.log(`  备注: ${w.notes}`);
        console.log("");
      }
      break;
    }
    case "addresses": {
      // 冷热分离：只导出地址，不含任何秘密
      if (!path) throw new Error("用法: butler vault addresses <vault.json>");
      const pw = await getPassword(flags);
      const data = openVault(path, pw);
      const out: { label: string; addresses: Partial<DerivedAddresses> }[] = data.wallets.map((w) => ({
        label: w.label,
        addresses: w.addresses,
      }));
      console.log(JSON.stringify(out, null, 2));
      break;
    }
    default:
      throw new Error("vault 子命令: init | add | list | addresses | ingest | scan | defi-scan | sweep-plan | watch-export");
  }
}

async function cmdScan(flags: Flags) {
  const address = (flags._ as string[])[0];
  if (!address) throw new Error("用法: butler scan <address>");
  const proxy = process.env.BUTLER_PROXY || process.env.HTTPS_PROXY || process.env.HTTP_PROXY;
  console.log(`扫描 ${address} 的 EVM 各链原生币/ERC20...${proxy ? ` (走代理 ${proxy})` : " (直连，国内可能需要 BUTLER_PROXY)"}\n`);
  const results = await scanEvmAllChains(address, 8000);
  for (const r of results) {
    const nonzero = r.balances.filter((b) => b.amount > 0);
    if (r.error) {
      console.log(`  [${r.source}] ⚠️ ${r.error}`);
    } else if (nonzero.length === 0) {
      console.log(`  [${r.source}] 空`);
    } else {
      console.log(`  [${r.source}]`);
      for (const b of nonzero) console.log(`     ${b.symbol}: ${b.amount}`);
    }
  }
  // 扫描会留下 socket 句柄，强制退出避免进程挂住
  process.exit(0);
}

/**
 * 「无法观测」的退出通道。退出码约定：1 = 参数错误，6 = 一个文件都没读到。
 * 为什么单独一个码：脚本调用方必须能区分"扫完了、没发现"和"压根没扫成"，
 * 否则 CI / 巡检会把"路径不存在"当成"这台机器是干净的"。
 * 等 stdout 刷完再退出，避免管道下报告被截断（报告里才有"无法扫描"这句）。
 */
function exitUnobservable(roots: string[]): void {
  // 不能说死"路径都不可访问"：nothing-to-scan 也可能是「路径能进、但文件全读失败」。
  // 两种情况的共同点是"一个文件都没观测到"，文案只说这个，具体原因在 stdout 报告里。
  console.error(
    `❌ 无法观测：给定的 ${roots.length} 个路径都没能读取到任何文件（详见上方报告），不能据此判断是否干净（退出码 6）`,
  );
  process.stdout.write("", () => process.exit(6));
}

/**
 * 本地密钥扫描（只读）。
 * 纪律：不联网、不修改/删除任何文件、报告只出指纹不出明文。
 */
async function cmdScanFiles(flags: Flags) {
  // 先把布尔开关抽走，避免它把后面的目录当成自己的值（见 makeBoolFlag 注释）
  const boolFlag = makeBoolFlag(flags);
  const asJsonEarly = boolFlag("json");
  const noCache = boolFlag("no-cache");
  const followSymlinks = boolFlag("follow-symlinks");
  const scrambled = boolFlag("scrambled");
  const all = boolFlag("all");

  const args = flags._ as string[];
  const roots = args.length > 0 ? args : [process.env.HOME || "."];
  const maxBytes = positiveIntFlag(flags, "max-bytes");
  const jobs = positiveIntFlag(flags, "jobs");

  // 时间窗与负证据清单一律在任何 IO 之前校验：非法参数直接 exit 1，
  // 绝不留一次"扫了一半、结论却按默认范围给出"的机会。
  const sinceRaw = stringFlag(flags, "since", "如 24h、7d、30d、4w 或 2026-11-01");
  const sinceMs = sinceRaw === undefined ? undefined : parseSinceSpec(sinceRaw);
  const skippedOutPath = stringFlag(
    flags,
    "skipped-out",
    "负证据清单的 JSONL 写入路径（如 ~/Desktop/skipped.jsonl）",
  );
  if (skippedOutPath !== undefined) {
    // 目录不存在就别白扫一遍：先探父目录，扫完真写不进去时 writeSkippedJsonl 还会再抛
    const outDir = dirname(resolve(skippedOutPath));
    if (!existsSync(outDir)) {
      throw new Error(`--skipped-out 的目录不存在：${outDir}（请先创建目录，或换一个路径）`);
    }
  }

  const asJson = asJsonEarly;
  const showProgress = process.stdout.isTTY && !asJson;

  if (!asJson) {
    console.log(`   扫描位置：${roots.join("  ")}`);
    console.log(`   策略：不跟随 symlink${followSymlinks ? "（已覆盖：会跟随，但越界仍拒绝）" : ""}；单文件上限 ${maxBytes ?? 8 * 1024 * 1024} 字节`);
    if (sinceMs !== undefined) {
      console.log(`   时间窗：仅扫 ${new Date(sinceMs).toISOString()} 之后修改的文件（更早的文件不读、不入缓存）`);
    }
    console.log("");
  }

  const cachePath = typeof flags["cache-path"] === "string" ? flags["cache-path"] : defaultCachePath();
  const cache = noCache ? null : loadCache(cachePath);

  const res = await scanFileSecrets({
    roots,
    maxFileBytes: maxBytes,
    followSymlinks,
    includeScrambled: scrambled,
    includeLowConfidence: all,
    concurrency: jobs,
    cache,
    sinceMs,
    onFile: showProgress
      ? (p, i, total) => {
          if (i > 0 && i % 100 === 0) process.stdout.write(`\r   已扫 ${i}/${total} ...`);
        }
      : undefined,
  });
  if (showProgress) process.stdout.write("\r" + " ".repeat(40) + "\r");
  if (cache) saveCache(cache, cachePath);

  const skipped = summarizeSkipped(res.skipped);
  // 先写清单再出报告：写失败要 exit 1，不能先让用户看到一份"完整"的报告
  const skippedOutCount =
    skippedOutPath === undefined ? undefined : writeSkippedJsonl(skippedOutPath, res.skipped);

  if (asJson) {
    const extra =
      skippedOutPath === undefined
        ? {}
        : { skippedOut: { path: skippedOutPath, count: skippedOutCount } };
    console.log(renderFindingsJson(res.findings, res.stats, skipped, extra));
  } else {
    console.log(renderFindings(res.findings, res.stats, skipped));
  }
  if (skippedOutPath !== undefined) {
    const note = `📝 负证据清单已写入：${skippedOutPath}（共 ${skippedOutCount} 条未扫记录，不含明文）`;
    // --json 时 stdout 必须保持纯 JSON：人看的提示走 stderr，条数已进 JSON 的 skippedOut 字段
    if (asJson) console.error(note);
    else console.log(`\n${note}`);
  }
  // 一个文件都没读到：报告已经说明"无法扫描"，这里再让退出码也表个态
  if (res.scanState === "nothing-to-scan") exitUnobservable(roots);
}

/**
 * 图片/截图密钥扫描（F2）。本地 OCR（macOS Vision / Windows.Media.Ocr），图片不出本机。
 */
async function cmdScanImages(flags: Flags) {
  const boolFlag = makeBoolFlag(flags);
  const asJson = boolFlag("json");
  const all = boolFlag("all");
  const scrambled = boolFlag("scrambled");

  const args = flags._ as string[];
  const roots = args.length > 0 ? args : [process.env.HOME || "."];
  // 必须走统一校验：负数/NaN 的 --max-bytes 会让 walkFiles 把所有文件判成"超限"，
  // 结果是一张图都没扫却输出✅——正是这类假阴性的典型来源。
  const maxBytes = positiveIntFlag(flags, "max-bytes");
  const showProgress = process.stdout.isTTY && !asJson;

  if (!asJson) {
    console.log(`   扫描位置：${roots.join("  ")}`);
    const ocrLabel =
      process.platform === "win32"
        ? "Windows.Media.Ocr"
        : process.platform === "darwin"
          ? "macOS Vision"
          : "本地 OCR";
    console.log(`   OCR：系统自带 ${ocrLabel}（本地运行，图片不出本机）\n`);
  }

  const res = await scanImageSecrets({
    roots,
    maxFileBytes: maxBytes,
    includeLowConfidence: all,
    includeScrambled: scrambled,
    onProgress: showProgress
      ? (d, t) => {
          process.stdout.write(`\r   OCR ${d}/${t} ...`);
        }
      : undefined,
  });
  if (showProgress) process.stdout.write("\r" + " ".repeat(40) + "\r");

  if (!res.ocrAvailable) {
    console.error("❌ 本地 OCR 不可用");
    if (res.ocrHint) console.error(`   ${res.ocrHint}`);
    process.exit(1);
  }

  const skipped = summarizeSkipped(res.skipped);
  if (asJson) {
    // 图片扫描要在通用报告之上带上 OCR 专属字段：脚本需要知道"哪些图没读成"，
    // 否则 query 失败与"图里没密钥"会被混为一谈。
    console.log(
      JSON.stringify(
        {
          stats: res.stats,
          findings: res.findings,
          skipped,
          ocrAvailable: res.ocrAvailable,
          ocrFailures: res.ocrFailures,
        },
        null,
        2,
      ),
    );
  } else {
    console.log(renderFindings(res.findings, res.stats, skipped));
  }
  // --json 时 stdout 必须是纯 JSON（脚本要能直接解析）：失败清单已通过 ocrFailures 字段给出，
  // 这里只在人类可读模式下打印，且走 stderr，避免污染管道里的报告正文。
  if (res.ocrFailures.length > 0 && !asJson) {
    console.error(`\n⚠️ ${res.ocrFailures.length} 张图 OCR 失败：`);
    for (const f of res.ocrFailures.slice(0, 5)) console.error(`   ${f.path} — ${f.error}`);
  }
  // 路径全不可访问：报告已说明"无法扫描"，再以退出码 6 让脚本也能分辨（与另外两条扫描命令同口径）
  if (res.scanState === "nothing-to-scan") exitUnobservable(roots);
}

/**
 * 备份扫描（M2a）：iCloud / Time Machine / iOS 备份 / 外置盘。
 *
 * 纪律：
 *   - 默认只读、**绝不触发 iCloud 下载**（dataless 文件只 stat 不 open）；
 *   - 只要还有 dataless 没读，报告与退出码都必须承认"没扫全"（partial）；
 *   - --download 是唯一会下载的模式：先打印代价，再按 --download-max-mb 设上限。
 */
async function cmdScanBackups(flags: Flags) {
  // 布尔开关先抽走：否则 `--json ~/Desktop` 会把目录当成 --json 的值吞掉
  const boolFlag = makeBoolFlag(flags);
  const asJson = boolFlag("json");
  const download = boolFlag("download");

  // 数值开关在任何 IO 之前校验：非法值直接 exit 1，不扫一个文件也不打印结论
  const downloadMaxMb = positiveIntFlag(flags, "download-max-mb");

  let only: BackupSourceKind[] | undefined;
  if (flags.only !== undefined) {
    if (typeof flags.only !== "string") throw new Error("--only 需要一个值：icloud|tm|ios|volumes");
    const parts = flags.only.split(",").map((s) => s.trim()).filter(Boolean);
    if (parts.length === 0) throw new Error("--only 需要一个值：icloud|tm|ios|volumes");
    for (const p of parts) {
      if (!(BACKUP_SOURCE_KINDS as readonly string[]).includes(p)) {
        throw new Error(`--only 只接受 icloud|tm|ios|volumes，收到「${p}」`);
      }
    }
    only = parts as BackupSourceKind[];
  }

  // 备份源自动发现，不接受目录参数：静默忽略位置参数会让用户以为扫了指定目录
  const args = flags._ as string[];
  if (args.length > 0) {
    throw new Error(`scan-backups 不接受目录参数（备份源自动发现），收到「${args.join(" ")}」`);
  }

  const showProgress = process.stdout.isTTY && !asJson;
  const warning = (plan: { files: number; bytes: number; limitMb: number }) => {
    const text =
      `⚠️ --download 会从 iCloud 拉取 ${plan.files} 个文件（约 ${humanBytes(plan.bytes)}），` +
      `上限 ${plan.limitMb} MB；可能耗时很久，且会消耗流量`;
    // --json 时 stdout 必须是纯 JSON，警告走 stderr
    if (asJson) console.error(text);
    else console.log(text);
  };

  const res = await scanBackups({
    only,
    download,
    downloadMaxMb,
    beforeDownload: download ? warning : undefined,
    onProgress: showProgress
      ? (done, total) => {
          if (done > 0 && (done % 50 === 0 || done === total)) {
            process.stdout.write(`\r   已读 ${done}/${total} ...`);
          }
        }
      : undefined,
  });
  if (showProgress) process.stdout.write("\r" + " ".repeat(40) + "\r");

  if (asJson) console.log(renderBackupScanJson(res));
  else console.log(renderBackupScan(res));

  // 一个备份源都没找到 / 全不可读：退出码与另外三条扫描命令一致（6）
  if (res.scanState === "nothing-to-scan") {
    const paths = res.sources.map((s) => `${s.label}: ${s.displayPath}`);
    console.error(
      `❌ 无法观测：没有可用的备份源（${paths.join("；")}），不能据此判断是否干净（退出码 6）`,
    );
    process.stdout.write("", () => process.exit(6));
  }
}

/**
 * 照片库扫描（M6a）—— 只读、本地 OCR、图片不出本机。
 *
 * 与 scan-images 的分工：那条命令扫用户给的任意目录，这条专门吃 macOS 照片库
 * （`~/Pictures/*.photoslibrary/originals`）。多这一层的理由是照片库特有的两件事：
 *   1. 里面混着 1,086 个视频，Vision 读不了 —— **必须显式报"未扫"**，不能装作扫过；
 *   2. 622 张图全量 OCR 要 284 秒 —— 必须走增量缓存，否则没人愿意跑第二次。
 */
async function cmdScanPhotos(flags: Flags) {
  // 布尔开关先抽走：否则 `--json <路径>` 会把路径当成 --json 的值吞掉（见 makeBoolFlag）
  const boolFlag = makeBoolFlag(flags);
  const asJson = boolFlag("json");
  const noCache = boolFlag("no-cache");
  const all = boolFlag("all");
  const scrambled = boolFlag("scrambled");

  // 数值开关在任何 IO/输出之前校验：非法值直接 exit 1，不许扫出个"✅ 没有发现"
  const maxBytes = positiveIntFlag(flags, "max-bytes");

  let only: PhotoOnly = "images";
  if (flags.only !== undefined) {
    if (typeof flags.only !== "string") throw new Error("--only 需要一个值：png|images|all");
    const v = flags.only.trim();
    if (!(PHOTO_ONLY_VALUES as readonly string[]).includes(v)) {
      throw new Error(`--only 只接受 png|images|all，收到「${v}」`);
    }
    only = v as PhotoOnly;
  }

  let library: string | undefined;
  if (flags.library !== undefined) {
    if (typeof flags.library !== "string") throw new Error("--library 需要一个路径");
    library = flags.library;
  }

  // 照片库位置只走 --library：静默忽略位置参数会让用户以为扫了他给的那个库
  const args = flags._ as string[];
  if (args.length > 0) {
    throw new Error(`scan-photos 不接受位置参数（用 --library <路径> 指定照片库），收到「${args.join(" ")}」`);
  }

  const showProgress = process.stdout.isTTY && !asJson;
  const cachePath =
    typeof flags["cache-path"] === "string"
      ? flags["cache-path"]
      : defaultPhotoCachePath(); // 照片用独立缓存文件：与文本扫描共用会被 .heif 之类污染
  const cache = noCache ? null : loadCache(cachePath);

  const res = await scanPhotos({
    library,
    only,
    cache,
    maxFileBytes: maxBytes,
    includeLowConfidence: all,
    includeScrambled: scrambled,
    onStart: (info) => {
      if (!showProgress) return;
      console.log(`   照片库：${info.libraries.map((l) => l.originalsPath).join("  ")}`);
      console.log(
        `   待 OCR ${info.toScan} 张（增量缓存跳过 ${info.cacheHits} 张）· 视频 ${info.videos} 个本次不扫\n`,
      );
    },
    onProgress: showProgress
      ? (d, t) => {
          process.stdout.write(`\r   OCR ${d}/${t} ...`);
        }
      : undefined,
  });
  if (showProgress) process.stdout.write("\r" + " ".repeat(40) + "\r");
  if (cache) saveCache(cache, cachePath);

  if (asJson) console.log(renderPhotoScanJson(res));
  else console.log(renderPhotoScan(res));

  // 退出码优先级：库不存在（6） > OCR 不可用（1） > 库存在但读不出文件（6）。
  // 「库不存在」必须排最前：否则 Linux/CI 上缺 OCR 会把"路径写错"伪装成"环境问题"，
  // 调用方按 6 判断时永远等不到。反过来，库存在时 OCR 不可用仍是 1，不能被 6 盖掉。
  if (res.scanState === "nothing-to-scan" && res.libraries.length === 0) {
    console.error(
      `❌ 无法观测：未找到照片库（找过：${res.searched.join("；")}），不能据此判断相册是否干净（退出码 6）`,
    );
    process.stdout.write("", () => process.exit(6));
    return;
  }

  // OCR 跑不起来 = 图片一张都没识别：与 scan-images 同口径 exit 1，绝不当成"干净"
  if (!res.ocrAvailable) {
    console.error("❌ 本地 OCR 不可用");
    if (res.ocrHint) console.error(`   ${res.ocrHint}`);
    process.exit(1);
  }

  // 库存在，但一个文件都读不到：同样退出码 6，脚本调用方能与"扫完没发现"区分开
  if (res.scanState === "nothing-to-scan") {
    console.error("❌ 无法观测：照片库存在，但一个文件都没能读取，不能据此判断相册是否干净（退出码 6）");
    process.stdout.write("", () => process.exit(6));
  }
}

/**
 * 聊天记录扫描（M7）—— Discord / Telegram 导出里的明文助记词/私钥。
 *
 * 与 scan-files 的分工：这条命令按**消息**解析导出结构（Discord Data Package /
 * DiscordChatExporter / Telegram Desktop JSON），而不是把整份 JSON 当文本正则扫 ——
 * 那份明文会同时躺在 JS 堆里无法擦除。报告只出消息定位（平台/频道/消息 ID/时间）+ 指纹。
 *
 * 纪律：
 *   - 缺路径参数硬失败（exit 1），绝不回落到扫 $HOME；
 *   - 一个聊天导出都没解析成 → exit 6，绝不输出「✅ 没有发现」；
 *   - 部分文件损坏/超限 → partial，0 命中时也不打裸的「✅ 没有发现」。
 */
async function cmdScanChats(flags: Flags) {
  // 布尔开关先抽走：否则 `--json <路径>` 会把路径当成 --json 的值吞掉（见 makeBoolFlag）
  const boolFlag = makeBoolFlag(flags);
  const asJson = boolFlag("json");
  const all = boolFlag("all");
  const scrambled = boolFlag("scrambled");
  const followSymlinks = boolFlag("follow-symlinks");

  // 数值开关在任何 IO / 输出之前校验：非法值直接 exit 1，不许扫出个"✅ 没有发现"
  const maxBytes = positiveIntFlag(flags, "max-bytes");

  let platform: PlatformFilter = "auto";
  if (flags.platform !== undefined) {
    if (typeof flags.platform !== "string") throw new Error("--platform 需要一个值：auto|discord|telegram");
    const v = flags.platform.trim();
    if (!(PLATFORM_FILTER_VALUES as readonly string[]).includes(v)) {
      throw new Error(`--platform 只接受 auto|discord|telegram，收到「${v}」`);
    }
    platform = v as PlatformFilter;
  }

  // 没有路径就报错退出：scan-files 允许空参数回落 $HOME，这条命令不行 ——
  // 用户以为扫的是导出的聊天包，实际扫了整个家目录，是"目标被静默改变"。
  const args = flags._ as string[];
  if (args.length === 0) {
    throw new Error(
      "用法: butler scan-chats <目录或文件...> [--platform auto|discord|telegram] [--all] [--scrambled] [--max-bytes N] [--follow-symlinks] [--json]",
    );
  }
  const roots = args;
  const showProgress = process.stdout.isTTY && !asJson;

  if (!asJson) {
    console.log(`   扫描位置：${roots.join("  ")}`);
    console.log(
      `   平台：${platform === "auto" ? "自动识别（Discord Data Package / DiscordChatExporter / Telegram JSON）" : platform}；` +
        `单文件上限 ${maxBytes ?? 64 * 1024 * 1024} 字节；不跟随 symlink${followSymlinks ? "（已覆盖：会跟随，但越界仍拒绝）" : ""}\n`,
    );
  }

  const res = await scanChats({
    roots,
    platform,
    maxFileBytes: maxBytes,
    followSymlinks,
    includeLowConfidence: all,
    includeScrambled: scrambled,
    onFile: showProgress
      ? (p, i, total) => {
          if (i > 0 && i % 20 === 0) process.stdout.write(`\r   已解析 ${i}/${total} ...`);
        }
      : undefined,
  });
  if (showProgress) process.stdout.write("\r" + " ".repeat(40) + "\r");

  if (asJson) console.log(renderChatScanJson(res));
  else console.log(renderChatScan(res));

  // 一个聊天导出都没解析成：报告已说明"无法扫描"，退出码必须与另外几条扫描命令一致（6）
  if (res.scanState === "nothing-to-scan") {
    console.error(
      `❌ 无法观测：给定的 ${roots.length} 个路径都没有解析到任何聊天消息（详见上方报告），不能据此判断是否干净（退出码 6）`,
    );
    process.stdout.write("", () => process.exit(6));
  }
}

/**
 * 密钥 → 资产对撞（C2）：扫到明文的同一栈内立刻推地址，之后只把地址发去查余额。
 * 纪律：密钥永不出本机、永不落报告；报告只含地址与指纹。
 */
async function cmdScanLinked(flags: Flags) {
  // 布尔开关被 parseArgs 当成"带值"吃掉的情况要分辨清楚：
  //   --no-value false / 0 / no  → 明确关闭；
  //   --no-value <别的字符串>    → 报错（不能把目录静默当成开关值，也不能反过来把开关值当目录）。
  const boolFlag = (name: string): boolean => {
    const v = flags[name];
    if (typeof v === "string") {
      delete flags[name];
      const lower = v.toLowerCase();
      if (lower === "false" || lower === "0" || lower === "no") return false;
      throw new Error(
        `--${name} 是开关，不收参数；收到「${v}」。若这是目录，请写在命令后面（如 scan-linked <目录> --${name}）`,
      );
    }
    return v === true;
  };
  const noValue = boolFlag("no-value");
  const noCache = boolFlag("no-cache");
  const asJson = boolFlag("json");

  // 所有数值开关在任何 IO / 输出之前校验：非法值直接退出，不扫一个文件也不打印结论
  const maxBytes = positiveIntFlag(flags, "max-bytes");
  const jobs = positiveIntFlag(flags, "jobs");
  let ethAccounts: number | undefined;
  if (typeof flags["eth-accounts"] === "string") {
    const n = Number(flags["eth-accounts"]);
    if (!Number.isInteger(n) || n < 1 || n > 20) {
      throw new Error("--eth-accounts 需要 1-20 的整数");
    }
    ethAccounts = n;
  }

  const args = flags._ as string[];
  const roots = args.length > 0 ? args : [process.env.HOME || "."];
  const showProgress = process.stdout.isTTY && !asJson;

  if (!asJson) {
    console.log(`   扫描位置：${roots.join("  ")}`);
    console.log(
      `   模式：${noValue ? "只出地址（--no-value，不联网）" : "扫完只把地址发给公开节点查余额，密钥不出本机"}\n`,
    );
  }

  const cachePath = typeof flags["cache-path"] === "string" ? flags["cache-path"] : defaultCachePath();
  const cache = noCache ? null : loadCache(cachePath);

  const res = await scanWithValue({
    roots,
    maxFileBytes: maxBytes,
    queryBalances: !noValue,
    ethAccounts,
    concurrency: jobs,
    cache,
    onProgress: showProgress
      ? (stage, done, total) => {
          if (done > 0 && (done % 50 === 0 || done === total)) {
            process.stdout.write(`\r   ${stage === "scan" ? "已扫" : "已查"} ${done}/${total} ...`);
          }
        }
      : undefined,
  });
  if (showProgress) process.stdout.write("\r" + " ".repeat(40) + "\r");
  if (cache) saveCache(cache, cachePath);

  if (asJson) console.log(renderScanWithValueJson(res));
  else console.log(renderScanWithValue(res, { valued: !noValue }));

  // 一个文件都没读到：报告已经说明"无法扫描"，退出码必须与 scan-files 一致（6）
  if (res.scanState === "nothing-to-scan") {
    exitUnobservable(roots);
    return;
  }

  // 查过余额就会留下 socket 句柄；等 stdout 刷完再退出，避免管道输出被截断
  if (!noValue) process.stdout.write("", () => process.exit(0));
}

function chainFamily(addr: string): string {
  const c = detectAddressChain(addr);
  return c === "eth" ? "EVM" : c === "btc" ? "Bitcoin" : c === "sol" ? "Solana" : "未知";
}


async function cmdWorkspace(flags: Flags) {
  const sub = (flags._ as string[])[0];
  const path = (flags._ as string[])[1];
  const need = (p?: string) => {
    if (!p) throw new Error("缺少工作空间文件路径");
    return p;
  };
  switch (sub) {
    case "init": {
      const p = need(path);
      if (workspaceExists(p)) throw new Error(`工作空间已存在: ${p}`);
      saveWorkspace(p, emptyWorkspace());
      console.log(`✅ 已创建工作空间: ${p}`);
      break;
    }
    case "add": {
      const p = need(path);
      const address = String(flags.address ?? "");
      if (!address) throw new Error("缺少 --address");
      const ws = loadWorkspace(p);
      if (findWallet(ws, address)) throw new Error("该地址已在工作空间中");
      const w = newWallet(address, String(flags.label ?? "未命名钱包"), {
        chains: [chainFamily(address)],
        tags: typeof flags.tags === "string" ? flags.tags.split(",").map((s) => s.trim()).filter(Boolean) : [],
        purpose: typeof flags.purpose === "string" ? flags.purpose : undefined,
        notes: typeof flags.notes === "string" ? flags.notes : undefined,
        mnemonicHint: typeof flags.hint === "string" ? flags.hint : undefined,
      });
      ws.wallets.push(w);
      saveWorkspace(p, ws);
      console.log(`✅ 已加入「${w.label}」(${w.chains.join("/")})  状态: ${statusLabel(w.status)}  id: ${w.id.slice(0, 8)}`);
      break;
    }
    case "list": {
      const ws = loadWorkspace(need(path));
      console.log(`工作空间共 ${ws.wallets.length} 个钱包:\n`);
      for (const w of ws.wallets) {
        console.log(`● [${statusLabel(w.status)}] ${w.label}  ${w.tags.length ? "#" + w.tags.join(" #") : ""}`);
        console.log(`  ${w.address}  (${w.chains.join("/")})  id:${w.id.slice(0, 8)}`);
        if (w.lastSnapshot) console.log(`  上次快照: $${w.lastSnapshot.totalValueUsd}  @${w.lastSnapshot.scannedAt.slice(0, 10)}`);
        if (w.notes) console.log(`  备注: ${w.notes}`);
        console.log("");
      }
      break;
    }
    case "set": {
      const p = need(path);
      const ws = loadWorkspace(p);
      const w = findWallet(ws, String(flags.id ?? ""));
      if (!w) throw new Error("找不到该钱包（用 id 或地址）");
      const to = String(flags.status ?? "") as LifecycleStatus;
      if (!canMark(to)) throw new Error(`无效状态。可选: ${ALL_STATUSES.filter((s) => s !== "unscanned").join(", ")}`);
      w.status = applyEvent(w.status, { type: "mark", to });
      w.updatedAt = new Date().toISOString();
      saveWorkspace(p, ws);
      console.log(`✅ ${w.label} → ${statusLabel(w.status)}`);
      break;
    }
    case "retire": {
      const p = need(path);
      const ws = loadWorkspace(p);
      const w = findWallet(ws, String(flags.id ?? ""));
      if (!w) throw new Error("找不到该钱包");
      w.retireCard = buildRetireCard(w, {
        stillMonitor: flags.monitor !== "false" && flags.monitor !== false,
        hasMemorabilia: flags.memorabilia === true || flags.memorabilia === "true",
        mnemonicHint: typeof flags.hint === "string" ? flags.hint : undefined,
        inheritanceNote: typeof flags.inheritance === "string" ? flags.inheritance : undefined,
      });
      w.status = "retired";
      w.updatedAt = new Date().toISOString();
      saveWorkspace(p, ws);
      console.log(`✅ 「${w.label}」已退休并生成档案卡。查看: ws card ${p} --id ${w.id.slice(0, 8)}`);
      break;
    }
    case "card": {
      const ws = loadWorkspace(need(path));
      const w = findWallet(ws, String(flags.id ?? ""));
      if (!w) throw new Error("找不到该钱包");
      if (!w.retireCard) throw new Error("该钱包还没有退休档案卡（先 ws retire）");
      const c = w.retireCard;
      console.log("┌─ 退休钱包档案卡 ─────────────────");
      console.log(`│ 名称: ${c.label}`);
      console.log(`│ 地址: ${c.address}`);
      console.log(`│ 网络: ${c.chains.join("/")}`);
      if (c.purpose) console.log(`│ 用途: ${c.purpose}`);
      if (c.lastUsedAt) console.log(`│ 最后使用: ${c.lastUsedAt}`);
      if (c.historicalAssets) console.log(`│ 历史资产: ${c.historicalAssets}`);
      console.log(`│ 清理完成: ${c.cleanedAt?.slice(0, 10)}`);
      console.log(`│ 是否仍监控: ${c.stillMonitor ? "是" : "否"}`);
      console.log(`│ 纪念资产: ${c.hasMemorabilia ? "有" : "无"}`);
      console.log(`│ 助记词存放提示: ${c.mnemonicHint ?? "(未填)"}`);
      console.log(`│ 继承说明: ${c.inheritanceNote ?? "(未填)"}`);
      console.log(`│ 退休时间: ${c.retiredAt.slice(0, 10)}`);
      console.log("└──────────────────────────────────");
      break;
    }
    case "sync": {
      const p = need(path);
      const ws = loadWorkspace(p);
      if (ws.wallets.length === 0) {
        console.log("工作空间为空，先 ws add");
        break;
      }
      const proxy = process.env.BUTLER_PROXY || process.env.HTTPS_PROXY || process.env.HTTP_PROXY;
      console.log(`巡检 ${ws.wallets.length} 个钱包...${proxy ? "" : "（未设代理，国内扫描可能超时）"}\n`);
      const report = await scanAndValue(ws.wallets.map((w) => w.address));
      const now = new Date().toISOString();
      const changes = applyScanToWorkspace(ws, report, now);
      for (const c of changes) {
        const changed = c.oldStatus !== c.newStatus
          ? `  ${statusLabel(c.oldStatus as LifecycleStatus)} → ${statusLabel(c.newStatus as LifecycleStatus)}`
          : `  (${statusLabel(c.newStatus as LifecycleStatus)})`;
        console.log(`● ${c.label}: $${c.totalValueUsd}${changed}`);
      }
      saveWorkspace(p, ws);
      console.log(`\n✅ 已巡检并更新工作空间。总价值 $${report.totalValueUsd}，净可回收 $${report.totalNetUsd}`);
      process.exit(0); // 扫描会留 socket，强制退出
      break;
    }
    default:
      throw new Error("ws 子命令: init | add | list | set | retire | card | sync");
  }
}

async function cmdAiAudit(flags: Flags) {
  const boolFlag = makeBoolFlag(flags);
  const asJson = boolFlag("json");
  const cwd = typeof flags.cwd === "string" ? flags.cwd : process.cwd();
  const homeDir = typeof flags.home === "string" ? flags.home : undefined;
  const report = runAiAudit({ cwd, homeDir });
  if (asJson) console.log(renderAiAuditJson(report));
  else console.log(renderAiAudit(report));
}

async function cmdScanAiLogs(flags: Flags) {
  const boolFlag = makeBoolFlag(flags);
  const asJson = boolFlag("json");
  const all = boolFlag("all");
  const scrambled = boolFlag("scrambled");
  const followSymlinks = boolFlag("follow-symlinks");

  const maxBytes = positiveIntFlag(flags, "max-bytes");
  const maxFiles = positiveIntFlag(flags, "max-files");
  const jobs = positiveIntFlag(flags, "jobs");

  let sinceMs: number | undefined;
  if (flags.since !== undefined) {
    if (typeof flags.since !== "string") throw new Error("--since 需要时间窗参数（如 24h / 7d / 2026-11-25）");
    sinceMs = parseSinceSpec(flags.since);
  }

  let skippedOut: string | undefined;
  if (flags["skipped-out"] !== undefined) {
    if (typeof flags["skipped-out"] !== "string" || !flags["skipped-out"].trim()) {
      throw new Error("--skipped-out 需要一个输出文件路径");
    }
    skippedOut = flags["skipped-out"].trim();
  }

  // 基线对比 / 保存：定时复查只报变化，避免每次重报全部历史命中
  let baselinePath: string | undefined;
  if (flags.baseline !== undefined) {
    if (typeof flags.baseline !== "string" || !flags.baseline.trim()) {
      throw new Error("--baseline 需要一个基线文件路径");
    }
    baselinePath = flags.baseline.trim();
  }
  let saveBaselinePath: string | undefined;
  if (flags["save-baseline"] !== undefined) {
    if (typeof flags["save-baseline"] !== "string" || !flags["save-baseline"].trim()) {
      throw new Error("--save-baseline 需要一个输出文件路径");
    }
    saveBaselinePath = flags["save-baseline"].trim();
  }
  const failOnNew = boolFlag("fail-on-new");
  if (failOnNew && !baselinePath) {
    throw new Error("--fail-on-new 需要同时指定 --baseline <文件>（否则无从判断「新增」）");
  }

  let tools: AiLogTool[] | undefined;
  if (flags.tools !== undefined) {
    if (typeof flags.tools !== "string") {
      throw new Error(`--tools 需要逗号分隔的工具名：${AI_LOG_TOOL_VALUES.join(",")}`);
    }
    const parsed = flags.tools
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    for (const t of parsed) {
      if (!(AI_LOG_TOOL_VALUES as readonly string[]).includes(t)) {
        throw new Error(`--tools 收到不支持的值「${t}」，可选：${AI_LOG_TOOL_VALUES.join(",")}`);
      }
    }
    tools = parsed as AiLogTool[];
  }

  const roots = flags._ as string[];
  const showProgress = process.stdout.isTTY && !asJson;

  const res = await scanAiLogs({
    roots: roots.length > 0 ? roots : undefined,
    tools,
    maxBytesPerFile: maxBytes,
    maxFiles,
    concurrency: jobs,
    sinceMs,
    includeLowConfidence: all,
    includeScrambled: scrambled,
    followSymlinks,
    onFile: showProgress
      ? (_p, idx, total) => {
          if (idx === 1 || idx % 20 === 0 || idx === total) {
            process.stdout.write(`\r   已扫 AI 会话 ${idx}/${total} ...`);
          }
        }
      : undefined,
  });
  if (showProgress) process.stdout.write("\r" + " ".repeat(48) + "\r");

  if (skippedOut) {
    writeSkippedJsonl(skippedOut, res.skipped);
  }

  // ---- 基线对比：定时复查只报变化 ----
  let diff: BaselineDiff | null = null;
  let baselineFilePath: string | null = null;
  if (baselinePath) {
    const loaded = loadBaseline(baselinePath);
    baselineFilePath = loaded.path;
    diff = compareBaseline(loaded.baseline, res.findings);
    const newKeys = new Set(diff.newEntries.map((e) => baselineKey(e)));
    for (const f of res.findings) f.isNew = newKeys.has(baselineKey(f));
  }
  const firstByKey = new Map<string, (typeof res.findings)[number]>();
  for (const f of res.findings) {
    const key = baselineKey(f);
    if (!firstByKey.has(key)) firstByKey.set(key, f);
  }
  const kindLabel = (kind: string) => (KIND_LABEL as Record<string, string>)[kind] ?? kind;

  if (asJson) {
    const payload = JSON.parse(renderAiLogScanJson(res)) as Record<string, unknown>;
    if (diff) {
      payload.baseline = {
        path: baselineFilePath,
        createdAt: diff.baselineCreatedAt,
        newCount: diff.newEntries.length,
        newRealCount: diff.newEntries.filter((e) => !e.isTestVector).length,
        resolvedCount: diff.resolvedEntries.length,
        /** false 表示本次扫描不完整，"已消失"不可信 */
        resolvedReliable: res.scanState === "scanned",
        unchangedCount: diff.unchangedCount,
        newEntries: diff.newEntries,
        resolvedEntries: diff.resolvedEntries,
      };
    }
    console.log(JSON.stringify(payload, null, 2));
  } else {
    console.log(renderAiLogScan(res));
    if (diff) {
      const realNew = diff.newEntries.filter((e) => !e.isTestVector);
      const testNew = diff.newEntries.length - realNew.length;
      console.log("");
      console.log(`🕒 基线对比（${baselineFilePath}，创建于 ${diff.baselineCreatedAt}）`);
      console.log(
        `   新增 ${diff.newEntries.length}（真实 ${realNew.length} / 测试向量 ${testNew}） | 已消失 ${diff.resolvedEntries.length} | 未变 ${diff.unchangedCount}`,
      );
      const resolvedReliable = res.scanState === "scanned";
      if (!resolvedReliable && diff.resolvedEntries.length > 0) {
        console.log(
          `   ⚠️ 本次扫描不完整，${diff.resolvedEntries.length} 条基线命中未出现——不能当成已清理（保存基线时旧条目会保留）`,
        );
      }
      for (const e of realNew.slice(0, 20)) {
        const f = firstByKey.get(baselineKey(e));
        const loc =
          f === undefined
            ? ""
            : f.tool === "t3"
              ? `  ${f.path} · turn item #${f.line}`
              : f.tool === "antigravity"
                ? `  ${f.path} · step #${f.line}`
                : `  ${f.path}:${f.line}`;
        console.log(`   🆕 [${e.tool}] ${kindLabel(e.kind)}  指纹=${e.fingerprint}${loc}`);
      }
      if (realNew.length > 20) {
        console.log(`   ... 其余 ${realNew.length - 20} 条新增请加 --json 查看`);
      }
      // 只有完整扫描才能把"未出现"当成已消失；不完整时上面已给警告，这里不刷具体条目
      for (const e of resolvedReliable ? diff.resolvedEntries.slice(0, 10) : []) {
        console.log(`   ✅ 已消失 [${e.tool}] ${kindLabel(e.kind)}  指纹=${e.fingerprint}`);
      }
      if (resolvedReliable && diff.resolvedEntries.length > 10) {
        console.log(`   ... 其余 ${diff.resolvedEntries.length - 10} 条已消失条目请加 --json 查看`);
      }
    }
  }

  // ---- 保存基线：只增不减，避免不完整扫描把旧命中误判为已清理 ----
  if (saveBaselinePath) {
    if (res.scanState === "nothing-to-scan") {
      console.error("❌ 未成功扫描任何 AI 会话，拒绝写基线（退出码 6）");
    } else {
      let entries: { tool: string; kind: string; fingerprint: string; isTestVector: boolean }[] =
        res.findings;
      let carryOver = false;
      if (res.scanState !== "scanned") {
        if (existsSync(resolve(saveBaselinePath))) {
          entries = entries.concat(loadBaseline(saveBaselinePath).baseline.entries);
        }
        carryOver = true;
      }
      const snapshot = buildBaseline(entries);
      const saved = saveBaseline(saveBaselinePath, snapshot);
      const notice = `📌 基线已保存：${saved}（${snapshot.entries.length} 个唯一指纹，不含明文）${
        carryOver ? "；本次扫描不完整，旧命中已保留" : ""
      }`;
      if (asJson) console.error(notice);
      else console.log(`\n${notice}`);
    }
  }

  if (res.scanState === "nothing-to-scan") {
    console.error("❌ 无法观测：未成功扫描任何 AI 会话日志，不能据此判断安全（退出码 6）");
    process.stdout.write("", () => process.exit(6));
  }

  // ---- 定时告警出口：出现新的真实命中 → exit 3 ----
  if (failOnNew && diff) {
    const realNewCount = diff.newEntries.filter((e) => !e.isTestVector).length;
    if (realNewCount > 0) {
      console.error(`🚨 相对基线的真实新增命中：${realNewCount} 条（退出码 3）`);
      process.exit(3);
    }
  }
}

function solBroadcastFlags(flags: Flags, yesConfirms = false) {
  const boolFlag = makeBoolFlag(flags);
  const broadcast = boolFlag("broadcast");
  const asJson = boolFlag("json");
  const assumeYes = boolFlag("yes");
  if (broadcast && !process.stdin.isTTY && !assumeYes) {
    const automation = yesConfirms ? "自动化请加 --yes" : "自动化请加 --yes 并在管道里输入 YES";
    throw new Error(`--broadcast 需要终端输入 YES 确认（${automation}）`);
  }
  return { broadcast, asJson, assumeYes };
}

async function confirmSolBroadcast(asJson: boolean, summary: string, chain = "SOL") {
  const output = asJson ? process.stderr : process.stdout;
  if (asJson) output.write(`${summary}\n`);
  const rl = createInterface({ input: process.stdin, output });
  const answer = await new Promise<string>(resolve => {
    rl.once("close", () => resolve(""));
    rl.question("确认广播？输入 YES 继续（其它输入取消）: ", resolve);
  });
  rl.close();
  if (answer.trim() !== "YES") throw new Error(`已取消：没有广播任何 ${chain} 交易`);
}

async function readSolSweepKey(flags: Flags, asJson: boolean, requireFile = false) {
  const index = nonNegativeIntFlag(flags, "index") ?? 0;
  if (index >= 0x80000000) throw new Error("--index 需要 0–2147483647 的整数");
  if (flags.secret !== undefined || flags._.length) {
    throw new Error("助记词请用 --secret-file 或隐藏输入");
  }
  const file = stringFlag(flags, "secret-file", "助记词文件");
  if (!file && requireFile) throw new Error("未提供 SOL 助记词，请使用 --secret-file");
  const secret = file ? await readSweepMnemonic(file, "SOL") : process.stdin.isTTY
    ? await prompt("请输入 SOL 助记词（不回显）: ", true, asJson ? process.stderr : process.stdout)
    : "";
  if (!secret.trim()) throw new Error("未提供 SOL 助记词，请使用 --secret-file 或终端隐藏输入");
  return mnemonicToSolKey(secret, index);
}

async function readSweepMnemonic(file: string, chain: string): Promise<string> {
  let secret = "";
  const parser = createIngestParser(result => {
    if (secret || !("candidate" in result) || result.candidate.format !== "mnemonic-valid") {
      throw new Error(`--secret-file 需要包含一组可校验的 ${chain} 助记词`);
    }
    secret = result.candidate.secret;
  }, { keepScrambled: true });
  const read = await readOnceStreaming(file, parser.write, { maxBytes: 4096, chunkBytes: 512, overlapChars: 0 });
  if (read.truncated || read.binary) throw new Error("--secret-file 需要包含一组助记词的文本文件");
  parser.finish();
  return secret;
}

/** Solana RPC 走本机代理时（官方 RPC 在墙外），把 undici 全局 dispatcher 指到代理。 */
async function applySolProxyIfSet(): Promise<void> {
  const proxy = process.env.SOL_PROXY?.trim();
  if (!proxy) return;
  const { setGlobalDispatcher, ProxyAgent } = await import("undici");
  setGlobalDispatcher(new ProxyAgent(proxy));
}

async function cmdSolStake(flags: Flags) {
  const action = flags._.shift();
  if (action !== "list" && action !== "deactivate" && action !== "withdraw") {
    throw new Error("sol-stake 需要子命令 list、deactivate 或 withdraw");
  }
  const allowedFlags = action === "list" ? ["address", "secret-file", "json"]
    : ["secret-file", "index", "broadcast", "yes", "json", ...(action === "withdraw" ? ["to"] : [])];
  if (flags._.length || Object.keys(flags).some(flag => flag !== "_" && !allowedFlags.includes(flag))) {
    throw new Error(`sol-stake ${action} 收到不支持的参数，请查看 butler help；助记词请使用 --secret-file`);
  }
  const { broadcast, asJson } = solBroadcastFlags(flags);
  const { PublicKey, Transaction } = await import("@solana/web3.js");
  const { parseSolAddress, fetchSolBlockhash, signSolTransaction, sendSolTransfer } = await import("./sweep/solSweep.js");
  const {
    loadSolStakeAccounts, summarizeStakeAccounts, estimateStakeEpochs,
    buildDeactivateInstructions, buildWithdrawInstructions, previewStakeTransactions,
  } = await import("./sweep/solStake.js");
  const to = action === "withdraw" ? parseSolAddress(stringFlag(flags, "to", "Solana 收款地址") ?? "") : undefined;
  const publicAddress = stringFlag(flags, "address", "Solana 钱包地址");
  if (publicAddress && flags["secret-file"] !== undefined) throw new Error("--address 和 --secret-file 只能选一个");
  if (typeof flags.index === "string" && !/^\d+$/.test(flags.index)) {
    throw new Error("--index 需要 0–2147483647 的整数");
  }
  const key = publicAddress ? undefined : await readSolSweepKey(flags, asJson, true);
  try {
    const payer = publicAddress ? parseSolAddress(publicAddress, "address") : new PublicKey(solAddressFromSeed(key!));
    const address = payer.toBase58();
    const destination = to?.toBase58();
    if (!broadcast) key?.fill(0);
    await applySolProxyIfSet();
    const { endpoint, epochInfo, entries } = await loadSolStakeAccounts(address);
    if (destination && entries.some(entry => entry.address === destination)) {
      throw new Error("--to 不能是本次查询到的质押账户");
    }
    const now = Date.now();
    const { accounts, ...totals } = summarizeStakeAccounts(entries, epochInfo.epoch, Math.floor(now / 1000));
    const { nextEpochAt, withdrawAt } = estimateStakeEpochs(epochInfo, now);
    const instructions = action === "deactivate" ? buildDeactivateInstructions(accounts, payer)
      : to ? buildWithdrawInstructions(accounts, payer, to) : [];
    const { transactions, feePayerBalance, blockedWithdrawals } = await previewStakeTransactions(endpoint, payer, instructions);
    const plannedAccounts = new Set(transactions.flatMap(tx => tx.instructions.map(ix => ix.keys[0].pubkey.toBase58())));
    const feeLamports = transactions.reduce((sum, tx) => sum + tx.feeLamports, 0n);
    const feeSufficient = feePayerBalance === null || feePayerBalance >= feeLamports;
    const accountPlans = accounts.map(entry => {
      const planned = plannedAccounts.has(entry.address);
      let reason: string | undefined;
      if (!planned && action !== "list") {
        if (action === "withdraw" && entry.withdrawer !== address) reason = "钱包没有提现权限";
        else if (blockedWithdrawals.has(entry.address)) reason = entry.isDeactivating
          ? "模拟无法全额提现。若仍在冷却，还需等至少 1 个 epoch 后重试"
          : "模拟无法全额提现，请重新查询账户余额";
        else if (action === "withdraw" && entry.state === "delegated") reason = "需先停用质押，再等待至少 1 个 epoch";
        else if (entry.remainingEpochs && entry.remainingEpochs > 0n) reason = `还需等 ${entry.remainingEpochs} 个 epoch`;
        else if (action === "withdraw" && entry.timeLocked) reason = "尚未到达锁定解除时间";
        else if (action === "deactivate") reason = entry.isDeactivating
          ? (entry.delegation!.deactivationEpoch === BigInt(epochInfo.epoch)
              ? "已停用，预计还需等 1 个 epoch" : "已停用，已到计划提现 epoch")
          : entry.state === "initialized" ? "账户尚未委托" : "钱包没有停用权限";
        else reason = "质押账户没有余额";
      }
      return {
        ...entry, estimatedWithdrawAt: withdrawAt(entry), canDeactivateAsWallet: entry.staker === address && entry.state === "delegated",
        canWithdrawAsWallet: entry.withdrawer === address && entry.canWithdraw && !blockedWithdrawals.has(entry.address),
        planned, reason,
      };
    });
    const plan = {
      action, address, destination, currentEpoch: epochInfo.epoch, nextEpochAt, ...totals, accounts: accountPlans,
      plannedLamports: accountPlans.reduce((sum, entry) => sum + (entry.planned ? entry.lamports : 0n), 0n),
      feePayerBalance, feeLamports, feeSufficient,
      transactions: transactions.map(tx => ({
        accounts: tx.instructions.map(ix => ix.keys[0].pubkey.toBase58()),
        feeLamports: tx.feeLamports, simulationError: tx.error,
        simulationMessage: (tx.error as { InsufficientFundsForRent?: { account_index?: number } } | null)
          ?.InsufficientFundsForRent?.account_index === 0 ? "手续费支付地址扣费后未满足租金豁免要求" : undefined,
      })),
    };
    const json = (value: unknown) => JSON.stringify(value, (_key, item) => typeof item === "bigint" ? String(item) : item, 2);
    const summary = [
      action === "list" ? "Solana 质押账户" : `Solana 质押${to ? "提现" : "停用"}${broadcast ? "（等待确认）" : "预演"}`,
      `钱包 ${address}${destination ? ` → ${destination}` : ""}`,
      `当前 epoch ${epochInfo.epoch}，下个边界预计 ${nextEpochAt}`,
      `${accounts.length} 个账户，余额合计 ${formatUnits(totals.totalLamports, 9)} SOL，委托 ${formatUnits(totals.delegatedLamports, 9)} SOL`,
      ...accountPlans.map(entry => `  ${entry.address}  ${formatUnits(entry.lamports, 9)} SOL  ${entry.state}` +
        (entry.planned ? `，计划${to ? "全额提现" : "停用"}` : entry.reason ? `，${entry.reason}` : "") +
        (entry.estimatedWithdrawAt ? `，${entry.state === "delegated" ? "停用后" : ""}预计最早提现 ${entry.estimatedWithdrawAt}` : "")),
      ...(action === "list" ? [] : [
        `计划 ${plannedAccounts.size} 个账户、${transactions.length} 笔交易，手续费 ${feeLamports} lamports`,
        ...(!feeSufficient ? ["钱包 SOL 余额不足以支付全部手续费"] : []),
        ...plan.transactions.map((tx, i) => `  第 ${i + 1} 笔模拟${tx.simulationError === null
          ? "通过" : `失败（${tx.simulationMessage ?? JSON.stringify(tx.simulationError)}）`}`),
      ]),
    ].join("\n");
    if (!asJson) console.log(summary);
    if (!broadcast || transactions.length === 0) {
      if (asJson) console.log(json({ ...plan, broadcast: false }));
      return;
    }
    if (!feeSufficient || transactions.some(tx => tx.error !== null)) {
      if (asJson) console.error(summary);
      throw new Error("质押交易模拟失败或手续费不足，已取消");
    }
    await confirmSolBroadcast(asJson, summary);
    const signatures = [];
    for (const batch of transactions) {
      const lifetime = await fetchSolBlockhash(endpoint);
      const tx = new Transaction({ ...lifetime, feePayer: payer }).add(...batch.instructions);
      const signature = await sendSolTransfer(endpoint, signSolTransaction(tx, payer, key!));
      signatures.push(signature);
      (asJson ? console.error : console.log)(`已广播 ${signature}`);
    }
    if (asJson) console.log(json({ ...plan, broadcast: true, signatures }));
  } catch (error) {
    const configuredRpc = process.env.SOL_RPC_URL?.trim();
    if (configuredRpc && error instanceof Error && error.message.includes(configuredRpc)) {
      throw new Error(error.message.replaceAll(configuredRpc, "已配置的 Solana RPC"));
    }
    throw error;
  } finally {
    key?.fill(0);
  }
}

async function cmdSweepSol(flags: Flags) {
  await applySolProxyIfSet();
  const {
    buildSolTransferTx, fetchSolBlockhash, loadSolBalance, parseSolAddress, parseSolKeep,
    parseSweepAmount, planSolSweep, sendSolTransfer, solRpc, SOL_TRANSFER_FEE,
  } = await import("./sweep/solSweep.js");
  const to = parseSolAddress(stringFlag(flags, "to", "Solana 收款地址") ?? "");
  const keep = stringFlag(flags, "keep", "SOL 金额");
  const amount = stringFlag(flags, "amount", "SOL 金额");
  if (keep !== undefined && amount !== undefined) throw new Error("--amount 与 --keep 互斥");
  const keepLamports = keep === undefined ? undefined : parseSolKeep(keep);
  const requestedAmountLamports = amount === undefined ? undefined : parseSweepAmount(amount, 9, "SOL");
  const { broadcast, asJson, assumeYes } = solBroadcastFlags(flags);
  const key = await readSolSweepKey(flags, asJson);
  try {
    const address = solAddressFromSeed(key);
    const destination = to.toBase58();
    if (address === destination) throw new Error("目标地址不能与源地址相同");
    if (!broadcast) key.fill(0);
    const { endpoint, balanceLamports } = await loadSolBalance(address);
    const feeLamports = SOL_TRANSFER_FEE;
    const amountLamports = planSolSweep({ balanceLamports, feeLamports, keepLamports, requestedAmountLamports });
    const remainingLamports = balanceLamports - amountLamports - feeLamports;
    // 低于租金豁免门槛（890,880 lamports = 0.00089 SOL）的转账，很多目标账户会直接模拟失败
    // （RPC 报 "insufficient funds for rent"）；提前给出人话错误，别让用户以为是我们算错。
    const SOL_RENT_MIN_LAMPORTS = 890_880n;
    if (amountLamports < SOL_RENT_MIN_LAMPORTS && (requestedAmountLamports === undefined ||
      (await solRpc<{ value: unknown }>(endpoint, "getAccountInfo", [
        destination, { commitment: "confirmed", encoding: "base64", dataSlice: { offset: 0, length: 0 } },
      ])).value === null)) {
      throw new Error(
        `将转出 ${amountLamports} lamports（低于租金豁免门槛 0.00089 SOL），目标地址通常收不了这笔微尘；` +
          `建议跳过，或把这笔 SOL 并到大额归集里再一起转`,
      );
    }
    const sol = (value: bigint) => `${value / 1_000_000_000n}.${String(value % 1_000_000_000n).padStart(9, "0")} SOL`;
    const plan = {
      address, destination, rpc: endpoint,
      balanceLamports: String(balanceLamports), feeLamports: String(feeLamports),
      keepLamports: String(remainingLamports), amountLamports: String(amountLamports),
    };
    const summary = [
      broadcast ? "SOL 归集（等待确认）" : "SOL 归集预演（只算不发）",
      `源地址   ${address}`, `当前余额 ${sol(balanceLamports)}`,
      `手续费   ${sol(feeLamports)}（估算）`, `将转出   ${sol(amountLamports)}`, `将保留   ${sol(remainingLamports)}`,
      `目标地址 ${destination}`,
    ].join("\n");
    if (!asJson) console.log(summary);
    if (!broadcast) {
      if (asJson) console.log(JSON.stringify({ ...plan, broadcast: false }));
      return;
    }

    // 非终端下 EOF 会让 confirmSolBroadcast 读不到 YES 而取消；--yes 表示用户已在命令行明确授权，
    // 与 Sui 归集一致直接跳过交互确认。没有 --broadcast 时上面已经 return，永远不会广播。
    if (!assumeYes) await confirmSolBroadcast(asJson, summary);
    const lifetime = await fetchSolBlockhash(endpoint);
    const serialized = await buildSolTransferTx({ key, to, ...lifetime, lamports: amountLamports });
    key.fill(0);
    const signature = await sendSolTransfer(endpoint, serialized);
    const explorer = `https://explorer.solana.com/tx/${signature}`;
    if (asJson) console.log(JSON.stringify({ ...plan, broadcast: true, signature, explorer }));
    else console.log(`已广播   ${signature}\n${explorer}`);
  } finally {
    key.fill(0);
  }
}

async function cmdSweepSpl(flags: Flags) {
  await applySolProxyIfSet();
  const { parseSolAddress, parseSweepAmount, fetchSolBlockhash, sendSolTransfer } = await import("./sweep/solSweep.js");
  const mint = parseSolAddress(stringFlag(flags, "mint", "SPL mint 地址") ?? "", "mint");
  const to = parseSolAddress(stringFlag(flags, "to", "Solana 收款地址") ?? "");
  const requestedAmount = stringFlag(flags, "amount", "SPL 代币数量");
  // A mint stores its decimals as a u8. Check syntax before RPC, then use the mint's actual decimals.
  if (requestedAmount !== undefined) parseSweepAmount(requestedAmount, 255, "代币");
  const { broadcast, asJson } = solBroadcastFlags(flags);
  const key = await readSolSweepKey(flags, asJson, true);
  try {
    const address = solAddressFromSeed(key);
    const destination = to.toBase58();
    if (address === destination) throw new Error("目标地址不能与源地址相同");
    if (!broadcast) key.fill(0);
    const { loadSplSweep, buildSplTransferTx, planSplSweep } = await import("./sweep/splSweep.js");
    const quote = await loadSplSweep({ address, mint, to, requestedAmount });
    const { endpoint, transaction, tokenBalanceRaw, decimals, amountRaw, solLamports, feeLamports, rentLamports } = quote;
    const requiredSolLamports = feeLamports + rentLamports;
    const sufficientSol = solLamports >= requiredSolLamports;
    const needsAtaRent = !quote.destinationAtaExists;
    const sol = (value: bigint) => `${formatUnits(value, 9)} SOL`;
    const plan = {
      address, destination, mint: mint.toBase58(), destinationAta: transaction.destinationAta.toBase58(), rpc: endpoint,
      decimals, tokenBalanceRaw: String(tokenBalanceRaw), amountRaw: String(amountRaw),
      solLamports: String(solLamports), feeLamports: String(feeLamports), rentLamports: String(rentLamports),
      requiredSolLamports: String(requiredSolLamports), needsAtaRent, sufficientSol,
    };
    const summary = [
      broadcast ? "SPL 归集（等待确认）" : "SPL 归集预演（只算不发）",
      `源地址   ${address}`, `目标地址 ${destination}`, `Mint     ${plan.mint}`,
      `目标 ATA ${plan.destinationAta}`,
      `代币余额 ${formatUnits(tokenBalanceRaw, decimals)}`, `将转出   ${formatUnits(amountRaw, decimals)}`,
      `SOL 余额 ${sol(solLamports)}`,
      needsAtaRent ? `需要新建目标 ATA（租金 ≈ ${sol(rentLamports)}，由源地址出）` : "目标 ATA 已存在（额外租金 0 SOL）",
      `手续费 + 租金 ${sol(requiredSolLamports)}（手续费 ${sol(feeLamports)}）`,
      `SOL 余额${sufficientSol ? "足够" : "不足"}`,
    ].join("\n");
    if (!asJson) console.log(summary);
    if (asJson && (!broadcast || !sufficientSol)) console.log(JSON.stringify({ ...plan, broadcast: false }));
    planSplSweep(quote);
    if (!broadcast) return;

    await confirmSolBroadcast(asJson, summary);
    const lifetime = await fetchSolBlockhash(endpoint);
    const serialized = buildSplTransferTx({ key, ...transaction, ...lifetime });
    key.fill(0);
    const signature = await sendSolTransfer(endpoint, serialized);
    const explorer = `https://solscan.io/tx/${signature}`;
    if (asJson) console.log(JSON.stringify({ ...plan, broadcast: true, signature, explorer }));
    else console.log(`已广播   ${signature}\n${explorer}`);
  } finally {
    key.fill(0);
  }
}

async function cmdSweepCosmos(flags: Flags) {
  const to = stringFlag(flags, "to", "cosmos1 收款地址") ?? "";
  if (!/^cosmos1[0-9a-z]{38}$/.test(to)) throw new Error("--to 需要合法的 cosmos1 地址");
  const boolFlag = makeBoolFlag(flags);
  const broadcast = boolFlag("broadcast");
  const asJson = boolFlag("json");
  const assumeYes = boolFlag("yes");
  if (broadcast && !process.stdin.isTTY && !assumeYes) {
    throw new Error("--broadcast 需要终端输入 YES 确认（自动化请加 --yes 并在管道里输入 YES）");
  }
  const secret = await readSecret(flags, "助记词");
  if (!secret.trim()) throw new Error("未提供助记词");
  const { cosmosSweep } = await import("./sweep/cosmosSweep.js");
  const feeFlag = flags["fee"] === undefined ? undefined : BigInt(String(flags["fee"]));
  const index = nonNegativeIntFlag(flags, "index") ?? 0;
  if (index >= 0x80000000) throw new Error("--index 需要 0–2147483647 的整数");
  const preview = await cosmosSweep({ secret, to, index, broadcast: false, feeUatom: feeFlag });
  const atom = (v: bigint) => `${(Number(v) / 1e6).toFixed(6)} ATOM`;
  const summary = [
    "Cosmos Hub 归集（只算不发）",
    `源地址   ${preview.address}`,
    `余额     ${atom(preview.balanceUatom)}`,
    `手续费   ${atom(preview.feeUatom)}`,
    `将转出   ${atom(preview.amountUatom)}`,
    `目标地址 ${preview.destination}`,
  ].join("\n");
  if (!asJson) console.log(summary);
  if (!broadcast) {
    if (asJson) console.log(JSON.stringify({ ...preview, balanceUatom: String(preview.balanceUatom), amountUatom: String(preview.amountUatom), feeUatom: String(preview.feeUatom), broadcast: false }));
    return;
  }
  if (asJson) console.error(summary);
  const answer = await prompt("确认广播？输入 YES 继续（其它输入取消）: ");
  if (answer.trim() !== "YES") throw new Error("已取消：没有广播任何 ATOM 交易");
  const result = await cosmosSweep({ secret, to, index, broadcast: true, feeUatom: feeFlag });
  if (asJson) console.log(JSON.stringify({ ...result, balanceUatom: String(result.balanceUatom), amountUatom: String(result.amountUatom), feeUatom: String(result.feeUatom), digest: result.digest }));
  else console.log(`已广播   ${result.digest}\nhttps://www.mintscan.io/cosmos/tx/${result.digest}`);
}

async function cmdSweepSui(flags: Flags) {
  const to = String(flags.to ?? "");
  const secret = await readSecret(flags);
  if (!secret) throw new Error("未提供助记词");
  const index = Number(flags.index) || 0;
  const broadcast = flags.broadcast === true;
  console.log(broadcast ? "⚠️  --broadcast 已开启\n" : "🔒 预演模式（只算不发）\n");
  const r = await suiSweep({ secret, to, index, broadcast });
  console.log(`Sui 地址 ${r.address}`);
  console.log(`目标     ${r.destination}`);
  console.log(`余额     ${(Number(r.balanceMist) / 1e9).toFixed(6)} SUI`);
  console.log(`将转出   ${(Number(r.amountMist) / 1e9).toFixed(6)} SUI`);
  if (r.digest) console.log(`已广播   ${r.digest}`);
  process.exit(0);
}

async function readSuiMnemonic(flags: Flags) {
  if (flags.secret !== undefined || flags._.length) throw new Error("Sui 助记词请用 --secret-file");
  const file = stringFlag(flags, "secret-file", "Sui 助记词文件");
  if (!file) throw new Error("未提供 Sui 助记词，请使用 --secret-file");
  const secret = await readSweepMnemonic(file, "Sui");
  if (!secret) throw new Error("--secret-file 需要包含一组可校验的 Sui 助记词");
  return secret;
}

async function cmdSweepSuiToken(flags: Flags) {
  const { parseSuiAddress, parseSuiCoinType, parseSuiAmount, suiTransactionClient, prepareSuiTokenSweep, executeSuiTransaction } =
    await import("./sweep/suiTokenSweep.js");
  const coinType = parseSuiCoinType(stringFlag(flags, "coin-type", "Sui coinType") ?? "");
  const destination = parseSuiAddress(stringFlag(flags, "to", "Sui 收款地址") ?? "");
  const requestedAmount = stringFlag(flags, "amount", "Sui 代币数量");
  if (requestedAmount !== undefined) parseSuiAmount(requestedAmount);
  const { broadcast, asJson } = solBroadcastFlags(flags);
  const { suiAccountFromMnemonic } = await import("./sweep/suiSweep.js");
  const account = suiAccountFromMnemonic(await readSuiMnemonic(flags));
  const { address } = account;
  const client = suiTransactionClient();
  const { transaction, balanceRaw, amountRaw, decimals, symbol, suiMist, coinObjects } =
    await prepareSuiTokenSweep(client, { address, destination, coinType, requestedAmount });
  const plan = {
    address, destination, coinType, symbol, decimals, coinObjects,
    balance: formatUnits(balanceRaw, decimals), amount: formatUnits(amountRaw, decimals),
    suiBalance: formatUnits(suiMist, 9), gasEstimateSui: transaction ? formatUnits(transaction.gasMist, 9) : null,
  };
  const summary = [
    broadcast && transaction ? "Sui 代币归集（等待确认）" : "Sui 代币归集预演",
    `源地址   ${address}`, `目标地址 ${destination}`, `coinType ${coinType}`,
    `代币余额 ${plan.balance} ${symbol}（${coinObjects} 个 coin objects）`, `将转出   ${plan.amount} ${symbol}`,
    `SUI 余额 ${plan.suiBalance} SUI`,
    `gas 估算 ${plan.gasEstimateSui === null ? "无需交易（代币余额为 0）" : `${plan.gasEstimateSui} SUI`}`,
  ].join("\n");
  if (!asJson) console.log(summary);
  let digest: string | undefined;
  if (broadcast && transaction) {
    await confirmSolBroadcast(asJson, summary, "Sui");
    digest = await executeSuiTransaction(client, account, transaction.bytes);
    if (!asJson) console.log(`已广播   ${digest}`);
  }
  if (asJson) console.log(JSON.stringify({ ...plan, broadcast: digest !== undefined, digest }));
}

function validateSuiCommandFlags(flags: Flags, allowed: string[]) {
  if (flags._.length) throw new Error("请使用命令选项传入参数");
  for (const flag of Object.keys(flags)) {
    if (flag !== "_" && !allowed.includes(flag)) throw new Error(`未知选项 --${flag}`);
  }
}

async function cmdSuiPositions(flags: Flags) {
  validateSuiCommandFlags(flags, ["address", "file", "json", "out"]);
  const asJson = makeBoolFlag(flags)("json");
  const file = stringFlag(flags, "file", "每行一个 Sui 地址的文件");
  const out = stringFlag(flags, "out", "新报告文件路径");
  const { parseSuiPositionAddresses, scanSuiPositions, renderSuiPositions } = await import("./scan/suiPositions.js");
  const { suiTransactionClient } = await import("./sweep/suiTokenSweep.js");
  const addresses = await parseSuiPositionAddresses(Array.isArray(flags.address) ? flags.address : [], file);
  const wallets = await scanSuiPositions(suiTransactionClient(), addresses);
  const output = asJson ? JSON.stringify({ wallets }, null, 2) : renderSuiPositions(wallets);
  if (out) writeFileSync(out, output + "\n", { flag: "wx", mode: 0o600 });
  console.log(output);
  if (wallets.every(wallet => wallet.failed)) process.exitCode = 6;
}

async function cmdSuiSwap(flags: Flags) {
  validateSuiCommandFlags(flags, ["from-coin-type", "to-coin", "amount", "slippage-bps", "secret-file", "to", "broadcast", "yes", "json"]);
  const { broadcast, asJson } = solBroadcastFlags(flags);
  const { parseSuiSwapOptions, prepareSuiSwap } = await import("./sweep/suiSwap.js");
  const options = parseSuiSwapOptions({
    from: stringFlag(flags, "from-coin-type", "输入 Sui coinType") ?? "",
    target: stringFlag(flags, "to-coin", "sui 或目标 Sui coinType") ?? "",
    amount: stringFlag(flags, "amount", "换币金额或 all"),
    slippage: stringFlag(flags, "slippage-bps", "滑点基点"),
    to: stringFlag(flags, "to", "Sui 收款地址"),
  });
  const { suiTransactionClient, executeSuiTransaction } = await import("./sweep/suiTokenSweep.js");
  const { suiAccountFromMnemonic } = await import("./sweep/suiSweep.js");
  const account = suiAccountFromMnemonic(await readSuiMnemonic(flags));
  const client = suiTransactionClient();
  const { bytes, preview } = await prepareSuiSwap(client, account.address, options);
  const summary = [
    broadcast ? "Sui 换币预演（等待确认）" : "Sui 换币预演",
    `源地址   ${preview.address}`, `目标地址 ${preview.destination}`,
    `输入     ${preview.amountIn} ${preview.fromSymbol}（${preview.fromCoinType}）`,
    `报价     ${preview.quotedOut} ${preview.toSymbol}（${preview.toCoinType}）`,
    `最低到手 ${preview.minOut} ${preview.toSymbol}（滑点 ${preview.slippageBps} bps）`,
    `模拟到手 ${preview.simulatedOut} ${preview.toSymbol}`,
    `gas 估算 ${preview.gasEstimateSui} SUI`,
    ...(preview.gasReserveSui === "0" ? [] : [`全额换出预留 ${preview.gasReserveSui} SUI 给 gas`]),
  ].join("\n");
  if (!asJson) console.log(summary);
  let digest: string | undefined;
  if (broadcast) {
    await confirmSolBroadcast(asJson, summary, "Sui");
    digest = await executeSuiTransaction(client, account, bytes);
    if (!asJson) console.log(`已广播   ${digest}`);
  }
  if (asJson) console.log(JSON.stringify({ ...preview, broadcast, digest }));
}

async function cmdSuiDefi(flags: Flags) {
  const [sub, ...positionals] = flags._;
  if (sub !== "list" && sub !== "redeem" && sub !== "repay" && sub !== "unwind" && sub !== "flash-unwind") {
    throw new Error("用法：butler sui-defi list|redeem|repay|unwind|flash-unwind --secret-file <文件>");
  }
  const args = { ...flags, _: positionals };
  const { parseSuiAddress, parseSuiAmount, suiTransactionClient, executeSuiTransaction } =
    await import("./sweep/suiTokenSweep.js");

  if (sub === "list") {
    for (const name of ["broadcast", "yes", "obligation", "coin", "amount", "repay-coin", "redeem-coin"]) {
      if (flags[name] !== undefined) throw new Error(`sui-defi list 不接受 --${name}`);
    }
    const override = stringFlag(args, "address", "Sui 钱包地址");
    const explicitAddress = override === undefined ? undefined : parseSuiAddress(override, "address");
    const asJson = makeBoolFlag(args)("json");
    const { suiAddressFromMnemonic } = await import("./core/sui.js");
    const secret = await readSuiMnemonic(args);
    const address = explicitAddress ?? suiAddressFromMnemonic(secret);
    const { listScallopObligations } = await import("./sweep/suiDeFi.js");
    const result = await listScallopObligations(address, suiTransactionClient());
    if (asJson) {
      console.log(JSON.stringify(result));
      return;
    }
    const usd = (value: number | null) => value === null ? "USD 未知" : `$${value.toFixed(2)}`;
    console.log(`Scallop 钱包 ${address}`);
    if (result.obligations.length === 0) console.log("找不到 Scallop 仓位");
    for (const obligation of result.obligations) {
      console.log(`仓位 ${obligation.id}${obligation.locked ? "（锁定）" : ""}`);
      for (const row of obligation.supply) {
        console.log(`  供给（抵押） ${row.amount ?? `${row.amountRaw} 最小单位`} ${row.symbol} · ${usd(row.usd)}`);
        console.log(`    ${row.coinType}`);
      }
      for (const row of obligation.borrow) {
        console.log(`  借款 ${row.amount ?? `${row.amountRaw} 最小单位`} ${row.symbol} · ${usd(row.usd)}${row.includesInterest ? "（含估算利息）" : "（记录值，未估算新增利息）"}`);
        console.log(`    ${row.coinType}`);
      }
      if (!obligation.supply.length && !obligation.borrow.length) console.log("  供给和借款均为 0");
    }
    console.log(`总供给 ${usd(result.totalSupplyUsd)} · 总借款 ${usd(result.totalBorrowUsd)}`);
    return;
  }

  if (flags.address !== undefined) throw new Error(`sui-defi ${sub} 从助记词派生地址，不能指定 --address`);
  const unwind = sub === "unwind" || sub === "flash-unwind";
  for (const name of unwind ? ["coin", "amount"] : ["repay-coin", "redeem-coin"]) {
    if (flags[name] !== undefined) throw new Error(`sui-defi ${sub} 不接受 --${name}`);
  }
  function coinFlag(name: string) {
    const hint = "Scallop 币种（例如 USDC 或 USDC.e）";
    const value = stringFlag(args, name, hint);
    if (!value || !/^[a-zA-Z][a-zA-Z0-9]*(?:\.[a-zA-Z0-9]+)?$/.test(value)) throw new Error(`--${name} 需要 ${hint}`);
    return value;
  }
  const obligation = stringFlag(args, "obligation", "Scallop 仓位 ID");
  const obligationId = obligation === undefined ? undefined : parseSuiAddress(obligation, "obligation");
  if (sub === "flash-unwind") {
    const repayCoin = coinFlag("repay-coin");
    const redeemCoin = coinFlag("redeem-coin");
    const rawTo = stringFlag(args, "to", "Sui 收款地址");
    if (!rawTo) throw new Error("--to 需要提供 Sui 收款地址（0x + 64 位十六进制）");
    const destination = parseSuiAddress(rawTo);
    const rawSlippage = stringFlag(args, "slippage-bps", "0–9999 的整数") ?? "100";
    if (!/^\d+$/.test(rawSlippage)) throw new Error("--slippage-bps 需要 0–9999 的整数");
    const slippageBps = Number(rawSlippage);
    const { validateFlashSlippage } = await import("./sweep/flashUnwindPlan.js");
    validateFlashSlippage(slippageBps);
    const { broadcast, asJson } = solBroadcastFlags(args);
    const { suiAccountFromMnemonic } = await import("./sweep/suiSweep.js");
    const account = suiAccountFromMnemonic(await readSuiMnemonic(args));
    const client = suiTransactionClient();
    const { prepareScallopFlashUnwind } = await import("./sweep/suiDeFi.js");
    const { transaction, ...plan } = await prepareScallopFlashUnwind(client, {
      address: account.address, destination, repayCoin, redeemCoin, obligationId, slippageBps,
    });
    const gasEstimateSui = transaction ? formatUnits(transaction.gasMist, 9) : null;
    const summary = [
      broadcast ? "Scallop 闪电解仓（等待确认）" : "Scallop 闪电解仓预演",
      `钱包       ${plan.address}`, `仓位       ${plan.obligationId}`, `收款       ${plan.destination}`,
      `当前债务   ${plan.debt} ${plan.debtSymbol}（SDK 应还预留 ${plan.requiredRepay}）`,
      `当前抵押   ${plan.supply} ${plan.collateralSymbol}`,
      `闪电贷     ${plan.flashAmount} ${plan.debtSymbol}（费率 ${(plan.flashFeeRate * 100).toFixed(2)}%，手续费 ${plan.flashFee}，应还 ${plan.flashRepay}）`,
      `预计换汇   ${plan.swapIn} ${plan.collateralSymbol} → ${plan.swapOut} ${plan.debtSymbol}`,
      `最低到账   ${plan.minOut} ${plan.debtSymbol}（滑点 ${slippageBps} bps）`,
      `预计剩余   ${plan.remainingCollateral} ${plan.collateralSymbol} + ${plan.remainingDebtCoin} ${plan.debtSymbol}（换汇余量及未用借款缓冲）`,
      `gas 估算   ${gasEstimateSui === null ? "不可用" : `${gasEstimateSui} SUI`}`,
      `模拟结果   ${plan.simulation.success ? "成功" : plan.simulation.error}`,
    ].join("\n");
    if (!asJson) console.log(summary);
    if (!transaction) {
      if (asJson) console.log(JSON.stringify({ ...plan, gasEstimateSui, broadcast: false }));
      throw new Error(plan.simulation.error);
    }
    let digest: string | undefined;
    if (broadcast) {
      await confirmSolBroadcast(asJson, summary, "Sui");
      digest = await executeSuiTransaction(client, account, transaction.bytes);
      if (!asJson) console.log(`已广播     ${digest}`);
    }
    if (asJson) console.log(JSON.stringify({ ...plan, gasEstimateSui, broadcast: digest !== undefined, digest }));
    return;
  }
  const coin = coinFlag(unwind ? "repay-coin" : "coin");
  const redeemCoin = unwind ? coinFlag("redeem-coin") : undefined;
  const amount = stringFlag(args, "amount", "all 或正数代币数量") ?? "all";
  if (amount !== "all") parseSuiAmount(amount);
  const { broadcast, asJson, assumeYes } = solBroadcastFlags(args, sub !== "redeem");
  const { suiAccountFromMnemonic } = await import("./sweep/suiSweep.js");
  const account = suiAccountFromMnemonic(await readSuiMnemonic(args));
  const client = suiTransactionClient();
  const { prepareScallopRedeem, prepareScallopRepay } = await import("./sweep/suiDeFi.js");
  if (sub !== "redeem") {
    const { transaction, redeem, ...repay } = await prepareScallopRepay(client, {
      address: account.address, coin, amount, obligationId, redeemCoin,
    });
    // A separate withdrawal can only be simulated after repayment settles.
    const planningGasMist = 50_000_000n;
    const repayGas = transaction ? formatUnits(transaction.gasMist, 9) : null;
    const totalGas = redeem ? formatUnits((transaction?.gasMist ?? planningGasMist) + planningGasMist, 9) : undefined;
    const summary = [
      `Scallop ${redeem ? "先还后赎" : "还款"}${broadcast && transaction ? "（等待确认）" : "预演"}`,
      `钱包     ${repay.address}`, `仓位     ${repay.obligationId}`,
      ...(redeem ? ["第 1 步  还款"] : []),
      `当前债务 ${repay.debt} ${repay.symbol}（含估算利息）`,
      `钱包余额 ${repay.balance} ${repay.symbol}`, `将还款   ${repay.amount} ${repay.symbol}`,
      `还款 gas ${repayGas === null ? "余额不足，无法模拟" : `${repayGas} SUI（模拟）`}`,
    ];
    if (redeem) summary.push(
      `第 2 步  预计赎回 ${redeem.amount} ${redeem.symbol}`,
      `赎回 gas 预算 ${formatUnits(planningGasMist, 9)} SUI，还清后模拟`,
      `gas 合计约 ${totalGas} SUI（${transaction ? "含赎回预留" : "两笔预留"}）`,
    );
    if (!asJson) console.log(summary.join("\n"));
    const plan = { ...repay, gasEstimateSui: repayGas, redeem, gasPlanningTotalSui: totalGas };
    if (repay.shortfall !== null) {
      if (asJson) console.log(JSON.stringify({ ...plan, broadcast: false }));
      throw new Error(`${repay.symbol} 余额不足，还差 ${repay.shortfall} ${repay.symbol}`);
    }
    let repayDigest: string | undefined;
    let redeemDigest: string | undefined;
    if (broadcast && transaction) {
      if (!assumeYes) await confirmSolBroadcast(asJson, summary.join("\n"), "Sui");
      repayDigest = await executeSuiTransaction(client, account, transaction.bytes);
      if (redeem && asJson) console.error(`已广播还款 ${repayDigest}`);
      if (!asJson) console.log(`已广播还款 ${repayDigest}`);
      if (redeem) {
        const result = await client.waitForTransaction({ digest: repayDigest });
        if (result.$kind === "FailedTransaction") {
          throw new Error(result.FailedTransaction.status.error?.message ?? "Sui 还款交易执行失败");
        }
        const withdrawal = await prepareScallopRedeem(client, {
          address: account.address, coin: redeem.coin, amount: "all",
          obligationId: repay.obligationId, allowReduction: false,
        });
        redeemDigest = await executeSuiTransaction(client, account, withdrawal.transaction.bytes);
        if (!asJson) console.log(`已广播赎回 ${redeemDigest}`);
      }
    }
    if (asJson) console.log(JSON.stringify({ ...plan, broadcast: repayDigest !== undefined, repayDigest, redeemDigest }));
    return;
  }
  const { transaction, ...redeem } = await prepareScallopRedeem(client, { address: account.address, coin, amount, obligationId });
  const plan = { ...redeem, gasEstimateSui: formatUnits(transaction.gasMist, 9) };
  const summary = [
    broadcast ? "Scallop 赎回（等待确认）" : "Scallop 赎回预演",
    `仓位     ${plan.obligationId}`, `收回到   ${plan.address}`, `币种     ${plan.symbol} (${plan.coinType})`,
    `当前供给 ${plan.supply} ${plan.symbol}`,
    `将赎回   ${plan.amount} ${plan.symbol}${plan.reduced ? "（全额预演失败，已退让 1%）" : ""}`,
    `gas 估算 ${plan.gasEstimateSui} SUI`,
  ].join("\n");
  if (!asJson) console.log(summary);
  let digest: string | undefined;
  if (broadcast) {
    await confirmSolBroadcast(asJson, summary, "Sui");
    digest = await executeSuiTransaction(client, account, transaction.bytes);
    if (!asJson) console.log(`已广播   ${digest}`);
  }
  if (asJson) console.log(JSON.stringify({ ...plan, broadcast: digest !== undefined, digest }));
}

async function cmdCampaign(flags: Flags) {
  const sub = String(flags._[0] ?? "show");
  const state = String(flags.state ?? "campaign.json");
  if (sub === "build") {
    const scanPath = String(flags.scan ?? "");
    const dest = String(flags.dest ?? "");
    if (!scanPath || !dest) throw new Error("用法: butler campaign build --scan <scan.json> --dest <收款地址> [--out <报告.html>] [--state <campaign.json>]");
    const scan = JSON.parse(readFileSync(scanPath, "utf8"));
    const c = buildFromScan(scan, { destination: dest, name: String(flags.name ?? "归集战役") });
    saveCampaign(state, c);
    const out = flags.out ? String(flags.out) : "";
    if (out) writeFileSync(out, renderHtml(c));
    console.log(renderText(c));
    console.log(`\n状态已写入 ${state}${out ? "，报告 " + out : ""}`);
    process.exit(0);
  }
  if (sub === "label") {
    const c = loadCampaign(state);
    const addr = String(flags.address ?? "").toLowerCase();
    const w = c.wallets.find((x) => x.address.toLowerCase() === addr);
    if (!w) throw new Error("状态里找不到这个地址：" + addr);
    w.label = String(flags.text ?? flags.label ?? "");
    saveCampaign(state, c);
    console.log(`已标注 ${addr} → ${w.label}`);
    process.exit(0);
  }
  if (sub === "record") {
    const c = loadCampaign(state);
    const ok = recordTx(c, {
      address: String(flags.address ?? ""), chain: String(flags.chain ?? ""),
      hash: String(flags.hash ?? ""), amount: String(flags.amount ?? ""),
    });
    if (!ok) throw new Error("状态里找不到这个地址");
    saveCampaign(state, c);
    console.log("已记账");
    process.exit(0);
  }
  const c = loadCampaign(state);
  console.log(renderText(c));
  if (flags.out) { writeFileSync(String(flags.out), renderHtml(c)); console.log(`报告 ${flags.out}`); }
  process.exit(0);
}

/** 解析逗号分隔的 ERC20 合约地址 */
function parseTokenList(raw: unknown, flag: string): string[] | undefined {
  if (raw === undefined) return undefined;
  if (typeof raw !== "string") throw new Error(`${flag} 需要一个逗号分隔的 0x 合约地址列表`);
  const list = raw.split(",").map((s) => s.trim()).filter(Boolean);
  if (list.length === 0) throw new Error(`${flag} 需要一个逗号分隔的 0x 合约地址列表`);
  for (const addr of list) {
    if (!/^0x[0-9a-fA-F]{40}$/.test(addr)) throw new Error(`${flag} 里有非法地址：「${addr}」`);
  }
  return list;
}

async function cmdSweep(flags: Flags) {
  const to = String(flags.to ?? "");
  const chain = String(flags.chain ?? "ethereum");
  if (!to) throw new Error("缺少 --to（目标安全地址）");
  if (flags["skip-token"] !== undefined && flags["only-token"] !== undefined) {
    throw new Error("--skip-token 与 --only-token 不能同时使用");
  }
  const skipTokens = parseTokenList(flags["skip-token"], "--skip-token");
  const onlyTokens = parseTokenList(flags["only-token"], "--only-token");
  const bool = makeBoolFlag(flags);
  const tokenOnly = bool("token-only");
  const nativeOnly = bool("native-only");
  if (nativeOnly && (tokenOnly || flags["skip-token"] || onlyTokens)) throw new Error("--native-only 不能与代币选择参数同用");
  if (tokenOnly && (!onlyTokens || flags["gas-wallet"] || flags["gas-amount"])) {
    throw new Error("--token-only 需要 --only-token，且不能与 gas 钱包参数同用");
  }
  const gasAddress = flags["gas-wallet"];
  const gasAmount = flags["gas-amount"];
  if ((gasAddress === undefined) !== (gasAmount === undefined)) {
    throw new Error("--gas-wallet 与 --gas-amount 必须成对使用");
  }
  const gasWallet = gasAddress === undefined ? undefined : parseGasWallet(gasAddress, gasAmount, to);
  // 保留的本币（留给后续 gas 用）。2026-12-02 实测发现：HELP 里写了 --keep-native，但 CLI 从未解析它 ——
  // 参数被静默忽略，用户以为留了 gas、其实本币全被扫走（旧的 15# 就是这样只剩 0.000005 ETH 的）。
  const keepNativeRaw = flags["keep-native"];
  if (keepNativeRaw !== undefined && (typeof keepNativeRaw !== "string" || !/^\d+(\.\d+)?$/.test(keepNativeRaw.trim()))) {
    throw new Error("--keep-native 需要一个非负十进制数，如 0.0005");
  }
  const keepNative = typeof keepNativeRaw === "string" ? keepNativeRaw.trim() : undefined;
  const secret = await readSecret(flags);
  if (!secret) throw new Error("未提供助记词/私钥");
  const accountIndex = Number(flags.index) || 0;
  const variant = flags.variant === "ledger" ? "ledger" : "standard";
  const wantBroadcast = flags.broadcast === true;

  // 永远先预演一遍：本地签名、不广播，把"钱包/目标/每一笔"摆给用户看。
  // codex 2026-12-02 审查指出：旧实现收到 --broadcast 就直接签名广播，
  // 用户没有机会在看到计划后取消——违反项目"显式参数 + 二次确认"的红线。
  const preview = await sweepWallet({ secret, destination: to, chainKey: chain, broadcast: false, accountIndex, variant, skipTokens, onlyTokens, gasWallet, keepNative, nativeOnly, tokenOnly });
  const nativeDecimals = chainCfg(chain)!.nativeDecimals;
  console.log(`钱包 ${preview.address}  (账户 index ${accountIndex}, ${variant})`);
  console.log(`目标 ${preview.destination}  链 ${chain}\n`);
  if (preview.plan.needsGasTopUp) console.log("⚠️  原生币不足以支付 Gas —— 请先给该钱包补充少量原生币再归集。");
  for (const sk of preview.plan.skipped) console.log(`  ⛔ 跳过 ${sk.symbol}：${sk.reason}`);
  for (const w of preview.plan.warnings) console.log(`  · ${w}`);
  console.log(`\n计划 ${preview.txs.length} 笔交易：`);
  for (const t of preview.txs) {
    const { step } = t;
    if (step.kind === "erc20") {
      console.log(`  #${t.nonce} 转代币 ${step.symbol} 数量(raw)=${step.amountRaw}`);
    } else {
      const recipient = step.to ?? preview.destination;
      const label = recipient === preview.destination ? "终点" : "gas 钱包";
      console.log(`  #${t.nonce} 转原生币 → ${label} ${recipient} ${formatUnits(step.amountRaw, nativeDecimals)} ${step.symbol}`);
    }
  }

  if (!wantBroadcast) {
    console.log("\n🔒 预演模式（已本地签名，未广播）。确认无误后加 --broadcast 才会真正发出。");
    process.exit(0);
  }

  console.log("\n⚠️  即将广播上面的交易，移动真实资金。");
  const answer = await prompt("确认广播？输入 YES 继续（其它输入取消）: ");
  if (answer.trim() !== "YES") throw new Error("已取消：没有广播任何交易");

  // 广播的就是刚才展示的那批已签交易（不重新查询 nonce/gas/余额），
  // 否则用户确认的内容和实际发出的可能不是同一笔（codex 2026-12-02）。
  const attempts = await broadcastSignedSweep(preview.txs, chain);
  const okList = attempts.filter((a) => a.hash);
  const badList = attempts.filter((a) => !a.hash);
  console.log("\n已广播：");
  for (const a of okList) console.log(`  nonce ${a.nonce}  ${a.hash}`);
  if (badList.length > 0) {
    console.log("\n⚠️ 以下交易广播失败（前面的可能已上链，请勿直接重跑，先用 nonce 对账）：");
    for (const a of badList) console.log(`  nonce ${a.nonce}  ${a.error}`);
    process.exit(1);
  }
  process.exit(0); // 联网留 socket，强制退出
}

const HELP = `Reclaim · crypto-wallet-cleaner (全本地，命令行别名 reclaim / butler)

  butler detect  "<助记词或私钥>"          识别输入格式
  butler recover "<被打乱/倒序的助记词>"   自动还原顺序（BIP39 校验和暴力试变换）
                                            [--expect <已知地址>] [--max-index N]
  butler stitch  "<分段1>" "<分段2>" ...    分段助记词拼接 + 地址反查唯一组合
                                            [--dir <分段目录>] [--expect <地址>] [--max-index N] [--json]
  butler stitch-notes <笔记.txt|截图.png|目录...>
                                            笔记/截图自动配对：每行地址 + 半段词，跨笔记拼回
                                            [--dir <目录>] [--max-index N] [--no-ocr] [--min-words N] [--json]
  butler ocr <图片|目录...>                本地 OCR 出文本（macOS Vision / Windows 自带，图不出本机）
                                            [--json]
  butler derive  "<助记词或私钥>"          推导 ETH/BTC(4 种地址)/SOL/COSMOS 地址
  butler vault init      <vault.json>       创建加密金库
  butler vault add       <vault.json> --label <名> [--secret-file <文件> | 回车隐藏输入]
  butler vault scan      <vault.json> [--accounts 3] [--chains evm,cosmos,btc,sol,doge] [--json] [--out <文件>]
                         默认写 ~/.reclaim/inventory.json；主密码可从 macOS 钥匙串读取
  butler vault defi-scan <vault.json> [--accounts 1] [--json] [--out <文件>]
                         藏起来的仓位体检：查 Solana stake account（原生质押/委托中），
                         vault scan 看不见它们；默认写 ~/.reclaim/defi-scan.json，有地址查询失败则退出码 6
  butler vault sweep-plan <vault.json> --inventory <文件> [--min-usd 0.5] [--out <文件>] [--json]
                         默认写 ~/.reclaim/sweep-plan.md；目的地可用 --evm-to / --atom-to / --sol-to / --doge-to
                         对应环境变量 EVM_TO、ATOM_TO、SOL_TO、DOGE_TO
                         必须至少指定一个收款地址：没有内置默认地址，一个都不给会直接报错
  butler vault watch-export <vault.json> [--out <watch-list.json>] [--csv <watch-list.csv>] [--json]
                         导出无密钥观察清单（默认 ~/.reclaim/watch-list.json，0600）；
                         只含标签/状态/公开地址/备注，供空投查询站只读使用；
                         主密码走 BUTLER_PASSWORD 或隐藏输入，不接受明文参数
  butler vault ingest    <vault.json> [--dir <目录> [--recursive] [--watch] [--shred]] [--label <前缀>] [--yes] [--dry-run] [--json]
  butler vault list      <vault.json>       列出金库内钱包
  butler vault addresses <vault.json>       只导出地址(watch-only，冷热分离)
  butler ws init   <ws.json>                创建钱包工作空间
  butler ws add    <ws.json> --address <a> --label <名> [--tags a,b] [--purpose ..] [--hint ..]
  butler ws list   <ws.json>                列出钱包及生命周期状态
  butler ws set    <ws.json> --id <id|地址> --status <状态>
  butler ws retire <ws.json> --id <id|地址> [--hint ..] [--inheritance ..] [--memorabilia]
  butler ws card   <ws.json> --id <id|地址> 查看退休档案卡
  butler ws sync   <ws.json>                巡检：扫描全部钱包并自动更新生命周期状态+快照
  butler sweep --to <安全地址> [--chain ethereum] [--secret-file <文件>|回车隐藏输入] [--keep-native 0.0005] [--broadcast]
                                            [--native-only | --skip-token 0x…,0x… | --only-token 0x…,0x… [--token-only]] [--gas-wallet 0x… --gas-amount 0.0005]
                                            秒集：本地签名把该钱包资产归集到安全地址(默认预演不广播)
                                            (助记词优先用 --secret-file 或隐藏输入，勿用明文 --secret)
  butler scan <address>                     联网扫描 EVM 各链余额
  butler watch-find <watch-list.json> <地址> [--json]
                                            只读离线反查：这个地址属于哪个退休钱包
                                            (完全不碰金库、不需要主密码)；未命中退出码 1
  butler scan-images [目录...] [--json]     只读 OCR 扫描截图/图片里的助记词(本地 OCR,不出本机)
  butler scan-files [目录...] [--json]      只读扫描本地文件里的明文助记词/私钥
                                            [--max-bytes N] [--follow-symlinks] [--scrambled]
                                            [--jobs N] [--no-cache] [--cache-path <文件>]
                                            [--since 30m|24h|7d|4w|2026-11-01]
                                              应急快扫：只读该时间之后修改过的文件，
                                              更早的文件不读、不入缓存，报告会注明"未扫"
                                            [--skipped-out <文件.jsonl>]
                                              导出负证据清单：本次没扫到的文件+原因(不含明文)
                                            默认不跟 symlink；报告只出指纹，永不出明文
  butler scan-linked [目录...] [--no-value] [--eth-accounts N] [--json]
                                            对撞：扫本地明文密钥→推地址→查余额(只传地址，密钥不出本机)
  butler dot ["<助记词|DOT 地址>" | --secret-file <文件>] [--accounts N] [--rpc <url>] [--json]
                                            波卡：助记词→DOT 地址(sr25519) 并查余额+质押；
                                            同时给 Kusama/Substrate 两种地址形态，助记词不出本机；
                                            --secret-file 一行一条可批量，避免助记词进 shell 历史
  butler sweep-cosmos --to <cosmos1 地址> [--secret-file <文件>] [--index N] [--fee uatom] [--broadcast [--yes]]
                                            Cosmos Hub ATOM 归集：默认预演，--broadcast 需输 YES（自动化加 --yes）
  butler sweep-doge --to <DOGE 自托管地址> [--secret-file <文件>] [--index N | --account N]
                    [--fee-rate <koinu/vB>] [--min-doge N] [--max-fee-ratio 0.25] [--max-fee-doge 1] [--broadcast] [--json]
                                            狗狗币归集（强制 nonWitnessUtxo 校验前序原交易）；默认预演不广播；推荐转入多链自托管钱包
  butler sui "<助记词|0x Sui 地址>" [--accounts N] [--json]
                                            Sui：助记词→地址(m/44'/784'/…，ed25519+blake2b) 并查自由余额、StakedSui/FungibleStakedSui 与自有对象
  butler doge "<助记词|DOGE 地址>" [--accounts N] [--json]
                                            狗狗币：助记词→DOGE 地址(m/44'/3'/…, D 开头) 并查余额；
                                            很多钱包的 DOGE 就藏在这里，BTC/ETH 那套派生看不到它
  butler sweep-sol --to <SOL 地址> [--secret-file <文件>|隐藏输入] [--index N] [--keep <SOL> | --amount <SOL>] [--broadcast [--yes]] [--json]
  butler sol-stake list (--address <SOL 地址> | --secret-file <文件>) [--json]
  butler sol-stake deactivate --secret-file <文件> [--index N] [--broadcast [--yes]] [--json]
  butler sol-stake withdraw --secret-file <文件> [--index N] --to <SOL 地址> [--broadcast [--yes]] [--json]
                                            停用和提现默认预演。广播需输入 YES，管道确认还需 --yes。
  butler sweep-spl --mint <mint 地址> --to <SOL 钱包地址> --secret-file <文件>
                   [--index N] [--amount <代币数量>] [--broadcast [--yes]] [--json]
                                            标准 SPL Token 归集，默认转出该 mint 的全部余额；两条命令默认预演，广播前需输入 YES
  butler sweep-sui-token --coin-type <0x…::module::COIN> --to <Sui 地址> --secret-file <文件>
                         [--amount <代币数量>] [--broadcast [--yes]] [--json]
  butler sui-positions --address <Sui 地址> [--address <另一地址>] [--file <地址清单>] [--json] [--out <新报告文件>]
  butler sui-swap --from-coin-type <coinType> --to-coin <sui|coinType> --secret-file <文件>
                 [--amount <数量|all>] [--slippage-bps 100] [--to <Sui 地址>] [--json] [--broadcast [--yes]]
                 默认只预演，广播需输入 YES（非终端另加 --yes）
  butler sui-defi list --secret-file <文件> [--address <Sui 地址>] [--json]
  butler sui-defi redeem --secret-file <文件> --coin <币种> [--obligation <仓位 ID>]
                         [--amount all|<数量>] [--broadcast [--yes]] [--json]
  butler sui-defi repay --secret-file <文件> --coin <币种> [--obligation <仓位 ID>]
                        [--amount all|<数量>] [--broadcast [--yes]] [--json]
  butler sui-defi unwind --secret-file <文件> --repay-coin <币种> --redeem-coin <币种>
                         [--obligation <仓位 ID>] [--broadcast [--yes]]
  butler sui-defi flash-unwind --secret-file <文件> --repay-coin <币种> --redeem-coin <币种>
                               [--to <Sui 地址>] [--slippage-bps 100] [--obligation <仓位 ID>]
                               [--broadcast [--yes]] [--json]
                                            单笔原子解仓，默认模拟。非终端广播需 --yes 并在管道输入 YES。
  butler sweep-btc --to <BTC 自托管地址> [--secret-file <文件>] [--index N]
                   [--type auto|taproot|nested|segwit] [--network mainnet|testnet]
                   [--fee-rate <sat/vB>] [--min-sats N] [--max-fee-ratio 0.25]
                   [--protect-below N] [--exclude-utxo txid:vout,...] [--allow-unverified-taproot]
                   [--broadcast] [--json]
                                            BTC 归集：默认对 Taproot fail-closed 隔离并检查 ord/Runestone 标记；
                                            疑似铭文/符文仅冻结并出清单（建议交由 UniSat/Xverse 处理），普通 BTC 推荐归集到新建自托管钱包；
                                            **默认预演不广播**，--broadcast 还要再输一次 YES 才真的发出去
  butler scan-backups [--json] [--download] [--download-max-mb N] [--only icloud|tm|ios|volumes]
                                            只读扫描 iCloud/TM/iOS 备份/外置盘；
                                            默认跳过云端未下载文件(dataless)，仅按文件名给密钥预警；
                                            --download 才会拉取内容(默认上限 200MB)
  butler scan-photos [--only png|images|all] [--library <路径>] [--json]
                                            只读 OCR 扫描 macOS 照片库里的助记词截图(本地，不出本机)；
                                            默认 --only images；视频只报"未扫"，不 OCR(需抽帧)
                                            [--no-cache] [--cache-path <文件>] [--all] [--max-bytes N]
                                            第二次扫描走增量缓存(干净图不重跑，有命中的图必重扫)
  butler scan-chats <目录或文件...> [--platform auto|discord|telegram] [--json]
                                            只读扫描 Discord / Telegram 聊天记录导出里的明文助记词/私钥；
                                            支持 Discord Data Package(messages.json，数组或 JSONL)、
                                            DiscordChatExporter JSON、Telegram Desktop result.json
                                            (含单会话导出与富文本数组 text)；必须给路径，绝不默认扫家目录
                                            [--all] [--scrambled] [--max-bytes N] [--follow-symlinks]
                                            报告只出平台/频道/消息 ID/时间与指纹，永不出明文
  butler ai-audit [--cwd <目录>] [--json]   只读离线体检本机 AI 编码工具隐私配置与泄密风险：
                                            DSH session-log / 遥测 / hosts / 中转站、Claude Code /
                                            Codex / Cursor / Windsurf MCP 与权限、本机 .env 暴露面
  butler scan-ai-logs [目录...] [--tools dsh,claude,codex,openclaw,hermes,cursor,aider,t3,gemini,antigravity]
                                            流式只读扫描 AI 历史会话日志（含 DSH .jsonl.zstd 流式解压、
                                            T3 Code / Antigravity SQLite 会话库只读扫描），
                                            交叉比对「命中真实密钥 × 服务端已上传标记(delivery-accepted)」
                                            [--since 24h|7d|30d] [--max-files N] [--max-bytes N]
                                            [--jobs N] [--all] [--scrambled] [--skipped-out <文件>] [--json]
                                            [--baseline <文件> | --save-baseline <文件>] [--fail-on-new]
                                              基线：定时复查只报「新增/已消失」（基线只存指纹，0600）
                                              --fail-on-new：有新的真实命中时退出码 3（供 cron/launchd 告警）

主密码: --password <pw> 或环境变量 BUTLER_PASSWORD 或交互输入`;

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  const flags = parseArgs(argv.slice(1), cmd === "sui-positions");
  try {
    switch (cmd) {
      case "detect": await cmdDetect(flags); break;
      case "recover": await cmdRecover(flags); break;
      case "stitch": await cmdStitch(flags); break;
      case "stitch-notes": await cmdStitchNotes(flags); break;
      case "ocr": await cmdOcr(flags); break;
      case "derive": await cmdDerive(flags); break;
      case "vault": await cmdVault(flags); break;
      case "watch-find": await cmdWatchFind(flags); break;
      case "ws": await cmdWorkspace(flags); break;
      case "sweep": await cmdSweep(flags); break;
      case "campaign": await cmdCampaign(flags); break;
      case "sweep-sol": await cmdSweepSol(flags); break;
      case "sol-stake": await cmdSolStake(flags); break;
      case "sweep-spl": await cmdSweepSpl(flags); break;
      case "sweep-sui": await cmdSweepSui(flags); break;
      case "sweep-sui-token": await cmdSweepSuiToken(flags); break;
      case "sui-positions": await cmdSuiPositions(flags); break;
      case "sui-swap": await cmdSuiSwap(flags); break;
      case "sui-defi": await cmdSuiDefi(flags); break;
      case "scan": await cmdScan(flags); break;
      case "dot": await cmdDot(flags); break;
      case "doge": await cmdDoge(flags); break;
      case "sweep-btc": await cmdSweepBtc(flags); break;
      case "sui": await cmdSui(flags); break;
      case "sweep-doge": await cmdSweepDoge(flags); break;
      case "sweep-cosmos": await cmdSweepCosmos(flags); break;
      case "scan-files": await cmdScanFiles(flags); break;
      case "scan-linked": await cmdScanLinked(flags); break;
      case "scan-images": await cmdScanImages(flags); break;
      case "scan-backups": await cmdScanBackups(flags); break;
      case "scan-photos": await cmdScanPhotos(flags); break;
      case "scan-chats": await cmdScanChats(flags); break;
      case "ai-audit": await cmdAiAudit(flags); break;
      case "scan-ai-logs": await cmdScanAiLogs(flags); break;
      case undefined:
      case "help":
      case "--help":
      case "-h": console.log(HELP); break;
      default:
        console.error(`未知命令: ${cmd}\n`);
        console.log(HELP);
        process.exit(1);
    }
  } catch (e) {
    console.error(`错误: ${e instanceof Error ? e.message : String(e)}`);
    process.exit(1);
  }
}

main();
