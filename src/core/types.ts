// 领域类型 —— 全项目单一真相源

export type ChainId = "eth" | "btc" | "sol" | "tron" | "sui" | "doge" | "dot" | "cosmos";

/** 一个钱包能推导出的多链地址 */
export interface DerivedAddresses {
  /** Ethereum / 所有 EVM 链共用（EIP-55 校验和格式） */
  eth: string;
  /** Bitcoin 原生隔离见证 P2WPKH (bc1q...) */
  btcSegwit: string;
  /** Bitcoin 嵌套隔离见证 P2SH-P2WPKH (3...) */
  btcNested: string;
  /** Bitcoin Taproot P2TR (bc1p...) */
  btcTaproot: string;
  /** Bitcoin 传统 P2PKH (1...) */
  btcLegacy: string;
  /** Solana (base58) */
  sol: string;
  /** Cosmos Hub / Keplr 默认路径 (cosmos1...) */
  cosmos: string;
}

/** 从私钥（非助记词）只能推导 secp256k1 系地址 */
export interface DerivedFromKey {
  eth: string;
  btcSegwit: string;
  btcNested: string;
  btcTaproot: string;
  btcLegacy: string;
  cosmos: string;
}

export type SecretKind = "mnemonic" | "privkey";

/** 助记词/私钥经过的可逆变换（用于倒序还原） */
export interface Transform {
  /** 变换标签，如 "reversed"、"rotate+3" */
  label: string;
  /** 变换后是否通过 BIP39 校验和 */
  valid: boolean;
  /** 变换后的助记词 */
  mnemonic: string;
  /** 该助记词推导出的 ETH 地址，便于用户辨认哪个是自己的 */
  ethAddress: string;
}

/** 钱包生命周期状态：在用 / 已暴露待退役（只观察空投）/ gas 站 */
export type WalletStatus = "active" | "retired-exposed" | "gas-station";

/**
 * 同一助记词下的额外账户（多账户钱包，如 OKX 的 60 个账户）。
 * 只存公开地址，不含任何密钥材料。
 */
export interface VaultSubAccount {
  chain: string;
  index: number;
  address: string;
  note?: string;
}

/** 金库里的一条钱包记录（明文形态，序列化前才加密整体） */
export interface VaultWallet {
  id: string;
  label: string;
  kind: SecretKind;
  /** 助记词原文或私钥（加密存储，冷侧） */
  secret: string;
  /** 若来自倒序还原，记录用了哪个变换 */
  recoveredBy?: string;
  addresses: Partial<DerivedAddresses>;
  notes?: string;
  gasStation?: true;
  createdAt: string;
  // ---- 以下均为 2026-12 新增的可选字段，旧金库 v1 不含它们也照常工作 ----
  /** 生命周期状态；缺省视为 active（gasStation: true 的旧记录视为 gas-station） */
  status?: WalletStatus;
  /** 是否纳入空投观察清单；缺省 true */
  airdropWatch?: boolean;
  /** 历史编号 / 来源标签，如 "1# metamask" */
  sourceTag?: string;
  /** 派生的子账户公开地址（多账户钱包逐个记账） */
  activeSubAccounts?: VaultSubAccount[];
}

// ---- 退休钱包空投观察清单（冷侧只读产物，绝不含 secret）----

/**
 * 观察清单里的一条子账户记录。与 VaultSubAccount 同形，但独立定义，
 * 保证观察清单的类型不借用任何与密钥同处一处的契约。
 */
export interface WatchListSubAccount {
  readonly chain: string;
  readonly index: number;
  readonly address: string;
  readonly note?: string;
}

/**
 * 一条可公开查询的观察条目：只有标签、状态、公开地址与备注。
 * 类型上就不存在 secret 字段 —— 观察清单可以被放到任何空投查询站上。
 */
export interface WatchListEntry {
  readonly id: string;
  readonly label: string;
  readonly status: WalletStatus;
  readonly airdropWatch: boolean;
  /** 历史编号 / 来源标签，如 "1# metamask" */
  readonly sourceTag?: string;
  /** chain id -> 公开地址（eth / btcSegwit / sol / cosmos / sui / doge ...） */
  readonly addresses: Readonly<Record<string, string>>;
  readonly activeSubAccounts?: readonly WatchListSubAccount[];
  readonly notes?: string;
  readonly createdAt: string;
}

/** 观察清单落盘结构 */
export interface WatchListFile {
  readonly version: 1;
  readonly generatedAt: string;
  readonly entries: readonly WatchListEntry[];
}

export interface VaultData {
  version: 1;
  wallets: VaultWallet[];
}

/** 加密后落盘的金库文件结构 */
export interface EncryptedVaultFile {
  version: 1;
  kdf: "scrypt";
  params: { N: number; r: number; p: number; keyLen: number };
  salt: string; // base64
  iv: string; // base64
  authTag: string; // base64
  ciphertext: string; // base64
}

// ---- 扫描 / 估值 ----

export interface TokenBalance {
  chain: ChainId;
  symbol: string;
  contract?: string; // 原生币为空
  amount: number; // 已按精度换算的人类可读数量
  decimals: number;
  priceUsd?: number;
  valueUsd?: number;
  frozen?: boolean; // SPL 持仓含冻结的代币账户
  riskLevel?: "ok" | "warn" | "danger"; // GoPlus 风险等级
  riskFlags?: string[]; // 命中的风险点（中文）
}

export interface ScanResult {
  address: string;
  chain: ChainId;
  balances: TokenBalance[];
  fetchedAt: string;
  source: string;
  error?: string;
}

export type Recommendation =
  | "immediate" // 建议立即处理
  | "batch" // 建议合并处理
  | "wait-gas" // 等待 Gas 降低
  | "skip" // 不值得处理
  | "risk-isolate"; // 存在风险，禁止自动操作

export interface NetRecovery {
  grossUsd: number;
  gasCostUsd: number;
  swapCostUsd: number;
  bridgeCostUsd: number;
  netUsd: number;
  recommendation: Recommendation;
  reasons: string[];
}
