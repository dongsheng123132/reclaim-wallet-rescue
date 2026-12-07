// 归集战役中控台 —— 数据模型
//
// 一行 = 一个「地址 × 链 × 资产」，既支撑执行进度，也支撑退役后的低频监控。
// 设计取舍见 docs/归集中控台.md：CLI 优先，网页只做只读快照，私钥永不出现在这里。

export type CellStatus =
  | "todo"        // 有待归集余额
  | "needs_gas"   // 余额不够付 gas，需补
  | "swept"       // 已归集
  | "dust"        // 余额低于手续费，建议放弃
  | "failed"      // 广播失败
  | "empty";      // 无余额

export interface TxRecord {
  hash: string;
  amount: string;   // 人类可读数量，如 "0.00746067"
  at: string;       // ISO 时间
  to: string;       // 收款地址
}

export interface AssetCell {
  chain: string;        // 链短名，与 scan/evm.ts 的 key 对齐
  symbol: string;       // 原生币符号
  initial: string;      // 初始余额（人类可读）
  initialUsd?: number;
  remaining?: string;
  status: CellStatus;
  txs: TxRecord[];
  note?: string;
}

export interface WalletEntry {
  label: string;
  address: string;
  cells: AssetCell[];
  retiredAt?: string;   // 退役时间；有值即进入监控模式
  lastCheckedAt?: string;
  lastCheckedBlock?: number;
}

export interface Campaign {
  version: 1;
  name: string;
  destination: string;
  createdAt: string;
  updatedAt: string;
  wallets: WalletEntry[];
  /** 退役后监控：只记公开地址与上次巡检结果，不含任何密钥 */
  monitor: { address: string; note?: string }[];
  notes?: string[];
}
