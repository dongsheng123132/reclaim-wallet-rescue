// 地址链路识别 —— 导入时把地址自动分流到对应链
import { base58 } from "@scure/base";
import type { ChainId } from "../core/types.js";

export type AddressChain = ChainId | "unknown";

export function detectAddressChain(addr: string): AddressChain {
  const a = addr.trim();
  if (/^0x[0-9a-fA-F]{40}$/.test(a)) return "eth";
  if (/^0x[0-9a-fA-F]{64}$/.test(a)) return "sui"; // Sui/Aptos 32 字节 hex，统一按 Sui
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(a)) return "tron"; // Tron base58check，T 开头 34 位
  if (/^(bc1|tb1)[0-9a-z]{20,80}$/.test(a)) return "btc"; // bech32
  if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(a)) return "btc"; // legacy / p2sh
  // Solana：base58，解码后为 32 字节
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(a)) {
    try {
      if (base58.decode(a).length === 32) return "sol";
    } catch {
      /* not base58 */
    }
  }
  return "unknown";
}
