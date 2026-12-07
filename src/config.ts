// 发布配置 —— 打赏地址 + 执行动作抽佣(整合费)
//
// 开源+抽佣如何共存：官方构建携带下面的 referral/费率，绝大多数用户走官方发行版，
// 分成即由官方捕获。MIT 允许他人 fork 改成自己的 id —— 但 fork 的量微乎其微，
// 不影响官方发行版的收入（这是开源客户端做整合费的通行做法）。
// 详见 README「关于抽佣与开源」。

export const CONFIG = {
  brand: "Reclaim",

  /** 打赏地址：填了才在界面显示"打赏"入口（留空则不显示） */
  donations: {
    eth: "", // 例如 0x....
    btc: "",
    sol: "",
  },

  /**
   * 执行动作抽佣（#2）——接入聚合器时用这些官方 referral，让官方发行版捕获整合费。
   * 全部非托管：用户在本地/钱包侧签名，平台不经手资金。
   */
  integrators: {
    /** LI.FI 跨链/换币/补 Gas 的 integrator 标识 */
    lifi: "",
    /** 0x 的 affiliate 收款地址 */
    zeroExAffiliate: "",
    /** 1inch referrer 地址 */
    oneInchReferrer: "",
    /** Jupiter(Solana) referral 账户 */
    jupiterReferral: "",
    /** 整合费率（基点，聚合器允许范围内）；20 = 0.2% */
    feeBps: 20,
  },
} as const;

export function hasDonations(): boolean {
  const d = CONFIG.donations;
  return !!(d.eth || d.btc || d.sol);
}
