<p align="center">
  <img src="./assets/banner.png" alt="Reclaim Wallet Rescue — Local-Only Web3 Wallet Hygiene, Mnemonic Recovery & Ghost-Chain Exit Planner" width="100%" />
</p>

<p align="center">
  <a href="https://web3.hequbing.com/"><strong>官网与只读技术咨询 · web3.hequbing.com</strong></a> ·
  <a href="https://web3.hequbing.com/btc-quantum/"><strong>BTC 量子雷达在线版</strong></a> ·
  <a href="#english-documentation"><strong>English Docs</strong></a> ·
  <a href="https://x.com/Bitplus888"><strong>X @Bitplus888</strong></a>
</p>

# Reclaim Wallet Rescue · 全本地 Web3 钱包自救、助记词恢复与鬼城公链撤离工具

> **100% 本地运行 · 零云端上传 · 默认只读预演 · 为自有钱包自救、乱序助记词抢救与多链资产盘点而生**
>
> **作者 / 维护者**：贺去病（He Fangsheng，常驻中国广东深圳 · [web3.hequbing.com](https://web3.hequbing.com/)）  

本项目的官网卡片：[Reclaim 钱包自救](https://www.hequbing.com/#p-reclaim-wallet-rescue)
> **配套 Apache-2.0 开源工具**：[chain-audit-cli](https://github.com/dongsheng123132/chain-audit-cli)（零签名多链对账与只读取证）｜ [btc-quantum-radar](https://github.com/dongsheng123132/btc-quantum-radar)（BTC 公钥量子暴露体检）

---

## 为什么做 Reclaim？

很多 Web3 与比特币用户的资产并非被黑客正面攻破，而是**散落在几十个旧钱包、错词/乱序笔记、截图相册，以及流动性正在枯竭的“鬼城公链”和废弃 DeFi 协议里**。

Reclaim 是一款**完全运行在用户本人设备上的本地开源工具**（内置 700+ 项自动化单测），帮助你完成：
1. **本地泄露体检与截图 OCR**：流式扫描本机散落的助记词/私钥碎片（支持 macOS 原生 Vision 截图识别），用完立即 `Buffer.fill(0)` 覆写内存，报告只输出指纹、永不含明文。
2. **乱序 / 错词助记词恢复引擎**：自动枚举两词对调、单词位移、三词轮换、倒序/旋转，并用两阶段只读查账快速定位真实资产派生路径。
3. **本地加密金库与 Web 工作台**：AES-256-GCM + scrypt 加密存储，支持 `127.0.0.1` 本地浏览器可视化管理与退役地址空投哨兵导出（哨兵清单仅含公开地址）。
4. **多链撤离预演与 0 垫资原子解仓**：支持 EVM / Solana / BTC / Sui / Cosmos / DOGE 的余额盘点与撤离预演；支持 Sui 生态 0 垫资原子闪电解仓（PTB）与 Solana 空账户押金回收。

## 鬼城公链与多链撤离支持矩阵（实测分级）

| 链 / 生态 | 只读盘点 | 本地模拟 | 撤离预演 / 执行 | 一线实测备注 |
|---|:---:|:---:|:---:|---|
| **Base / Arbitrum / Optimism / Ethereum** | ✅ | ✅ | ✅ | 工具链成熟、稳定币深度充足、推荐作为主要归集终点 |
| **Sui** | ✅ | ✅ | ✅（含 PTB 闪电解仓） | 支持 0 垫资原子还债+赎回+换币，gas 极低 |
| **Solana** | ✅ | ✅ | ✅（含 SPL & 原生质押） | 支持清理僵尸 ATA 空账户押金；建议配置稳定 RPC |
| **Bitcoin** | ✅ | ✅ | ✅ | 铭文（Ordinals）独立币选并核对输出顺序，防止烧成矿工费 |
| **Cosmos / ATOM** | ✅ | ✅ | ✅ | 注意原生 `bech32` 地址与 EVM 地址不可混充 |
| **zkSync Era / Gnosis / Linea / Scroll / Merlin / FVM / Celo** | ✅ | ⚠️ 视 RPC | ⚠️ 流动性风险 | **高风险鬼城/长尾区**：公共 RPC 易滞后、老桥撤池、假 LP 估值频发 |
| **DOGE** | ✅ | ✅ | ✅（含 UTXO 防灰尘） | 自动过滤 0.001 DOGE 灰尘炸弹（手续费 > 余额） |

## 核心安全铁律

1. **禁止聚合明文**：文件流式读取、用后立即零覆写；报告与日志只出指纹与公开地址。
2. **默认只读**：一切链上广播、删除或移动均需显式参数与二次人工确认。
3. **秘密不进命令行参数**：绝不接受 `--password` / 明文助记词作为 CLI 参数，避免进 shell 历史。
4. **零云端与零托管**：无后端服务器、无遥测上报、软件不代持任何资金。

## 快速开始

```bash
npm install
npx tsc -p tsconfig.json --noEmit
npx vitest run

# 启动本地 Web 工作台（仅绑定 127.0.0.1:8899）
npm run web

# 离线终端安全导入助记词到本地加密金库
npm run ingest

# 导出退役钱包公开地址哨兵清单（纯公开地址，不含任何私钥）
node node_modules/tsx/dist/cli.mjs src/cli.ts vault watch-export --vault ~/.reclaim/vault.json --out watch-list.json
```

---

<a id="english-documentation"></a>

## English Documentation

**Reclaim Wallet Rescue** is a 100% local-only, Apache-2.0 open-source Web3 wallet hygiene scanner, scrambled/typo BIP-39 mnemonic self-recovery engine, and multi-chain ghost-chain exit planner (backed by 700+ automated unit tests).

### Key Capabilities
- **Local Secret Leak Hygiene & Screenshot OCR**: Streams local files and screenshots (macOS Vision) to locate forgotten key fragments without ever uploading data to the cloud; immediately zeroes sensitive buffers (`Buffer.fill(0)`) and outputs fingerprints only.
- **Scrambled / Typo Mnemonic Self-Recovery**: Tests common human backup errors (adjacent swaps, word shifts, rotations, single-word typos) against read-only multi-path balance discovery strictly on your offline device.
- **Encrypted Local Vault (`127.0.0.1`) & Public Airdrop Watch-Lists**: AES-256-GCM + scrypt storage with public-address-only watch-list export for retired wallets.
- **Multi-Chain Exit Planning**: Supports Ethereum, Base, Arbitrum, Optimism, zkSync Era, Linea, Scroll, Gnosis, Merlin, Filecoin EVM, Solana (empty ATA rent recovery), Sui (zero-capital atomic PTB flash-unwind), Bitcoin, Cosmos, and DOGE.

---

## 人工自救顾问、合规红线与开源协议 / Advisory & Compliance

- **开源协议 / License**：**[Apache License 2.0](./LICENSE)**（含明确的免责、专利授权与商标保留条款）。
- **合法使用与三不红线**：仅供用户在本人设备上对自己合法拥有或已取得合法书面授权的钱包自查使用；**零托管不碰资金 · 零接触客户私钥原件 · 零兑换零法币中介**。
- **广东 / 深圳及全球远程只读技术咨询**：如果你遇到旧设备助记词顺序错乱、派生路径排查困难、鬼城公链资产撤离规划，或需要开源工具私有化定制，请访问 **[https://web3.hequbing.com/](https://web3.hequbing.com/)**（微信 `hecare888` ｜ Email `hefangsheng@gmail.com` ｜ X [@Bitplus888](https://x.com/Bitplus888) ｜ Telegram [@dsds8848](https://t.me/dsds8848)）。沟通严禁发送任何明文助记词或私钥。

<!-- xlink:related -->

## 相关项目

- [chain-audit-cli](https://github.com/dongsheng123132/chain-audit-cli): 零签名、零私钥的多链对账 CLI：把公开地址或交易哈希变成带区块高度、RPC 数据源与原始响应 SHA-256 的报告。查不到就写未知，不写 0。
- [BTC 量子雷达](https://github.com/dongsheng123132/btc-quantum-radar): 零依赖、零私钥、纯只读的比特币公钥量子暴露体检与原始区块金丝雀监控。在线版输入公钥或地址即可看到四态结论。
- [MoneySwitch 钱包](https://github.com/dongsheng123132/moneyswitch): 自托管的 Web3 云钱包：每个 agent 一把 MoneyKey，带每日/总额/单笔限额、允许主机、到期与吊销；超过阈值的人工审批，私钥始终留在服务器。

全部项目见[官网项目索引](https://www.hequbing.com/#p-reclaim-wallet-rescue)。
