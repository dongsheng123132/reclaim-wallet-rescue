# 贡献指南 / Contributing

欢迎贡献。Reclaim 追求：**全本地、非托管、低维护、可审计**。

## 开发

```bash
npm install
npm run typecheck      # 类型检查
npm test              # 单测（用公开测试向量对照，勿引入需私钥的测试）
npm run web           # 本地网页 http://127.0.0.1:8899
```

## 原则

1. **不引入托管/上云私钥的路径**，不违反 [SECURITY.md](./SECURITY.md) 的红线。
2. **新增链** = 加配置 + 更新几张映射表（`scan/evm.ts` + `valuation/prices.ts` + `risk/goplus.ts` + `scan/tokens.ts` + `risk/approvals.ts`），保持模块可插拔。
3. **纯逻辑要有单测**（推导/还原/净回收/生命周期/风险分级都有先例）。
4. 外部调用一律**超时 + 单点失败隔离**，别让一条链/一个数据源拖垮整体。
5. 保持中文注释清晰；提交信息说明"做了什么 + 为什么"。

## 加新数据源 / 聚合器

优先复用免费、无需托管的公共 API；把 key 放环境变量，绝不硬编码。
