# 🔒 依赖安全审计报告

> 本报告由 `auditPackage.js` 自动生成，漏洞数据来自 [npm Security Advisories](https://github.com/advisories) 公开漏洞库。

| 项目 | 内容 |
| :--- | :--- |
| 审计对象 | `vue-project@0.0.0` |
| 代码来源 | `c:\Users\win\Desktop\mcp\test\vue-project` |
| 审计时间 | 2026/11/07 20:45:05 (GMT+08:00) |
| 审计工具 | `npm audit`（npm Security Advisories） |
| 运行环境 | Node.js `v24.16.0` |
| 审计命令 | `npm audit --json --cache="C:\Users\win\Desktop\mcp\work\.npm-cache" --registry=https://registry.npmjs.org` |

## 一、审计结论

本次审计共发现 **16** 个存在已知漏洞的依赖包，涉及 **2** 条安全公告，最高风险等级为 🟡 中危（Moderate）。

- 直接依赖漏洞：**5** 个，间接依赖漏洞：**11** 个。
- 已有可用修复方案：**15** 个，暂无修复版本：**1** 个。

| 指标 | 数值 |
| :--- | :--- |
| 风险等级 | 🟡 中危（Moderate） |
| 受影响依赖包 | **16** 个 |
| 独立安全公告 | **2** 条 |
| 严重 / 高危 | 0 / 0 个 |
| 直接 / 间接 | 5 / 11 个 |
| 暂无修复 | 1 个 |
| 依赖总数 | 444 个 |

### 1.1 漏洞等级分布

| 等级 | 数量 | 占比 | 分布 |
| :--- | ---: | ---: | :--- |
| 🔴 严重（Critical） | 0 | 0% |  |
| 🟠 高危（High） | 0 | 0% |  |
| 🟡 中危（Moderate） | 16 | 100% | ██████████████████ |
| 🔵 低危（Low） | 0 | 0% |  |
| ⚪ 提示（Info） | 0 | 0% |  |
| **合计** | **16** | 100% |  |

## 二、漏洞概览（按严重程度排序）

> 排序规则：严重 → 高危 → 中危 → 低危 → 提示；同等级下优先展示存在独立公告的依赖，其次直接依赖，再按 CVSS 评分与包名排序。

| # | 等级 | 依赖包 | 当前版本 | 漏洞编号 | 依赖类型 | 漏洞标题 | 详情 |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 🟡 中危 | `glob` | `13.0.7` | [GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4) | 间接依赖 · 第 3 层 · 开发依赖链 | Glob: AbortSignal cancellation bypass allows post-timeout filesystem traversal | [查看](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4) |
| 2 | 🟡 中危 | `minimatch` | `10.2.6` | [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249) | 间接依赖 · 第 2 层 · 开发依赖链 | minimatch has potential denial of service via globparts amplification | [查看](https://github.com/advisories/GHSA-g3hv-75wg-m249) |
| 3 | 🟡 中危 | `@vitest/eslint-plugin` | `1.6.28` | 传递性 | 直接依赖 · 第 1 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 4 | 🟡 中危 | `@vue/eslint-config-typescript` | `14.9.0` | 传递性 | 直接依赖 · 第 1 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 5 | 🟡 中危 | `@vue/test-utils` | `2.5.1` | 传递性 | 直接依赖 · 第 1 层 · 开发依赖链 | 传递性漏洞（来源：minimatch、glob） | — |
| 6 | 🟡 中危 | `eslint` | `10.14.0` | 传递性 | 直接依赖 · 第 1 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 7 | 🟡 中危 | `eslint-plugin-vue` | `10.11.1` | 传递性 | 直接依赖 · 第 1 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 8 | 🟡 中危 | `@eslint/config-array` | `0.23.5` | 传递性 | 间接依赖 · 第 2 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 9 | 🟡 中危 | `@typescript-eslint/eslint-plugin` | `8.72.1` | 传递性 | 间接依赖 · 第 3 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 10 | 🟡 中危 | `@typescript-eslint/parser` | `8.72.1` | 传递性 | 间接依赖 · 第 3 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 11 | 🟡 中危 | `@typescript-eslint/type-utils` | `8.72.1` | 传递性 | 间接依赖 · 第 4 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 12 | 🟡 中危 | `@typescript-eslint/typescript-estree` | `8.72.1` | 传递性 | 间接依赖 · 第 3 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 13 | 🟡 中危 | `@typescript-eslint/utils` | `8.72.1` | 传递性 | 间接依赖 · 第 2 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 14 | 🟡 中危 | `editorconfig` | `3.0.2` | 传递性 | 间接依赖 · 第 3 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |
| 15 | 🟡 中危 | `js-beautify` | `2.0.3` | 传递性 | 间接依赖 · 第 2 层 · 开发依赖链 | 传递性漏洞（来源：minimatch、glob） | — |
| 16 | 🟡 中危 | `typescript-eslint` | `8.72.1` | 传递性 | 间接依赖 · 第 2 层 · 开发依赖链 | 传递性漏洞（来源：minimatch） | — |

## 三、漏洞详情

### 🟡 中危（Moderate）漏洞 — 16 个

#### 🟡 1. `glob`@13.0.7

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | Glob: AbortSignal cancellation bypass allows post-timeout filesystem traversal |
| 漏洞编号 | [GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4) |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | [CWE-400](https://cwe.mitre.org/data/definitions/400.html) |
| 影响版本 | `>=9.0.0 <=14.0.1` |
| 当前版本 | `13.0.7` |
| 依赖类型 | 间接依赖 · 第 3 层 · 开发依赖链 |
| 修复建议 | 将上层依赖 `@vue/test-utils` 回退到 2.4.11（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)（Glob: AbortSignal cancellation bypass allows post-timeout filesystem traversal）

**漏洞调用链（工程 → 漏洞依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/test-utils@2.5.1
   └─ js-beautify@2.0.3
      └─ glob@13.0.7   ⚠️ 漏洞所在
```

**直接引用者**：`js-beautify@2.0.3`

**受影响的上级依赖**：`js-beautify`

---

#### 🟡 2. `minimatch`@10.2.6

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | minimatch has potential denial of service via globparts amplification |
| 漏洞编号 | [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249) |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | [CWE-405](https://cwe.mitre.org/data/definitions/405.html) |
| 影响版本 | `>=7.0.0 <11.0.1` |
| 当前版本 | `10.2.6` |
| 依赖类型 | 间接依赖 · 第 2 层 · 开发依赖链 |
| 修复建议 | 将上层依赖 `@vue/eslint-config-typescript` 回退到 14.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞调用链（工程 → 漏洞依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ eslint@10.14.0
   └─ minimatch@10.2.6   ⚠️ 漏洞所在
```

**直接引用者**：`@eslint/config-array@0.23.5`、`@typescript-eslint/typescript-estree@8.72.1`、`editorconfig@3.0.2`、`eslint@10.14.0`、`glob@13.0.7`

**受影响的上级依赖**：`@eslint/config-array`、`@typescript-eslint/typescript-estree`、`editorconfig`、`eslint`、`glob`

---

#### 🟡 3. `@vitest/eslint-plugin`@1.6.28

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @typescript-eslint/utils） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `1.6.28` |
| 依赖类型 | 直接依赖 · 第 1 层 · 开发依赖链 |
| 修复建议 | 暂无官方修复版本，建议升级父级依赖、更换替代包，或评估后记录风险。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vitest/eslint-plugin@1.6.28
   └─ @typescript-eslint/utils@8.72.1
      └─ @typescript-eslint/typescript-estree@8.72.1
         └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

---

#### 🟡 4. `@vue/eslint-config-typescript`@14.9.0

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @typescript-eslint/utils、typescript-eslint） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `14.9.0` |
| 依赖类型 | 直接依赖 · 第 1 层 · 开发依赖链 |
| 修复建议 | 将 `@vue/eslint-config-typescript` 回退到 14.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/eslint-config-typescript@14.9.0
   └─ @typescript-eslint/utils@8.72.1
      └─ @typescript-eslint/typescript-estree@8.72.1
         └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

---

#### 🟡 5. `@vue/test-utils`@2.5.1

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch、glob，经由 js-beautify） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)<br>[GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `2.5.1` |
| 依赖类型 | 直接依赖 · 第 1 层 · 开发依赖链 |
| 修复建议 | 将 `@vue/test-utils` 回退到 2.4.11（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification） · [GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)（Glob: AbortSignal cancellation bypass allows post-timeout filesystem traversal）

**漏洞来源调用链（工程 → 公告所在依赖）**：

调用链 1：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/test-utils@2.5.1
   └─ js-beautify@2.0.3
      └─ editorconfig@3.0.2
         └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

调用链 2：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/test-utils@2.5.1
   └─ js-beautify@2.0.3
      └─ glob@13.0.7   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）、`glob`（[GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)）。

---

#### 🟡 6. `eslint`@10.14.0

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @eslint/config-array） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `10.14.0` |
| 依赖类型 | 直接依赖 · 第 1 层 · 开发依赖链 |
| 修复建议 | 将 `eslint` 回退到 9.39.5（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ eslint@10.14.0
   └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

---

#### 🟡 7. `eslint-plugin-vue`@10.11.1

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @typescript-eslint/parser） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `10.11.1` |
| 依赖类型 | 直接依赖 · 第 1 层 · 开发依赖链 |
| 修复建议 | 将 `eslint-plugin-vue` 回退到 10.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ eslint@10.14.0
   └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

---

#### 🟡 8. `@eslint/config-array`@0.23.5

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `0.23.5` |
| 依赖类型 | 间接依赖 · 第 2 层 · 开发依赖链 |
| 修复建议 | 执行 `npm audit fix` 自动升级到安全版本。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ eslint@10.14.0
   └─ @eslint/config-array@0.23.5
      └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

**直接引用者**：`eslint@10.14.0`

---

#### 🟡 9. `@typescript-eslint/eslint-plugin`@8.72.1

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @typescript-eslint/parser、@typescript-eslint/type-utils、@typescript-eslint/utils） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `8.72.1` |
| 依赖类型 | 间接依赖 · 第 3 层 · 开发依赖链 |
| 修复建议 | 执行 `npm audit fix` 自动升级到安全版本。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/eslint-config-typescript@14.9.0
   └─ typescript-eslint@8.72.1
      └─ @typescript-eslint/eslint-plugin@8.72.1
         └─ @typescript-eslint/type-utils@8.72.1
            └─ @typescript-eslint/typescript-estree@8.72.1
               └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

**直接引用者**：`typescript-eslint@8.72.1`

---

#### 🟡 10. `@typescript-eslint/parser`@8.72.1

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @typescript-eslint/typescript-estree） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `8.72.1` |
| 依赖类型 | 间接依赖 · 第 3 层 · 开发依赖链 |
| 修复建议 | 将上层依赖 `eslint-plugin-vue` 回退到 10.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/eslint-config-typescript@14.9.0
   └─ typescript-eslint@8.72.1
      └─ @typescript-eslint/parser@8.72.1
         └─ @typescript-eslint/typescript-estree@8.72.1
            └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

**直接引用者**：`typescript-eslint@8.72.1`

**受影响的上级依赖**：`@typescript-eslint/eslint-plugin`、`eslint-plugin-vue`、`typescript-eslint`

---

#### 🟡 11. `@typescript-eslint/type-utils`@8.72.1

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @typescript-eslint/typescript-estree、@typescript-eslint/utils） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `8.72.1` |
| 依赖类型 | 间接依赖 · 第 4 层 · 开发依赖链 |
| 修复建议 | 执行 `npm audit fix` 自动升级到安全版本。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/eslint-config-typescript@14.9.0
   └─ typescript-eslint@8.72.1
      └─ @typescript-eslint/eslint-plugin@8.72.1
         └─ @typescript-eslint/type-utils@8.72.1
            └─ @typescript-eslint/typescript-estree@8.72.1
               └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

**直接引用者**：`@typescript-eslint/eslint-plugin@8.72.1`

---

#### 🟡 12. `@typescript-eslint/typescript-estree`@8.72.1

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `8.72.1` |
| 依赖类型 | 间接依赖 · 第 3 层 · 开发依赖链 |
| 修复建议 | 将上层依赖 `@vue/eslint-config-typescript` 回退到 14.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vitest/eslint-plugin@1.6.28
   └─ @typescript-eslint/utils@8.72.1
      └─ @typescript-eslint/typescript-estree@8.72.1
         └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

**直接引用者**：`@typescript-eslint/parser@8.72.1`、`@typescript-eslint/type-utils@8.72.1`、`@typescript-eslint/utils@8.72.1`、`typescript-eslint@8.72.1`

**受影响的上级依赖**：`@typescript-eslint/parser`、`@typescript-eslint/type-utils`、`@typescript-eslint/utils`、`typescript-eslint`

---

#### 🟡 13. `@typescript-eslint/utils`@8.72.1

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @typescript-eslint/typescript-estree） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `8.72.1` |
| 依赖类型 | 间接依赖 · 第 2 层 · 开发依赖链 |
| 修复建议 | 将上层依赖 `@vue/eslint-config-typescript` 回退到 14.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vitest/eslint-plugin@1.6.28
   └─ @typescript-eslint/utils@8.72.1
      └─ @typescript-eslint/typescript-estree@8.72.1
         └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

**直接引用者**：`@typescript-eslint/eslint-plugin@8.72.1`、`@typescript-eslint/type-utils@8.72.1`、`@vitest/eslint-plugin@1.6.28`、`@vue/eslint-config-typescript@14.9.0`、`typescript-eslint@8.72.1`

**受影响的上级依赖**：`@typescript-eslint/eslint-plugin`、`@vitest/eslint-plugin`、`@vue/eslint-config-typescript`、`typescript-eslint`

---

#### 🟡 14. `editorconfig`@3.0.2

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `3.0.2` |
| 依赖类型 | 间接依赖 · 第 3 层 · 开发依赖链 |
| 修复建议 | 将上层依赖 `@vue/test-utils` 回退到 2.4.11（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/test-utils@2.5.1
   └─ js-beautify@2.0.3
      └─ editorconfig@3.0.2
         └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

**直接引用者**：`js-beautify@2.0.3`

**受影响的上级依赖**：`js-beautify`

---

#### 🟡 15. `js-beautify`@2.0.3

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch、glob，经由 editorconfig） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)<br>[GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `2.0.3` |
| 依赖类型 | 间接依赖 · 第 2 层 · 开发依赖链 |
| 修复建议 | 将上层依赖 `@vue/test-utils` 回退到 2.4.11（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification） · [GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)（Glob: AbortSignal cancellation bypass allows post-timeout filesystem traversal）

**漏洞来源调用链（工程 → 公告所在依赖）**：

调用链 1：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/test-utils@2.5.1
   └─ js-beautify@2.0.3
      └─ editorconfig@3.0.2
         └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

调用链 2：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/test-utils@2.5.1
   └─ js-beautify@2.0.3
      └─ glob@13.0.7   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）、`glob`（[GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4)）。

**直接引用者**：`@vue/test-utils@2.5.1`

**受影响的上级依赖**：`@vue/test-utils`

---

#### 🟡 16. `typescript-eslint`@8.72.1

| 项目 | 内容 |
| :--- | :--- |
| 漏洞标题 | 传递性漏洞（来源：minimatch，经由 @typescript-eslint/eslint-plugin、@typescript-eslint/parser、@typescript-eslint/typescript-estree、@typescript-eslint/utils） |
| 漏洞编号 | 传递性 · [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（来源公告） |
| 风险等级 | 🟡 中危（Moderate） |
| CVSS 评分 | 未提供 |
| CWE 分类 | — |
| 影响版本 | — |
| 当前版本 | `8.72.1` |
| 依赖类型 | 间接依赖 · 第 2 层 · 开发依赖链 |
| 修复建议 | 将上层依赖 `@vue/eslint-config-typescript` 回退到 14.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

**漏洞详情网站**：[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)（minimatch has potential denial of service via globparts amplification）

**漏洞来源调用链（工程 → 公告所在依赖）**：

```text
vue-project@0.0.0   // 工程根节点（开发依赖链）
└─ @vue/eslint-config-typescript@14.9.0
   └─ typescript-eslint@8.72.1
      └─ @typescript-eslint/typescript-estree@8.72.1
         └─ minimatch@10.2.6   ⚠️ 公告所在，风险由此传入
```

> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：`minimatch`（[GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249)）。

**直接引用者**：`@vue/eslint-config-typescript@14.9.0`

**受影响的上级依赖**：`@vue/eslint-config-typescript`

---

## 四、安全公告清单

> 同一条安全公告可能影响多个依赖包，因此「安全公告数」通常小于「受影响依赖包数」。

| # | 公告编号 | 等级 | CVSS | 漏洞标题 | 受影响依赖 | 详情网站 |
| ---: | :--- | :--- | ---: | :--- | :--- | :--- |
| 1 | [GHSA-3G3M-2FJR-6PW4](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4) | 🟡 中危 | — | Glob: AbortSignal cancellation bypass allows post-timeout filesystem traversal | `glob` | [查看详情](https://github.com/advisories/GHSA-3g3m-2fjr-6pw4) |
| 2 | [GHSA-G3HV-75WG-M249](https://github.com/advisories/GHSA-g3hv-75wg-m249) | 🟡 中危 | — | minimatch has potential denial of service via globparts amplification | `minimatch` | [查看详情](https://github.com/advisories/GHSA-g3hv-75wg-m249) |

## 五、修复建议

### 5.1 优先尝试自动修复

```bash
# 在目标工程根目录执行
npm audit fix
```

> `npm audit fix` 只进行兼容性升级；若修复需要跨大版本，请使用 `npm audit fix --force`，并完成回归测试后再合入。

### 5.2 直接依赖升级清单

| 依赖包 | 当前版本 | 最高等级 | 建议动作 |
| :--- | :--- | :--- | :--- |
| `@vitest/eslint-plugin` | `1.6.28` | 🟡 中危 | 暂无官方修复版本，建议升级父级依赖、更换替代包，或评估后记录风险。 |
| `@vue/eslint-config-typescript` | `14.9.0` | 🟡 中危 | 将 `@vue/eslint-config-typescript` 回退到 14.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |
| `@vue/test-utils` | `2.5.1` | 🟡 中危 | 将 `@vue/test-utils` 回退到 2.4.11（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |
| `eslint` | `10.14.0` | 🟡 中危 | 将 `eslint` 回退到 9.39.5（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |
| `eslint-plugin-vue` | `10.11.1` | 🟡 中危 | 将 `eslint-plugin-vue` 回退到 10.2.0（该版本不在受影响范围内），注意主版本变化，需要回归测试；也可等待上游发布兼容修复。 |

### 5.3 间接依赖处理

间接依赖无法直接升级，需要升级引入它的直接依赖（或使用 `overrides` 临时锁定版本）：

| 漏洞包 | 当前版本 | 最高等级 | 引入者 | 建议 |
| :--- | :--- | :--- | :--- | :--- |
| `glob` | `13.0.7` | 🟡 中危 | `js-beautify` | 升级对应直接依赖至安全版本 |
| `minimatch` | `10.2.6` | 🟡 中危 | `@eslint/config-array`、`@typescript-eslint/typescript-estree`、`editorconfig` | 升级对应直接依赖至安全版本 |
| `@eslint/config-array` | `0.23.5` | 🟡 中危 | `eslint` | 升级对应直接依赖至安全版本 |
| `@typescript-eslint/eslint-plugin` | `8.72.1` | 🟡 中危 | `typescript-eslint` | 升级对应直接依赖至安全版本 |
| `@typescript-eslint/parser` | `8.72.1` | 🟡 中危 | `typescript-eslint` | 升级对应直接依赖至安全版本 |
| `@typescript-eslint/type-utils` | `8.72.1` | 🟡 中危 | `@typescript-eslint/eslint-plugin` | 升级对应直接依赖至安全版本 |
| `@typescript-eslint/typescript-estree` | `8.72.1` | 🟡 中危 | `@typescript-eslint/parser`、`@typescript-eslint/type-utils`、`@typescript-eslint/utils` | 升级对应直接依赖至安全版本 |
| `@typescript-eslint/utils` | `8.72.1` | 🟡 中危 | `@typescript-eslint/eslint-plugin`、`@typescript-eslint/type-utils`、`@vitest/eslint-plugin` | 升级对应直接依赖至安全版本 |
| `editorconfig` | `3.0.2` | 🟡 中危 | `js-beautify` | 升级对应直接依赖至安全版本 |
| `js-beautify` | `2.0.3` | 🟡 中危 | `@vue/test-utils` | 升级对应直接依赖至安全版本 |
| `typescript-eslint` | `8.72.1` | 🟡 中危 | `@vue/eslint-config-typescript` | 升级对应直接依赖至安全版本 |

### 5.4 暂无官方修复

以下 **1** 个依赖当前没有可用的修复版本，建议评估影响面后决定是否替换或记录风险：

- `@vitest/eslint-plugin`（GHSA-G3HV-75WG-M249）：minimatch has potential denial of service via globparts amplification


## 六、工程配置检查（启发式）

> 本节检查工程自身的配置风险，**不计入**上文的漏洞数量统计。

| # | 风险项 | 等级 | 说明 | 建议 |
| ---: | :--- | :--- | :--- | :--- |
| 1 | 生产依赖 `vue` 使用了 dist-tag | 🔵 低危 | 版本声明：`rc` | dist-tag 会随发布漂移，建议改为固定版本或语义化范围。 |
| 2 | 使用了 overrides 强制版本 | ⚪ 提示 | 共覆盖 13 个依赖的版本。 | overrides 可能掩盖上游兼容性问题，升级依赖后建议复查并移除无效覆盖。 |

## 七、附录

### 7.1 依赖统计

| 类型 | 数量 |
| :--- | ---: |
| 生产依赖 | 86 |
| 开发依赖 | 332 |
| 可选依赖 | 46 |
| peer 依赖 | 0 |
| 依赖总数 | 444 |

> 类型数量来自 npm audit 的 `metadata.dependencies`，可选依赖可能同时计入生产依赖。

### 7.2 等级判定标准

| 等级 | CVSS 区间 | 处理建议 |
| :--- | :--- | :--- |
| 🔴 严重（Critical） | 9.0 – 10.0 | 可被远程直接利用，或可导致敏感数据泄露 / 远程代码执行，需立即修复。 |
| 🟠 高危（High） | 7.0 – 8.9 | 影响较大，建议在下一个发布窗口前完成修复。 |
| 🟡 中危（Moderate） | 4.0 – 6.9 | 需要特定条件才能触发，建议纳入常规迭代修复。 |
| 🔵 低危（Low） | 0.1 – 3.9 | 影响有限，可在方便时随依赖升级一并处理。 |
| ⚪ 提示（Info） | 0.0 | 信息性提示，通常无需立即处理。 |

### 7.3 统计口径

- 漏洞数量按「受影响依赖包」计数，共 **16** 个，与 `npm audit` 的 `metadata.vulnerabilities.total` 口径一致；
- 独立安全公告共 **2** 条，多个依赖共享同一条公告时只计一次；
- 「传递性漏洞」表示该依赖自身没有安全公告，风险由它依赖的漏洞组件传入；
- 调用链由 `package-lock.json` 还原，按 Node.js 的 `node_modules` 就近解析规则计算最短路径。

### 7.4 审计提示

无特殊提示。

### 7.5 生成信息

- 生成工具：`auditPackage.js`
- 生成时间：2026/11/07 20:45:05 (GMT+08:00)
- 审计命令：`npm audit --json --cache="C:\Users\win\Desktop\mcp\work\.npm-cache" --registry=https://registry.npmjs.org`
- 运行环境：Node.js `v24.16.0`

> 本报告基于公开漏洞库自动生成，可能存在误报或漏报，请结合业务实际影响面进行评估。
