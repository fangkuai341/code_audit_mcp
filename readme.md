## MCP项目- 安全依赖审计

### 什么是安全依赖审计

安全依赖审计是针对某个工程所以的直接依赖和间接依赖进行安全验证，发现其是否包含潜藏的风险

### 何时会进行安全依赖审计

1. 技术选型
   
   针对目标数据
   
   远程审计
2. 项目开发

        针对当前工程

        本地审计/远程审计

### 如何进行安全审计

```javascript
npm audit
```

### 为什么不直接使用npm audit

`npm audit`的问题

阅读不友好

依赖关系不明确

功能不完整

无法对远程仓库进行审计

无法对工程本身进行审计（只能审计依赖）

难以集成

AI应该集成：取决应用是否支持运行命令

CI/CD集成：无法定义部署决策逻辑

### 需求

自定义安全审计功能，该功能可支持：

- 对本地工程或远程仓库均能进行安全审计
- 安全审计时能够对工程本身进行审计
- 审计结果中包含清晰的依赖路径
- 审计的结果是一个统一的标准`markdown`格式文档
- 支持`mcp`协议

### 使用方式

```javascript
import auditPackage from './auditPackage.js';

const { ok, reportPath, summary } = await auditPackage(
  './test/vue-project', // 本地工程目录，或 https://github.com/owner/repo
  './audit-report.md'   // 报告保存路径；传 null 则只返回内容、不落盘
);

console.log(summary);
// {
//   total: 16, critical: 0, high: 0, moderate: 16, low: 0, info: 0,
//   advisories: 2, direct: 5, indirect: 11, unfixable: 1
// }
```

可选参数：

```javascript
await auditPackage(projectRoot, savePath, {
  silent: true,                        // 关闭进度日志，适合 MCP / CI 调用
  registry: 'https://registry.npmjs.org' // 指定 registry，默认自动回退官方源
});
```

### 审计流程

1. **创建工作目录**：在 `work/` 下生成独立临时目录；
2. **解析工程**：本地目录读取 `package.json`，远程仓库解析 GitHub 地址；
3. **生成 lock 文件**：执行 `npm install --package-lock-only`，使用独立 npm 缓存；
4. **安全审计**：执行 `npm audit --json`，归一化漏洞、公告、调用链；
5. **渲染报告**：生成 Markdown 并写入结果文件；
6. **清理工作目录**：无论成功失败都会删除临时文件。

### 报告内容

- 漏洞总数、等级分布（严重 → 高危 → 中危 → 低危 → 提示）
- 严重漏洞优先排列
- 每个漏洞的调用链：`工程 → … → 漏洞依赖`（传递性漏洞展示到「公告所在依赖」的完整路径）
- 漏洞名称、编号（GHSA / npm advisory）、CVSS、CWE、影响版本
- 漏洞详情网站链接与修复建议
- 工程自身配置检查（生命周期脚本、非 registry 依赖、浮动版本等）

> 运行环境要求：Node.js 18+（远程仓库解析依赖内置 `fetch`）。

### MCP 服务

`mcpServer.js` 通过 stdio 暴露一个 `auditPackage` 工具，启动方式：

```bash
node mcpServer.js
# 或
npm run mcp
```

客户端配置示例（Claude Desktop / VS Code 等）：

```json
{
  "mcpServers": {
    "audit-package": {
      "command": "node",
      "args": ["/absolute/path/to/mcpServer.js"]
    }
  }
}
```

工具参数：

| 参数 | 类型 | 说明 |
| :--- | :--- | :--- |
| `projectRoot` | string | 本地工程目录或 GitHub 仓库地址 |
| `savePath` | string | 报告保存路径（建议使用绝对路径） |

工具返回漏洞统计摘要，报告内容写入 `savePath`。

> `stdio` 模式下 stdout 被 JSON-RPC 协议独占，服务内部调用审计时已强制 `silent: true`；
> 扩展 `mcpServer.js` 时请勿使用 `console.log`，调试信息请使用 `console.error`（stderr）。