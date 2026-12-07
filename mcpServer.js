/**
 * Audit Package MCP Server
 *
 * 通过 stdio 暴露一个 `auditPackage` 工具，供支持 MCP 的客户端调用。
 *
 * 注意：stdio 传输模式下，stdout 被 JSON-RPC 协议独占，
 * 因此调用 auditPackage 时必须传 `{ silent: true }`，
 * 否则审计进度日志会写入 stdout 并破坏 MCP 消息帧。
 */

import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import auditPackage from './auditPackage.js';

const server = new McpServer({
  name: 'audit-package-mcp-server',
  title: 'Audit Package MCP Server',
  description: '对前端工程进行依赖安全审计，生成包含漏洞数量、等级和调用链的 Markdown 报告',
  version: '1.0.0',
});

server.registerTool(
  'auditPackage',
  {
    title: '审计前端工程',
    description:
      '审计前端工程的依赖，生成包含漏洞数量、等级、调用链和漏洞详情链接的 Markdown 报告',
    inputSchema: {
      projectRoot: z.string().describe('本地工程目录或 GitHub 仓库地址'),
      savePath: z.string().describe('报告保存路径，例如 ./audit-report.md'),
    },
  },
  async ({ projectRoot, savePath }) => {
    try {
      const result = await auditPackage(projectRoot, savePath, { silent: true });
      const { counts } = result.report;

      if (!result.ok) {
        return {
          isError: true,
          content: [
            {
              type: 'text',
              text: `审计未能完成：${result.report.error?.message ?? '未知错误'}\n报告已保存到：${result.reportPath ?? savePath}`,
            },
          ],
        };
      }

      return {
        content: [
          {
            type: 'text',
            text: [
              `审计完成，报告已保存到：${result.reportPath ?? savePath}`,
              '',
              `漏洞统计：共 ${counts.total} 个受影响依赖包（严重 ${counts.critical} / 高危 ${counts.high} / 中危 ${counts.moderate} / 低危 ${counts.low} / 提示 ${counts.info}），涉及 ${counts.advisories} 条安全公告。`,
              `直接依赖 ${counts.direct} 个，间接依赖 ${counts.indirect} 个，暂无修复版本 ${counts.unfixable} 个。`,
            ].join('\n'),
          },
        ],
      };
    } catch (error) {
      return {
        isError: true,
        content: [
          {
            type: 'text',
            text: `审计失败：${error?.message ?? String(error)}`,
          },
        ],
      };
    }
  }
);

const transport = new StdioServerTransport();

try {
  await server.connect(transport);
} catch (error) {
  console.error(`[mcp] 服务启动失败：${error?.message ?? error}`);
  process.exit(1);
}
