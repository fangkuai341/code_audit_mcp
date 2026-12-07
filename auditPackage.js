/**
 * 安全依赖审计主流程。
 *
 * 审计一个本地工程或远程仓库，输出包含漏洞数量、等级、调用链、
 * 漏洞编号与详情链接的 Markdown 报告。
 *
 * 流程：
 *   1. 创建工作目录：临时保存审计期间产生的文件；
 *   2. 解析工程：本地目录或 GitHub 仓库 → package.json；
 *   3. 生成 lock 文件：写入 package.json 并生成 package-lock.json；
 *   4. 安全审计：执行 npm audit --json，归一化结果；
 *   5. 渲染：生成 Markdown 报告并写入结果文件；
 *   6. 删除工作目录：清理临时文件（无论成功失败都会执行）。
 */

import { mkdir, writeFile } from 'fs/promises';
import { dirname, join, resolve } from 'path';

import { createWorkDir, getWorkBasePath } from './createWorkDir.js';
import { parseProject } from './parseProject.js';
import { generateLockFile } from './generateLockFile.js';
import { auditDependencies } from './auditDependencies.js';
import { renderAuditReport } from './renderAuditReport.js';
import { removeWorkDir } from './removeWorkDir.js';

const DEFAULT_SAVE_PATH = './audit-report.md';

/**
 * 审计工程依赖并生成 Markdown 报告。
 *
 * @param {string} projectRoot 本地工程目录，或 GitHub 仓库地址
 *   - `C:\\path\\to\\project`
 *   - `https://github.com/vuejs/core`
 * @param {string|null} [savePath] 报告保存路径；传 `null` 时只返回内容不落盘
 * @param {object} [options]
 * @param {boolean} [options.silent] 是否关闭进度日志（供 MCP / CI 调用）
 * @param {string} [options.registry] 指定 npm registry（默认自动回退官方源）
 * @returns {Promise<{
 *   ok: boolean,
 *   reportPath: string|null,
 *   markdown: string,
 *   report: object,
 *   summary: {total: number, critical: number, high: number, moderate: number, low: number, info: number, advisories: number, direct: number, indirect: number, unfixable: number}
 * }>}
 */
export default async function auditPackage(
  projectRoot,
  savePath = DEFAULT_SAVE_PATH,
  options = {}
) {
  if (typeof projectRoot !== 'string' || !projectRoot.trim()) {
    throw new TypeError('auditPackage: projectRoot 必须是非空的本地路径或仓库地址');
  }

  // 兼容 auditPackage(projectRoot, { savePath, silent }) 的调用方式
  if (savePath && typeof savePath === 'object') {
    options = savePath;
    savePath = options.savePath ?? DEFAULT_SAVE_PATH;
  }

  const { silent = false, registry } = options;
  const log = silent ? () => {} : (...args) => console.log(...args);

  // 独立 npm 缓存：避免污染全局缓存，也兼容全局缓存不可写的环境
  const cacheDir = join(getWorkBasePath(), '.npm-cache');
  await mkdir(cacheDir, { recursive: true });

  // 1. 创建工作目录
  const workDir = await createWorkDir();
  log(`[audit] 1/6 临时工作目录：${workDir}`);

  try {
    // 2. 解析工程，得到 package.json
    const packageJson = await parseProject(projectRoot);
    log(
      `[audit] 2/6 解析工程：${packageJson?.name ?? '未知工程'}${
        packageJson?.version ? `@${packageJson.version}` : ''
      }`
    );

    // 3. 生成 lock 文件
    const lockFilePath = await generateLockFile(workDir, packageJson, { cacheDir });
    log('[audit] 3/6 已生成 package-lock.json');

    // 4. 安全审计
    const report = await auditDependencies(workDir, {
      lockFilePath,
      packageJson,
      projectRoot,
      registry,
      cacheDir,
    });

    report.project = {
      ...(report.project ?? {}),
      source: projectRoot,
    };

    if (report.ok) {
      const { counts } = report;
      log(
        `[audit] 4/6 审计完成：${counts.total} 个受影响依赖包（严重 ${counts.critical} / 高危 ${counts.high} / 中危 ${counts.moderate} / 低危 ${counts.low}），${counts.advisories} 条安全公告`
      );
    } else {
      console.error(`[audit] 4/6 审计失败：${report.error?.message ?? '未知错误'}`);
    }

    // 5. 渲染并保存报告
    const markdown = renderAuditReport(report);
    let reportPath = null;

    if (savePath) {
      reportPath = resolve(process.cwd(), savePath);
      await mkdir(dirname(reportPath), { recursive: true });
      await writeFile(reportPath, markdown, 'utf8');
      log(`[audit] 5/6 报告已保存：${reportPath}`);
    } else {
      log('[audit] 5/6 已生成报告内容（未指定保存路径，跳过落盘）');
    }

    return {
      ok: report.ok,
      reportPath,
      markdown,
      report,
      summary: report.counts,
    };
  } finally {
    // 6. 删除工作目录（放在 finally 中，保证异常时也能清理）
    await removeWorkDir(workDir);
    log('[audit] 6/6 已清理临时工作目录');
  }
}
