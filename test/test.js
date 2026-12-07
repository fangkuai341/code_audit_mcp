import { dirname, join } from 'path';
import { fileURLToPath } from 'url';
import auditPackage from '../auditPackage.js';

// 使用当前文件所在目录，保证在 Windows / macOS / Linux 下都能跑
const __dirname = dirname(fileURLToPath(import.meta.url));
const projectRoot = join(__dirname, 'vue-project');
const savePath = join(__dirname, 'audit-report.md');

const startedAt = Date.now();

auditPackage(projectRoot, savePath).then(
  (result) => {
    const seconds = ((Date.now() - startedAt) / 1000).toFixed(1);
    console.log(`完成，耗时 ${seconds}s`);
    console.log(`报告文件：${result.reportPath}`);
    console.log('漏洞统计：', result.summary);
  },
  (error) => {
    console.error('审计失败：', error);
    process.exitCode = 1;
  }
);
