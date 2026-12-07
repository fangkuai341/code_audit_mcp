import fs from 'fs';
import { dirname, join } from 'path';
import { fileURLToPath } from 'url';

// 当前文件所在目录
const __filename = fileURLToPath(import.meta.url);
const basePath = dirname(__filename);

// 工作目录根路径（每次审计创建一个独立子目录）
const workBasePath = join(basePath, 'work');
fs.mkdirSync(workBasePath, { recursive: true });

// 生成唯一 ID
function uniqueId() {
  return Date.now().toString(36) + Math.random().toString(36).substring(2, 15);
}

/**
 * 步骤 1：创建一个临时工作目录。
 * @param {string} [projectRoot] 预留参数（当前未使用）
 * @returns {Promise<string>} 工作目录绝对路径
 */
export async function createWorkDir(projectRoot) {
  const workDir = join(workBasePath, uniqueId());
  await fs.promises.mkdir(workDir, { recursive: true });
  return workDir;
}

/**
 * 工作目录根路径（用于存放跨次审计共享的 npm 缓存）。
 * @returns {string}
 */
export function getWorkBasePath() {
  return workBasePath;
}

export default createWorkDir;
