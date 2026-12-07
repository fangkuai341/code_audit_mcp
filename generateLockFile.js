import { writeFile } from 'fs/promises';
import { join } from 'path';
import runCommand from './unit/runCmd.js';

/**
 * 步骤 3：在临时工作目录生成 package-lock.json。
 *
 * 使用独立的 npm 缓存目录，避免污染用户全局缓存，
 * 同时兼容「全局缓存目录不可写」的受限环境（如沙箱 / CI）。
 *
 * @param {string} workDir 临时工作目录
 * @param {object} packageJson 工程原始 package.json 内容
 * @param {object} [options]
 * @param {string} [options.cacheDir] npm 缓存目录
 * @returns {Promise<string>} 生成后的 lock 文件绝对路径
 */
export async function generateLockFile(workDir, packageJson, options = {}) {
  const packageJsonPath = join(workDir, 'package.json');
  const lockFilePath = join(workDir, 'package-lock.json');

  // 将 packageJson 写入 workDir（package.json）
  await writeFile(packageJsonPath, JSON.stringify(packageJson, null, 2), 'utf8');

  const cacheArg = options.cacheDir ? ` --cache="${options.cacheDir}"` : '';

  // 只生成 lock 文件，不安装依赖
  await runCommand(`npm install --package-lock-only --force${cacheArg}`, workDir);

  return lockFilePath;
}

export default generateLockFile;
