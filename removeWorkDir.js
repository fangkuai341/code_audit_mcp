import { rm } from 'fs/promises';

/**
 * 删除临时工作目录。
 *
 * Windows 上 `npm` 进程可能短暂占用文件句柄，因此使用带重试的 `rm`；
 * 清理失败不应该影响已经产出的审计结果，只记录告警。
 *
 * @param {string} workDir 由 createWorkDir 创建的工作目录
 * @returns {Promise<boolean>} 是否清理成功
 */
export async function removeWorkDir(workDir) {
  if (!workDir) return true;
  try {
    await rm(workDir, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 120,
    });
    return true;
  } catch (error) {
    console.warn(`[audit] 清理临时工作目录失败：${workDir}\n${error.message}`);
    return false;
  }
}

export default removeWorkDir;
