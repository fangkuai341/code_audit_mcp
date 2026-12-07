import { spawn } from 'child_process';
import { readFile, rm } from 'fs/promises';
import { join } from 'path';

/**
 * 通过管道收集命令输出（常规环境下的首选方式）。
 * @param {string} cmd
 * @param {string} workDir
 */
function runWithPipes(cmd, workDir) {
  return new Promise((resolve, reject) => {
    // 使用 shell 执行完整命令字符串（因为 cmd 是带参数的命令）
    const child = spawn(cmd, {
      cwd: workDir,
      shell: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let stdout = '';
    let stderr = '';

    child.stdout.on('data', (data) => {
      stdout += data.toString();
    });

    child.stderr.on('data', (data) => {
      stderr += data.toString();
    });

    child.on('error', (err) => {
      reject(err);
    });

    child.on('close', (code) => {
      if (code === 0) {
        resolve({ stdout, stderr, code });
        return;
      }
      const error = new Error(`Command failed with exit code ${code}: ${cmd}\n${stderr}`);
      error.code = code;
      error.stdout = stdout;
      error.stderr = stderr;
      reject(error);
    });
  });
}

/**
 * 通过文件重定向收集命令输出。
 *
 * 某些受限环境（如沙箱）禁止创建命名管道，`stdio: 'pipe'` 会直接抛出 EPERM。
 * 这种情况下改为让 shell 把输出写入临时文件，再读取文件内容。
 *
 * @param {string} cmd
 * @param {string} workDir
 */
async function runWithRedirection(cmd, workDir) {
  const stamp = `${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
  const stdoutFile = join(workDir, `.cmd-${stamp}.out`);
  const stderrFile = join(workDir, `.cmd-${stamp}.err`);
  const wrapped = `${cmd} > "${stdoutFile}" 2> "${stderrFile}"`;

  try {
    const code = await new Promise((resolve, reject) => {
      const child = spawn(wrapped, {
        cwd: workDir,
        shell: true,
        stdio: 'ignore',
      });
      child.on('error', reject);
      child.on('close', (exitCode) => resolve(exitCode));
    });

    const [stdout, stderr] = await Promise.all([
      readFile(stdoutFile, 'utf8').catch(() => ''),
      readFile(stderrFile, 'utf8').catch(() => ''),
    ]);

    if (code === 0) return { stdout, stderr, code };

    const error = new Error(`Command failed with exit code ${code}: ${cmd}\n${stderr}`);
    error.code = code;
    error.stdout = stdout;
    error.stderr = stderr;
    throw error;
  } finally {
    await Promise.all([
      rm(stdoutFile, { force: true }).catch(() => {}),
      rm(stderrFile, { force: true }).catch(() => {}),
    ]);
  }
}

/**
 * 在指定目录执行 shell 命令。
 *
 * @param {string} cmd 完整命令字符串，例如 `npm audit --json`
 * @param {string} workDir 执行目录
 * @returns {Promise<{stdout: string, stderr: string, code: number}>}
 */
const runCommand = async (cmd, workDir) => {
  try {
    return await runWithPipes(cmd, workDir);
  } catch (error) {
    // 受限环境无法创建管道时，退化为文件重定向
    if (error?.code === 'EPERM' || error?.code === 'EACCES') {
      return runWithRedirection(cmd, workDir);
    }
    throw error;
  }
};

export default runCommand;
