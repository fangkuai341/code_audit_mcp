/**
 * 步骤 4：依赖安全审计。
 *
 * 在临时工作目录中执行 `npm audit --json`，把原始结果归一化成
 * 「漏洞包裹 + 安全公告 + 调用链 + 统计信息」的结构化报告，供渲染层使用。
 *
 * 设计要点：
 * 1. `npm audit` 发现漏洞时退出码为 1，JSON 仍然输出在 stdout，需要从 error.stdout 中解析；
 * 2. 部分镜像源（如 npmmirror）不实现 security audit 接口，会自动回退到 npm 官方源；
 * 3. 结合 package-lock.json 还原「工程 → … → 漏洞包」的完整调用链；
 * 4. 按等级（严重 → 提示）排序，同等级下优先展示有独立公告的包，其次直接依赖。
 */

import { join } from 'path';
import runCommand from './unit/runCmd.js';
import {
  SEVERITY_ORDER,
  normalizeSeverity,
  severityRank,
} from './unit/severity.js';
import { createChainFinder, loadDependencyGraph } from './unit/dependencyChain.js';
import { inspectProjectConfig } from './unit/inspectProjectConfig.js';

/** 官方源，用于镜像源不支持 audit 接口时回退 */
const OFFICIAL_REGISTRY = 'https://registry.npmjs.org';

/**
 * 构建 audit 命令（先默认源，再回退官方源）。
 * @param {string} [cacheDir]
 */
function buildAuditCommands(cacheDir) {
  const cacheArg = cacheDir ? ` --cache="${cacheDir}"` : '';
  return [
    `npm audit --json${cacheArg}`,
    `npm audit --json${cacheArg} --registry=${OFFICIAL_REGISTRY}`,
  ];
}

/**
 * 宽松解析 JSON：容忍 BOM、npm 的告警前缀等噪音。
 * @param {string} text
 * @returns {any|null}
 */
function parseJsonPayload(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  const cleaned = text.replace(/^\uFEFF/, '').trim();

  try {
    return JSON.parse(cleaned);
  } catch {
    const start = cleaned.indexOf('{');
    const end = cleaned.lastIndexOf('}');
    if (start !== -1 && end > start) {
      try {
        return JSON.parse(cleaned.slice(start, end + 1));
      } catch {
        return null;
      }
    }
    return null;
  }
}

/**
 * 判断是否为有效的 audit 报告（而不是镜像源返回的报错 JSON）。
 * @param {any} payload
 */
function isAuditReport(payload) {
  return Boolean(
    payload &&
      typeof payload === 'object' &&
      payload.vulnerabilities &&
      typeof payload.vulnerabilities === 'object'
  );
}

/**
 * 从命令结果中提取 audit 报告；无论命令成功还是失败都尝试解析。
 * @param {{stdout?: string, stderr?: string, code?: number}} result
 */
function extractReport(result) {
  return parseJsonPayload(result?.stdout ?? '') ?? parseJsonPayload(result?.stderr ?? '');
}

/**
 * 归一化单个安全公告。
 * @param {object} raw
 * @param {string} packageName
 */
function normalizeAdvisory(raw, packageName) {
  const url = typeof raw.url === 'string' ? raw.url : '';
  const ghsaMatch = url.match(/GHSA-[a-z0-9-]{4,}/i);
  const ghsaId = ghsaMatch ? ghsaMatch[0].toUpperCase() : null;

  const cveIds = new Set();
  for (const source of [raw.title, url]) {
    for (const cve of String(source ?? '').match(/CVE-\d{4}-\d{4,}/gi) ?? []) {
      cveIds.add(cve.toUpperCase());
    }
  }

  const cvssScore =
    typeof raw.cvss?.score === 'number' && raw.cvss.score > 0 ? raw.cvss.score : null;
  const cvssVector =
    typeof raw.cvss?.vectorString === 'string' ? raw.cvss.vectorString : null;

  let detailUrl = url;
  if (!detailUrl && raw.source != null) {
    detailUrl = `https://www.npmjs.com/advisories/${raw.source}`;
  }

  return {
    source: raw.source ?? null,
    ghsaId,
    cveIds: [...cveIds],
    title: raw.title ?? `${packageName} 存在安全漏洞`,
    url: detailUrl || null,
    severity: normalizeSeverity(raw.severity),
    cwe: Array.isArray(raw.cwe) ? raw.cwe : raw.cwe ? [raw.cwe] : [],
    cvssScore,
    cvssVector,
    vulnerableRange: raw.range ?? '',
    dependency: raw.dependency ?? packageName,
  };
}

/**
 * 简单版本号比较（只比较 major.minor.patch）。
 * @param {string} a
 * @param {string} b
 * @returns {number} -1 | 0 | 1
 */
function compareVersions(a, b) {
  const parse = (value) => {
    const match = String(value ?? '').match(/\d+(?:\.\d+){0,2}/);
    return match ? match[0].split('.').map(Number) : [];
  };
  const left = parse(a);
  const right = parse(b);
  for (let index = 0; index < 3; index += 1) {
    const x = left[index] ?? 0;
    const y = right[index] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

/**
 * 生成修复建议。
 * @param {object} raw 原始漏洞条目（npm audit 的单个 vulnerabilities 值）
 * @param {string} [currentVersion] 当前漏洞包版本
 * @param {(name: string) => string} [resolveVersion] 按包名查询当前安装版本
 */
function describeFix(raw, currentVersion = '', resolveVersion) {
  const fix = raw.fixAvailable;

  if (fix === true) {
    return {
      available: true,
      action: '执行 `npm audit fix` 自动升级到安全版本。',
    };
  }

  if (fix && typeof fix === 'object') {
    const name = fix.name ?? '相关依赖';
    const version = fix.version ?? '';
    const isParent = Boolean(name && name !== raw.name);
    const subject = isParent ? `上层依赖 \`${name}\`` : `\`${name}\``;
    const prefix = isParent ? '将' : '将 ';

    // 版本比较的基准必须是 fix.name 对应的包，而不是漏洞包自身
    const baseline =
      (typeof resolveVersion === 'function' ? resolveVersion(name) : '') ||
      (isParent ? '' : currentVersion);

    const relation = baseline && version ? compareVersions(version, baseline) : 0;
    const majorHint = fix.isSemVerMajor ? '（⚠️ 主版本变化，需要回归测试）' : '';
    const majorSuffix = fix.isSemVerMajor ? '，注意主版本变化，需要回归测试' : '';

    let action;
    if (!baseline) {
      action = `${prefix}${subject} 调整为 ${version}（以移除受影响的依赖版本）${majorHint}。`;
    } else if (relation < 0) {
      action = `${prefix}${subject} 回退到 ${version}（该版本不在受影响范围内）${majorSuffix}；也可等待上游发布兼容修复。`;
    } else if (relation > 0) {
      action = `${prefix}${subject} 升级到 ${version}${majorHint}，可执行 \`npm audit fix\` 或手动升级。`;
    } else {
      action = `${prefix}${subject} 锁定到修复版本 ${version}${majorHint}。`;
    }

    return { available: true, action };
  }

  return {
    available: false,
    action: '暂无官方修复版本，建议升级父级依赖、更换替代包，或评估后记录风险。',
  };
}

/**
 * 计算漏洞条目的最高 CVSS。
 * @param {Array<{cvssScore: number|null}>} advisories
 */
function maxCvss(advisories) {
  return advisories.reduce((max, advisory) => Math.max(max, advisory.cvssScore ?? 0), 0);
}

/**
 * 执行安全审计。
 *
 * @param {string} workDir 临时工作目录（包含 package.json / package-lock.json）
 * @param {object} [options]
 * @param {string} [options.lockFilePath] 自定义 lock 文件路径
 * @param {object} [options.packageJson] 原始 package.json，用于工程自身检查
 * @param {string} [options.registry] 指定 registry（设置后只尝试该源）
 * @param {string} [options.cacheDir] npm 缓存目录
 * @param {string} [options.projectRoot] 审计对象（本地路径或仓库链接）
 * @returns {Promise<object>} 结构化审计报告
 */
export async function auditDependencies(workDir, options = {}) {
  const auditedAt = new Date().toISOString();
  const lockFilePath = options.lockFilePath ?? join(workDir, 'package-lock.json');
  const warnings = [];
  const checks = inspectProjectConfig(options.packageJson);

  // ---------- 1. 构建依赖图（调用链） ----------
  let finder = null;
  let projectInfo = null;
  try {
    const graph = await loadDependencyGraph(lockFilePath);
    finder = createChainFinder(graph);
    projectInfo = {
      name: graph.root.name,
      version: graph.root.version,
    };
  } catch (error) {
    warnings.push(`未能解析依赖树，调用链信息可能不完整：${error.message}`);
  }

  if (options.packageJson?.name && !projectInfo) {
    projectInfo = {
      name: options.packageJson.name,
      version: options.packageJson.version ?? '',
    };
  }

  // ---------- 2. 执行 npm audit ----------
  const cacheArg = options.cacheDir ? ` --cache="${options.cacheDir}"` : '';
  const commands = options.registry
    ? [`npm audit --json${cacheArg} --registry=${options.registry}`]
    : buildAuditCommands(options.cacheDir);

  const attempts = [];
  let payload = null;
  let command = null;

  for (const currentCommand of commands) {
    try {
      const result = await runCommand(currentCommand, workDir);
      const parsed = extractReport(result);
      if (isAuditReport(parsed)) {
        payload = parsed;
        command = currentCommand;
        break;
      }
      attempts.push({
        command: currentCommand,
        error: parsed?.message ?? '未返回有效的 audit 报告',
      });
    } catch (error) {
      const parsed = extractReport(error);
      if (isAuditReport(parsed)) {
        // npm audit 发现漏洞时 exit code = 1，但报告是完整的
        payload = parsed;
        command = currentCommand;
        break;
      }
      attempts.push({
        command: currentCommand,
        error:
          parsed?.message ??
          (error?.stderr?.trim() || error?.message || '执行 npm audit 失败'),
      });
    }
  }

  const base = {
    auditedAt,
    project: {
      ...(projectInfo ?? { name: '未知工程', version: '' }),
      source: options.projectRoot ?? null,
    },
    tool: {
      name: 'npm audit',
      node: process.version,
    },
    checks,
    warnings,
  };

  if (!payload) {
    const message =
      attempts[0]?.error ??
      'npm audit 执行失败，可能是 registry 不支持 audit 接口或网络不可达。';
    return {
      ...base,
      ok: false,
      command: null,
      dependencyStats: null,
      counts: createEmptyCounts(),
      vulnerabilities: [],
      advisories: [],
      chainsAvailable: false,
      error: {
        message,
        attempts,
      },
    };
  }

  // ---------- 3. 归一化漏洞条目 ----------
  const vulnerabilities = [];
  for (const [name, raw] of Object.entries(payload.vulnerabilities ?? {})) {
    if (!raw || typeof raw !== 'object') continue;

    const advisories = (raw.via ?? [])
      .filter((item) => item && typeof item === 'object')
      .map((item) => normalizeAdvisory(item, name));

    const viaNames = (raw.via ?? []).filter((item) => typeof item === 'string');
    let severity = normalizeSeverity(raw.severity);
    for (const advisory of advisories) {
      if (severityRank(advisory.severity) > severityRank(severity)) {
        severity = advisory.severity;
      }
    }

    const chains = finder
      ? finder.findChains(Array.isArray(raw.nodes) ? raw.nodes : [], name)
      : [];

    const primaryChain = chains[0];
    const installedVersion =
      primaryChain?.nodes?.[primaryChain.nodes.length - 1]?.version || '';
    const targetKey = primaryChain?.nodes?.[primaryChain.nodes.length - 1]?.key ?? '';

    vulnerabilities.push({
      name,
      version: installedVersion,
      severity,
      rank: severityRank(severity),
      isDirect: Boolean(raw.isDirect),
      dev: Boolean(primaryChain?.dev),
      layer: primaryChain?.depth ?? null,
      range: raw.range ?? '',
      fix: describeFix(
        raw,
        installedVersion,
        finder ? (packageName) => finder.getVersion(packageName) : undefined
      ),
      advisories,
      viaNames,
      effects: Array.isArray(raw.effects) ? raw.effects : [],
      chains,
      sourceChains: [],
      sourceAdvisories: [],
      sourceNames: [],
      nodePaths: Array.isArray(raw.nodes) ? raw.nodes : [],
      referencedBy: finder && targetKey ? finder.getImporters(targetKey) : [],
    });
  }

  // ---------- 4. 排序：严重 → 提示；同级优先展示有独立公告的包，其次直接依赖，再按 CVSS / 包名 ----------
  vulnerabilities.sort((a, b) => {
    if (b.rank !== a.rank) return b.rank - a.rank;
    const aAdvisory = a.advisories.length ? 1 : 0;
    const bAdvisory = b.advisories.length ? 1 : 0;
    if (aAdvisory !== bAdvisory) return bAdvisory - aAdvisory;
    if (a.isDirect !== b.isDirect) return a.isDirect ? -1 : 1;
    const cvssDiff = maxCvss(b.advisories) - maxCvss(a.advisories);
    if (cvssDiff) return cvssDiff;
    return a.name.localeCompare(b.name);
  });

  // ---------- 4.1 为传递性漏洞推断「公告来源链」 ----------
  // 例如 @vitest/eslint-plugin → @typescript-eslint/utils → … → minimatch（公告所在）
  const byName = new Map(vulnerabilities.map((item) => [item.name, item]));

  for (const vulnerability of vulnerabilities) {
    if (vulnerability.advisories.length) continue;

    const sources = [];
    const seenSources = new Set();
    const walk = (current, path) => {
      if (current.advisories.length) {
        if (!seenSources.has(current.name)) {
          seenSources.add(current.name);
          sources.push(current);
        }
        return;
      }
      if (path.has(current.name)) return;
      path.add(current.name);
      for (const name of current.viaNames) {
        const next = byName.get(name);
        if (next) walk(next, path);
      }
      path.delete(current.name);
    };
    walk(vulnerability, new Set());

    const affectedKeys = [
      ...new Set([
        ...(vulnerability.nodePaths ?? []),
        ...(vulnerability.chains ?? [])
          .map((chain) => chain.nodes[chain.nodes.length - 1]?.key)
          .filter(Boolean),
      ]),
    ];

    const chains = [];
    const signatures = new Set();
    for (const source of sources) {
      // 优先还原「受影响包 → … → 公告所在包」的真实路径
      let sourceChains = finder ? finder.findSourceChains(affectedKeys, source.name) : [];
      // 退化方案：无法串起路径时，至少给出公告包自身的调用链
      if (!sourceChains.length) sourceChains = source.chains;

      for (const chain of sourceChains) {
        const signature = chain.nodes.map((node) => node.key).join('>');
        if (signatures.has(signature)) continue;
        signatures.add(signature);
        chains.push(chain);
      }
    }

    vulnerability.sourceChains = chains.slice(0, 5);
    vulnerability.sourceNames = sources.map((source) => source.name);

    const sourceAdvisories = [];
    const advisoryKeys = new Set();
    for (const source of sources) {
      for (const advisory of source.advisories) {
        const key =
          advisory.url ||
          (advisory.source != null ? `npm-${advisory.source}` : advisory.title);
        if (advisoryKeys.has(key)) continue;
        advisoryKeys.add(key);
        sourceAdvisories.push(advisory);
      }
    }
    vulnerability.sourceAdvisories = sourceAdvisories;
  }

  // ---------- 5. 汇总独立安全公告 ----------
  const advisoryMap = new Map();
  for (const vulnerability of vulnerabilities) {
    for (const advisory of vulnerability.advisories) {
      const key =
        advisory.url ||
        (advisory.source != null ? `npm-${advisory.source}` : advisory.title);
      let entry = advisoryMap.get(key);
      if (!entry) {
        entry = { ...advisory, packages: [] };
        advisoryMap.set(key, entry);
      }
      if (!entry.packages.includes(vulnerability.name)) {
        entry.packages.push(vulnerability.name);
      }
      if (severityRank(advisory.severity) > severityRank(entry.severity)) {
        entry.severity = advisory.severity;
      }
    }
  }

  const advisories = [...advisoryMap.values()].sort((a, b) => {
    const rankDiff = severityRank(b.severity) - severityRank(a.severity);
    if (rankDiff) return rankDiff;
    const cvssDiff = (b.cvssScore ?? 0) - (a.cvssScore ?? 0);
    if (cvssDiff) return cvssDiff;
    return a.title.localeCompare(b.title);
  });

  // ---------- 6. 统计 ----------
  const counts = createEmptyCounts();
  for (const vulnerability of vulnerabilities) {
    counts[vulnerability.severity] += 1;
    counts.total += 1;
    if (vulnerability.isDirect) counts.direct += 1;
    else counts.indirect += 1;
    if (!vulnerability.fix.available) counts.unfixable += 1;
  }
  counts.advisories = advisories.length;

  const dependencyStats = payload.metadata?.dependencies ?? null;

  return {
    ...base,
    ok: true,
    command,
    dependencyStats,
    counts,
    vulnerabilities,
    advisories,
    chainsAvailable: Boolean(finder),
    error: null,
  };
}

/**
 * 空统计结构。
 */
function createEmptyCounts() {
  const counts = {
    total: 0,
    direct: 0,
    indirect: 0,
    unfixable: 0,
    advisories: 0,
  };
  for (const severity of SEVERITY_ORDER) counts[severity] = 0;
  return counts;
}
