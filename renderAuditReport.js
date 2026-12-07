/**
 * 步骤 5：把结构化审计结果渲染成 Markdown 报告。
 *
 * 报告重点：
 * - 漏洞总数 + 等级分布（严重 → 提示）；
 * - 严重漏洞优先排序；
 * - 每个漏洞的「工程 → … → 漏洞包」调用链；
 * - 漏洞编号（GHSA / npm advisory / CVE）、名称、受影响版本、CVSS、CWE；
 * - 漏洞详情网站链接；
 * - 修复建议与工程自身配置风险提示。
 */

import {
  SEVERITY_META,
  SEVERITY_ORDER,
  severityBadge,
  severityRank,
} from './unit/severity.js';

const GENERATOR = 'auditPackage.js';

/* ------------------------------ 通用格式化 ------------------------------ */

/** 转义 Markdown 表格单元格 */
function mdCell(value) {
  return String(value ?? '')
    .replace(/\r?\n/g, ' ')
    .replace(/\|/g, '\\|')
    .trim();
}

/** 行内代码（包名 / 版本号） */
function codeSpan(value) {
  const text = String(value ?? '').trim();
  return text ? `\`${text}\`` : '—';
}

/** Markdown 链接 */
function link(label, url) {
  if (!url) return mdCell(label);
  return `[${mdCell(label)}](${String(url).replace(/\)/g, '%29')})`;
}

/** 格式化时间 */
function formatDateTime(value) {
  const date = value ? new Date(value) : new Date();
  if (Number.isNaN(date.getTime())) return String(value ?? '—');
  const base = new Intl.DateTimeFormat('zh-CN', {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(date);
  const offset = -date.getTimezoneOffset();
  const sign = offset >= 0 ? '+' : '-';
  const hours = String(Math.floor(Math.abs(offset) / 60)).padStart(2, '0');
  const minutes = String(Math.abs(offset) % 60).padStart(2, '0');
  return `${base} (GMT${sign}${hours}:${minutes})`;
}

/** 百分比 */
function percent(count, total) {
  if (!total) return '0%';
  return `${Math.round((count / total) * 100)}%`;
}

/** 文本柱状图 */
function renderBar(count, max, width = 18) {
  if (!count || !max) return '';
  const filled = Math.max(1, Math.round((count / max) * width));
  return '█'.repeat(filled);
}

/** CVSS 展示 */
function formatCvss(advisories) {
  const scores = advisories.map((item) => item.cvssScore).filter((score) => score != null);
  if (!scores.length) return '未提供';
  return Math.max(...scores).toFixed(1);
}

/** CWE 链接 */
function cweUrl(cwe) {
  const id = String(cwe).replace(/^CWE-/i, '');
  return `https://cwe.mitre.org/data/definitions/${id}.html`;
}

/** 公告编号展示：优先 GHSA，其次 npm advisory */
function advisoryIdLabel(advisory) {
  if (advisory.ghsaId) return advisory.ghsaId;
  if (advisory.source != null) return `npm #${advisory.source}`;
  return '—';
}

/** 公告编号链接（多个公告用 <br> 分隔） */
function advisoryIdLinks(advisories) {
  if (!advisories.length) return '—';
  return advisories
    .map((advisory) => {
      const label = advisoryIdLabel(advisory);
      return advisory.url ? link(label, advisory.url) : mdCell(label);
    })
    .join('<br>');
}

/** 公告编号纯文本（多个用逗号分隔） */
function advisoryIdText(advisories) {
  if (!advisories.length) return '—';
  return advisories.map((advisory) => advisoryIdLabel(advisory)).join('、');
}

/** 总体风险等级 */
function overallRisk(counts) {
  if (!counts.total) {
    return { severity: 'none', icon: '✅', badge: '✅ 未发现已知漏洞' };
  }
  const top = SEVERITY_ORDER.find((severity) => counts[severity] > 0) ?? 'info';
  return {
    severity: top,
    icon: SEVERITY_META[top].icon,
    badge: severityBadge(top),
  };
}

/** 把一条调用链渲染成树形文本 */
function renderChain(chain, marker = '⚠️ 漏洞所在') {
  const lines = [];
  chain.nodes.forEach((node, index) => {
    const label = node.version ? `${node.name}@${node.version}` : node.name;
    if (index === 0) {
      lines.push(chain.dev ? `${label}   // 工程根节点（开发依赖链）` : label);
      return;
    }
    const vulnerable = index === chain.nodes.length - 1;
    const indent = '   '.repeat(index - 1);
    lines.push(`${indent}└─ ${label}${vulnerable && marker ? `   ${marker}` : ''}`);
  });
  return lines.join('\n');
}

/** 最高 CVSS 分数 */
function maxCvssScore(advisories) {
  return advisories.reduce((max, advisory) => Math.max(max, advisory.cvssScore ?? 0), 0);
}

/** 漏洞排序：严重 → 提示，同级有独立公告优先，其次直接依赖、CVSS、包名 */
function sortVulnerabilities(vulnerabilities) {
  return [...vulnerabilities].sort((a, b) => {
    const rankDiff = severityRank(b.severity) - severityRank(a.severity);
    if (rankDiff) return rankDiff;
    const aAdvisory = (a.advisories ?? []).length ? 1 : 0;
    const bAdvisory = (b.advisories ?? []).length ? 1 : 0;
    if (aAdvisory !== bAdvisory) return bAdvisory - aAdvisory;
    if (Boolean(a.isDirect) !== Boolean(b.isDirect)) return a.isDirect ? -1 : 1;
    const cvssDiff = maxCvssScore(b.advisories ?? []) - maxCvssScore(a.advisories ?? []);
    if (cvssDiff) return cvssDiff;
    return String(a.name).localeCompare(String(b.name));
  });
}

/** 安全公告排序 */
function sortAdvisories(advisories) {
  return [...advisories].sort((a, b) => {
    const rankDiff = severityRank(b.severity) - severityRank(a.severity);
    if (rankDiff) return rankDiff;
    const cvssDiff = (b.cvssScore ?? 0) - (a.cvssScore ?? 0);
    if (cvssDiff) return cvssDiff;
    return String(a.title).localeCompare(String(b.title));
  });
}

/** 依赖类型描述 */
function dependencyTypeLabel(vulnerability) {
  const parts = [vulnerability.isDirect ? '直接依赖' : '间接依赖'];
  if (vulnerability.layer != null) parts.push(`第 ${vulnerability.layer} 层`);
  if (vulnerability.dev) parts.push('开发依赖链');
  return parts.join(' · ');
}

/* ------------------------------ 成功报告 ------------------------------ */

function renderMeta(report) {
  const project = report.project ?? {};
  const projectName = project.name || '未知工程';
  const projectVersion = project.version ? `@${project.version}` : '';
  const source = project.source ?? '';
  const isRemote = /^https?:\/\//i.test(source);
  const sourceCell = source
    ? isRemote
      ? link(source, source)
      : codeSpan(source)
    : '—';

  return [
    '| 项目 | 内容 |',
    '| :--- | :--- |',
    `| 审计对象 | ${codeSpan(`${projectName}${projectVersion}`)} |`,
    `| 代码来源 | ${sourceCell} |`,
    `| 审计时间 | ${mdCell(formatDateTime(report.auditedAt))} |`,
    `| 审计工具 | \`npm audit\`（npm Security Advisories） |`,
    `| 运行环境 | Node.js ${codeSpan(report.tool?.node ?? process.version)} |`,
    `| 审计命令 | ${codeSpan(report.command ?? 'npm audit --json')} |`,
  ];
}

function renderConclusion(report) {
  const counts = report.counts;
  const risk = overallRisk(counts);
  const lines = ['## 一、审计结论', ''];

  if (!counts.total) {
    lines.push('✅ **本次审计未发现已知安全漏洞。**');
    lines.push('');
    lines.push('依赖树中未匹配到 npm 安全公告库中的任何漏洞，可以继续保持关注并定期复审计。');
  } else {
    lines.push(
      `本次审计共发现 **${counts.total}** 个存在已知漏洞的依赖包，涉及 **${counts.advisories}** 条安全公告，最高风险等级为 ${risk.badge}。`
    );
    lines.push('');
    lines.push(`- 直接依赖漏洞：**${counts.direct}** 个，间接依赖漏洞：**${counts.indirect}** 个。`);
    lines.push(
      `- 已有可用修复方案：**${counts.total - counts.unfixable}** 个，暂无修复版本：**${counts.unfixable}** 个。`
    );
  }

  lines.push('');

  const stats = report.dependencyStats ?? {};
  const rows = [
    ['风险等级', risk.badge],
    ['受影响依赖包', `**${counts.total}** 个`],
    ['独立安全公告', `**${counts.advisories}** 条`],
    ['严重 / 高危', `${counts.critical} / ${counts.high} 个`],
    ['直接 / 间接', `${counts.direct} / ${counts.indirect} 个`],
    ['暂无修复', `${counts.unfixable} 个`],
  ];
  if (stats.total != null) {
    rows.push(['依赖总数', `${stats.total} 个`]);
  }

  lines.push('| 指标 | 数值 |', '| :--- | :--- |');
  for (const [label, value] of rows) lines.push(`| ${label} | ${value} |`);
  return lines;
}

function renderDistribution(counts) {
  const total = counts.total;
  const max = Math.max(...SEVERITY_ORDER.map((severity) => counts[severity] ?? 0), 1);

  const lines = [
    '### 1.1 漏洞等级分布',
    '',
    '| 等级 | 数量 | 占比 | 分布 |',
    '| :--- | ---: | ---: | :--- |',
  ];

  for (const severity of SEVERITY_ORDER) {
    const meta = SEVERITY_META[severity];
    const count = counts[severity] ?? 0;
    lines.push(
      `| ${meta.icon} ${meta.label}（${meta.en}） | ${count} | ${percent(count, total)} | ${renderBar(count, max)} |`
    );
  }

  lines.push(`| **合计** | **${total}** | ${total ? '100%' : '0%'} |  |`);
  return lines;
}

function renderOverview(report) {
  const vulnerabilities = report.vulnerabilities;
  const lines = ['## 二、漏洞概览（按严重程度排序）', ''];

  if (!vulnerabilities.length) {
    lines.push('> ✅ 没有需要列出的漏洞。');
    return lines;
  }

  lines.push(
    '> 排序规则：严重 → 高危 → 中危 → 低危 → 提示；同等级下优先展示存在独立公告的依赖，其次直接依赖，再按 CVSS 评分与包名排序。',
    '',
    '| # | 等级 | 依赖包 | 当前版本 | 漏洞编号 | 依赖类型 | 漏洞标题 | 详情 |',
    '| ---: | :--- | :--- | :--- | :--- | :--- | :--- | :--- |'
  );

  vulnerabilities.forEach((vulnerability, index) => {
    const meta = SEVERITY_META[vulnerability.severity];
    const sourceNames =
      vulnerability.sourceNames?.length > 0
        ? vulnerability.sourceNames
        : vulnerability.viaNames ?? [];
    const title =
      (vulnerability.advisories ?? []).map((advisory) => advisory.title).join('<br>') ||
      `传递性漏洞（来源：${sourceNames.join('、') || '上游依赖'}）`;
    const detail = vulnerability.advisories.find((advisory) => advisory.url);
    const idCell = vulnerability.advisories.length
      ? advisoryIdLinks(vulnerability.advisories)
      : '传递性';
    lines.push(
      `| ${index + 1} | ${meta.icon} ${meta.label} | ${codeSpan(vulnerability.name)} | ${codeSpan(
        vulnerability.version || '未知'
      )} | ${idCell} | ${dependencyTypeLabel(
        vulnerability
      )} | ${mdCell(title)} | ${detail ? link('查看', detail.url) : '—'} |`
    );
  });

  return lines;
}

function renderVulnerability(vulnerability, index, advisoryByPackage, report) {
  const meta = SEVERITY_META[vulnerability.severity];
  const advisories = vulnerability.advisories ?? [];
  const lines = [];

  lines.push(
    `#### ${meta.icon} ${index}. ${codeSpan(vulnerability.name)}${
      vulnerability.version ? `@${vulnerability.version}` : ''
    }`,
    ''
  );

  const sourceNames =
    vulnerability.sourceNames?.length > 0 ? vulnerability.sourceNames : [];
  const viaText = (vulnerability.viaNames ?? []).filter((name) => !sourceNames.includes(name));
  const titleCell =
    advisories.map((advisory) => mdCell(advisory.title)).join('<br>') ||
    (sourceNames.length
      ? `传递性漏洞（来源：${sourceNames.join('、')}${
          viaText.length ? `，经由 ${viaText.join('、')}` : ''
        }）`
      : `传递性漏洞（由 ${(vulnerability.viaNames ?? []).join('、') || '上游依赖'} 引入）`);

  const ranges = [...new Set(advisories.map((advisory) => advisory.vulnerableRange).filter(Boolean))];
  const cwes = [...new Set(advisories.flatMap((advisory) => advisory.cwe))];
  const hasOwnAdvisories = advisories.length > 0;
  const sourceChains = vulnerability.sourceChains ?? [];
  const usingSourceChains = !hasOwnAdvisories && sourceChains.length > 0;
  const displayChains = usingSourceChains ? sourceChains : vulnerability.chains ?? [];

  let idCell;
  if (hasOwnAdvisories) {
    idCell = advisoryIdLinks(advisories);
  } else if (vulnerability.sourceAdvisories?.length) {
    idCell = `传递性 · ${advisoryIdLinks(vulnerability.sourceAdvisories)}（来源公告）`;
  } else {
    idCell = '—（无独立公告，属传递性漏洞）';
  }

  const rows = [
    ['漏洞标题', titleCell],
    ['漏洞编号', idCell],
    ['风险等级', severityBadge(vulnerability.severity)],
    ['CVSS 评分', formatCvss(advisories)],
    ['CWE 分类', cwes.length ? cwes.map((cwe) => link(cwe, cweUrl(cwe))).join('、') : '—'],
    ['影响版本', ranges.length ? ranges.map((range) => codeSpan(range)).join('<br>') : '—'],
    ['当前版本', codeSpan(vulnerability.version || '未知')],
    ['依赖类型', dependencyTypeLabel(vulnerability)],
    ['修复建议', mdCell(vulnerability.fix?.action ?? '—')],
  ];

  lines.push('| 项目 | 内容 |', '| :--- | :--- |');
  for (const [label, value] of rows) lines.push(`| ${label} | ${value} |`);

  // 公告详情链接（传递性漏洞展示来源公告）
  const detailAdvisories = hasOwnAdvisories
    ? advisories
    : vulnerability.sourceAdvisories ?? [];
  const detailLinks = detailAdvisories
    .filter((advisory) => advisory.url)
    .map((advisory) => `${link(advisoryIdLabel(advisory), advisory.url)}（${mdCell(advisory.title)}）`);
  if (detailLinks.length) {
    lines.push('', `**漏洞详情网站**：${detailLinks.join(' · ')}`);
  }

  // 调用链：有独立公告 → 工程到漏洞包；传递性 → 工程到公告所在依赖
  const chainTitle = usingSourceChains
    ? '漏洞来源调用链（工程 → 公告所在依赖）'
    : '漏洞调用链（工程 → 漏洞依赖）';
  const marker = usingSourceChains ? '⚠️ 公告所在，风险由此传入' : '⚠️ 漏洞所在';

  lines.push('', `**${chainTitle}**：`, '');
  if (displayChains.length) {
    displayChains.forEach((chain, chainIndex) => {
      if (chainIndex > 0) lines.push('');
      if (displayChains.length > 1) {
        lines.push(`调用链 ${chainIndex + 1}：`, '');
      }
      lines.push('```text', renderChain(chain, marker), '```');
    });
  } else {
    lines.push(
      '```text',
      `${projectRootLabel(report)}\n└─ ${vulnerability.name}${
        vulnerability.version ? `@${vulnerability.version}` : ''
      }   ${marker}`,
      '```',
      '',
      '> ⚠️ 未能从 lock 文件还原完整调用链。'
    );
  }

  // 传递性漏洞说明
  if (!advisories.length) {
    const names =
      vulnerability.sourceNames?.length > 0
        ? vulnerability.sourceNames
        : vulnerability.viaNames ?? [];
    const sourceLinks = names.map((name) => {
      const related = advisoryByPackage.get(name);
      if (!related || !related.length) return codeSpan(name);
      return `${codeSpan(name)}（${advisoryIdLinks(related)}）`;
    });
    lines.push(
      '',
      `> ℹ️ 该依赖自身没有独立的安全公告，最终风险来源：${sourceLinks.join('、') || '上游依赖'}。`
    );
  }

  // 引用关系
  if (vulnerability.referencedBy?.length) {
    const importers = vulnerability.referencedBy
      .slice(0, 8)
      .map((item) => codeSpan(item.version ? `${item.name}@${item.version}` : item.name));
    lines.push('', `**直接引用者**：${importers.join('、')}`);
  }

  if (vulnerability.effects?.length) {
    lines.push('', `**受影响的上级依赖**：${vulnerability.effects.map((name) => codeSpan(name)).join('、')}`);
  }

  lines.push('', '---', '');
  return lines;
}

/** 工程根节点名（用于无调用链时的兜底展示） */
function projectRootLabel(report) {
  const project = report.project ?? {};
  const name = project.name || 'project';
  return project.version ? `${name}@${project.version}` : name;
}

function renderDetails(report) {
  const vulnerabilities = report.vulnerabilities;
  const lines = ['## 三、漏洞详情', ''];

  if (!vulnerabilities.length) {
    lines.push('> ✅ 本次审计没有发现需要展开的漏洞。');
    return lines;
  }

  const advisoryByPackage = new Map();
  for (const vulnerability of vulnerabilities) {
    if (vulnerability.advisories?.length) {
      advisoryByPackage.set(vulnerability.name, vulnerability.advisories);
    }
  }

  let index = 0;
  for (const severity of SEVERITY_ORDER) {
    const group = vulnerabilities.filter((item) => item.severity === severity);
    if (!group.length) continue;
    const meta = SEVERITY_META[severity];
    lines.push(`### ${meta.icon} ${meta.label}（${meta.en}）漏洞 — ${group.length} 个`, '');
    for (const vulnerability of group) {
      index += 1;
      lines.push(...renderVulnerability(vulnerability, index, advisoryByPackage, report));
    }
  }

  return lines;
}

function renderAdvisoryList(report) {
  const advisories = report.advisories;
  const lines = ['## 四、安全公告清单', ''];

  if (!advisories.length) {
    lines.push('> ✅ 没有匹配到独立的安全公告。');
    return lines;
  }

  lines.push(
    '> 同一条安全公告可能影响多个依赖包，因此「安全公告数」通常小于「受影响依赖包数」。',
    '',
    '| # | 公告编号 | 等级 | CVSS | 漏洞标题 | 受影响依赖 | 详情网站 |',
    '| ---: | :--- | :--- | ---: | :--- | :--- | :--- |'
  );

  advisories.forEach((advisory, index) => {
    const meta = SEVERITY_META[advisory.severity];
    lines.push(
      `| ${index + 1} | ${advisory.url ? link(advisoryIdLabel(advisory), advisory.url) : mdCell(advisoryIdLabel(advisory))} | ${
        meta.icon
      } ${meta.label} | ${advisory.cvssScore != null ? advisory.cvssScore.toFixed(1) : '—'} | ${mdCell(
        advisory.title
      )} | ${(advisory.packages ?? []).map((name) => codeSpan(name)).join('、')} | ${
        advisory.url ? link('查看详情', advisory.url) : '—'
      } |`
    );
  });

  return lines;
}

function renderFixPlan(report) {
  const vulnerabilities = report.vulnerabilities;
  const lines = ['## 五、修复建议', ''];

  if (!vulnerabilities.length) {
    lines.push('> ✅ 无需修复。建议定期重新审计，保持依赖处于受支持版本。');
    return lines;
  }

  lines.push(
    '### 5.1 优先尝试自动修复',
    '',
    '```bash',
    '# 在目标工程根目录执行',
    'npm audit fix',
    '```',
    '',
    '> `npm audit fix` 只进行兼容性升级；若修复需要跨大版本，请使用 `npm audit fix --force`，并完成回归测试后再合入。',
    ''
  );

  const direct = vulnerabilities.filter((item) => item.isDirect);
  if (direct.length) {
    lines.push('### 5.2 直接依赖升级清单', '');
    lines.push('| 依赖包 | 当前版本 | 最高等级 | 建议动作 |', '| :--- | :--- | :--- | :--- |');
    for (const vulnerability of direct) {
      const meta = SEVERITY_META[vulnerability.severity];
      lines.push(
        `| ${codeSpan(vulnerability.name)} | ${codeSpan(vulnerability.version || '未知')} | ${
          meta.icon
        } ${meta.label} | ${mdCell(vulnerability.fix?.action ?? '—')} |`
      );
    }
    lines.push('');
  }

  const indirect = vulnerabilities.filter((item) => !item.isDirect);
  if (indirect.length) {
    lines.push('### 5.3 间接依赖处理', '');
    lines.push(
      '间接依赖无法直接升级，需要升级引入它的直接依赖（或使用 `overrides` 临时锁定版本）：',
      '',
      '| 漏洞包 | 当前版本 | 最高等级 | 引入者 | 建议 |',
      '| :--- | :--- | :--- | :--- | :--- |'
    );
    for (const vulnerability of indirect) {
      const meta = SEVERITY_META[vulnerability.severity];
      const importers = vulnerability.referencedBy?.length
        ? vulnerability.referencedBy
            .slice(0, 3)
            .map((item) => codeSpan(item.name))
            .join('、')
        : (vulnerability.effects ?? [])
            .slice(0, 3)
            .map((name) => codeSpan(name))
            .join('、') || '—';
      lines.push(
        `| ${codeSpan(vulnerability.name)} | ${codeSpan(vulnerability.version || '未知')} | ${
          meta.icon
        } ${meta.label} | ${importers} | 升级对应直接依赖至安全版本 |`
      );
    }
    lines.push('');
  }

  const unfixable = vulnerabilities.filter((item) => !item.fix?.available);
  if (unfixable.length) {
    lines.push(
      '### 5.4 暂无官方修复',
      '',
      `以下 **${unfixable.length}** 个依赖当前没有可用的修复版本，建议评估影响面后决定是否替换或记录风险：`,
      ''
    );
    for (const vulnerability of unfixable.slice(0, 30)) {
      const ownAdvisories = vulnerability.advisories ?? [];
      const advisoryIds = ownAdvisories.length
        ? ownAdvisories
        : vulnerability.sourceAdvisories ?? [];
      lines.push(
        `- ${codeSpan(vulnerability.name)}（${advisoryIdText(advisoryIds)}）：${
          ownAdvisories[0]?.title ??
          vulnerability.sourceAdvisories?.[0]?.title ??
          '传递性漏洞'
        }`
      );
    }
    if (unfixable.length > 30) lines.push(`- … 其余 ${unfixable.length - 30} 个略`);
    lines.push('');
  }

  return lines;
}

function renderProjectChecks(report) {
  const checks = report.checks;
  const lines = ['## 六、工程配置检查（启发式）', ''];

  lines.push('> 本节检查工程自身的配置风险，**不计入**上文的漏洞数量统计。', '');

  if (!checks) {
    lines.push('> 未获取到 package.json，跳过工程配置检查。');
    return lines;
  }

  if (!checks.findings?.length) {
    lines.push('✅ 未发现明显的工程配置风险。');
    return lines;
  }

  lines.push('| # | 风险项 | 等级 | 说明 | 建议 |', '| ---: | :--- | :--- | :--- | :--- |');
  checks.findings.forEach((finding, index) => {
    const meta = SEVERITY_META[finding.severity];
    lines.push(
      `| ${index + 1} | ${mdCell(finding.title)} | ${meta.icon} ${meta.label} | ${mdCell(
        finding.detail
      )} | ${mdCell(finding.advice)} |`
    );
  });

  return lines;
}

function renderAppendix(report) {
  const stats = report.dependencyStats ?? {};
  const counts = report.counts;
  const lines = ['## 七、附录', '', '### 7.1 依赖统计', ''];

  const statRows = [
    ['生产依赖', stats.prod],
    ['开发依赖', stats.dev],
    ['可选依赖', stats.optional],
    ['peer 依赖', stats.peer],
    ['依赖总数', stats.total],
  ].filter(([, value]) => value != null);

  if (statRows.length) {
    lines.push('| 类型 | 数量 |', '| :--- | ---: |');
    for (const [label, value] of statRows) lines.push(`| ${label} | ${value} |`);
    lines.push(
      '',
      '> 类型数量来自 npm audit 的 `metadata.dependencies`，可选依赖可能同时计入生产依赖。'
    );
  } else {
    lines.push('> 未获取到依赖统计信息。');
  }

  lines.push(
    '',
    '### 7.2 等级判定标准',
    '',
    '| 等级 | CVSS 区间 | 处理建议 |',
    '| :--- | :--- | :--- |'
  );
  for (const severity of SEVERITY_ORDER) {
    const meta = SEVERITY_META[severity];
    lines.push(`| ${meta.icon} ${meta.label}（${meta.en}） | ${meta.cvss} | ${meta.description} |`);
  }

  lines.push(
    '',
    '### 7.3 统计口径',
    '',
    `- 漏洞数量按「受影响依赖包」计数，共 **${counts.total}** 个，与 \`npm audit\` 的 \`metadata.vulnerabilities.total\` 口径一致；`,
    `- 独立安全公告共 **${counts.advisories}** 条，多个依赖共享同一条公告时只计一次；`,
    '- 「传递性漏洞」表示该依赖自身没有安全公告，风险由它依赖的漏洞组件传入；',
    '- 调用链由 `package-lock.json` 还原，按 Node.js 的 `node_modules` 就近解析规则计算最短路径。'
  );

  if (report.warnings?.length) {
    lines.push('', '### 7.4 审计提示', '');
    for (const warning of report.warnings) lines.push(`- ${warning}`);
  } else {
    lines.push('', '### 7.4 审计提示', '', '无特殊提示。');
  }

  lines.push(
    '',
    '### 7.5 生成信息',
    '',
    `- 生成工具：\`${GENERATOR}\``,
    `- 生成时间：${formatDateTime(report.auditedAt)}`,
    `- 审计命令：${codeSpan(report.command ?? 'npm audit --json')}`,
    `- 运行环境：Node.js ${codeSpan(report.tool?.node ?? process.version)}`,
    '',
    '> 本报告基于公开漏洞库自动生成，可能存在误报或漏报，请结合业务实际影响面进行评估。'
  );

  return lines;
}

function renderSuccess(report) {
  const lines = [
    '# 🔒 依赖安全审计报告',
    '',
    '> 本报告由 `auditPackage.js` 自动生成，漏洞数据来自 [npm Security Advisories](https://github.com/advisories) 公开漏洞库。',
    '',
    ...renderMeta(report),
    '',
    ...renderConclusion(report),
    '',
    ...renderDistribution(report.counts),
    '',
    ...renderOverview(report),
    '',
    ...renderDetails(report),
    ...renderAdvisoryList(report),
    '',
    ...renderFixPlan(report),
    '',
    ...renderProjectChecks(report),
    '',
    ...renderAppendix(report),
    '',
  ];
  return lines.join('\n');
}

/* ------------------------------ 失败报告 ------------------------------ */

function renderFailure(report) {
  const error = report.error ?? {};
  const attempts = error.attempts ?? [];

  const lines = [
    '# ⚠️ 依赖安全审计失败',
    '',
    `> ${GENERATOR} 未能完成依赖漏洞扫描，因此**本次结果不代表工程是安全的**。`,
    '',
    ...renderMeta(report),
    '',
    '## 一、失败原因',
    '',
    '```text',
    String(error.message ?? '未知错误').replace(/```/g, '``\u200b`'),
    '```',
    '',
  ];

  if (attempts.length) {
    lines.push('## 二、已尝试的命令', '', '| # | 命令 | 错误信息 |', '| ---: | :--- | :--- |');
    attempts.forEach((attempt, index) => {
      lines.push(
        `| ${index + 1} | ${codeSpan(attempt.command)} | ${mdCell(attempt.error ?? '—')} |`
      );
    });
    lines.push('');
  }

  lines.push(
    '## 三、排查建议',
    '',
    '1. **registry 不支持 audit 接口**：部分镜像源（如 npmmirror）未实现 `/-/npm/v1/security/advisories/bulk`，可指定官方源重试：',
    '',
    '   ```bash',
    '   npm audit --json --registry=https://registry.npmjs.org',
    '   ```',
    '',
    '2. **网络不可达**：确认当前环境可以访问 npm registry 与 GitHub Advisory 数据库。',
    '3. **缺少 lock 文件**：确认 `npm install --package-lock-only` 能在临时工作目录正常生成 `package-lock.json`。',
    '4. **工程信息不完整**：确认 `package.json` 合法且包含 `dependencies` / `devDependencies`。',
    '',
    '## 四、附录',
    '',
    `- 生成工具：\`${GENERATOR}\``,
    `- 生成时间：${formatDateTime(report.auditedAt)}`,
    `- 运行环境：Node.js ${codeSpan(report.tool?.node ?? process.version)}`,
    ''
  );

  if (report.warnings?.length) {
    lines.push('### 审计提示', '');
    for (const warning of report.warnings) lines.push(`- ${warning}`);
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * 渲染审计报告为 Markdown。
 * @param {object} report auditDependencies 的返回值
 * @returns {string}
 */
export function renderAuditReport(report) {
  if (!report || typeof report !== 'object') {
    throw new TypeError('renderAuditReport 需要一个有效的审计结果对象');
  }

  // 渲染层再做一次防御性排序，确保任何调用方传入的数据都满足「严重漏洞在前」
  const normalized = {
    ...report,
    vulnerabilities: sortVulnerabilities(report.vulnerabilities ?? []),
    advisories: sortAdvisories(report.advisories ?? []),
  };

  return report.ok ? renderSuccess(normalized) : renderFailure(normalized);
}

export default renderAuditReport;
