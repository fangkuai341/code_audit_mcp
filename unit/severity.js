/**
 * 漏洞等级定义与排序工具。
 *
 * npm audit 的漏洞等级共有 5 档（由高到低）：
 * critical > high > moderate > low > info
 *
 * 这里把「等级」统一收敛成一套元数据（中文名 / 英文名 / 图标 / 排序权重），
 * 供审计结果归一化和 Markdown 渲染共用，避免各处硬编码字符串。
 */

/** 等级排序：严重 → 提示 */
export const SEVERITY_ORDER = ['critical', 'high', 'moderate', 'low', 'info'];

/** 各等级元数据 */
export const SEVERITY_META = {
  critical: {
    rank: 4,
    label: '严重',
    en: 'Critical',
    icon: '🔴',
    cvss: '9.0 – 10.0',
    description: '可被远程直接利用，或可导致敏感数据泄露 / 远程代码执行，需立即修复。',
  },
  high: {
    rank: 3,
    label: '高危',
    en: 'High',
    icon: '🟠',
    cvss: '7.0 – 8.9',
    description: '影响较大，建议在下一个发布窗口前完成修复。',
  },
  moderate: {
    rank: 2,
    label: '中危',
    en: 'Moderate',
    icon: '🟡',
    cvss: '4.0 – 6.9',
    description: '需要特定条件才能触发，建议纳入常规迭代修复。',
  },
  low: {
    rank: 1,
    label: '低危',
    en: 'Low',
    icon: '🔵',
    cvss: '0.1 – 3.9',
    description: '影响有限，可在方便时随依赖升级一并处理。',
  },
  info: {
    rank: 0,
    label: '提示',
    en: 'Info',
    icon: '⚪',
    cvss: '0.0',
    description: '信息性提示，通常无需立即处理。',
  },
};

/**
 * 将任意输入归一化为合法等级，未知等级按 info 处理。
 * @param {unknown} value
 * @returns {'critical'|'high'|'moderate'|'low'|'info'}
 */
export function normalizeSeverity(value) {
  const key = String(value ?? '').trim().toLowerCase();
  return Object.prototype.hasOwnProperty.call(SEVERITY_META, key) ? key : 'info';
}

/**
 * 获取等级排序权重（越大越严重）。
 * @param {unknown} value
 * @returns {number}
 */
export function severityRank(value) {
  return SEVERITY_META[normalizeSeverity(value)].rank;
}

/**
 * 排序比较器：严重的排前面。
 * @param {unknown} a
 * @param {unknown} b
 */
export function compareSeverity(a, b) {
  return severityRank(b) - severityRank(a);
}

/**
 * 中文等级名，例如「中危」。
 * @param {unknown} value
 */
export function severityLabel(value) {
  return SEVERITY_META[normalizeSeverity(value)].label;
}

/**
 * 英文等级名，例如「Moderate」。
 * @param {unknown} value
 */
export function severityLabelEn(value) {
  return SEVERITY_META[normalizeSeverity(value)].en;
}

/**
 * 带图标的等级徽标，例如「🟡 中危（Moderate）」。
 * @param {unknown} value
 */
export function severityBadge(value) {
  const key = normalizeSeverity(value);
  const meta = SEVERITY_META[key];
  return `${meta.icon} ${meta.label}（${meta.en}）`;
}
