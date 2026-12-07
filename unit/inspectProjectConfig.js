/**
 * 工程自身配置检查（启发式）。
 *
 * 依赖审计（npm audit）只能发现「已知漏洞」，无法发现工程自身配置带来的风险。
 * 这里补充一组轻量、无副作用的检查项，结果只作为「风险提示」展示，
 * 不会计入漏洞数量统计。
 */

const LIFECYCLE_SCRIPTS = [
  'preinstall',
  'install',
  'postinstall',
  'prepare',
  'prepublish',
  'prepublishOnly',
];

/** 非 npm registry 来源的依赖（git 仓库 / 本地路径 / 远程压缩包 / workspace） */
const NON_REGISTRY_PATTERN = /^(?:git\+|git:|github:|gitlab:|bitbucket:|file:|link:|portal:|workspace:|https?:)/i;

/** dist-tag（浮动版本） */
const DIST_TAG_PATTERN = /^(?:latest|next|beta|alpha|rc|canary|nightly|experimental|dev)$/i;

function pushFinding(findings, severity, title, detail, advice) {
  findings.push({ severity, title, detail, advice });
}

/**
 * @param {object} packageJson
 * @returns {{findings: Array<{severity: string, title: string, detail: string, advice: string}>, dependencyCount: {prod: number, dev: number}}|null}
 */
export function inspectProjectConfig(packageJson) {
  if (!packageJson || typeof packageJson !== 'object') return null;

  const findings = [];
  const scripts = packageJson.scripts ?? {};
  const dependencies = packageJson.dependencies ?? {};
  const devDependencies = packageJson.devDependencies ?? {};

  // 1. 安装期自动执行的生命周期脚本
  for (const name of LIFECYCLE_SCRIPTS) {
    if (typeof scripts[name] === 'string' && scripts[name].trim()) {
      pushFinding(
        findings,
        'high',
        `存在 \`${name}\` 生命周期脚本`,
        `脚本内容：\`${scripts[name]}\``,
        '安装依赖时会自动执行，请确认脚本来源可信，必要时使用 `npm ci --ignore-scripts`。'
      );
    }
  }

  // 2. 非 registry 来源 / 浮动版本 / 通配符版本
  const groups = [
    ['生产依赖', dependencies],
    ['开发依赖', devDependencies],
  ];

  for (const [groupName, group] of groups) {
    for (const [name, range] of Object.entries(group)) {
      const version = String(range ?? '').trim();
      if (!version) continue;

      if (NON_REGISTRY_PATTERN.test(version)) {
        pushFinding(
          findings,
          'high',
          `${groupName} \`${name}\` 使用了非 registry 来源`,
          `版本声明：\`${version}\``,
          '非 registry 依赖不经过 npm 安全审计，建议改为官方发布版本或锁定 commit。'
        );
      } else if (version === '*' || version.toLowerCase() === 'latest') {
        pushFinding(
          findings,
          'moderate',
          `${groupName} \`${name}\` 使用了通配版本`,
          `版本声明：\`${version}\``,
          '每次安装都可能引入新版本，建议锁定语义化版本范围。'
        );
      } else if (DIST_TAG_PATTERN.test(version)) {
        pushFinding(
          findings,
          'low',
          `${groupName} \`${name}\` 使用了 dist-tag`,
          `版本声明：\`${version}\``,
          'dist-tag 会随发布漂移，建议改为固定版本或语义化范围。'
        );
      }
    }
  }

  // 3. 同时出现在 dependencies 和 devDependencies
  const duplicated = Object.keys(dependencies).filter((name) => name in devDependencies);
  if (duplicated.length) {
    pushFinding(
      findings,
      'low',
      '依赖重复声明',
      `以下依赖同时出现在 dependencies 与 devDependencies：${duplicated.map((name) => `\`${name}\``).join('、')}`,
      '保留一处声明即可，避免安装类型与审计范围产生歧义。'
    );
  }

  // 4. overrides 强制统一版本
  const overrideCount = Object.keys(packageJson.overrides ?? {}).length;
  if (overrideCount) {
    pushFinding(
      findings,
      'info',
      '使用了 overrides 强制版本',
      `共覆盖 ${overrideCount} 个依赖的版本。`,
      'overrides 可能掩盖上游兼容性问题，升级依赖后建议复查并移除无效覆盖。'
    );
  }

  return {
    findings,
    dependencyCount: {
      prod: Object.keys(dependencies).length,
      dev: Object.keys(devDependencies).length,
    },
  };
}
