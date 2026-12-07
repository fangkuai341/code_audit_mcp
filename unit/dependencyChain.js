/**
 * 依赖调用链解析。
 *
 * `npm audit --json` 的 `nodes` 字段只能告诉我们在磁盘上的安装路径
 * （例如 `node_modules/js-beautify/node_modules/glob`），无法直接回答
 * 「这个漏洞是从工程的哪个依赖一路传进来的」。
 *
 * 本模块读取 `package-lock.json`（lockfileVersion 2/3）的 `packages` 映射，
 * 还原 Node.js 的模块解析规则（就近 node_modules 查找），从工程根节点做一次
 * BFS，得到每个包的最短依赖路径，从而渲染出真正的调用链：
 *
 *   vue-project@0.0.0
 *   └─ @vue/test-utils@2.5.0
 *      └─ js-beautify@1.15.4
 *         └─ glob@10.4.5
 *            └─ minimatch@10.0.3  ⚠️ 漏洞所在
 */

import { readFile } from 'fs/promises';

const NODE_MODULES = 'node_modules';

/**
 * 从安装路径中取出包名。
 * 例：`node_modules/@scope/pkg/node_modules/foo` → `foo`
 * @param {string} key
 */
function packageNameFromKey(key) {
  const marker = `${NODE_MODULES}/`;
  const index = key.lastIndexOf(marker);
  return index === -1 ? key : key.slice(index + marker.length);
}

/**
 * 取上一层安装路径；根路径返回 null。
 * 例：`node_modules/a/node_modules/b` → `node_modules/a`
 * @param {string} key
 * @returns {string|null}
 */
function parentKeyOf(key) {
  if (!key) return null;
  const index = key.lastIndexOf(`/${NODE_MODULES}/`);
  return index === -1 ? '' : key.slice(0, index);
}

/**
 * 收集一个依赖条目里的运行时依赖（不解析 peerDependencies，避免误连）。
 * @param {Record<string, unknown>} entry
 */
function collectDependencies(entry) {
  const dependencies = {};
  for (const [name, range] of Object.entries(entry.dependencies ?? {})) {
    dependencies[name] = { type: 'prod', range };
  }
  for (const [name, range] of Object.entries(entry.optionalDependencies ?? {})) {
    if (!dependencies[name]) dependencies[name] = { type: 'optional', range };
  }
  return dependencies;
}

/**
 * 工程根节点的依赖（生产 + 开发 + 可选），用于区分「开发依赖链」。
 * @param {Record<string, unknown>} rootEntry
 */
function collectRootDependencies(rootEntry) {
  const dependencies = {};
  for (const [name, range] of Object.entries(rootEntry.dependencies ?? {})) {
    dependencies[name] = { type: 'prod', range };
  }
  for (const [name, range] of Object.entries(rootEntry.devDependencies ?? {})) {
    if (!dependencies[name]) dependencies[name] = { type: 'dev', range };
  }
  for (const [name, range] of Object.entries(rootEntry.optionalDependencies ?? {})) {
    if (!dependencies[name]) dependencies[name] = { type: 'optional', range };
  }
  return dependencies;
}

/**
 * 由 package-lock.json 构建依赖图。
 * @param {object} lock package-lock.json 解析后的对象
 */
export function buildDependencyGraph(lock) {
  const packages = new Map();
  const packagesJson = lock?.packages ?? {};
  const rootEntry = packagesJson[''] ?? {};

  for (const [key, entry] of Object.entries(packagesJson)) {
    if (!key || !entry || typeof entry !== 'object') continue;
    packages.set(key, {
      key,
      name: entry.name || packageNameFromKey(key),
      version: entry.version || '',
      dev: Boolean(entry.dev),
      optional: Boolean(entry.optional),
      dependencies: collectDependencies(entry),
    });
  }

  const root = {
    key: '',
    name: lock?.name ?? rootEntry.name ?? 'project',
    version: lock?.version ?? rootEntry.version ?? '',
    dev: false,
    optional: false,
    dependencies: collectRootDependencies(rootEntry),
  };

  return { root, packages };
}

/**
 * 按 Node.js 解析规则，从 `fromKey` 出发查找 `depName` 实际安装的位置。
 * 先找自身 node_modules，再逐级向父级目录回退。
 * @param {{packages: Map<string, object>}} graph
 * @param {string} fromKey
 * @param {string} depName
 * @returns {string|null}
 */
export function resolveDependency(graph, fromKey, depName) {
  let cursor = fromKey ?? '';
  while (cursor !== null) {
    const candidate = cursor
      ? `${cursor}/${NODE_MODULES}/${depName}`
      : `${NODE_MODULES}/${depName}`;
    if (graph.packages.has(candidate)) return candidate;
    cursor = parentKeyOf(cursor);
  }
  return null;
}

/**
 * 创建调用链查询器（惰性执行一次 BFS）。
 * @param {ReturnType<typeof buildDependencyGraph>} graph
 * @param {{maxDepth?: number, maxNodes?: number, maxChains?: number}} [options]
 */
export function createChainFinder(graph, options = {}) {
  const maxDepth = options.maxDepth ?? 24;
  const maxNodes = options.maxNodes ?? 50000;
  const maxChains = options.maxChains ?? 5;

  /** @type {Map<string, {from: string, edgeType: string, dep: string}>} */
  const parents = new Map();
  /** @type {Map<string, number>} */
  const depths = new Map([['', 0]]);
  /** @type {Map<string, Set<string>>} */
  const importers = new Map();
  let built = false;

  /** 记录一条「父 → 子」的解析关系 */
  function recordEdge(fromKey, depName) {
    const target = resolveDependency(graph, fromKey, depName);
    if (!target) return null;
    let set = importers.get(target);
    if (!set) {
      set = new Set();
      importers.set(target, set);
    }
    set.add(fromKey);
    return target;
  }

  /** 一次 BFS：既求最短路径，也顺带收集反向引用关系 */
  function ensureBuilt() {
    if (built) return;
    built = true;

    // 先扫描所有包，收集完整的反向引用（不依赖 BFS 可达性）
    for (const node of [graph.root, ...graph.packages.values()]) {
      for (const depName of Object.keys(node.dependencies)) {
        recordEdge(node.key, depName);
      }
    }

    const queue = [''];
    for (let head = 0; head < queue.length; head += 1) {
      if (parents.size > maxNodes) break;
      const key = queue[head];
      const node = key === '' ? graph.root : graph.packages.get(key);
      if (!node) continue;
      const depth = depths.get(key) ?? 0;
      if (depth >= maxDepth) continue;

      for (const [depName, meta] of Object.entries(node.dependencies)) {
        const target = resolveDependency(graph, key, depName);
        if (!target || target === '') continue;
        if (parents.has(target)) continue;
        parents.set(target, { from: key, edgeType: meta.type, dep: depName });
        depths.set(target, depth + 1);
        queue.push(target);
      }
    }
  }

  /**
   * 查询某个安装路径的完整调用链（根 → 漏洞依赖）。
   * @param {string} targetKey
   * @returns {{nodes: Array<{key: string, name: string, version: string, dev: boolean}>, depth: number, dev: boolean}|null}
   */
  function getChain(targetKey) {
    ensureBuilt();
    if (!targetKey || !graph.packages.has(targetKey)) return null;

    const nodes = [];
    let cursor = targetKey;
    let guard = 0;
    while (cursor !== '' && guard <= maxDepth + 2) {
      const node = graph.packages.get(cursor);
      if (!node) return null;
      nodes.push({
        key: cursor,
        name: node.name,
        version: node.version,
        dev: node.dev,
      });
      const parent = parents.get(cursor);
      if (!parent) return null;
      cursor = parent.from;
      guard += 1;
    }
    if (cursor !== '') return null;

    nodes.push({
      key: '',
      name: graph.root.name,
      version: graph.root.version,
      dev: false,
    });
    nodes.reverse();

    return {
      nodes,
      depth: nodes.length - 1,
      // 链上除根节点外全部是 dev-only 包时，标记为开发依赖链
      dev: nodes.slice(1).every((node) => node.dev),
    };
  }

  /**
   * 根据包名 + npm audit 给出的安装路径，找出若干条调用链。
   * @param {string[]} nodeKeys
   * @param {string} [packageName]
   */
  function findChains(nodeKeys = [], packageName = '') {
    ensureBuilt();
    const unique = [];
    const seen = new Set();

    const consider = (key) => {
      if (!key || seen.has(key)) return;
      seen.add(key);
      const chain = getChain(key);
      if (!chain) return;
      const signature = chain.nodes.map((node) => node.key).join('>');
      if (unique.some((item) => item.signature === signature)) return;
      unique.push({ signature, ...chain });
    };

    for (const key of nodeKeys) consider(key);
    if (!unique.length && packageName) consider(locate(packageName));

    return unique.slice(0, maxChains);
  }

  /**
   * 尽量定位一个包名的安装路径。
   * @param {string} name
   * @returns {string|null}
   */
  function locate(name) {
    const direct = `${NODE_MODULES}/${name}`;
    if (graph.packages.has(direct)) return direct;
    const resolved = resolveDependency(graph, '', name);
    if (resolved) return resolved;
    for (const [key, node] of graph.packages) {
      if (node.name === name) return key;
    }
    return null;
  }

  /**
   * 查询某个安装路径被哪些包直接引用（不含工程根节点）。
   * @param {string} targetKey
   */
  function getImporters(targetKey) {
    ensureBuilt();
    const keys = importers.get(targetKey);
    if (!keys) return [];
    const result = [];
    for (const key of keys) {
      if (key === '') continue; // 工程根节点单独用「直接依赖」表达
      const node = graph.packages.get(key);
      if (node) result.push({ name: node.name, version: node.version, key });
    }
    return result.sort((a, b) => a.name.localeCompare(b.name));
  }

  /**
   * 由 key 列表还原成调用链对象。
   * @param {string[]} keys
   * @returns {{nodes: Array<object>, depth: number, dev: boolean}|null}
   */
  function buildChain(keys) {
    const nodes = [];
    for (const key of keys) {
      if (key === '') {
        nodes.push({
          key: '',
          name: graph.root.name,
          version: graph.root.version,
          dev: false,
        });
        continue;
      }
      const node = graph.packages.get(key);
      if (!node) return null;
      nodes.push({ key, name: node.name, version: node.version, dev: node.dev });
    }
    return {
      nodes,
      depth: nodes.length - 1,
      dev: nodes.slice(1).every((node) => node.dev),
    };
  }

  /**
   * 在依赖图中查找 startKey → goalKey 的一条最短路径。
   * @param {string} startKey
   * @param {string} goalKey
   * @returns {string[]|null}
   */
  function findPath(startKey, goalKey) {
    if (startKey === goalKey) return [startKey];
    ensureBuilt();

    const visited = new Set([startKey]);
    const parent = new Map();
    const depthsLocal = new Map([[startKey, 0]]);
    const queue = [startKey];

    for (let head = 0; head < queue.length; head += 1) {
      if (visited.size > maxNodes) break;
      const key = queue[head];
      const node = graph.packages.get(key);
      if (!node) continue;
      const depth = depthsLocal.get(key) ?? 0;
      if (depth >= maxDepth) continue;

      for (const depName of Object.keys(node.dependencies)) {
        const target = resolveDependency(graph, key, depName);
        if (!target || visited.has(target)) continue;
        visited.add(target);
        parent.set(target, key);
        depthsLocal.set(target, depth + 1);

        if (target === goalKey) {
          const keys = [goalKey];
          let cursor = goalKey;
          while (cursor !== startKey) {
            cursor = parent.get(cursor);
            if (cursor === undefined) return null;
            keys.push(cursor);
          }
          return keys.reverse();
        }

        queue.push(target);
      }
    }
    return null;
  }

  /**
   * 查询「受影响包 → 公告所在包」的完整调用链（含工程根节点前缀）。
   *
   * 用于传递性漏洞：npm audit 只会告诉我们漏洞来自哪个包，
   * 这里补出「工程 → 受影响依赖 → … → 公告所在依赖」的真实路径。
   *
   * @param {string[]} affectedKeys 受影响包的安装路径
   * @param {string} sourceName 公告所在的包名
   * @returns {Array<{nodes: Array<object>, depth: number, dev: boolean}>}
   */
  function findSourceChains(affectedKeys = [], sourceName = '') {
    ensureBuilt();
    if (!sourceName) return [];

    const goalKeys = [];
    for (const [key, node] of graph.packages) {
      if (node.name === sourceName) goalKeys.push(key);
    }
    if (!goalKeys.length) return [];

    const results = [];
    const seen = new Set();

    for (const startKey of affectedKeys) {
      if (!startKey || !graph.packages.has(startKey)) continue;
      const prefix = getChain(startKey);
      if (!prefix) continue;

      for (const goalKey of goalKeys) {
        const path = findPath(startKey, goalKey);
        if (!path) continue;

        const keys = [...prefix.nodes.map((node) => node.key), ...path.slice(1)];
        const signature = keys.join('>');
        if (seen.has(signature)) continue;
        seen.add(signature);

        const chain = buildChain(keys);
        if (chain) results.push(chain);
      }
    }

    return results.sort((a, b) => a.depth - b.depth).slice(0, maxChains);
  }

  /**
   * 查询某个包名当前安装的版本。
   * @param {string} name
   * @returns {string}
   */
  function getVersion(name) {
    const key = locate(name);
    if (!key) return '';
    return graph.packages.get(key)?.version ?? '';
  }

  return {
    findChains,
    getChain,
    locate,
    getImporters,
    findSourceChains,
    findPath,
    getVersion,
  };
}

/**
 * 读取并解析 lock 文件，返回依赖图。
 * @param {string} lockFilePath
 */
export async function loadDependencyGraph(lockFilePath) {
  const raw = await readFile(lockFilePath, 'utf8');
  const lock = JSON.parse(raw);
  if (!lock || typeof lock !== 'object' || !lock.packages) {
    throw new Error(`不支持的 lock 文件格式（需要 lockfileVersion 2/3）：${lockFilePath}`);
  }
  return buildDependencyGraph(lock);
}
