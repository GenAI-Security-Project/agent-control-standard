import { createHash } from 'node:crypto';
import { constants } from 'node:fs';
import { lstat, open, readdir, realpath } from 'node:fs/promises';
import { isAbsolute, join, posix, relative, sep } from 'node:path';
import { aibomDocumentLink, aibomReferenceKey, cdxComponentKind, draftInventoryIndices, lifecyclePhases, modelEntries } from './src/local-evidence.mjs';

const maxInventoryFiles = 100;
const maxInventoryFileMiB = 1;
const maxInventoryFileBytes = maxInventoryFileMiB * 1024 * 1024;
const record = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const list = (value) => Array.isArray(value) ? value : [];
const fold = (name) => name.toLowerCase();
const usableAgentId = (value) => typeof value === 'string' && value.trim().length > 0;

function hasAcsProperties(entry) {
  return list(entry?.properties).some((property) => typeof property?.name === 'string' && property.name.startsWith('acs:')) ||
    list(entry?.components).some(hasAcsProperties);
}

const aibomComponentTypes = new Set(['machine-learning-model', 'library', 'framework']);

function supportedAibomComponents(components) {
  return list(components).every((component) =>
    aibomComponentTypes.has(component?.type) && supportedAibomComponents(component.components));
}

function isStandaloneAibom(value) {
  return !Array.isArray(value.inventories) && modelEntries(value).length > 0 &&
    !list(value.services).length && !list(value.compositions).length &&
    supportedAibomComponents(value.components) && supportedAibomComponents(value.metadata?.component?.components) &&
    ![value, value.metadata, value.metadata?.component].some(hasAcsProperties);
}

function classify(value, filename) {
  if (!record(value)) throw new Error('Expected a JSON object');
  if (Object.hasOwn(value, 'agbom') || Object.hasOwn(value, 'full_snapshot') || Object.hasOwn(value, 'diff')) return 'event';
  if (value.specFormat === 'CycloneDX' || value.bomFormat === 'CycloneDX') {
    if (typeof value.specVersion !== 'string') throw new Error('CycloneDX specVersion is missing or invalid');
    if (filename.endsWith('.aibom.json') || isStandaloneAibom(value)) return 'aibom';
    if (!['2.0', '2.0-dev'].includes(value.specVersion)) return 'unsupported';
    if (!Array.isArray(value.inventories) || !value.inventories.every((inventory) =>
      record(inventory) && (!Object.hasOwn(inventory, 'components') || Array.isArray(inventory.components)))) {
      throw new Error('CycloneDX draft inventories are missing or invalid');
    }
    return 'cdx';
  }
  if (Object.hasOwn(value, 'agbom_version') || (record(value.agent) && Object.hasOwn(value, 'components'))) return 'acs';
  throw new Error('Unrecognized AgBOM, CycloneDX, or ACS event document');
}

function normalizedBasename(path) {
  return posix.join(posix.dirname(path), fold(posix.basename(path)));
}

function pairName(path) {
  return normalizedBasename(path).replace(/(?:\.acs|\.agbom)?\.json$/, '.cdx.json');
}

function exportProperty(cdx, field) {
  return list(cdx.properties).filter((prop) => prop?.name === 'acs:' + field).map((prop) => prop.value);
}

function mismatch(acs, cdx) {
  const refs = cdx.inventories.map((inventory) => inventory.subject?.refId).filter((ref) => typeof ref === 'string');
  if (typeof acs.agent?.agent_id === 'string' && refs.length && !refs.includes(acs.agent.agent_id)) return 'agent ID';
  if (refs.filter((ref) => ref === acs.agent?.agent_id).length > 1) return 'multiple matching CycloneDX inventories';
  if (cdx.inventories.length > 1 && !refs.includes(acs.agent?.agent_id)) return 'agent ID';
  for (const [field, label] of [['agbom_version', 'AgBOM schema version'], ['agbom_hash', 'AgBOM hash'],
    ['generated_at', 'snapshot time'], ['session_id', 'session ID']]) {
    const expected = acs[field] ?? (field === 'session_id' ? acs.metadata?.session_id : undefined);
    if (typeof expected === 'string' && exportProperty(cdx, field).some((value) => value !== expected)) return label;
  }
  return null;
}

function exportMatchRank(acs, cdx) {
  if (!cdx.value.inventories.length || mismatch(acs.value, cdx.value)) return 0;
  if (acs.value.agbom_hash && exportProperty(cdx.value, 'agbom_hash').includes(acs.value.agbom_hash)) return 3;
  const agentId = acs.value.agent?.agent_id;
  if (!agentId || !cdx.value.inventories.some(({subject}) => subject?.refId === agentId)) return 0;
  if (acs.value.generated_at && exportProperty(cdx.value, 'generated_at').includes(acs.value.generated_at)) return 2;
  return posix.basename(pairName(acs.path)) === posix.basename(normalizedBasename(cdx.path)) ? 1 : 0;
}

function relativeFile(index, name) {
  if (typeof name !== 'string' || name.split('/').some((part) => !part || part === '..' || part === '.') ||
      /[\\:]/.test(name)) return undefined;
  return posix.join(posix.dirname(index.path), name);
}

async function requireWithinRoot(file, root) {
  const path = relative(root, await realpath(file));
  if (path === '..' || path.startsWith('..' + sep) || isAbsolute(path)) {
    throw new Error('Path is outside the inventory root.');
  }
}

async function* inventoryFiles(dir, prefix, root, notices) {
  let entries;
  try {
    if (!(await lstat(dir)).isDirectory()) {
      notices.push(prefix + ' · Expected a regular directory.');
      return;
    }
    await requireWithinRoot(dir, root);
    entries = await readdir(dir, { withFileTypes: true });
  } catch (error) {
    if (error.code !== 'ENOENT') notices.push(prefix + ' · ' + (error.code ?? error.message));
    return;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    if (entry.isFile() && /\.json$/i.test(entry.name)) {
      yield { file: join(dir, entry.name), path: posix.join(prefix, entry.name), name: fold(entry.name) };
    }
  }
  for (const entry of entries) {
    if (entry.isDirectory()) {
      yield* inventoryFiles(join(dir, entry.name), posix.join(prefix, entry.name), root, notices);
    }
  }
}

async function readInventoryFile(file, root) {
  await requireWithinRoot(file, root);
  const before = await lstat(file);
  if (!before.isFile()) throw new Error('Expected a regular file.');
  if (before.size > maxInventoryFileBytes) return null;
  const handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const current = await handle.stat();
    await requireWithinRoot(file, root);
    const after = await lstat(file);
    // The path and handle checks are separate filesystem operations.
    if (!current.isFile() || !after.isFile() || current.dev !== before.dev || current.ino !== before.ino ||
        current.dev !== after.dev || current.ino !== after.ino) {
      throw new Error('File changed during inventory discovery.');
    }
    if (current.size > maxInventoryFileBytes) return null;
    // Start with the observed size and expand only if the file grows during the read.
    let buffer = Buffer.allocUnsafe(Math.min(current.size, maxInventoryFileBytes) + 1);
    let total = 0;
    while (total <= maxInventoryFileBytes) {
      if (total === buffer.length) {
        const expanded = Buffer.allocUnsafe(maxInventoryFileBytes + 1);
        buffer.copy(expanded);
        buffer = expanded;
      }
      const { bytesRead } = await handle.read(buffer, total, buffer.length - total, total);
      if (!bytesRead) return { bytes: buffer.subarray(0, total), modifiedAt: current.mtimeMs };
      total += bytesRead;
    }
    return null;
  } finally {
    await handle.close();
  }
}

async function scan(roots, notices) {
  const files = new Map();
  let remaining = maxInventoryFiles;
  const oversized = new Set();
  for (const [prefix, dir] of roots) {
    let root;
    try {
      if (!(await lstat(dir)).isDirectory()) throw new Error('Expected a regular directory.');
      root = await realpath(dir);
    } catch (error) {
      if (error.code !== 'ENOENT') notices.push(prefix + ' · ' + (error.code ?? error.message));
      continue;
    }
    for await (const { file, path, name } of inventoryFiles(dir, prefix, root, notices)) {
      if (remaining === 0) {
        notices.push(`Local inventory limit reached (${maxInventoryFiles} JSON files per refresh). The scan stopped at ${path}. Captures or CycloneDX partners beyond this point may be missing. Move some files out of ${prefix}/ and refresh.`);
        return { files, oversized, firstSkipped: path };
      }
      remaining--;
      try {
        const read = await readInventoryFile(file, root);
        if (read === null) {
          notices.push(`${path} · Skipped because it exceeds the ${maxInventoryFileMiB} MiB per-file limit.`);
          oversized.add(path);
          continue;
        }
        const { bytes, modifiedAt } = read;
        const source = bytes.toString('utf8');
        const value = JSON.parse(source.replace(/^\uFEFF/, ''));
        const kind = name === 'capture-index.json' ? 'index' : name === 'model-associations.json' ? 'associations' : classify(value, name);
        const sha256 = kind === 'aibom' || kind === 'cdx' ? createHash('sha256').update(bytes).digest('hex') : undefined;
        files.set(path, { path, prefix, source, value, kind, modifiedAt, sha256 });
      } catch (error) {
        files.set(path, { path, kind: 'invalid' });
        notices.push(path + ' · ' + (error instanceof SyntaxError ? 'Malformed JSON' : error.code ?? error.message));
      }
    }
  }
  return { files, oversized };
}

function standaloneInventories({path, source, value, modifiedAt}, notices) {
  const references = new Map();
  for (const {subject} of value.inventories) {
    const ref = subject?.refId;
    if (usableAgentId(ref)) references.set(ref, (references.get(ref) ?? 0) + 1);
  }
  return value.inventories.flatMap((inventory, i) => {
    const ref = inventory.subject?.refId;
    const location = path + ' · Inventory ' + (i + 1);
    if (!usableAgentId(ref)) {
      notices.push(location + ' needs a nonblank inventory subject refId.');
      return [];
    }
    if (references.get(ref) !== 1) {
      notices.push(location + ' has an ambiguous inventory subject refId ' + JSON.stringify(ref) + '.');
      return [];
    }
    return [{
      id: path + '#inventory-' + i, cdxFile: path, cdxText: source, inventoryIndex: i,
      captureTime: modifiedAt, role: 'personal', associations: [],
    }];
  });
}

export async function discover(roots) {
  const notices = [];
  const { files, oversized, firstSkipped } = await scan(roots, notices);
  const countLimitReached = firstSkipped !== undefined;
  const skippedByLimit = (path) => oversized.has(path) ? `the ${maxInventoryFileMiB} MiB per-file limit` :
    path === firstSkipped ? `the ${maxInventoryFiles}-file inventory limit` : undefined;
  const byKind = (kind) => [...files.values()].filter((file) => file.kind === kind);
  const captureTime = ({value, modifiedAt}) => {
    const generatedAt = typeof value.generated_at === 'string' ? Date.parse(value.generated_at) : NaN;
    return Number.isFinite(generatedAt) ? generatedAt : modifiedAt;
  };
  const acsFiles = byKind('acs').filter(({path, value}) => {
    if (usableAgentId(value.agent?.agent_id)) return true;
    notices.push(path + ' · ACS capture needs a nonblank agent.agent_id.');
    return false;
  });
  const exports = byKind('cdx');
  const handledExports = new Set();
  const separated = [];
  const inventories = acsFiles.map((acs) => {
    const inventory = { id: acs.path, acsFile: acs.path, acsText: acs.source, captureTime: captureTime(acs), role: 'personal', associations: [] };
    const key = pairName(acs.path);
    const candidates = [...files.values()].filter((file) => normalizedBasename(file.path) === key);
    if (!candidates.length) {
      separated.push({acs, inventory});
      return inventory;
    }
    const [cdx] = candidates;
    inventory.cdxFile = cdx.path;
    if (candidates.length > 1 || acsFiles.filter((file) => pairName(file.path) === key).length > 1) {
      inventory.exportIssue = 'Ambiguous CycloneDX pair';
    } else if (cdx.kind !== 'cdx') {
      inventory.exportIssue = 'Expected a valid CycloneDX 2.0 draft export';
    } else if (!cdx.value.inventories.length) {
      inventory.exportIssue = 'CycloneDX export contains no inventories to pair with the ACS snapshot';
      handledExports.add(cdx.path);
    } else {
      const difference = mismatch(acs.value, cdx.value);
      if (difference) inventory.exportIssue = 'Pairing mismatch (' + difference + ')';
      else {
        inventory.cdxText = cdx.source;
        handledExports.add(cdx.path);
      }
    }
    if (inventory.exportIssue) notices.push(acs.path + ' and ' + cdx.path + ' · ' + inventory.exportIssue);
    return inventory;
  });
  const matchesByRank = new Map([[3, []], [2, []], [1, []]]);
  for (const {acs, inventory} of separated) {
    for (const cdx of exports) {
      if (handledExports.has(cdx.path)) continue;
      const rank = exportMatchRank(acs, cdx);
      if (rank) matchesByRank.get(rank).push({ inventory, cdx });
    }
  }
  const ambiguousExports = new Set();
  const pairingNotices = [];
  // Count both sides before pairing. The next rank sees the exports left by stronger matches.
  for (const matches of matchesByRank.values()) {
    const candidatesByInventory = new Map();
    const claimsByExport = new Map();
    for (const {inventory, cdx} of matches) {
      if (inventory.cdxFile || inventory.exportIssue || handledExports.has(cdx.path) || ambiguousExports.has(cdx.path)) continue;
      const candidates = candidatesByInventory.get(inventory) ?? [];
      candidates.push(cdx);
      candidatesByInventory.set(inventory, candidates);
      claimsByExport.set(cdx.path, (claimsByExport.get(cdx.path) ?? 0) + 1);
    }
    for (const [inventory, candidates] of candidatesByInventory) {
      const [cdx] = candidates;
      if (candidates.length === 1 && claimsByExport.get(cdx.path) === 1) {
        inventory.cdxFile = cdx.path;
        inventory.cdxText = cdx.source;
        handledExports.add(cdx.path);
      } else {
        inventory.exportIssue = 'Ambiguous CycloneDX pair across inventory folders';
        const paths = candidates.map(({path}) => path).sort();
        for (const path of paths) ambiguousExports.add(path);
        pairingNotices.push(inventory.acsFile + ' · ' + inventory.exportIssue + ' · ' + paths.join(', '));
      }
    }
  }
  notices.push(...pairingNotices.sort());
  for (const {acs, inventory} of separated) {
    if (inventory.cdxFile || inventory.exportIssue) continue;
    const skipped = [...oversized, ...(countLimitReached ? [firstSkipped] : [])]
      .find((path) => normalizedBasename(path) === pairName(acs.path));
    if (skipped) {
      inventory.cdxFile = skipped;
      inventory.exportIssue = 'CycloneDX partner skipped because of ' + skippedByLimit(skipped) + '.';
      notices.push(acs.path + ' and ' + skipped + ' · ' + inventory.exportIssue);
    }
  }
  const byPath = new Map(inventories.map((inventory) => [inventory.acsFile, inventory]));
  const standalone = exports.filter(({path}) => !handledExports.has(path))
    .flatMap((entry) => standaloneInventories(entry, notices));
  const standalonePaths = new Set(standalone.map(({cdxFile}) => cdxFile));
  for (const {path, value} of byKind('unsupported')) notices.push(path + ' · Unsupported standalone CycloneDX ' + value.specVersion + ' document.');
  for (const {path, value} of byKind('cdx')) {
    if (!value.inventories.length && !handledExports.has(path)) notices.push(path + ' · CycloneDX document contains no inventories.');
  }
  for (const index of byKind('associations')) {
    if (!Array.isArray(index.value?.associations)) notices.push(index.path + ' · Expected an associations array.');
    for (const [i, association] of list(index.value?.associations).entries()) {
      const associatedPath = relativeFile(index, association?.inventory);
      const associated = [...(byPath.has(associatedPath) ? [byPath.get(associatedPath)] : []),
        ...standalone.filter(({cdxFile}) => cdxFile === associatedPath)];
      const location = '$.associations[' + i + ']';
      if (!associated.length || typeof association.modelId !== 'string') {
        notices.push(index.path + ' · ' + location + ' has an unavailable inventory or missing model ID.');
        continue;
      }
      const aibomPath = relativeFile(index, association.aibom);
      const aibom = files.get(aibomPath);
      for (const inventory of associated) {
        inventory.associations.push({ record: association, file: index.path, location,
          aibomFile: aibomPath,
          aibomSha256: aibom?.sha256,
          aibom: aibom?.kind === 'aibom' || aibom?.kind === 'cdx' ? aibom.value : undefined });
      }
    }
  }
  const events = byKind('event').map(({path, value}) => ({file: path, payload: value}));
  const phases = lifecyclePhases(new Map(acsFiles.map(({path, value}) => [path, value])), events.map(({payload}) => payload));
  for (const index of byKind('index')) {
    if (!Array.isArray(index.value?.series)) notices.push(index.path + ' · Expected a series array.');
    for (const [i, entry] of list(index.value?.series).entries()) {
      const seriesPath = '$.series[' + i + ']';
      if (!Array.isArray(entry?.captures)) notices.push(index.path + ' · ' + seriesPath + ' needs a captures array.');
      for (const [j, capture] of list(entry?.captures).entries()) {
        const location = index.path + ' · ' + seriesPath + '.captures[' + j + ']';
        const id = relativeFile(index, capture?.file);
        const inventory = byPath.get(id);
        if (!inventory) {
          if (standalonePaths.has(id)) continue;
          const limit = id && skippedByLimit(id);
          const detail = limit ? ' It was skipped because of ' + limit + '.' :
            id && !files.has(id) && countLimitReached ? ' The file count limit may have prevented discovery.' : '';
          notices.push(location + ' has an unavailable capture' + (id ? ' ' + id : '') + '.' + detail);
          continue;
        }
        const { label, phase } = capture;
        if (Object.hasOwn(capture, 'phase')) {
          if (phase === 'startup' || phase === 'runtime') {
            if (!phases.has(id)) phases.set(id, new Set());
            phases.get(id).add(phase);
          } else {
            notices.push(location + '.phase must be "startup" or "runtime".');
          }
        }
        if (!inventory.label && typeof label === 'string' && label.trim()) {
          inventory.label = label;
          inventory.labelFile = index.path;
        }
      }
    }
  }
  for (const [id, evidence] of phases) {
    if (evidence.size === 1) byPath.get(id).phase = [...evidence][0];
    else notices.push(id + ' · Conflicting capture phases. The Viewer leaves this capture unclassified.');
  }
  const aiboms = byKind('aibom').map(({path, source, value, sha256}) =>
    ({ file: path, cdxText: source, doc: value, sha256 }));
  const captures = [...inventories, ...standalone];
  const linkedAiboms = new Set();
  for (const capture of captures) {
    const {acsFile, cdxFile, cdxText, inventoryIndex, associations} = capture;
    if (cdxText) capture.cdxRoot = files.get(cdxFile).prefix;
    const acs = files.get(acsFile)?.value;
    const cdx = cdxText ? files.get(cdxFile).value : undefined;
    const indices = inventoryIndex === undefined ? draftInventoryIndices(cdx, acs?.agent?.agent_id) : [inventoryIndex];
    const components = indices.flatMap((index) => list(cdx.inventories[index].components));
    const acsComponents = list(acs?.components);
    const modelIds = new Set(acsComponents.filter((component) => component?.type === 'model').map(({id}) => id));
    for (const component of components) {
      if (typeof component?.refId !== 'string') continue;
      const paired = acsComponents.some((entry) => entry?.id === component.refId);
      if (cdxComponentKind(component) !== 'model' || (paired && !modelIds.has(component.refId))) continue;
      modelIds.add(component.refId);
      for (const reference of list(component.externalReferences)) {
        if (reference?.type === 'bom') linkedAiboms.add(aibomReferenceKey(cdxFile, reference.url, capture.cdxRoot));
      }
    }
    for (const {record, aibomFile} of associations) {
      if (modelIds.has(record.modelId)) linkedAiboms.add(aibomFile);
    }
  }
  const documents = new Map();
  for (const aibom of aiboms) {
    const link = aibomDocumentLink(aibom.doc)?.toLowerCase();
    if (link) documents.set(link, [...(documents.get(link) ?? []), aibom]);
    if (!linkedAiboms.has(aibom.file) && !(link && linkedAiboms.has(link))) {
      notices.push(aibom.file + ' · No local AgBOM links to this AIBOM.');
    }
  }
  for (const [link, copies] of documents) {
    if (new Set(copies.map(({sha256}) => sha256)).size > 1) {
      notices.push('Conflicting AIBOM copies · ' + link + ' · ' + copies.map(({file}) => file).join(', '));
    }
  }
  return { inventories: captures, aiboms, notices, countLimitReached, filesSkipped: countLimitReached || oversized.size > 0, events };
}
