const modelEvidence = typeof agbomModelEvidence === 'undefined'
  ? (await import('../../../docs/spec/inspect/agbom-viewer/model-evidence.js')).default
  : agbomModelEvidence;
export const { aibomDocumentLink, aibomReferenceKey, cdxComponentKind, draftInventoryIndices, inspectModelIdentity,
  modelEntries, parseBomLink, referenceTargetsAibom, resolveReference, sameBomReference } = modelEvidence;

const items = (value) => Array.isArray(value) ? value : [];
const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

export function sameValue(a, b) {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((value, i) => sameValue(value, b[i]));
  if (!object(a) || !object(b)) return false;
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => Object.hasOwn(b, key) && sameValue(a[key], b[key]));
}

function indexComponents(source, side, issues) {
  const entries = new Map();
  const ambiguous = new Set();
  if (!Array.isArray(source)) issues.push(side + ' · Component array is unavailable.');
  for (const [i, value] of items(source).entries()) {
    const path = ['components', i];
    if (typeof value?.id !== 'string') {
      issues.push(side + ' · $.components[' + i + '] has no usable stable ID.');
      continue;
    }
    if (entries.has(value.id)) {
      issues.push(side + ' · Ambiguous component ID ' + JSON.stringify(value.id) + ' at indices ' + entries.get(value.id).path[1] + ' and ' + i + '.');
      ambiguous.add(value.id);
    } else {
      entries.set(value.id, { value, path });
    }
  }
  return { entries, ambiguous };
}

function fields(before, after, path, out, relation) {
  if (sameValue(before, after)) return;
  const edge = relation(path);
  if (edge && Array.isArray(before) && Array.isArray(after) &&
      before.every((id) => typeof id === 'string') && after.every((id) => typeof id === 'string') &&
      sameValue([...before].sort(), [...after].sort())) return;
  if (!edge && object(before) && object(after)) {
    for (const key of new Set([...Object.keys(before), ...Object.keys(after)])) {
      fields(Object.hasOwn(before, key) ? before[key] : undefined,
        Object.hasOwn(after, key) ? after[key] : undefined, [...path, key], out, relation);
    }
  } else {
    out.push({ path, before, after, edge });
  }
}

export function compareSnapshots(baseline, comparison, relationshipRules) {
  const issues = [];
  const left = indexComponents(baseline?.components, 'Baseline', issues);
  const right = indexComponents(comparison?.components, 'Comparison', issues);
  const result = { issues, added: [], removed: [], changed: [], relationships: [], document: [] };
  for (const id of new Set([...left.entries.keys(), ...right.entries.keys()])) {
    if (left.ambiguous.has(id) || right.ambiguous.has(id)) continue;
    const before = left.entries.get(id);
    const after = right.entries.get(id);
    if (!before || !after) {
      result[before ? 'removed' : 'added'].push(before ?? after);
      continue;
    }
    const knownRelations = relationshipRules.filter(({ kind }) => kind === before.value.type || kind === after.value.type);
    const relation = (path) => knownRelations.find((rule) => sameValue(rule.path, path))?.edge;
    const changes = [];
    fields(before.value, after.value, [], changes, relation);
    for (const change of changes) {
      const nested = knownRelations.filter((rule) => rule.path.length > change.path.length &&
        sameValue(rule.path.slice(0, change.path.length), change.path));
      if (nested.length && (object(change.before) || object(change.after))) {
        const children = [];
        fields(object(change.before) ? change.before : {}, object(change.after) ? change.after : {},
          change.path, children, relation);
        if (children.some(({edge}) => edge)) {
          for (const child of children) {
            result[child.edge ? 'relationships' : 'changed'].push({ ...child, id, beforeEntry: before, afterEntry: after });
          }
          continue;
        }
      }
      result[change.edge ? 'relationships' : 'changed'].push({ ...change, id, beforeEntry: before, afterEntry: after });
    }
  }
  for (const key of new Set([...Object.keys(baseline), ...Object.keys(comparison)])) {
    if (key !== 'components') fields(Object.hasOwn(baseline,key) ? baseline[key] : undefined,
      Object.hasOwn(comparison,key) ? comparison[key] : undefined, [key], result.document, () => undefined);
  }
  if (baseline.agent?.agent_id !== comparison.agent?.agent_id) issues.push('The selected files record different agent IDs.');
  return result;
}

export function reportedEvent(payload) {
  if (object(payload?.agbom)) return { type: 'agbom/snapshot', snapshot: payload.agbom, field: 'agbom' };
  if (object(payload?.full_snapshot) && !Object.hasOwn(payload, 'diff')) {
    return { type: 'agbom/changed', snapshot: payload.full_snapshot, field: 'full_snapshot' };
  }
  if (object(payload?.diff) && !Object.hasOwn(payload, 'full_snapshot') &&
      ['added', 'removed', 'changed'].some((key) => Array.isArray(payload.diff[key]))) {
    return { type: 'agbom/changed', diff: payload.diff, field: 'diff' };
  }
  return { type: 'Unrecognized ACS event payload' };
}

export function lifecyclePhases(captures, payloads) {
  const phases = new Map();
  for (const payload of payloads) {
    if (!object(payload)) continue;
    const {type, snapshot} = reportedEvent(payload);
    if (!snapshot || Object.hasOwn(payload, 'diff') ||
        (Object.hasOwn(payload, 'agbom') && Object.hasOwn(payload, 'full_snapshot'))) continue;
    const phase = type === 'agbom/changed' || payload.trigger === 'renegotiation' ? 'runtime' :
      payload.trigger === 'session_start' ? 'startup' : undefined;
    if (!phase) continue;
    const matches = [...captures].filter(([, capture]) => sameValue(capture, snapshot));
    if (matches.length !== 1) continue;
    const [id] = matches[0];
    if (!phases.has(id)) phases.set(id, new Set());
    phases.get(id).add(phase);
  }
  return phases;
}

export function corroborateDiff(diff, baseline, target) {
  const issues = [];
  if (!baseline || !target || baseline.agent?.agent_id === undefined || baseline.agent.agent_id !== target.agent?.agent_id) return false;
  const before = indexComponents(baseline.components, 'Baseline', issues);
  const after = indexComponents(target.components, 'Comparison', issues);
  if (issues.length) return false;
  const expected = new Map([...before.entries].map(([id, entry]) => [id, entry.value]));
  const affected = new Set();
  for (const operation of ['removed', 'changed', 'added']) {
    for (const entry of items(diff[operation])) {
      if (!object(entry) || typeof entry.id !== 'string' || affected.has(entry.id)) return false;
      affected.add(entry.id);
      if (operation === 'added') {
        if (expected.has(entry.id)) return false;
        expected.set(entry.id, entry);
      } else if (expected.get(entry.id)?.type !== entry.type) {
        return false;
      } else if (operation === 'removed') {
        expected.delete(entry.id);
      } else {
        if (!sameValue(expected.get(entry.id), entry.before) || entry.after?.id !== entry.id || entry.after?.type !== entry.type) return false;
        expected.set(entry.id, entry.after);
      }
    }
  }
  return expected.size === after.entries.size && [...expected].every(([id, value]) => sameValue(value, after.entries.get(id)?.value));
}
