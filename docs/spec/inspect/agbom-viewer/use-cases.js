const compareCycloneDx = (() => {
  const items = (value) => Array.isArray(value) ? value : [];
  const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

  const blueprintTypes = ['aggregates', 'associates', 'composes', 'contains', 'dependsOn', 'generalizes', 'realizes', 'serves'];

  function cycloneDxRelationships(bom, paths) {
    const edges = new Map();
    function add(source, type, targets, path) {
      if (typeof source !== 'string' || typeof type !== 'string') return;
      for (const [i, target] of items(targets).entries()) {
        if (typeof target !== 'string') continue;
        const edge = { source, type, target };
        edges.set(JSON.stringify([source, type, target]), edge);
        paths.set(edge, [...path, i]);
      }
    }
    for (const [i, blueprint] of items(bom.blueprints).entries()) {
      for (const [j, relationship] of items(blueprint?.relationships).entries()) {
        const path = ['blueprints', i, 'relationships', j];
        for (const type of blueprintTypes) add(relationship?.ref, type, relationship?.[type], [...path, type]);
        for (const [k, entry] of items(relationship?.custom).entries()) {
          add(relationship.ref, entry?.type, entry?.targets, [...path, 'custom', k, 'targets']);
        }
      }
    }
    for (const [i, dependency] of items(bom.dependencies).entries()) {
      for (const type of ['dependsOn', 'provides']) add(dependency?.ref, type, dependency?.[type], ['dependencies', i, type]);
    }
    return edges;
  }

  function cycloneDxComponents(bom, side, issues, paths) {
    const entries = new Map();
    const ambiguous = new Set();
    function visit(component, path) {
      if (!object(component)) return;
      const { refId } = component;
      if (typeof refId !== 'string') {
        issues.push(side + ' · ' + (component.name ?? 'Component') + ' has no reference ID.');
      } else if (entries.has(refId)) {
        ambiguous.add(refId);
      } else {
        entries.set(refId, component);
        paths.set(component, path);
      }
      for (const [i, child] of items(component.components).entries()) visit(child, [...path, 'components', i]);
    }
    for (const [i, inventory] of items(bom.inventories).entries()) {
      const path = ['inventories', i];
      visit(inventory?.subject, [...path, 'subject']);
      for (const [j, component] of items(inventory?.components).entries()) visit(component, [...path, 'components', j]);
    }
    for (const id of ambiguous) issues.push(side + ' · Ambiguous reference ID ' + JSON.stringify(id) + '.');
    return { entries, ambiguous };
  }

  function unorderedKey(value) {
    if (Array.isArray(value)) return '[' + value.map(unorderedKey).sort().join(',') + ']';
    if (object(value)) {
      return '{' + Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + unorderedKey(value[key])).join(',') + '}';
    }
    return JSON.stringify(value);
  }

  function compareCycloneDx(baseline, selected) {
    const issues = [];
    const beforePaths = new Map();
    const afterPaths = new Map();
    const left = cycloneDxComponents(baseline, 'Baseline', issues, beforePaths);
    const right = cycloneDxComponents(selected, 'Comparison', issues, afterPaths);
    const rows = [];
    for (const id of new Set([...left.entries.keys(), ...right.entries.keys()])) {
      if (left.ambiguous.has(id) || right.ambiguous.has(id)) continue;
      const before = left.entries.get(id);
      const after = right.entries.get(id);
      if (!before || !after) {
        rows.push({ kind: before ? 'Component removed' : 'Component added', id, before, after });
        continue;
      }
      for (const field of new Set([...Object.keys(before), ...Object.keys(after)])) {
        // Nested components have their own refId and are compared independently.
        if (field === 'components' || unorderedKey(before[field]) === unorderedKey(after[field])) continue;
        rows.push({ kind: 'Component field changed', id, field, before: before[field], after: after[field] });
      }
    }
    const beforeEdges = cycloneDxRelationships(baseline, beforePaths);
    const afterEdges = cycloneDxRelationships(selected, afterPaths);
    for (const [key, edge] of afterEdges) {
      if (!beforeEdges.has(key)) rows.push({ kind: 'Relationship added', after: edge });
    }
    for (const [key, edge] of beforeEdges) {
      if (!afterEdges.has(key)) rows.push({ kind: 'Relationship removed', before: edge });
    }
    return { rows, issues, beforeComponents: left.entries, afterComponents: right.entries, beforePaths, afterPaths };
  }
  return compareCycloneDx;
})();

if (typeof module === 'object') module.exports = compareCycloneDx;

function control(label, id, callback) {
  const select = element('select');
  select.id = id;
  select.addEventListener('change', () => callback(select.value));
  const name = element('label', '', label);
  name.htmlFor = id;
  return element('div', 'select-field', name, select);
}

function comparisonField(field, component) {
  if (field === 'version' && componentKind(component ?? {}) === 'Model') return 'Model revision';
  return Object.hasOwn(titles, field) ? titles[field] :
    field.replace(/^.|_/g, (match) => match === '_' ? ' ' : match.toUpperCase());
}

function comparisonValues(row) {
  const before = row.before.value;
  const after = row.after.value;
  const pathSegments = (typeof before === 'string' && typeof after === 'string') ? changedPathSegments(before, after) : [];
  return [row.before, row.after].map(({value, display}) => {
    if (display) return element('span', '', display);
    if (value === undefined) return element('span', 'muted', 'Field omitted');
    if (row.kind === 'hash') return element('span', '', 'Recorded hash');
    if (Array.isArray(value)) return element('span', '', value.length ? value.length + ' entries' : 'Empty list []');
    if (value && typeof value === 'object') return element('span', '', Object.keys(value).length ? 'Object' : 'Empty object {}');
    const quotes = typeof value === 'string' && (typeof before !== typeof after || value === '' || value.trim() !== value);
    const text = quotes ? JSON.stringify(value) : dataText(value);
    if (text.length > 120) return element('span', 'muted', 'Text · ' + text.length + ' characters');
    if (!pathSegments.length || quotes) return element('code', '', text);
    const [start, end] = pathSegments;
    const boundary = text.length - end;
    const segment = text.slice(start, boundary);
    return element('code', '', text.slice(0, start),
      ...(segment ? [element('mark', 'changed-segment', segment)] : []), text.slice(boundary));
  });
}

function changedPathSegments(before, after) {
  if (!/[\\/]/.test(before) || !/[\\/]/.test(after)) return [];
  const shortest = Math.min(before.length, after.length);
  let start = 0;
  while (start < shortest && before[start] === after[start]) start++;
  let end = 0;
  while (end < shortest - start && before.at(-1 - end) === after.at(-1 - end)) end++;
  return Math.max(before.length, after.length) - start - end <= 24 ? [start, end] : [];
}

function changeDetails(row) {
  const evidence = (side, label) => {
    const block = element('div', '', element('strong', '', label));
    if (side.parent) {
      block.append(element('div', 'muted', 'Parent block ', element('code', 'path', side.parent.path)));
      const value = side.parent.value;
      if (value !== undefined && (value === null || typeof value !== 'object' || Array.isArray(value))) addValue(block, {value});
    }
    if (side.names?.length) {
      block.append(element('ul', 'reference-names', ...side.names.map((name) => element('li', '', name))));
    }
    addValue(block, { value: side.value, path: side.path, note: side.value === undefined && side.display ? side.display : undefined });
    return block;
  };
  const details = technicalDetails(element('div', 'change-pair', evidence(row.before, 'Baseline'), evidence(row.after, 'Comparison')));
  if (row.subject?.id || row.relationship) {
    const facts = element('dl', 'relationship-ids');
    if (row.subject?.id) facts.append(term('Component ID', element('code', '', row.subject.id)));
    if (row.relationship) facts.append(term('Relationship type', element('code', '', row.relationship)));
    details.append(facts);
  }
  return details;
}

function changeDelta(row) {
  return element('ul', 'relationship-delta', ...row.delta.map(({action, name}) =>
    element('li', '', element('strong', '', action + ': '), name)));
}

function captureHeading(capture, role) {
  return element('div', 'snapshot-name', element('strong', '', role), element('span', '', capture.label));
}

function captureFiles(baseline, comparison) {
  const metadata = (capture, role) => {
    const list = element('dl', 'capture-metadata');
    const recorded = capture.acs?.generated_at;
    const hasRecordedTime = typeof recorded === 'string' && Number.isFinite(Date.parse(recorded));
    const modified = !hasRecordedTime && Number.isFinite(capture.captureTime)
      ? new Date(capture.captureTime).toISOString() : undefined;
    for (const [label, value] of [
      ['ACS snapshot', capture.acsFile], ['CycloneDX artifact', capture.cdxFile],
      ['Recorded creation time', recorded], ['File modification time', modified],
      ['Agent ID', capture.agentId], ['Session ID', capture.sessionId],
      ['Label source', capture.labelFile], ['Snapshot hash', capture.acs?.agbom_hash],
    ]) {
      if (value !== undefined) list.append(term(label, element('code', '', dataText(value))));
    }
    return element('div', '', captureHeading(capture, role), list);
  };
  const entries = comparison
    ? [metadata(baseline, 'Baseline'), metadata(comparison, 'Comparison')]
    : [metadata(baseline, baseline.acs ? 'ACS Capture' : 'Inventory')];
  return element('details', 'technical-details snapshot-files',
    element('summary', '', 'Files and capture metadata'), element('div', 'change-pair', ...entries));
}

function comparisonMatrix(rows, baseline, comparison) {
  const column = (...children) => {
    const node = element('th', '', ...children);
    node.scope = 'col';
    return node;
  };
  const headers = element('thead', '', element('tr', '', column('Change'),
    column(captureHeading(baseline, 'Baseline')), column(captureHeading(comparison, 'Comparison'))));
  const body = rows.map((row) => {
    const title = element('th', 'field-title', element('strong', '', row.label));
    title.scope = 'row';
    if (row.subject) title.append(element('span', 'row-subject', row.subject.name));
    if (row.delta?.length) title.append(changeDelta(row));
    title.append(changeDetails(row));
    const [before, after] = comparisonValues(row);
    const cell = (role, value) => element('td', 'cell',
      element('span', 'format-mobile', role), value);
    return element('tr', 'snapshot-change', title, cell('Baseline', before), cell('Comparison', after));
  });
  return element('table', 'matrix snapshot-matrix',
    element('caption', '', 'Snapshot matrix'), headers, element('tbody', '', ...body));
}

function comparisonBrief(rows, baseline, comparison) {
  const groups = new Map();
  for (const row of rows) {
    const id = row.subject?.id;
    if (!groups.has(id)) groups.set(id, {name: row.subject?.name ?? 'Document and agent', rows: []});
    groups.get(id).rows.push(row);
  }
  const sections = [...groups.values()].map(({name, rows}) => element('section', 'brief-group',
    element('h4', '', name),
    ...rows.map((row) => {
      const [before, after] = comparisonValues(row);
      const change = row.kind === 'field' || row.kind === 'document' || row.kind === 'relationship' && !row.delta?.length ?
        element('p', 'value-transition', element('strong', '', row.label + ': '), before, ' → ', after) :
        element('p', '', element('strong', '', row.label));
      const item = element('div', 'snapshot-change', change);
      if (row.delta?.length) item.append(changeDelta(row));
      item.append(changeDetails(row));
      return item;
    })));
  return element('section', 'change-brief', element('h3', '', 'Change brief'),
    element('div', 'brief-captures', captureHeading(baseline, 'Baseline'), captureHeading(comparison, 'Comparison')),
    ...sections);
}

function comparisonSummary(rows, includeDocument) {
  const metrics = [
    ['added', 'Added components'], ['removed', 'Removed components'],
    ['field', 'Changed component fields'], ['relationship', 'Changed typed relationships'],
  ];
  if (includeDocument) metrics.push(['document', 'Document metadata and agent fields']);
  const summary = element('ul', 'comparison-summary', ...metrics.map(([kind, label]) => {
    const count = rows.filter((row) => row.kind === kind || kind === 'document' && row.kind === 'hash').length;
    return element('li', kind, label + ' (' + count + ')');
  }));
  summary.setAttribute('aria-label', 'Change summary');
  return summary;
}

function snapshotComparison({current, candidates, ids, state, expanded, source, compare, note, onPairChange}) {
  const isAcs = source === 'ACS snapshots';
  const {captures, baseline, comparison} = comparisonSelection(current, candidates, state.baseline, state.comparison);
  const baselineControl = control('Baseline', ids[0], updatePair);
  const comparisonControl = control('Comparison', ids[1], updatePair);
  const baselineSelect = baselineControl.querySelector('select');
  const comparisonSelect = comparisonControl.querySelector('select');
  captureOptions(baselineSelect, captures, baseline.id);
  captureOptions(comparisonSelect, captures, comparison.id);
  const swap = element('button', 'comparison-button', 'Swap snapshots');
  swap.type = 'button';
  const matrix = element('button', 'comparison-button', 'Matrix');
  const brief = element('button', 'comparison-button', 'Change brief');
  const modes = element('div', 'comparison-modes', matrix, brief);
  modes.setAttribute('role', 'group');
  modes.setAttribute('aria-label', 'Comparison layout');
  for (const [button, layout] of [[matrix, 'matrix'], [brief, 'brief']]) {
    button.type = 'button';
    button.addEventListener('click', () => {
      state.layout = layout;
      renderLayout();
    });
  }

  const result = element('div', 'comparison-results');
  const layout = element('div', 'comparison-layout');
  let before, after, rows;
  function renderLayout() {
    matrix.setAttribute('aria-pressed', String(state.layout !== 'brief'));
    brief.setAttribute('aria-pressed', String(state.layout === 'brief'));
    if (rows?.length) layout.replaceChildren(state.layout === 'brief' ?
      comparisonBrief(rows, before, after) : comparisonMatrix(rows, before, after));
  }
  function renderPair() {
    before = captures.find(({id}) => id === baselineSelect.value);
    after = captures.find(({id}) => id === comparisonSelect.value);
    const incompatible = !compatibleSessions(before, after);
    swap.disabled = before === after || incompatible;
    const diff = incompatible ? {message: 'Select captures with matching session IDs or a capture without a session ID.'} :
      before === after ? undefined : compare(before, after);
    rows = diff?.rows;
    modes.hidden = !rows?.length;
    layout.replaceChildren();
    if (diff?.message || !rows) {
      const message = diff?.message ?? (captures.length === 1 ?
        (isAcs ? 'A second ACS capture in this scope is required.' : 'A second capture in this scope is required.') :
        'Select two different captures to see changes.');
      result.replaceChildren(element('p', 'muted', message), captureFiles(before, before === after ? undefined : after));
    } else {
      result.replaceChildren(comparisonSummary(rows, isAcs));
      if (diff.issues.length) result.append(element('ul', 'local-evidence', ...diff.issues.map((issue) => element('li', '', issue))));
      if (!rows.length) result.append(element('p', 'muted', 'No differences found.'));
      result.append(captureFiles(before, after), layout);
    }
    renderLayout();
    onPairChange?.(before, after);
  }
  function updatePair() {
    state.baseline = baselineSelect.value;
    state.comparison = comparisonSelect.value;
    renderPair();
  }
  swap.addEventListener('click', () => {
    [baselineSelect.value, comparisonSelect.value] = [comparisonSelect.value, baselineSelect.value];
    updatePair();
  });
  const panel = element('details', 'panel comparison snapshot-comparison',
    element('summary', '', 'Compare snapshots'),
    element('div', 'snapshot-comparison-body',
      element('p', 'comparison-source', 'Compared using ' + source),
      note ? element('p', 'muted', note) : '',
      element('div', 'change-controls', baselineControl, comparisonControl),
      element('div', 'comparison-actions', swap, modes), result));
  panel.open = expanded;
  renderPair();
  return panel;
}

function sourceDisclosure(title, file, source, ariaLabel, fileRole) {
  const disclosure = element('details', 'panel source-disclosure', element('summary', '', title));
  if (file) {
    const filename = element('code', 'artifact-filename', file);
    disclosure.append(fileRole ? element('dl', 'artifact-source', term(fileRole, filename)) : filename);
  }
  const pre = element('pre');
  pre.tabIndex = 0;
  pre.setAttribute('aria-label', ariaLabel);
  disclosure.append(pre);
  disclosure.addEventListener('toggle', () => {
    if (disclosure.open && !pre.hasChildNodes()) renderJson(pre, source);
  });
  return disclosure;
}

function stageArtifacts(current) {
  const artifact = element('section', 'stage-artifacts', element('h3', '', 'CycloneDX AgBOM'));
  if (current.cdx) {
    const filename = element('code', 'artifact-filename', current.cdxFile);
    artifact.append(element('dl', '', term(current.role === 'ledger' ? 'CycloneDX sample' : 'CycloneDX artifact', filename)),
      element('span', 'muted', 'Declared specVersion ' + current.cdx.specVersion),
      sourceDisclosure('View CycloneDX JSON', undefined, current.cdxText, 'Stage CycloneDX JSON contents'));
  } else {
    artifact.append(element('p', 'muted', 'CycloneDX artifact unavailable'));
  }
  artifact.append(element('p', 'muted explanation',
    'ACS records the agent’s components and relationships for this stage. The CycloneDX AgBOM represents that inventory in CycloneDX 2.0-dev. Open the ACS source inventory to see where the mapped values came from.'),
    sourceDisclosure('View ACS source inventory', current.acsFile, current.acsText, 'Stage ACS source JSON contents', 'ACS source'));
  return artifact;
}

function cycloneDxChanges(baseline, comparison) {
  if (!baseline.cdx || !comparison.cdx) {
    return {message: 'Both captures need a CycloneDX artifact for comparison.'};
  }
  const diff = compareCycloneDx(baseline.cdx, comparison.cdx);
  const rows = diff.rows.map((row) => {
    if (row.field !== undefined) {
      const component = diff.afterComponents.get(row.id);
      const field = (side, snapshot, components, paths) => ({
        ...locate(snapshot.cdx, [...paths.get(components.get(row.id)), row.field]), value: row[side],
      });
      return {kind: 'field', label: comparisonField(row.field, component),
        subject: {id: row.id, name: componentReference(component, row.id)},
        before: field('before', baseline, diff.beforeComponents, diff.beforePaths),
        after: field('after', comparison, diff.afterComponents, diff.afterPaths)};
    }
    const added = row.after !== undefined;
    const present = added ? row.after : row.before;
    const paths = added ? diff.afterPaths : diff.beforePaths;
    const side = {path: locate(undefined, paths.get(present)).path};
    const absent = {display: 'Absent'};
    const components = added ? diff.afterComponents : diff.beforeComponents;
    if (row.id !== undefined) {
      side.value = present;
      side.display = 'Present';
      return {kind: added ? 'added' : 'removed', label: row.kind,
        subject: {id: row.id, name: componentReference(present, row.id)},
        before: added ? absent : side, after: added ? side : absent};
    }
    const {source, target, type} = present;
    const name = componentReference(components.get(target), target, false);
    side.value = target;
    side.display = name;
    return {kind: 'relationship', label: row.kind, subject: {id: source, name: componentReference(components.get(source), source)},
      relationship: type, delta: [{action: added ? 'Added' : 'Removed', name}],
      before: added ? absent : side, after: added ? side : absent};
  });
  return {rows, issues: diff.issues};
}

const useCases = new Map();
const caseSelect = byId('use-case-choice');
const scenarioCapture = byId('scenario-capture');
const stageEvidence = element('div', 'stage-evidence');
const stageMapping = createMappingControls('investigation-', stageEvidence);
let useCaseId = 'ledger';
let selectedStage;
const scenarioComparisonSelection = {};

function registerUseCase(id, useCase) {
  for (const key of useCases.keys()) if (key === id || key.startsWith(id + '/')) useCases.delete(key);
  const groups = captureGroups(useCase.captures);
  for (const [key, group] of groups) {
    useCases.set(groups.size === 1 ? id : id + '/' + key,
      { ...useCase, captures: group.captures, label: groups.size === 1 ? useCase.title : group.label });
  }
  agentOptions(caseSelect, useCases, useCaseId);
  useCaseId = caseSelect.value;
  if (!byId('use-case').hidden) renderUseCase();
}

let sampleComparisonCapture;
const sampleComparisonSelection = {};
showSampleComparison = function renderSampleComparison() {
  const host = byId('sample-comparison');
  if (sampleComparisonCapture !== selectedSample.id) {
    sampleComparisonSelection.baseline = undefined;
    sampleComparisonSelection.comparison = undefined;
  }
  sampleComparisonCapture = selectedSample.id;
  host.replaceChildren(snapshotComparison({
    current: selectedSample, candidates: sampleGroups.get(sampleAgent.value).captures,
    ids: ['sample-baseline', 'sample-target'], state: sampleComparisonSelection,
    expanded: host.querySelector('details')?.open ?? false,
    source: 'CycloneDX artifacts', compare: cycloneDxChanges, note: 'Capture labels come from the bundled example index.',
  }));
};
showSampleComparison();

function selectStage(id) {
  selectedStage = id;
  scenarioComparisonSelection.baseline = undefined;
  scenarioComparisonSelection.comparison = undefined;
  renderUseCase();
}

function renderUseCase() {
  const useCase = useCases.get(useCaseId);
  if (!useCase?.captures.length) return;
  const captures = useCase.captures;
  const current = captures.find(({id}) => id === selectedStage) ?? captures[0];
  selectedStage = current.id;
  captureOptions(scenarioCapture, captures, current.id);
  const expanded = byId('scenario-content').querySelector('.snapshot-comparison')?.open ?? false;
  byId('case-context').replaceChildren(element('h3', '', useCase.title),
    ...useCase.description.map((paragraph) => element('p', '', paragraph)));
  if (current.intent) byId('case-context').append(element('p', '', current.intent));
  const events = element('div');
  const comparisonSection = snapshotComparison({
    current, candidates: captures, ids: ['scenario-baseline', 'scenario-target'], state: scenarioComparisonSelection, expanded,
    source: 'CycloneDX artifacts', compare: cycloneDxChanges, note: 'Capture labels come from the scenario.',
    onPairChange: useCase.renderEvents && ((baseline, comparison) =>
      events.replaceChildren(...useCase.renderEvents(current, baseline, comparison))),
  });
  const investigation = element('section', 'stage-investigation',
    element('h3', '', 'Investigate this stage · ' + current.label), stageMapping.root, stageEvidence);
  stageMapping.show(current);
  byId('scenario-content').replaceChildren(comparisonSection, stageArtifacts(current), investigation);
  if (useCase.renderEvents) byId('scenario-content').append(events);
}

registerUseCase('ledger', {
  title: 'Ledger assistant',
  description: ['This finance assistant can read an account balance at Startup. After tool discovery, the Ledger MCP server also exposes a tool for searching ledger entries.'],
  captures: [...bundled.values()].filter(({role}) => role === 'ledger'),
});
registerUseCase('filings', {
  title: 'Financial Filings Review Assistant',
  description: [
    'This simulated assistant reads filing excerpts through an MCP tool and classifies the tone of the text with FinBERT. Compare its startup inventory with the inventory after a model update.',
    'The later upstream commit adds a Safetensors artifact. The publisher reports equivalent model outputs for the conversion. Open each model AIBOM to inspect its pinned source revision.',
  ],
  captures: [...bundled.values()].filter(({role}) => role === 'filings'),
});
caseSelect.addEventListener('change', () => {
  useCaseId = caseSelect.value;
  selectStage(undefined);
});
scenarioCapture.addEventListener('change', () => selectStage(scenarioCapture.value));
showUseCase = () => {
  if (!byId('scenario-content').hasChildNodes()) renderUseCase();
};
