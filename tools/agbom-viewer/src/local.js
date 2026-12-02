import { aibomDocumentLink, compareSnapshots, corroborateDiff, inspectModelIdentity, modelEntries,
  parseBomLink, reportedEvent, resolveReference, sameBomReference, sameValue } from './local-evidence.mjs';

const relationshipRules = rules.filter(({edge}) => edge);
const personal = new Map();
let groups = new Map();
let selectedPersonal;
const manualSelection = {};
const agentSelect = byId('local-agent');
const selector = byId('agbom');
const refreshButton = byId('refresh-inventories');
const refreshStatus = byId('inventory-refresh-status');
const personalMapping = createMappingControls('personal-', byId('personal-evidence'));
byId('personal-filters').append(personalMapping.root);

function fallbackCaptureNames(paths) {
  const parts = paths.map((path) => path.split('/'));
  return new Map(paths.map((path, i) => {
    const segments = parts[i];
    let depth = 1;
    const suffix = (parts) => parts.slice(-depth).join('/');
    while (depth < segments.length && parts.some((other) => other !== segments && suffix(other) === suffix(segments))) depth++;
    return [path, suffix(segments)];
  }));
}

function relationshipDelta(before, after, snapshot, action) {
  const remaining = new Map();
  for (const id of items(after)) {
    if (typeof id === 'string') remaining.set(id, (remaining.get(id) ?? 0) + 1);
  }
  return items(before).flatMap((id) => {
    if (typeof id !== 'string') return [];
    const count = remaining.get(id);
    if (count) {
      remaining.set(id, count - 1);
      return [];
    }
    const matches = snapshot.acsComponents.filter(({value}) => value.id === id);
    const name = componentReference(matches.length === 1 ? matches[0].value : undefined, id, false);
    return [{action, name}];
  });
}

function acsChanges(baseline, comparison) {
  const result = compareSnapshots(baseline.acs, comparison.acs, relationshipRules);
  const absent = {display: 'Absent'};
  const membership = (kind, entries, snapshot) => entries.map(({value, path}) => {
    const present = {...locate(snapshot.acs, path), display: 'Present'};
    return {kind, label: kind === 'added' ? 'Component added' : 'Component removed',
      subject: {id: value.id, name: componentReference(value, value.id)},
      before: kind === 'added' ? absent : present, after: kind === 'added' ? present : absent};
  });
  const field = (change, kind) => {
    const component = change.afterEntry?.value;
    const key = change.path.at(-1);
    const label = key === 'window_size' && change.path[0] === 'memory_store_fields' ? 'Memory window' : comparisonField(key, component);
    const side = (snapshot, entry, value) => {
      const path = [...(entry?.path ?? []), ...change.path];
      const info = {...locate(snapshot.acs, path), value};
      if (change.edge) {
        info.parent = locate(snapshot.acs, path.slice(0, -1));
        if (Array.isArray(value) && value.length) {
          info.names = referencedValues({value}, snapshot.acsComponents, 'id').names;
          info.display = value.length + (value.length === 1 ? ' reference' : ' references');
        }
      }
      return info;
    };
    const row = {kind, label, subject: component ? {id: change.id, name: componentReference(component, change.id)} : undefined,
      before: side(baseline, change.beforeEntry, change.before), after: side(comparison, change.afterEntry, change.after)};
    if (change.edge) {
      row.relationship = change.edge;
      row.delta = [...relationshipDelta(change.after, change.before, comparison, 'Added'),
        ...relationshipDelta(change.before, change.after, baseline, 'Removed')];
    }
    if (kind === 'document' && change.path.length === 1 && key === 'agbom_hash') {
      row.kind = 'hash';
      row.label = 'Snapshot hash changed';
    }
    return row;
  };
  return {issues: result.issues, rows: [
    ...membership('added', result.added, comparison),
    ...membership('removed', result.removed, baseline),
    ...result.changed.map((change) => field(change, 'field')),
    ...result.relationships.map((change) => field(change, 'relationship')),
    ...result.document.map((change) => field(change, 'document')),
  ]};
}

function manualComparison() {
  const host = byId('personal-comparison');
  const expanded = host.querySelector('details')?.open ?? false;
  const current = personal.get(selector.value);
  if (!current) return host.replaceChildren();
  if (!current.acs) {
    return host.replaceChildren(element('section', 'panel local-panel',
      element('h3', '', 'Compare snapshots'),
      element('p', 'muted', 'Choose two ACS captures for the same agent and, when recorded, session.'),
      captureFiles(current)));
  }
  const candidates = groups.get(agentSelect.value).captures.filter(({acs}) => acs);
  const note = candidates.some(({labelFile}) => labelFile)
    ? 'Capture labels come from capture-index.json when supplied. Other captures use filenames.'
    : 'Capture labels use filenames.';
  host.replaceChildren(snapshotComparison({current, candidates, ids: ['manual-baseline', 'manual-target'],
    state: manualSelection, expanded, source: 'ACS snapshots', compare: acsChanges, note}));
}

function eventEvidence(event, captures) {
  const {type, snapshot: inventory, diff, field} = reportedEvent(event.payload);
  const baseline = captures?.get(event.baseline);
  const target = captures?.get(event.capture);
  const title = type === 'agbom/changed' ? 'Reported by ACS change event' : type;
  const card = element('details', 'panel local-panel event-card', element('summary', '', title + ' · ' + (event.label ?? event.file)));
  const evidence = element('div');
  card.append(element('p', 'muted', event.synthetic ? 'Synthetic sample evidence' : 'Imported ACS event evidence', ' · ',
    element('code', '', event.file)), element('p', '', type), evidence);
  for (const key of ['trigger', 'reason', 'trigger_step_id']) {
    if (Object.hasOwn(event.payload, key)) addValue(evidence, { ...locate(event.payload, [key]), note: key });
  }
  if (inventory) {
    const matches = target && sameValue(inventory, target.acs);
    evidence.append(element('p', '', matches ? 'Embedded snapshot matches ' + target.acsFile :
      target ? 'Embedded snapshot differs from ' + target.acsFile : 'Embedded snapshot recorded by the event.'));
    addValue(evidence, locate(event.payload, [field]));
  }
  if (diff) {
    const matches = corroborateDiff(diff, baseline?.acs, target?.acs);
    evidence.append(element('p', '', matches ?
      'Reported component changes agree with ' + baseline.acsFile + ' and ' + target.acsFile + '.' :
      baseline && target ? 'The selected capture evidence does not corroborate the reported diff.' :
        'No associated baseline and resulting snapshot are available. The event supplies reported changes.'));
    for (const operation of ['added', 'removed', 'changed']) {
      evidence.append(element('h4', '', operation[0].toUpperCase() + operation.slice(1)));
      addValue(evidence, locate(event.payload, ['diff', operation]));
    }
  }
  if (!field) addValue(evidence, locate(event.payload, []));
  return card;
}

function modelAssociationCard(current, component, association, cdxRefs, copyConflict) {
  const {record, location, aibom} = association;
  // Pair the row with one CycloneDX model, trying three tiers in order: a
  // model whose link names the association's AIBOM entry, then a model whose
  // link points into this AIBOM's document, then the only CycloneDX model
  // with this ID. rowCdxModel pairs nothing when a tier leaves more than one
  // model, even identical copies, since a guess would credit the wrong file.
  // An ACS row keeps its verdict when other CycloneDX models share its ID:
  // the ACS component is the identity, and the CycloneDX model only fills
  // the fields it lacks.
  const entries = aibom ? modelEntries(aibom) : [];
  const aibomDocument = aibom ? aibomDocumentLink(aibom) : undefined;
  const resolve = (reference) => resolveReference(entries, reference, aibomDocument);
  const selected = typeof record.aibomComponentRef === 'string' && record.aibomComponentRef
    ? resolve(record.aibomComponentRef) : [];
  const refLinks = cdxRefs.map((ref) => ({ref, link: parseBomLink(ref.value)}));
  // Only a link into this AIBOM's document can pair, the same rule the verdict applies.
  const sameDocument = refLinks.filter(({link}) => aibomDocument && link && sameBomReference(link.document, aibomDocument));
  const sameEntry = sameDocument.filter(({link}) => resolve(link).some((entry) => selected.includes(entry)));
  // The same rule mappingComponents uses: typed as a model, or tagged as one.
  const models = current.cdxComponents.filter(({value}) => value.refId === component.value.id &&
      (value.type === 'machine-learning-model' || items(value.properties).some((p) => p?.name === 'acs:kind' && p.value === 'model')))
    .map(({value, path}) => ({cdxModel: value, modelPath: path}));
  const hit = rowCdxModel(component, sameEntry.length ? sameEntry.map(({ref}) => ref)
    : sameDocument.length ? sameDocument.map(({ref}) => ref) : models);
  // The verdict reads the paired model's links only, so another model's link
  // to a different entry cannot make the match ambiguous.
  const links = refLinks.flatMap(({ref, link}) => link ? [{...link, path: ref.path, cdxModel: ref.cdxModel}] : []);
  const pairedLinks = hit && links.some(({cdxModel}) => cdxModel === hit.cdxModel)
    ? links.filter(({cdxModel}) => cdxModel === hit.cdxModel) : links;
  const outcome = copyConflict ? { status: 'Insufficient evidence', detail: 'Resolve the AIBOM copy conflict before verifying model identity.' } :
    inspectModelIdentity(pairedModel(component, hit), association, pairedLinks.filter(({fragment}) => fragment !== undefined));
  const sources = {
    acs: {label: 'ACS AgBOM source', file: current.acsFile, prefix: component.path},
    association: {label: 'Association source', file: association.file, prefix: location},
    aibom: {label: 'AIBOM source', file: association.aibomFile},
    cdx: {label: 'CycloneDX AgBOM source', file: current.cdxFile},
  };
  const card = element('div', 'association-evidence',
    element('p', 'muted', 'Local inventory association'),
    element('p', '', record.recordType ?? 'User-supplied association'),
    element('strong', '', outcome.status));
  if (outcome.detail) card.append(element('p', '', outcome.detail));
  card.append(...identityEvidence(creditModelFacts(outcome.disagreements ?? [], component, hit), sources));
  const consumer = current.acsComponents.filter(({value}) => value.id === record.consumerId);
  const actor = record.consumerId && record.consumerId === current.acs?.agent?.agent_id ?
    {value: current.acs.agent.name ?? record.consumerId, path: '$.agent.agent_id'} :
    consumer.length === 1 ? {value: componentReference(consumer[0].value), path: consumer[0].path + '.id'} : undefined;
  const description = record.relationship ?? 'Consumer relationship unspecified';
  card.append(element('p', '', description, ' · ', actor?.value ?? (record.consumerId ? componentReference(undefined, record.consumerId) : 'Consumer not recorded')));
  if (actor) card.append(element('code', 'aibom-source path', actor.path));
  const aibomLink = aibomDocumentLink(aibom);
  if (aibom) {
    card.append(element('p', '', 'AIBOM document · CycloneDX ' + aibom.specVersion +
      (links.length && aibomLink ? '' : ' · BOM revision ' + (aibom.version ?? 'Not supplied'))));
    if (links.length && aibomLink && !copyConflict) {
      const matches = links.some(({document}) => sameBomReference(document, aibomLink));
      card.append(element('p', '', matches ?
        'The CycloneDX BOM-Link matches this document UUID and BOM revision.' : 'CycloneDX BOM-Link differs from this document UUID or BOM revision.'));
      if (!matches) {
        const failures = [
          ...links.map(({reference, path}) => ({source: 'cdx', label: 'BOM-Link', value: reference, path})),
          {source: 'aibom', label: 'Document serial number', value: aibom.serialNumber, path: ['serialNumber']},
          {source: 'aibom', label: 'BOM revision', value: aibom.version, path: ['version']},
        ];
        card.append(...identityEvidence(failures, sources));
      }
    }
  }
  const evidence = identityEvidence(additionalModelEvidence(aibom, outcome), sources);
  if (evidence.length) {
    card.append(element('details', 'identity-details', element('summary', '', 'Additional identity and association details'), ...evidence));
  }
  return card;
}

localModelEvidence = (current, component, cdxRefs, copyConflict) => {
  const matches = items(current.associations).filter(({record}) => record.modelId === component.value.id);
  if (!matches.length) return [];
  // Two model entries with this ID, in the ACS AgBOM or as standalone
  // CycloneDX rows, would each give its own verdict on one association.
  // Standalone rows are counted by the rule that makes them, mappingComponents.
  const sameId = component.acsAbsent
    ? mappingComponents(current).filter(({value, acsAbsent}) => acsAbsent && value.id === component.value.id && value.type === 'model')
    : current.acsComponents.filter(({value}) => value.id === component.value.id);
  // Any second entry with this ID makes it ambiguous, even an identical
  // copy, since each row reads its own links and could still disagree.
  if (sameId.length > 1) {
    return [element('p', 'diagnostics', 'Insufficient evidence · The association points to an ambiguous AgBOM model ID.')];
  }
  return matches.map((association) => modelAssociationCard(current, component, association, cdxRefs, copyConflict));
};

function selectPersonal() {
  const current = personal.get(selector.value);
  if (!current) return;
  const artifacts = byId('personal-artifacts');
  const notes = byId('inventory-notices');
  const children = [];
  if (current.cdx) {
    children.push(element('h3', '', 'CycloneDX AgBOM · ' + current.cdx.specVersion),
      sourceDisclosure('View CycloneDX JSON', current.cdxFile, current.cdxText, 'Imported CycloneDX JSON contents'));
  } else {
    children.push(element('p', 'muted explanation', [current.cdxFile, exportAvailability(current)].filter(Boolean).join(' · ')));
  }
  if (current.acs) {
    children.push(element('dl', 'inventory-summary',
      term('Agent name', dataText(current.acs.agent?.name)),
      term('Agent ID', dataText(current.acs.agent?.agent_id)),
      term('Agent version', dataText(current.acs.agent?.version)),
      ...(current.sessionId ? [term('Session ID', current.sessionId)] : []),
      term('Components', dataText(current.acs.components?.length)),
      term('AgBOM schema', dataText(current.acs.agbom_version))),
      sourceDisclosure('View ACS source inventory', current.acsFile, current.acsText, 'Imported ACS source JSON contents', 'ACS source'));
  } else {
    children.push(element('p', 'muted explanation', 'Standalone CycloneDX inventory · ' + (current.agentName ?? current.agentId ?? current.label)));
  }
  artifacts.replaceChildren(...children);
  const issues = inspectInventory(current);
  notes.replaceChildren(...(issues.length ? [
    element('details', 'diagnostics', element('summary', '', 'Inventory evidence notices (' + issues.length + ')'),
      element('ul', '', ...issues.map((issue) => element('li', '', issue))))] : []));
  personalMapping.show(current);
}

function showPersonal() {
  if (selectedPersonal !== selector.value) {
    manualSelection.baseline = undefined;
    manualSelection.comparison = undefined;
  }
  selectedPersonal = selector.value;
  selectPersonal();
  manualComparison();
}

function populate(result) {
  const previousAgent = agentSelect.value;
  personal.clear();
  const paths = [...new Set(result.inventories.map(({acsFile, cdxFile}) => acsFile ?? cdxFile))];
  const filenames = fallbackCaptureNames(paths);
  for (const files of result.inventories) {
    const filename = filenames.get(files.acsFile ?? files.cdxFile);
    const multiple = !files.acsFile && result.inventories.some((other) =>
      other !== files && !other.acsFile && other.cdxFile === files.cdxFile);
    const label = files.acsFile && files.label ? files.label :
      filename + (multiple ? ' · Inventory ' + (files.inventoryIndex + 1) : '');
    const current = snapshot(label, { ...files, aiboms: result.aiboms });
    personal.set(files.id, current);
  }
  groups = captureGroups(personal.values());
  if (result.scenario) {
    const captures = result.scenario.captures.map((files) => snapshot(files.label, files));
    const byId = new Map(captures.map((capture) => [capture.id, capture]));
    registerUseCase('developer', {
      title: 'Developer-support assistant',
      description: [
        'The assistant registers an organization-hosted triage model at session start. An internal MCP server later exposes a code-review tool.',
        'The companion deployment record identifies the separately hosted backend model. The MCP listing supplies evidence for tool exposure.',
      ],
      captures,
      renderEvents(current, baseline, comparison) {
        const selected = new Set([current.id, baseline.id, comparison.id]);
        const events = result.scenario.events.filter(({capture}) => selected.has(capture));
        return [element('section', 'stage-events', element('h3', '', 'ACS event evidence'),
          ...events.map((event) => eventEvidence(event, byId)))];
      },
    });
  }
  agentOptions(agentSelect, groups, previousAgent);
  captureOptions(selector, groups.get(agentSelect.value)?.captures ?? [], selectedPersonal);
  byId('personal-inspector').hidden = !groups.size;
  byId('local-empty').hidden = groups.size > 0;
  const notices = byId('local-notices');
  notices.replaceChildren();
  if (result.notices.length) {
    const details = element('details', '', element('summary', '', 'Local data notices (' + result.notices.length + ')'),
      element('ul', '', ...result.notices.map((note) => element('li', '', note))));
    details.open = result.limitReached || !groups.size;
    notices.append(details);
  }
  if (result.scenarioIssue) notices.append(element('p', 'muted', 'Developer-support evidence unavailable · ' + result.scenarioIssue));
  showPersonal();
  byId('personal-events').replaceChildren(...result.events.map((event) => eventEvidence(event)));
}

async function refresh(showStatus = false) {
  if (refreshButton.disabled) return;
  refreshButton.disabled = true;
  if (showStatus) refreshStatus.textContent = 'Refreshing local inventory…';
  try {
    const response = await fetch('./api/agbom', { cache: 'no-store' });
    if (!response.ok) throw new Error('HTTP ' + response.status);
    populate(await response.json());
    if (showStatus) refreshStatus.textContent = 'Local inventory refreshed.';
  } catch (error) {
    if (showStatus) refreshStatus.textContent = 'Local inventory refresh failed.';
    byId('local-notices').textContent = 'Local inventory discovery unavailable. ' + error.message;
  } finally {
    refreshButton.disabled = false;
  }
}

refreshButton.addEventListener('click', () => refresh(true));
agentSelect.addEventListener('change', () => {
  captureOptions(selector, groups.get(agentSelect.value).captures, undefined);
  showPersonal();
});
selector.addEventListener('change', showPersonal);
refresh();
