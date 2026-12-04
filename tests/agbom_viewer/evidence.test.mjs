import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { test } from 'node:test';
import vm from 'node:vm';
import { buildPublicData, publicDir, root } from '../../tools/agbom-viewer/build.mjs';
import { aibomReferenceKey, compareSnapshots, corroborateDiff, inspectModelIdentity, modelEntries, parseBomLink, reportedEvent, sameBomReference } from '../../tools/agbom-viewer/src/local-evidence.mjs';
import { assertPairSemantics, assertRuleBindings } from './mapping-semantics.mjs';
import { canonicalHash, mappingPairs, mappingRules } from './mapping-support.mjs';

const text = (path) => readFile(join(root, path), 'utf8');
const json = async (path) => JSON.parse(await text(path));
const publicText = (path) => readFile(join(publicDir, path), 'utf8');
const example = async (path) => JSON.parse(await publicText('examples/' + path));
const scenario = 'data/examples/developer-support/';

test('54 unique links survive reordering the CSV', async () => {
  const csv = await text('data/mapping.csv');
  const rules = await mappingRules(csv);
  const [header, ...rows] = csv.trimEnd().split(/\r?\n/);
  const reversed = await mappingRules([header, ...rows.reverse()].join('\n'));
  assert.equal(new Set(rules.map(({id}) => id)).size, 54);
  assert.ok(rules.every(({id}) => /^AG-\d{3}$/.test(id)));
  assert.equal(rules.find(({id}) => id === 'AG-030').field, 'args');
  assert.equal(rules.map(({id}) => id).join(' '), reversed.map(({id}) => id).reverse().join(' '));
});

test('shipped example pairs preserve source facts for all 54 mapping rules', async (t) => {
  const [rules, pairs] = await Promise.all([mappingRules(), mappingPairs()]);
  const ids = Array.from(rules, ({ id }) => id).sort();
  t.diagnostic('Mapping rule inventory (' + ids.length + '): ' + ids.join(', '));
  assertRuleBindings(rules);
  const covered = new Set();
  const coverageByExport = new Map();
  for (const pair of pairs) {
    const pairCoverage = new Set();
    assertPairSemantics(pair, canonicalHash, pairCoverage);
    coverageByExport.set(basename(pair.cdxFile), pairCoverage);
    for (const id of pairCoverage) covered.add(id);
  }
  const uncovered = ids.filter((id) => !covered.has(id));
  t.diagnostic('Shipped example coverage (' + covered.size + '/' + ids.length + '): ' + [...covered].sort().join(', '));
  t.diagnostic('Uncovered mapping rule IDs: ' + (uncovered.join(', ') || 'none'));
  assert.deepEqual([...covered].sort(), ids, 'Each mapping rule must have an independently asserted example value');
  for (const { id, 'Positive fixture': exportName } of rules) {
    assert.ok(coverageByExport.get(exportName)?.has(id), id + ' must be covered by its listed export ' + exportName);
  }
});

test('comparison uses stable IDs and typed relationships and preserves value distinctions', async () => {
  const relationshipRules = await mappingRules(await text('data/mapping.csv'));
  const make = (components) => ({ agent: { agent_id: 'agent' }, components });
  const model = { id: 'model', type: 'model', version: '1', args: { ordered: [true, false], missing: '' } };
  const server = { id: 'server', type: 'mcp_server', mcp_server_fields: { tools: ['a', 'b'] } };
  const reordered = { ...server, mcp_server_fields: { tools: ['b', 'a'] } };
  const reorder = compareSnapshots(make([model, server]), make([reordered, model]), relationshipRules);
  for (const changes of Object.values(reorder)) assert.equal(changes.length, 0);
  const other = { ...model, version: '2', args: { ordered: [false, true], missing: null, value: 0 } };
  const result = compareSnapshots(make([model, { id: 'server', type: 'mcp_server' }]),
    make([other, { ...server, mcp_server_fields: { tools: [] } }, {id:'tool', type:'tool'}]), relationshipRules);
  assert.equal(result.added[0].value.id, 'tool');
  assert.equal(result.changed.find(({path}) => path.join('.') === 'version').after, '2');
  assert.deepEqual(result.changed.find(({path}) => path.join('.') === 'args.ordered').after, [false, true]);
  assert.equal(result.changed.find(({path}) => path.join('.') === 'args.missing').before, '');
  assert.equal(result.changed.find(({path}) => path.join('.') === 'args.missing').after, null);
  assert.equal(result.changed.find(({path}) => path.join('.') === 'args.value').after, 0);
  assert.equal(result.relationships[0].before, undefined);
  assert.deepEqual(result.relationships[0].after, []);
  const duplicate = compareSnapshots(make([model, model]), make([other]), relationshipRules);
  assert.match(duplicate.issues[0], /Ambiguous component ID/);
  assert.equal(duplicate.changed.length, 0);
});

test('adding or removing a relationship block counts only its changed fields and relationships', async () => {
  const rules = await mappingRules(await text('data/mapping.csv'));
  const capability = { id: 'capability', type: 'agent_capability' };
  const snapshot = (component) => ({ agent: { agent_id: 'agent' }, components: [component] });
  const absent = snapshot(capability);
  const present = snapshot({ ...capability, agent_capability_fields: { description: 'Reports', tools: ['report'], a2a_peers: [] } });
  const summarize = (changes) => changes.map(({ path, edge, before, after }) => [path.join('.'), edge, before, after]);
  const added = compareSnapshots(absent, present, rules);
  assert.deepEqual(summarize(added.changed), [['agent_capability_fields.description', undefined, undefined, 'Reports']]);
  assert.deepEqual(summarize(added.relationships), [
    ['agent_capability_fields.tools', 'acs:uses-tool', undefined, ['report']],
    ['agent_capability_fields.a2a_peers', 'acs:uses-peer', undefined, []],
  ]);
  const removed = compareSnapshots(present, absent, rules);
  const reverse = (changes) => summarize(changes).map(([path, edge, before, after]) => [path, edge, after, before]);
  assert.deepEqual(summarize(removed.changed), reverse(added.changed));
  assert.deepEqual(summarize(removed.relationships), reverse(added.relationships));
});

test('CycloneDX stage diff compares stable references, typed edges and order-insensitive fields', async () => {
  const src = await publicText('use-cases.js');
  const comparison = src.slice(0, src.indexOf('function control'));
  const compareCycloneDx = vm.runInThisContext('(() => {\n' + comparison + '\nreturn compareCycloneDx;\n})()');
  const startup = await example('example-ledger-agent_startup.cdx.json');
  const discovery = await example('example-ledger-agent_after-discovery.cdx.json');
  const forward = compareCycloneDx(startup, discovery);
  assert.deepEqual(forward.issues, []);
  assert.deepEqual(forward.rows.map(({kind}) => kind).sort(), ['Component added', 'Relationship added']);
  const added = forward.rows.find(({kind}) => kind === 'Component added');
  const edge = forward.rows.find(({kind}) => kind === 'Relationship added');
  assert.equal(added.before, undefined);
  assert.equal(added.after.name, 'Search');
  assert.equal(added.after.refId, 'search-tool');
  assert.deepEqual(edge.after, { source: 'ledger-mcp-server', type: 'acs:exposes-tool', target: 'search-tool' });
  assert.deepEqual(startup.inventories[0].components.map(({refId}) => refId), ['m', 'ledger-mcp-server', 'balance-tool']);
  assert.deepEqual(discovery.inventories[0].components.slice(0, 3).map(({refId}) => refId),
    startup.inventories[0].components.map(({refId}) => refId));
  const reverse = compareCycloneDx(discovery, startup);
  assert.deepEqual(reverse.rows.map(({kind}) => kind).sort(), ['Component removed', 'Relationship removed']);
  const reorder = structuredClone(discovery);
  reorder.inventories[0].components.reverse();
  for (const component of reorder.inventories[0].components) component.properties?.reverse();
  reorder.blueprints[0].relationships[0].custom[0].targets.reverse();
  assert.deepEqual(compareCycloneDx(discovery, reorder).rows, []);
  const model = reorder.inventories[0].components.find(({type}) => type === 'machine-learning-model');
  model.version = '2';
  assert.deepEqual(compareCycloneDx(discovery, reorder).rows,
    [{ kind: 'Component field changed', id: model.refId, field: 'version', before: '1', after: '2' }]);
});

test('ACS Ledger captures show the Search tool and its outgoing MCP relationship', async () => {
  const rules = await mappingRules(await text('data/mapping.csv'));
  const [startup, discovery] = await Promise.all([
    example('example-ledger-agent_startup.acs.json'),
    example('example-ledger-agent_after-discovery.acs.json'),
  ]);
  const summarize = ({ id, edge, path, before, after }) => ({ id, edge, path, before, after });
  const expected = {
    id: 'ledger-mcp-server', edge: 'acs:exposes-tool', path: ['mcp_server_fields', 'tools'],
    before: ['balance-tool'], after: ['balance-tool', 'search-tool'],
  };
  for (const [before, after, membership, relationship] of [
    [startup, discovery, 'added', expected],
    [discovery, startup, 'removed', { ...expected, before: expected.after, after: expected.before }],
  ]) {
    const result = compareSnapshots(before, after, rules);
    assert.deepEqual(result[membership].map(({ value: { id, name, type } }) => ({ id, name, type })),
      [{ id: 'search-tool', name: 'Search', type: 'tool' }]);
    assert.deepEqual(result[membership === 'added' ? 'removed' : 'added'], []);
    assert.deepEqual(result.relationships.map(summarize), [relationship]);
    assert.deepEqual(result.changed, []);
    assert.deepEqual(result.issues, []);
  }
});

test('an added or removed block reports its ordinary field and typed relationship once', async () => {
  const rules = await mappingRules(await text('data/mapping.csv'));
  const server = { id: 'ledger', type: 'mcp_server' };
  const snapshot = (component) => ({ agent: { agent_id: 'agent' }, components: [component] });
  const absent = snapshot(server);
  const present = snapshot({ ...server, mcp_server_fields: { protocol_version: '2025-03-26', tools: ['search'] } });
  const project = ({ path, before, after, edge }) => [path.join('.'), before, after, edge];
  const diffs = [compareSnapshots(absent, present, rules), compareSnapshots(present, absent, rules)];
  assert.deepEqual(diffs.map(({ relationships }) => relationships.map(project)), [
    [['mcp_server_fields.tools', undefined, ['search'], 'acs:exposes-tool']],
    [['mcp_server_fields.tools', ['search'], undefined, 'acs:exposes-tool']],
  ]);
  assert.deepEqual(diffs.map(({ changed }) => changed.map(project)), [
    [['mcp_server_fields.protocol_version', undefined, '2025-03-26', undefined]],
    [['mcp_server_fields.protocol_version', '2025-03-26', undefined, undefined]],
  ]);
});

test('public model references identify the bundled sample file and resolve the Ledger document revision', async () => {
  const modelReference = (bom) => bom.inventories[0].components.find(({type}) => type === 'machine-learning-model')
    .externalReferences.find(({type}) => type === 'bom').url;
  const sample = await example('sample-cyclonedx.json');
  assert.equal(sample.specVersion, '2.0-dev');
  assert.equal(modelReference(sample), 'sample-model.aibom.json');
  const attachment = await example('example-ledger-model.aibom.json');
  for (const stage of ['startup', 'after-discovery']) {
    const ledger = await example('example-ledger-agent_' + stage + '.cdx.json');
    assert.equal(ledger.specVersion, '2.0-dev');
    assert.equal(modelReference(ledger), 'urn:cdx:' + attachment.serialNumber.slice(9) + '/' + attachment.version);
  }
});

test('sample event payloads match their recorded captures only with corroborating evidence', async () => {
  const start = await json(scenario + 'session-start.agbom.json');
  const later = await json(scenario + 'after-discovery.agbom.json');
  for (const capture of [start, later]) {
    const { agbom_hash, ...contents } = capture;
    assert.equal(canonicalHash(contents), agbom_hash);
  }
  assert.deepEqual(reportedEvent(await json(scenario + 'session-start.event.json')).snapshot, start);
  const full = reportedEvent(await json(scenario + 'discovery-full.event.json'));
  const increment = reportedEvent(await json(scenario + 'discovery-diff.event.json'));
  assert.deepEqual(full.snapshot, later);
  assert.ok(corroborateDiff(increment.diff, start, later));
  assert.equal(corroborateDiff(increment.diff, undefined, later), false);
  assert.equal(corroborateDiff(increment.diff, later, start), false);
  assert.equal(reportedEvent({full_snapshot: later, diff: increment.diff}).type, 'Unrecognized ACS event payload');
});

test('original model evidence preserves precision and shows missing, conflicting and weak evidence', async () => {
  const { associations } = await json(scenario + 'model-associations.json');
  for (const record of associations) {
    const capture = await json(scenario + record.inventory);
    const model = capture.components.find(({id}) => id === record.modelId);
    const aibom = await json(scenario + record.aibom);
    const matching = inspectModelIdentity(model, {record, aibom});
    assert.equal(matching.status, 'Matching recorded identifier and revision');
    assert.equal(matching.entry.version, model.version);
    assert.notEqual(matching.entry.version, aibom.metadata.component.version);
    assert.equal(matching.upstreamCommits[0].revision.length, 40);
    assert.ok(matching.upstreamCommits[0].revision.startsWith(model.version));
    assert.equal(inspectModelIdentity({...model, version:'different'}, {record, aibom}).status, 'Mismatch');
    assert.equal(inspectModelIdentity(model, {record}).status, 'AIBOM reference supplied but unavailable');
    assert.equal(inspectModelIdentity(model, {record:{}}).status, 'No AIBOM supplied');
    const weak = { ...aibom, components: [{type: 'machine-learning-model', name: model.name, version: model.version}] };
    assert.equal(inspectModelIdentity(model, {record: {...record, aibomComponentRef: undefined}, aibom: weak}).status, 'Insufficient evidence');
  }
});

test('a percent-encoded BOM-Link fragment identifies the same model component as its bom-ref', () => {
  const identifier = 'Example/Model';
  const version = 'abc1234';
  const bomRef = 'pkg:huggingface/' + identifier + '@' + version + '?file=model weights.safetensors';
  const entry = {
    type: 'machine-learning-model', name: identifier, version, 'bom-ref': bomRef,
    externalReferences: [{ url: 'https://huggingface.co/' + identifier + '/commit/' + version + '0'.repeat(33) }],
  };
  const aibom = { serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79', version: 1, components: [entry] };
  const document = 'urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1';
  const encoded = parseBomLink(document + '#' + encodeURIComponent(bomRef));
  assert.equal(encoded.fragment, bomRef);
  const model = { name: identifier, version };
  const outcome = inspectModelIdentity(model, { record: {}, aibom, aibomFile: 'model.aibom.json' }, [{ ...encoded, path: '$.components[0]' }]);
  assert.notEqual(outcome.status, 'Mismatch');
  assert.equal(outcome.entry, entry);
  // A producer that writes a literal "%" into the bom-ref without encoding it still matches.
  const literal = { ...entry, 'bom-ref': 'model%20v1' };
  const literalBom = { ...aibom, components: [literal] };
  const raw = parseBomLink(document + '#model%20v1');
  assert.equal(inspectModelIdentity(model, { record: {}, aibom: literalBom, aibomFile: 'model.aibom.json' },
    [{ ...raw, path: '$' }]).entry, literal);
  // An association that writes the same BOM-Link encoded agrees with a link written raw.
  const selector = document + '#' + encodeURIComponent(bomRef);
  const rawLink = parseBomLink(document + '#' + bomRef);
  const agreed = inspectModelIdentity(model, { record: { aibom: 'model.aibom.json', aibomComponentRef: selector }, aibom },
    [{ ...rawLink, path: '$' }]);
  assert.notEqual(agreed.detail, 'The BOM-Link fragment and the local association identify different model components.');
  assert.equal(agreed.entry, entry);
  // When the decoded and the raw fragment each name an entry, the decoded one wins.
  const both = { ...aibom, components: [{ ...entry, 'bom-ref': 'a b' }, { ...entry, 'bom-ref': 'a%20b', version: 'other' }] };
  const preferred = inspectModelIdentity(model, { record: {}, aibom: both, aibomFile: 'model.aibom.json' },
    [{ ...parseBomLink(document + '#a%20b'), path: '$' }]);
  assert.equal(preferred.entry, both.components[0]);
  // A raw selector and an encoded link that resolve to the same entry agree.
  const literalAgreed = inspectModelIdentity(model, { record: { aibom: 'model.aibom.json',
    aibomComponentRef: document + '#model%20v1' }, aibom: literalBom }, [{ ...parseBomLink(document + '#model%2520v1'), path: '$' }]);
  assert.equal(literalAgreed.entry, literal);
  // A selector written as a full BOM-Link names its entry when the CycloneDX AgBOM has no link.
  const selectorOnly = inspectModelIdentity(model, { record: { aibom: 'model.aibom.json',
    aibomComponentRef: document + '#' + encodeURIComponent(bomRef) }, aibom });
  assert.equal(selectorOnly.entry, entry);
  // An entry whose bom-ref is the whole BOM-Link matches in either encoding.
  const wholeLinked = { ...aibom, components: [{ ...entry, 'bom-ref': document + '#a b' }] };
  assert.equal(inspectModelIdentity(model, { record: {}, aibom: wholeLinked, aibomFile: 'model.aibom.json' },
    [{ ...parseBomLink(document + '#a%20b'), path: '$' }]).entry, wholeLinked.components[0]);
  // A selector that points at another document says so.
  const elsewhere = inspectModelIdentity(model, { record: { aibom: 'model.aibom.json',
    aibomComponentRef: 'urn:cdx:11111111-1111-4111-8111-111111111111/1#' + encodeURIComponent(bomRef) }, aibom },
    [{ ...encoded, path: '$' }]);
  assert.equal(elsewhere.detail, 'The association component reference points to a different document UUID or BOM revision.');
  // A link that could mean a whole-link entry or a fragment entry is ambiguous.
  const twoMeanings = { ...aibom, components: [{ ...entry, 'bom-ref': document + '#foo' }, { ...entry, 'bom-ref': 'foo', version: 'zzz' }] };
  assert.equal(inspectModelIdentity(model, { record: {}, aibom: twoMeanings, aibomFile: 'model.aibom.json' },
    [{ ...parseBomLink(document + '#foo'), path: '$' }]).status, 'Insufficient evidence');
  // A selector naming a whole link to another document finds an entry that records it, in either encoding.
  const other = 'urn:cdx:11111111-1111-4111-8111-111111111111/1';
  for (const [recorded, written] of [['a b', 'a%20b'], ['a%20b', 'a b']]) {
    const foreign = { ...aibom, components: [{ ...entry, 'bom-ref': other + '#' + recorded }] };
    const viaSelector = inspectModelIdentity(model, { record: { aibom: 'model.aibom.json', aibomComponentRef: other + '#' + written }, aibom: foreign });
    assert.equal(viaSelector.entry, foreign.components[0], recorded + ' / ' + written);
    const viaLink = inspectModelIdentity(model, { record: {}, aibom: foreign, aibomFile: 'model.aibom.json' },
      [{ ...parseBomLink(other + '#' + written), path: '$' }]);
    assert.equal(viaLink.entry, viaSelector.entry);
  }
  // An AIBOM whose document cannot be named says why.
  const unversioned = { ...aibom, version: undefined };
  assert.match(inspectModelIdentity(model, { record: {}, aibom: unversioned, aibomFile: 'model.aibom.json' },
    [{ ...encoded, path: '$' }]).detail, /no urn:uuid serial number with a positive integer version/);
  // A selector that is not a string names nothing.
  const objectSelector = inspectModelIdentity(model, { record: { aibom: 'model.aibom.json',
    aibomComponentRef: { fragment: bomRef, rawFragment: bomRef, reference: 'q', document } }, aibom });
  assert.equal(objectSelector.entry, undefined);
  // A link with an empty fragment names a document, never a component.
  const emptyLinked = { ...aibom, components: [{ ...entry, 'bom-ref': document + '#' }] };
  assert.equal(inspectModelIdentity(model, { record: {}, aibom: emptyLinked, aibomFile: 'model.aibom.json' },
    [{ ...parseBomLink(document + '#'), path: '$' }]).entry, undefined);
  // A whole-link bom-ref written encoded matches a link written raw, and the reverse.
  for (const [recorded, written] of [[encodeURIComponent(bomRef), bomRef], [bomRef, encodeURIComponent(bomRef)]]) {
    const whole = { ...aibom, components: [{ ...entry, 'bom-ref': document + '#' + recorded }] };
    assert.equal(inspectModelIdentity(model, { record: {}, aibom: whole, aibomFile: 'model.aibom.json' },
      [{ ...parseBomLink(document + '#' + written), path: '$' }]).entry, whole.components[0]);
  }
  // A selector in another document keeps the component BOM-Link it disagrees with as evidence.
  const strayed = inspectModelIdentity(model, { record: { aibom: 'model.aibom.json',
    aibomComponentRef: 'urn:cdx:11111111-1111-4111-8111-111111111111/1#x' }, aibom }, [{ ...encoded, path: '$.link' }]);
  assert.deepEqual(strayed.disagreements.map(({source}) => source), ['association', 'cdx']);
  // Whole links one decoding level apart name different entries.
  const doubly = { ...aibom, components: [{ ...entry, 'bom-ref': document + '#a%252F' }] };
  assert.equal(inspectModelIdentity(model, { record: {}, aibom: doubly, aibomFile: 'model.aibom.json' },
    [{ ...parseBomLink(document + '#a%2F'), path: '$' }]).entry, undefined);
  // Entries whose whole-link bom-refs differ only in encoding share a reference:
  // a conflict is reported as one, and a duplicate subject collapses.
  const spelled = (version, ref) => ({ ...entry, version, 'bom-ref': document + '#' + ref });
  const conflicting = { ...aibom, components: [spelled('abc1234', 'a%20b'), spelled('fff9999', 'a b')] };
  assert.equal(inspectModelIdentity(model, { record: {}, aibom: conflicting, aibomFile: 'model.aibom.json' },
    [{ ...parseBomLink(document + '#a%20b'), path: '$' }]).detail, 'Model entries share a BOM reference but record different identity fields.');
  // The subject and listed copy collapse, keeping the subject's extra alias.
  const subject = { ...aibom, metadata: { component: { ...spelled('abc1234', 'a%20b'), refId: 'subject-only' } },
    components: [spelled('abc1234', 'a b')] };
  assert.deepEqual(modelEntries(subject), [{entry: subject.metadata.component, path: ['metadata', 'component']}]);
  assert.equal(inspectModelIdentity(model, { record: { aibom: 'model.aibom.json', aibomComponentRef: 'subject-only' }, aibom: subject })
    .entry, subject.metadata.component);
  assert.equal(inspectModelIdentity(model, { record: { aibom: 'model.aibom.json' }, aibom: subject },
    [parseBomLink(document + '#a b')]).entry, subject.metadata.component);
  // A malformed escape rejects the component fragment and matches nothing, without throwing.
  const malformed = parseBomLink(document + '#pkg%E0%A4%A');
  assert.equal(malformed.fragment, null);
  assert.equal(inspectModelIdentity(model, { record: {}, aibom, aibomFile: 'model.aibom.json' }, [{ ...malformed, path: '$' }]).status, 'Mismatch');
});

test('metadata model evidence matches hexadecimal revisions and preserves case-sensitive identifiers', () => {
  const identifier = 'Example/Model';
  const version = 'AbC1234';
  const fullCommit = version.toUpperCase() + '0'.repeat(33);
  const entry = {
    type: 'machine-learning-model', name: 'Metadata model', version,
    'bom-ref': 'pkg:huggingface/' + identifier + '@' + version.toLowerCase(),
    purl: 'pkg:huggingface/' + identifier + '@' + version.toUpperCase(),
    externalReferences: [{ url: 'https://huggingface.co/' + identifier + '/commit/' + fullCommit }],
  };
  const aibom = { metadata: { component: entry } };
  const record = { aibom: 'model.json', aibomComponentRef: entry['bom-ref'], revision: version.toLowerCase() };
  const model = { name: identifier, version: version.toUpperCase() };
  assert.deepEqual(modelEntries(aibom), [{ entry, path: ['metadata', 'component'] }]);
  const outcome = inspectModelIdentity(model, { record, aibom });
  assert.equal(outcome.status, 'Matching recorded identifier and revision');
  assert.equal(outcome.entry.version, version);
  assert.equal(outcome.upstreamCommits[0].revision, fullCommit);
  assert.deepEqual(outcome.upstreamCommits[0].path, ['metadata', 'component', 'externalReferences', 0, 'url']);
  assert.equal(inspectModelIdentity({ ...model, version: 'AbC1235' }, { record, aibom }).status, 'Mismatch');
  assert.equal(inspectModelIdentity({ ...model, name: identifier.toLowerCase() }, { record, aibom }).status, 'Mismatch');
  assert.equal(inspectModelIdentity(model, { record: { ...record, revision: 'release-A' }, aibom }).status, 'Mismatch');
  assert.equal(inspectModelIdentity({ ...model, version: 'Release-A' }, {
    record: { aibom: 'model.json', revision: 'release-a' },
    aibom: { metadata: { component: { type: 'machine-learning-model', version: 'release-a', purl: 'pkg:huggingface/' + identifier } } },
  }).status, 'Mismatch');
});

const repeatedModelAibom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  metadata: {
    component: { type: 'machine-learning-model', name: 'M', 'bom-ref': 'pkg:huggingface/Org/M@abc1234', version: 'abc1234' },
  },
  components: [
    { type: 'machine-learning-model', name: 'M', 'bom-ref': 'pkg:huggingface/Org/M@abc1234', version: 'abc1234' },
  ],
};
const recordedModel = { name: 'Org/M', version: 'abc1234' };
const modelAssociation = { aibom: 'model.aibom.json' };

test('a model resolves from either AIBOM location on its own', () => {
  const { metadata, components, ...header } = repeatedModelAibom;
  for (const [aibom, entry, path] of [
    [{ ...header, components }, components[0], ['components', 0]],
    [{ ...header, metadata }, metadata.component, ['metadata', 'component']],
  ]) {
    assert.deepEqual(modelEntries(aibom), [{ entry, path }]);
    const result = inspectModelIdentity(recordedModel, { record: modelAssociation, aibom });
    assert.equal(result.status, 'Matching recorded identifier and revision');
    assert.strictEqual(result.entry, entry);
    assert.deepEqual(result.path, path);
  }
});

test('a repeated AIBOM model contributes one candidate from components', () => {
  const entries = modelEntries(repeatedModelAibom);
  assert.equal(entries.length, 1);
  assert.strictEqual(entries[0].entry, repeatedModelAibom.components[0]);
  assert.deepEqual(entries[0].path, ['components', 0]);
});

for (const aibomComponentRef of [undefined, repeatedModelAibom.components[0]['bom-ref']]) {
  test(`the repeated AIBOM model resolves ${aibomComponentRef ? 'with' : 'without'} aibomComponentRef`, () => {
    const record = aibomComponentRef ? { ...modelAssociation, aibomComponentRef } : modelAssociation;
    const result = inspectModelIdentity(recordedModel, { record, aibom: repeatedModelAibom });
    assert.equal(result.status, 'Matching recorded identifier and revision', result.detail);
    assert.strictEqual(result.entry, repeatedModelAibom.components[0]);
    assert.deepEqual(result.path, ['components', 0]);
  });
}

test('models with different, missing or empty BOM references remain distinct', () => {
  const original = repeatedModelAibom.components[0];
  for (const [subjectRef, componentRef] of [
    ['pkg:huggingface/Org/Other@abc1234', original['bom-ref']],
    [undefined, undefined],
    ['', ''],
  ]) {
    const subject = { ...original, 'bom-ref': subjectRef };
    const component = { ...original, 'bom-ref': componentRef };
    const aibom = { ...repeatedModelAibom, metadata: { component: subject }, components: [component] };
    assert.deepEqual(modelEntries(aibom), [
      { entry: subject, path: ['metadata', 'component'] },
      { entry: component, path: ['components', 0] },
    ]);
    assert.deepEqual(inspectModelIdentity(recordedModel, { record: modelAssociation, aibom }), {
      status: 'Insufficient evidence', detail: 'Multiple machine-learning-model entries match.',
    });
  }
});

test('BOM references fold only the hexadecimal UUID', () => {
  const uuid = 'abcdef01-2345-6789-abcd-ef0123456789';
  const document = 'urn:cdx:' + uuid + '/1';
  const upperUuid = 'urn:cdx:' + uuid.toUpperCase();
  assert.ok(sameBomReference(document, upperUuid + '/1'));
  assert.ok(sameBomReference(document + '#Model-A', upperUuid + '/1#Model-A'));
  assert.equal(sameBomReference(document + '#Model-A', upperUuid + '/1#model-a'), false);
  assert.equal(sameBomReference(document, upperUuid + '/1#Model-A'), false);
  assert.equal(sameBomReference(document, upperUuid + '/2'), false);
  assert.equal(sameBomReference('Model-A', 'model-a'), false);
});

const model = { name: 'Example/Model', version: 'abc1234' };
const componentRef = 'pkg:huggingface/Example/Model@abc1234';
const entry = { type: 'machine-learning-model', version: model.version, purl: componentRef, 'bom-ref': componentRef };
const matching = 'Matching recorded identifier and revision';

function identity(aibom, aibomComponentRef, observedModel = model) {
  const record = { aibom: 'model.json' };
  if (aibomComponentRef !== undefined) record.aibomComponentRef = aibomComponentRef;
  return inspectModelIdentity(observedModel, { record, aibom });
}

test('one top-level model resolves with an omitted, empty or exact selector', () => {
  const aibom = { components: [entry] };
  assert.deepEqual(modelEntries(aibom), [{ entry, path: ['components', 0] }]);
  for (const selector of [undefined, '', componentRef]) {
    const result = identity(aibom, selector);
    assert.equal(result.status, matching);
    assert.deepEqual(result.path, ['components', 0]);
  }
  assert.equal(identity(aibom, 'unmatched').status, 'Mismatch');
});

test('one metadata model resolves with or without its explicit reference', () => {
  const aibom = { metadata: { component: entry } };
  const results = [undefined, componentRef].map((selector) => identity(aibom, selector));
  const expected = { status: matching, path: ['metadata', 'component'] };
  assert.deepEqual(results.map(({ status, path }) => ({ status, path })), [expected, expected]);
  assert.deepEqual(modelEntries(aibom), [{ entry, path: ['metadata', 'component'] }]);
});

test('one non-empty BOM reference deduplicates a model repeated across both locations', () => {
  const aibom = { metadata: { component: { ...entry } }, components: [entry] };
  assert.deepEqual(modelEntries(aibom), [{ entry, path: ['components', 0] }]);
  for (const selector of [undefined, componentRef]) {
    const result = identity(aibom, selector);
    assert.equal(result.status, matching);
    assert.strictEqual(result.entry, entry);
    assert.deepEqual(result.path, ['components', 0]);
  }
});

test('a duplicate model keeps its extra refId while conflicting aliases stay distinct', () => {
  const subject = {...entry, refId: 'subject-alias'};
  const aibom = {metadata: {component: subject}, components: [entry]};
  for (const selector of [undefined, componentRef, subject.refId]) {
    const result = identity(aibom, selector);
    assert.equal(result.status, matching);
    assert.deepEqual(result.path, ['metadata', 'component']);
  }
  const distinct = {...aibom, components: [{...entry, refId: 'listed-alias'}]};
  assert.equal(identity(distinct).status, 'Insufficient evidence');
  assert.deepEqual(identity(distinct, subject.refId).path, ['metadata', 'component']);
  assert.deepEqual(identity(distinct, 'listed-alias').path, ['components', 0]);
  const conflicting = {...aibom, components: [{...entry, version: 'abc1235'}]};
  assert.equal(identity(conflicting, subject.refId).status, 'Mismatch');
});

test('a shared BOM reference preserves different model identity fields with their source paths', () => {
  const entryWithCommit = {
    ...entry,
    name: 'Model',
    group: 'Example',
    externalReferences: [{url: 'https://huggingface.co/Example/Model/commit/abc1234' + '0'.repeat(33)}],
  };
  for (const change of [
    {name: 'Other model'},
    {group: 'Other'},
    {purl: 'pkg:huggingface/Example/Other@abc1234'},
    {version: 'abc1235'},
    {externalReferences: [{url: 'https://huggingface.co/Example/Model/commit/abc1234' + '1'.repeat(33)}]},
  ]) {
    const subject = { ...entryWithCommit, ...change };
    const aibom = { metadata: { component: subject }, components: [entryWithCommit] };
    for (const selector of [undefined, componentRef]) {
      const result = identity(aibom, selector);
      assert.equal(result.status, 'Mismatch');
      assert.deepEqual(result.candidates.map(({entry, path}) => [entry, path]), [
        [subject, ['metadata', 'component']], [entryWithCommit, ['components', 0]],
      ]);
    }
  }
});

test('metadata duplicates compare identity and BOM-Link references in nested and draft inventories', () => {
  const lower = 'urn:cdx:abcdef01-2345-6789-abcd-ef0123456789/1#Model-A';
  const upper = 'urn:cdx:ABCDEF01-2345-6789-ABCD-EF0123456789/1#Model-A';
  const subject = { ...entry, 'bom-ref': lower };
  const shapes = [
    [(listed) => ({components: [{type: 'library', components: [listed]}]}), ['components', 0, 'components', 0]],
    [(listed) => ({inventories: [{components: [listed]}]}), ['inventories', 0, 'components', 0]],
  ];
  for (const [shape, path] of shapes) {
    const listed = { ...entry, 'bom-ref': undefined, refId: upper, version: 'ABC1234' };
    const bom = (candidate) => ({metadata: {component: subject}, ...shape(candidate)});
    assert.deepEqual(modelEntries(bom(listed)), [{entry: listed, path}]);
    assert.equal(identity(bom(listed), lower).status, matching);
    const conflict = identity(bom({ ...listed, version: 'abc1235' }), lower);
    assert.equal(conflict.status, 'Mismatch');
    assert.deepEqual(conflict.candidates.map((candidate) => candidate.path), [['metadata', 'component'], path]);
    const differentFragment = bom({ ...listed, refId: upper.replace('#Model-A', '#model-a') });
    assert.equal(modelEntries(differentFragment).length, 2);
    assert.equal(identity(differentFragment).status, 'Insufficient evidence');
    assert.deepEqual(identity(differentFragment, lower).path, ['metadata', 'component']);
  }
});

test('distinct, omitted or empty BOM references in both locations preserve ambiguous lookup', () => {
  const observed = {};
  for (const [label, refs] of [
    ['distinct', ['metadata-model', 'listed-model']], ['omitted', []], ['empty', ['', '']],
  ]) {
    const candidates = refs.length ? refs.map((ref) => ({ ...entry, 'bom-ref': ref })) :
      Array.from({ length: 2 }, () => ({ type: entry.type, version: entry.version, purl: entry.purl }));
    const aibom = { metadata: { component: candidates[0] }, components: [candidates[1]] };
    observed[label] = [undefined, '', 'unmatched', ...refs.filter(Boolean)].map((selector) => {
      const { status, detail, path } = identity(aibom, selector);
      return status === 'Insufficient evidence' ? [status, detail] : [status, path];
    });
  }
  const insufficient = ['Insufficient evidence', 'Multiple machine-learning-model entries match.'];
  const ambiguous = [insufficient, insufficient, ['Mismatch', undefined]];
  assert.deepEqual(observed, {
    distinct: [...ambiguous, [matching, ['metadata', 'component']], [matching, ['components', 0]]],
    omitted: ambiguous,
    empty: ambiguous,
  });
});

test('distinct hexadecimal revisions and case-sensitive tags differ', () => {
  const aibom = { components: [entry] };
  assert.equal(identity(aibom, undefined, { ...model, version: 'abc1235' }).status, 'Mismatch');
  const tagged = { components: [{ type: entry.type, version: 'Release-A', purl: 'pkg:huggingface/Example/Model' }] };
  assert.equal(identity(tagged, undefined, { ...model, version: 'Release-A' }).status, matching);
  assert.equal(identity(tagged, undefined, { ...model, version: 'release-a' }).status, 'Mismatch');
});

test('mixed-case hexadecimal revisions and upstream commit prefixes agree', () => {
  const revision = 'ABC1234' + '0'.repeat(33);
  const aibom = { components: [{ ...entry, externalReferences: [{ url: 'https://huggingface.co/Example/Model/commit/' + revision }] }] };
  const result = identity(aibom, componentRef, { ...model, version: 'AbC1234' });
  assert.equal(result.status, matching);
  assert.deepEqual(result.upstreamCommits, [{ id: model.name, revision, path: ['components', 0, 'externalReferences', 0, 'url'] }]);
});

const bomLink = 'urn:cdx:12345678-abcd-4321-9876-abcdef123456/1';
const equivalentBomLink = 'urn:cdx:12345678-ABCD-4321-9876-ABCDEF123456/1';
const linkedModel = { components: [{ ...entry, 'bom-ref': bomLink + '#Model' }] };

test('relative AIBOM paths normalize within the referring inventory root', () => {
  const file = 'local/inventory/captures/ledger.cdx.json';
  const root = 'local/inventory';
  assert.equal(aibomReferenceKey(file, '../models/./model.aibom.json', root), 'local/inventory/models/model.aibom.json');
  assert.equal(aibomReferenceKey(file, '../../other/model.aibom.json', root), undefined);
});

test('a plain association selector finds the fragment recorded in a whole BOM-Link', () => {
  const uuid = 'abcdef01-2345-6789-abcd-ef0123456789';
  for (const target of [uuid, '22222222-2222-4222-8222-222222222222']) {
    const reference = 'urn:cdx:' + target + '/1#model%20ref';
    const selected = {...entry, 'bom-ref': reference};
    const aibom = {serialNumber: 'urn:uuid:' + uuid, version: 1, components: [selected]};
    const outcome = inspectModelIdentity(model, {record: {...modelAssociation, aibomComponentRef: 'model ref'}, aibom},
      [{...parseBomLink(reference), path: '$.externalReferences[0].url'}]);
    assert.equal(outcome.status, matching);
    assert.equal(outcome.entry, selected);
  }
});

test('a plain selector prefers all exact model references before looking at whole-link fragments', () => {
  const exact = {...entry, 'bom-ref': 'Model'};
  const whole = linkedModel.components[0];
  assert.equal(identity({components: [whole, exact]}, 'Model').entry, exact);
  assert.equal(identity(linkedModel, 'Model').entry, whole);
  assert.equal(identity({components: [whole, exact, {...entry, refId: 'Model'}]}, 'Model').status, 'Insufficient evidence');
  assert.equal(identity({components: [whole, {...whole, 'bom-ref': bomLink.replace('/1', '/2') + '#Model'}]},
    'Model').status, 'Insufficient evidence');
});

test('metadata and listed model copies collapse when whole BOM-Links differ only in encoding', () => {
  const uuid = 'abcdef01-2345-6789-abcd-ef0123456789';
  const document = 'urn:cdx:' + uuid + '/1';
  const subject = {...entry, 'bom-ref': document + '#model%20ref'};
  const listed = {...entry, 'bom-ref': document + '#model ref'};
  const aibom = {serialNumber: 'urn:uuid:' + uuid, version: 1, metadata: {component: subject}, components: [listed]};
  assert.deepEqual(modelEntries(aibom), [{entry: listed, path: ['components', 0]}]);
  assert.equal(identity(aibom, document + '#model%20ref').status, matching);
});

test('BOM-Link lookup preserves document ID, document revision and fragment case', () => {
  assert.equal(identity(linkedModel, bomLink + '#Model').status, matching);
  for (const different of [bomLink.replace('12345678', '87654321') + '#Model', bomLink.slice(0, -1) + '2#Model', bomLink + '#model']) {
    assert.equal(identity(linkedModel, different).status, 'Mismatch', different);
  }
});

test('BOM-Link lookup folds UUID case while keeping fragments case sensitive', () => {
  assert.equal(identity(linkedModel, equivalentBomLink + '#Model').status, matching);
  assert.equal(identity(linkedModel, equivalentBomLink + '#model').status, 'Mismatch');
});

test('a malformed component BOM-Link fragment does not identify a model', () => {
  const fragment = 'Model%2G';
  const aibom = { serialNumber: bomLink.replace('urn:cdx:', 'urn:uuid:').slice(0, -2), version: 1,
    components: [{ ...entry, 'bom-ref': fragment }] };
  const link = parseBomLink(bomLink + '#' + fragment);
  const outcome = inspectModelIdentity(model, { record: { aibom: 'model.json', aibomComponentRef: fragment }, aibom }, [link]);

  assert.equal(link.document, bomLink);
  assert.equal(outcome.status, 'Mismatch');
  assert.equal(outcome.detail, 'The BOM-Link fragment does not identify a machine-learning-model entry.');
});

test('the checked-in bundle matches its inputs and only uses indexed public examples', async () => {
  const baseline = await buildPublicData();
  const renamed = await buildPublicData({ publicationLabel: 'Published with ACS v9.8.7' });
  const index = await example('index.json');
  assert.deepEqual([...baseline.examples.keys()].sort(), [
    'examples/index.json',
    ...new Set(index.flatMap(({acs,cdx,aiboms}) => [acs,cdx,...aiboms].filter(Boolean).map((name) => 'examples/' + name))),
  ].sort());
  const decode = (script) => {
    const context = vm.createContext({});
    vm.runInContext(script, context);
    return JSON.parse(JSON.stringify(context.agbomViewerData));
  };
  const original = decode(baseline.script);
  const alternate = decode(renamed.script);
  assert.equal(alternate.config.publicationLabel, 'Published with ACS v9.8.7');
  alternate.config.publicationLabel = original.config.publicationLabel;
  assert.deepEqual(alternate, original);
  assert.deepEqual(baseline.examples, renamed.examples);
  const checkedIn = await publicText('viewer-data.js');
  assert.equal(checkedIn.replaceAll('\r\n', '\n'), baseline.script);
  assert.doesNotMatch(checkedIn, /developer-support|museum-collections|Qwen|planning|\/api\/agbom/);
});
