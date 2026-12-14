import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { copyFile, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { request } from 'node:http';
import { createServer } from 'node:net';
import { join } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { publicDir, repoRoot, root as viewerRoot } from '../../tools/agbom-viewer/build.mjs';
import { discover } from '../../tools/agbom-viewer/inventory.mjs';
import { createViewerServer, docsPath } from '../../tools/agbom-viewer/serve.mjs';
import { temporaryInventory } from './support.mjs';

async function start(t, options) {
  const server = await createViewerServer(options);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => {
    server.closeAllConnections();
    return new Promise((done) => server.close(done));
  });
  return 'http://127.0.0.1:' + server.address().port;
}

async function inventoryRoot(t, files) {
  const directory = await temporaryInventory(t);
  await Promise.all(Object.entries(files).map(([name, value]) => writeFile(join(directory, name), JSON.stringify(value))));
  return [['inventory', directory]];
}

test('the viewer command reports an occupied port and exits with an error', async (t) => {
  const blocker = createServer();
  try {
    blocker.listen(4173, '127.0.0.1');
    await once(blocker, 'listening');
    t.after(() => new Promise((done) => blocker.close(done)));
  } catch (error) {
    if (error.code !== 'EADDRINUSE') throw error;
  }

  await assert.rejects(
    promisify(execFile)(process.execPath, [join(viewerRoot, 'serve.mjs')], { timeout: 5000 }),
    (error) => {
      assert.equal(error.killed, false, 'The Viewer command timed out waiting to exit.');
      assert.equal(error.code, 1);
      assert.equal(error.stdout, '');
      assert.match(error.stderr, /127\.0\.0\.1:4173 is already in use/);
      assert.match(error.stderr, /Stop the process using port 4173 and rerun this command/);
      return true;
    },
  );
});

test('the local server serves the read-only inventory workflow over loopback', async (t) => {
  const directory = await temporaryInventory(t);
  const acs = 'example-ledger-agent_startup.acs.json';
  const cdx = 'example-ledger-agent_startup.cdx.json';
  await Promise.all([acs, cdx].map((name) =>
    copyFile(join(publicDir, 'examples', name), join(directory, name))));
  const origin = await start(t, { roots: [['inventory', directory]] });
  const page = await fetch(origin);
  assert.match(await page.text(), /Local BOMs/);
  const endpoint = origin + '/api/agbom';
  const response = await fetch(endpoint);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  const { inventories } = await response.json();
  assert.equal(inventories.length, 1);
  const [{ acsFile, acsText, cdxFile, cdxText }] = inventories;
  assert.equal(acsFile, 'inventory/' + acs);
  assert.equal(cdxFile, 'inventory/' + cdx);
  assert.equal(acsText, await readFile(join(directory, acs), 'utf8'));
  assert.equal(cdxText, await readFile(join(directory, cdx), 'utf8'));
  const head = await fetch(endpoint, { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');
  const write = await fetch(endpoint, { method: 'POST' });
  assert.equal(write.status, 405);
  assert.equal(write.headers.get('allow'), 'GET, HEAD');
  assert.equal((await fetch(origin + '/' + acsFile)).status, 404);
  const forbiddenHost = await new Promise((resolve, reject) => {
    request(endpoint, { headers: { Host: 'example.org' } }, (response) => {
      response.resume();
      resolve(response.statusCode);
    }).on('error', reject).end();
  });
  assert.equal(forbiddenHost, 403);
});

test('the local server applies one file count limit across inventory subfolders', async (t) => {
  const dir = await temporaryInventory(t);
  const nested = join(dir, 'captures');
  await mkdir(nested);
  const snapshot = JSON.stringify(capture);
  await Promise.all(Array.from({ length: 98 }, (_, i) => writeFile(join(nested, `capture-${i}.json`), snapshot)));
  await writeFile(join(nested, 'malformed.json'), '{');
  await writeFile(join(dir, 'last.json'), snapshot);

  const origin = await start(t, { roots: [['inventory', dir]] });
  const endpoint = origin + '/api/agbom';
  const atLimit = await (await fetch(endpoint)).json();
  assert.equal(atLimit.inventories.length, 99);
  assert.ok(atLimit.inventories.some(({ acsFile }) => acsFile === 'inventory/last.json'));
  assert.equal(atLimit.countLimitReached, false);
  assert.equal(atLimit.filesSkipped, false);

  await writeFile(join(dir, 'overflow.json'), snapshot);
  const overLimit = await (await fetch(endpoint)).json();
  assert.equal(overLimit.inventories.length, 100);
  assert.ok(overLimit.inventories.some(({ acsFile }) => acsFile === 'inventory/overflow.json'));
  assert.equal(overLimit.countLimitReached, true);
  assert.equal(overLimit.filesSkipped, true);
  assert.ok(overLimit.notices.some((notice) => /limit reached \(100 JSON files per refresh\).*stopped at inventory\/captures\/malformed.json/.test(notice)));
});

test('the local server skips oversized files and accepts a file at the byte limit', async (t) => {
  const dir = await temporaryInventory(t);
  const maxBytes = 1024 * 1024;
  const multibyte = JSON.stringify({ ...capture, agent: { ...capture.agent, name: 'Ledger é' } });
  await writeFile(join(dir, 'a-oversized.json'), multibyte.padEnd(maxBytes));
  await writeFile(join(dir, 'b-at-limit.json'), JSON.stringify(capture).padEnd(maxBytes));

  const origin = await start(t, { roots: [['inventory', dir]] });
  const { inventories, notices, countLimitReached, filesSkipped } = await (await fetch(origin + '/api/agbom')).json();
  assert.deepEqual(inventories.map(({ acsFile }) => acsFile), ['inventory/b-at-limit.json']);
  assert.equal(Buffer.byteLength(inventories[0].acsText), maxBytes);
  assert.equal(countLimitReached, false);
  assert.equal(filesSkipped, true);
  assert.ok(notices.some((notice) => /inventory\/a-oversized\.json.*exceeds the 1 MiB per-file limit/.test(notice)));
});

test('pairs a .agbom.json snapshot with its CycloneDX export', async () => {
  const fixtures = join(viewerRoot, 'data', 'examples', 'developer-support');
  const { inventories } = await discover([['inventory', fixtures]]);
  const exportPath = 'inventory/session-start.cdx.json';
  const matches = inventories.filter(({ cdxFile }) => cdxFile === exportPath);
  assert.equal(matches.length, 1);
  assert.equal(matches[0].acsFile, 'inventory/session-start.agbom.json');
  assert.ok(matches[0].cdxText);
});

test('detects supported AIBOM layouts and reports a CycloneDX 1.6 ACS export as unsupported', async (t) => {
  const base = { bomFormat: 'CycloneDX', specVersion: '1.6' };
  const model = { type: 'machine-learning-model', name: 'Example model', version: '1' };
  const agent = { type: 'application', name: 'Example agent' };
  const agbom = {
    ...base, metadata: { component: agent },
    components: [{ ...model, properties: [{ name: 'acs:provenance:origin', value: 'system' }] }],
  };
  const roots = await inventoryRoot(t, {
    'metadata.json': { ...base, metadata: { component: model } },
    'nested.aibom.json': { ...base, components: [{ type: 'application', components: [model] }] },
    'top-level.json': { ...base, specVersion: '1.7', metadata: { component: agent }, components: [model] },
    'draft.aibom.json': { ...base, specVersion: '2.0-dev', inventories: [{ components: [model] }] },
    'legacy.cdx.json': agbom,
    'mixed.cdx.json': { ...base, metadata: { component: agent }, components: [model, { type: 'application', name: 'Example tool' }] },
  });
  const origin = await start(t, { roots });
  const { aiboms, inventories, notices } = await (await fetch(origin + '/api/agbom')).json();
  assert.deepEqual(aiboms.map(({ file }) => file).sort(), [
    'inventory/draft.aibom.json', 'inventory/metadata.json', 'inventory/nested.aibom.json', 'inventory/top-level.json',
  ]);
  assert.deepEqual(inventories, []);
  assert.deepEqual(notices, [
    'inventory/legacy.cdx.json · Unsupported standalone CycloneDX 1.6 document.',
    'inventory/mixed.cdx.json · Unsupported standalone CycloneDX 1.6 document.',
    ...aiboms.map(({file}) => file + ' · No local AgBOM links to this AIBOM.'),
  ]);
});

const capture = {
  agbom_version: '0.1.0', agent: { agent_id: 'ledger', name: 'Ledger' }, components: [],
};
const draft = { specFormat: 'CycloneDX', specVersion: '2.0-dev', inventories: [{ subject: { refId: 'ledger' }, components: [] }] };
const legacy = { bomFormat: 'CycloneDX', specVersion: '1.6' };
const model = { type: 'machine-learning-model', name: 'Model', version: '1', 'bom-ref': 'model' };
const writeJson = (directory, name, value) => writeFile(join(directory, name), JSON.stringify(value));

test('capture indexes accept standalone exports and report invalid series and unavailable captures', async (t) => {
  const directory = await temporaryInventory(t);
  await mkdir(join(directory, 'nested'));
  await writeJson(directory, 'capture-index.json', {});
  await writeJson(directory, 'nested/capture-index.json', {series: [{captures: [
    {file: 'available.acs.json', label: 'Available capture'},
    {file: 'mistyped.acs.json'}, {file: 'oversized.acs.json'},
    {file: 'standalone.cdx.json'},
  ]}]});
  await writeJson(directory, 'nested/available.acs.json', capture);
  await writeJson(directory, 'nested/standalone.cdx.json', draft);
  await writeFile(join(directory, 'nested/oversized.acs.json'), JSON.stringify(capture).padEnd(1024 * 1024 + 1));
  const { inventories, notices } = await discover([['inventory', directory]]);
  assert.equal(inventories[0].label, 'Available capture');
  assert.equal(inventories[1].cdxFile, 'inventory/nested/standalone.cdx.json');
  assert.ok(notices.every((notice) => !notice.includes('standalone.cdx.json')));
  assert.ok(notices.includes('inventory/capture-index.json · Expected a series array.'));
  assert.ok(notices.includes('inventory/nested/capture-index.json · $.series[0].captures[1] has an unavailable capture inventory/nested/mistyped.acs.json.'));
  assert.ok(notices.includes('inventory/nested/capture-index.json · $.series[0].captures[2] has an unavailable capture inventory/nested/oversized.acs.json. It was skipped because of the 1 MiB per-file limit.'));
});

test('CycloneDX standalone agent IDs are scoped to inventory subjects', async (t) => {
  const roots = await inventoryRoot(t, {
    'agents.cdx.json': {...draft, inventories: [
      {subject: {refId: 'first'}, components: [{refId: 'second', type: 'application'}]},
      {subject: {refId: 'second'}},
      {subject: {refId: 'duplicate'}}, {subject: {refId: 'duplicate'}},
    ]},
    'other.cdx.json': {...draft, inventories: [{subject: {refId: 'second'}}]},
  });
  const {inventories, notices} = await discover(roots);
  assert.deepEqual(inventories.map(({id}) => id),
    ['inventory/agents.cdx.json#inventory-0', 'inventory/agents.cdx.json#inventory-1', 'inventory/other.cdx.json#inventory-0']);
  assert.equal(notices.length, 2);
  assert.ok(notices.every((notice) => notice.includes('ambiguous inventory subject refId "duplicate"')));
});

test('discovers all supported ACS filenames, refreshes additions and removals, and isolates bad neighbors', async (t) => {
  const directory = await temporaryInventory(t);
  await Promise.all([
    writeJson(directory, 'first.json', capture),
    writeJson(directory, 'first.cdx.json', draft),
    writeJson(directory, 'second.acs.json', capture),
    writeJson(directory, 'second.cdx.json', draft),
    writeJson(directory, 'third.agbom.json', capture),
    writeJson(directory, 'third.cdx.json', draft),
    writeJson(directory, 'legacy.json', { ...legacy, components: [{ type: 'library' }] }),
    writeFile(join(directory, 'bad.json'), '{'),
  ]);
  const origin = await start(t, { roots: [['inventory', directory]] });
  async function inventory() {
    const response = await fetch(origin + '/api/agbom');
    assert.equal(response.status, 200);
    return response.json();
  }
  const initial = await inventory();
  const pairs = ({ inventories }) => inventories.map(({ acsFile, cdxFile, cdxText, exportIssue }) =>
    [acsFile, cdxFile, cdxText ? JSON.parse(cdxText) : null, exportIssue]);
  assert.deepEqual(pairs(initial), [
    ['inventory/first.json', 'inventory/first.cdx.json', draft, undefined],
    ['inventory/second.acs.json', 'inventory/second.cdx.json', draft, undefined],
    ['inventory/third.agbom.json', 'inventory/third.cdx.json', draft, undefined],
  ]);
  assert.deepEqual(initial.notices, [
    'inventory/bad.json · Malformed JSON', 'inventory/legacy.json · Unsupported standalone CycloneDX 1.6 document.',
  ]);

  await rm(join(directory, 'first.cdx.json'));
  await rm(join(directory, 'bad.json'));
  await writeJson(directory, 'new.acs.json', capture);
  const refreshed = await inventory();
  assert.deepEqual(pairs(refreshed), [
    ['inventory/first.json', undefined, null, undefined],
    ['inventory/new.acs.json', undefined, null, undefined],
    ...pairs(initial).slice(1),
  ]);
  assert.deepEqual(refreshed.notices, [initial.notices[1]]);
});

test('pairs by agent ID and reports mismatches without attaching either export to the wrong capture', async (t) => {
  const directory = await temporaryInventory(t);
  const acs = { ...capture, agbom_hash: 'recorded-hash' };
  const other = { subject: { refId: 'other' }, components: [] };
  const multiple = { ...draft, inventories: [other, ...draft.inventories] };
  await Promise.all([
    writeJson(directory, 'valid.acs.json', acs),
    writeJson(directory, 'valid.cdx.json', multiple),
    writeJson(directory, 'wrong-agent.acs.json', acs),
    writeJson(directory, 'wrong-agent.cdx.json', { ...draft, inventories: [other] }),
    writeJson(directory, 'wrong-hash.acs.json', acs),
    writeJson(directory, 'wrong-hash.cdx.json', { ...draft, properties: [{ name: 'acs:agbom_hash', value: 'different' }] }),
  ]);
  const result = await discover([['inventory', directory]]);
  const records = result.inventories.filter(({ acsFile }) => acsFile);
  assert.deepEqual(records.map(({ acsFile, exportIssue, cdxText }) => [acsFile, exportIssue, Boolean(cdxText)]), [
    ['inventory/valid.acs.json', undefined, true],
    ['inventory/wrong-agent.acs.json', 'Pairing mismatch (agent ID)', false],
    ['inventory/wrong-hash.acs.json', 'Pairing mismatch (AgBOM hash)', false],
  ]);
  assert.deepEqual(JSON.parse(records[0].cdxText), multiple);
  assert.deepEqual(result.inventories.filter(({ acsFile }) => !acsFile).map(({ id }) => id), [
    'inventory/wrong-agent.cdx.json#inventory-0', 'inventory/wrong-hash.cdx.json#inventory-0',
  ]);
});

test('pairs split inventory folders with recorded evidence and reports competing matches', async (t) => {
  const directory = await temporaryInventory(t);
  for (const folder of ['captures', 'other-captures', 'exports', 'other-exports']) await mkdir(join(directory, folder));
  const time = '2026-11-20T12:00:00Z';
  const captureFor = (agent_id) => ({ ...capture, agent: {agent_id} });
  const exportFor = (refId, properties = []) => ({ ...draft, inventories: [{subject: {refId}, components: []}], properties });
  const property = (name, value) => ({ name: 'acs:' + name, value });
  const files = {
    'captures/by-hash.acs.json': { ...captureFor('hash'), agbom_hash: 'same-hash' },
    'exports/renamed.cdx.json': exportFor('hash', [property('agbom_hash', 'same-hash')]),
    'exports/wrong-agent.cdx.json': exportFor('other', [property('agbom_hash', 'same-hash')]),
    'captures/by-time.agbom.json': { ...captureFor('time'), generated_at: time, metadata: {session_id: 'session-a'} },
    'exports/timed.cdx.json': exportFor('time', [property('generated_at', time), property('session_id', 'session-a')]),
    'exports/wrong-session.cdx.json': exportFor('time', [property('generated_at', time), property('session_id', 'session-b')]),
    'captures/same-name.json': captureFor('name'),
    'exports/same-name.cdx.json': exportFor('name'),
    'captures/claimed.acs.json': { ...captureFor('ranked'), session_id: 'session-a' },
    'other-captures/stronger.acs.json': { ...captureFor('ranked'), agbom_hash: 'stronger-hash' },
    'exports/claimed.cdx.json': exportFor('ranked', [property('agbom_hash', 'stronger-hash')]),
    'other-exports/claimed.cdx.json': exportFor('ranked', [property('session_id', 'session-b')]),
    'captures/ranked-time.acs.json': { ...captureFor('ranked-time'), generated_at: time },
    'other-captures/ranked-hash.acs.json': { ...captureFor('ranked-time'), agbom_hash: 'ranked-hash' },
    'exports/stronger.cdx.json': exportFor('ranked-time', [property('agbom_hash', 'ranked-hash'), property('generated_at', time)]),
    'exports/available.cdx.json': exportFor('ranked-time', [property('generated_at', time)]),
    'captures/competing.acs.json': captureFor('competing'),
    'other-captures/competing.agbom.json': captureFor('competing'),
    'exports/competing.cdx.json': exportFor('competing'),
    'captures/identity-only.acs.json': captureFor('identity-only'),
    'exports/unrelated-name.cdx.json': exportFor('identity-only'),
  };
  for (const [name, doc] of Object.entries(files)) await writeJson(directory, name, doc);
  const result = await discover([['inventory', directory]]);
  const scoped = new Map(result.inventories.filter(({acsFile}) => acsFile).map((row) => [row.acsFile, row]));
  for (const [acs, cdx] of [
    ['captures/by-hash.acs.json', 'renamed.cdx.json'],
    ['captures/by-time.agbom.json', 'timed.cdx.json'],
    ['captures/same-name.json', 'same-name.cdx.json'],
    ['other-captures/stronger.acs.json', 'claimed.cdx.json'],
    ['other-captures/ranked-hash.acs.json', 'stronger.cdx.json'],
    ['captures/ranked-time.acs.json', 'available.cdx.json'],
  ]) {
    const match = scoped.get('inventory/' + acs);
    assert.equal(match.cdxFile, 'inventory/exports/' + cdx);
    assert.deepEqual(JSON.parse(match.cdxText), files['exports/' + cdx]);
  }
  for (const path of ['captures/competing.acs.json', 'other-captures/competing.agbom.json']) {
    const match = scoped.get('inventory/' + path);
    assert.equal(match.exportIssue, 'Ambiguous CycloneDX pair across inventory folders');
    assert.equal(match.cdxText, undefined);
    assert.ok(result.notices.some((message) => message.includes(path) && message.includes('exports/competing.cdx.json')));
  }
  const lowerRanked = scoped.get('inventory/captures/claimed.acs.json');
  assert.equal(lowerRanked.cdxFile, undefined);
  assert.equal(lowerRanked.exportIssue, undefined);
  assert.ok(!result.notices.some((message) => message.includes(lowerRanked.acsFile)));
  assert.ok(result.inventories.some(({acsFile, cdxFile}) => !acsFile && cdxFile === 'inventory/other-exports/claimed.cdx.json'));
  assert.equal(scoped.get('inventory/captures/identity-only.acs.json').cdxFile, undefined);
});

test('split-folder pairing falls back to the filename after a hash match claims the timestamp candidate', async (t) => {
  const directory = await temporaryInventory(t);
  const roots = ['fallback', 'hash', 'exports'].map((name) => [name, join(directory, name)]);
  await Promise.all(roots.map(([, folder]) => mkdir(folder)));
  const time = '2026-11-20T12:00:00Z';
  const snapshot = { ...capture, generated_at: time };
  const strongExport = { ...draft, properties: [
    { name: 'acs:agbom_hash', value: 'matching-hash' },
    { name: 'acs:generated_at', value: time },
  ] };
  await Promise.all([
    writeJson(directory, 'hash/startup.acs.json', { ...snapshot, agbom_hash: 'matching-hash' }),
    writeJson(directory, 'fallback/discovery.acs.json', snapshot),
    writeJson(directory, 'exports/renamed.cdx.json', strongExport),
    writeJson(directory, 'exports/discovery.cdx.json', draft),
  ]);

  for (const order of [roots, roots.toReversed()]) {
    const { inventories, notices } = await discover(order);
    const byCapture = new Map(inventories.filter(({acsFile}) => acsFile).map((row) => [row.acsFile, row]));
    const startup = byCapture.get('hash/startup.acs.json');
    assert.equal(startup.cdxFile, 'exports/renamed.cdx.json');
    assert.deepEqual(JSON.parse(startup.cdxText), strongExport);
    const discovery = byCapture.get('fallback/discovery.acs.json');
    assert.equal(discovery.cdxFile, 'exports/discovery.cdx.json');
    assert.deepEqual(JSON.parse(discovery.cdxText), draft);
    assert.deepEqual(inventories.filter(({acsFile}) => !acsFile), []);
    assert.deepEqual(notices, []);
  }
});

test('an export needs a matching inventory, which may have an empty component list', async (t) => {
  const directory = await temporaryInventory(t);
  const roots = [['inventory', directory]];
  const acsFile = 'inventory/ledger.acs.json';
  const cdxFile = 'inventory/ledger.cdx.json';
  const exportIssue = 'CycloneDX export contains no inventories to pair with the ACS snapshot';
  const timedCapture = { ...capture, generated_at: '2026-11-20T14:00:00Z' };
  await writeJson(directory, 'ledger.acs.json', timedCapture);
  await writeJson(directory, 'ledger.cdx.json', { ...draft, inventories: [] });

  const unpaired = await discover(roots);
  const acsOnly = { id: acsFile, acsFile, acsText: JSON.stringify(timedCapture),
    captureTime: Date.parse(timedCapture.generated_at), role: 'personal', associations: [], cdxFile };
  assert.deepEqual(unpaired.inventories, [{ ...acsOnly, exportIssue }]);
  assert.deepEqual(unpaired.notices, [acsFile + ' and ' + cdxFile + ' · ' + exportIssue]);

  await writeJson(directory, 'ledger.cdx.json', draft);
  const paired = await discover(roots);
  assert.deepEqual(paired.inventories, [{ ...acsOnly, cdxText: JSON.stringify(draft), cdxRoot: 'inventory' }]);
  assert.deepEqual(paired.notices, []);
});

test('discovers model-only and explicitly named model AIBOMs', async (t) => {
  const directory = await temporaryInventory(t);
  const repeated = { ...legacy, metadata: { component: model }, components: [model] };
  const memoryCapture = { ...capture, agbom_version: '0.0.9', components: [
    { id: 'model', type: 'model' }, { id: 'memory', type: 'memory_store' },
  ] };
  await Promise.all([
    writeJson(directory, 'components.json', { ...legacy, components: [model] }),
    writeJson(directory, 'metadata.aibom.json', { ...legacy, metadata: { component: model } }),
    writeJson(directory, 'repeated.json', repeated),
    writeJson(directory, 'old.acs.json', memoryCapture),
  ]);
  const { aiboms, inventories, notices } = await discover([['inventory', directory]]);
  assert.deepEqual(aiboms.map(({ file }) => file), ['inventory/components.json', 'inventory/metadata.aibom.json', 'inventory/repeated.json']);
  assert.deepEqual(inventories.map(({ acsFile, acsText }) => [acsFile, JSON.parse(acsText)]), [['inventory/old.acs.json', memoryCapture]]);
  assert.deepEqual(notices, aiboms.map(({file}) => file + ' · No local AgBOM links to this AIBOM.'));
});

test('detects models with libraries or frameworks and preserves data and legacy filename handling', async (t) => {
  const directory = await temporaryInventory(t);
  const mixed = (type) => ({ ...legacy, components: [model, { type, name: type }] });
  const dataset = { ...legacy, metadata: { component: model }, components: [{ type: 'data', name: 'Dataset' }] };
  const memoryStore = {
    type: 'data', name: 'Ledger memory', properties: [{ name: 'acs:kind', value: 'memory_store' }],
  };
  const oldAcs = { ...legacy, metadata: { component: { type: 'application', name: 'Ledger agent' } }, components: [model, memoryStore] };
  const files = {
    'metadata.json': { ...legacy, metadata: { component: model } },
    'library.json': mixed('library'), 'library.aibom.json': mixed('library'),
    'framework.json': mixed('framework'), 'framework.aibom.json': mixed('framework'),
    'nested-library.json': { ...legacy, components: [{ type: 'library', components: [model] }] },
    'framework-only.json': { ...legacy, components: [{ type: 'framework' }] },
    'dataset.json': mixed('data'), 'dataset.aibom.json': mixed('data'),
    'metadata-dataset.json': dataset, 'metadata-dataset.aibom.json': dataset,
    'legacy.json': oldAcs, 'legacy.aibom.json': oldAcs,
    'legacy-library.json': { ...mixed('library'), properties: [{ name: 'acs:agbom_version', value: '0.1.0' }] },
  };
  await Promise.all(Object.entries(files).map(([name, value]) => writeJson(directory, name, value)));
  const { aiboms, inventories, notices } = await discover([['inventory', directory]]);
  const expected = {
    'dataset.aibom.json': 'AIBOM', 'dataset.json': 'unsupported',
    'framework.aibom.json': 'AIBOM', 'framework.json': 'AIBOM', 'framework-only.json': 'unsupported',
    'library.aibom.json': 'AIBOM', 'library.json': 'AIBOM', 'nested-library.json': 'AIBOM',
    'legacy.aibom.json': 'AIBOM', 'legacy.json': 'unsupported',
    'legacy-library.json': 'unsupported',
    'metadata-dataset.aibom.json': 'AIBOM', 'metadata-dataset.json': 'unsupported', 'metadata.json': 'AIBOM',
  };
  const unsupported = (name) => 'inventory/' + name + ' · Unsupported standalone CycloneDX 1.6 document.';
  const actual = Object.fromEntries(Object.keys(expected).map((name) => [name,
    aiboms.some(({ file }) => file === 'inventory/' + name) ? 'AIBOM' : notices.includes(unsupported(name)) ? 'unsupported' : 'missing',
  ]));
  assert.deepEqual(actual, expected);
  assert.deepEqual(inventories, []);
});

test('the inventory count allows exactly 100 JSON files across roots and subdirectories', async (t) => {
  const directory = await temporaryInventory(t);
  const first = join(directory, 'first-root');
  const nested = join(first, 'captures');
  const second = join(directory, 'second-root');
  await mkdir(nested, { recursive: true });
  await mkdir(second);
  await Promise.all(Array.from({ length: 98 }, (_, index) => writeJson(nested, `capture-${index}.acs.json`, capture)));
  await writeFile(join(nested, 'malformed.json'), '{');
  await writeJson(second, 'a-last.acs.json', capture);
  await writeFile(join(second, 'ignored.txt'), '{}');
  const origin = await start(t, { roots: [['first', first], ['second', second]] });
  const inventory = async () => (await fetch(origin + '/api/agbom')).json();

  const exact = await inventory();
  assert.equal(exact.countLimitReached, false);
  assert.equal(exact.filesSkipped, false);
  assert.equal(exact.inventories.length, 99);
  assert.equal(exact.inventories.at(-1).acsFile, 'second/a-last.acs.json');
  assert.deepEqual(exact.notices, ['first/captures/malformed.json · Malformed JSON']);
  await writeJson(second, 'z-overflow.acs.json', capture);
  const overflow = await inventory();
  assert.equal(overflow.countLimitReached, true);
  assert.equal(overflow.filesSkipped, true);
  assert.deepEqual(overflow.inventories, exact.inventories);
  assert.deepEqual(overflow.notices, [...exact.notices,
    'Local inventory limit reached (100 JSON files per refresh). The scan stopped at second/z-overflow.acs.json. Captures or CycloneDX partners beyond this point may be missing. Move some files out of second/ and refresh.']);
});

test('the inventory accepts exactly 1 MiB and skips a JSON file one byte larger', async (t) => {
  const directory = await temporaryInventory(t);
  const bytes = 1024 * 1024;
  const exact = JSON.stringify(capture).padEnd(bytes);
  const multibyte = JSON.stringify({ ...capture, agent: { ...capture.agent, name: 'Ledger é' } });
  const tooLarge = multibyte.padEnd(bytes);
  assert.equal(Buffer.byteLength(tooLarge), bytes + 1);
  await writeFile(join(directory, 'a-oversized.json'), tooLarge);
  await writeFile(join(directory, 'b-exact.json'), exact);
  const result = await discover([['inventory', directory]]);
  assert.equal(result.countLimitReached, false);
  assert.equal(result.filesSkipped, true);
  assert.deepEqual(result.inventories.map(({ acsFile, acsText }) => [acsFile, Buffer.byteLength(acsText)]), [['inventory/b-exact.json', bytes]]);
  assert.deepEqual(result.notices, ['inventory/a-oversized.json · Skipped because it exceeds the 1 MiB per-file limit.']);
});

test('the public preview serves only public viewer files', async (t) => {
  const origin = await start(t, { mode: 'public' });
  const viewer = origin + docsPath;
  const page = await fetch(viewer);
  assert.equal(page.status, 200);
  assert.match(await page.text(), /Sample AgBOM/);
  for (const path of ['/api/agbom', docsPath + 'api/agbom', docsPath + 'local.js', docsPath + 'local-evidence.mjs',
    docsPath + 'examples/museum-kiosk.cdx.json']) {
    assert.equal((await fetch(origin + path)).status, 404, path);
  }
});
