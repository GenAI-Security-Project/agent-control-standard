import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdir, readFile, rm, utimes, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { publicDir, root } from '../../tools/agbom-viewer/build.mjs';
import { createViewerServer, docsPath } from '../../tools/agbom-viewer/serve.mjs';
import { temporaryInventory } from './support.mjs';

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.VIEWER_PLAYWRIGHT ?? 'playwright');
let browser;

before(async () => {
  browser = await chromium.launch({ executablePath: process.env.VIEWER_BROWSER });
});
after(async () => browser?.close());

async function httpViewer(t, options) {
  const server = await createViewerServer(options);
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.closeAllConnections(); return new Promise((done) => server.close(done)); });
  return 'http://127.0.0.1:' + server.address().port;
}

async function monitoredPage(t, options) {
  const page = await browser.newPage(options);
  page.setDefaultTimeout(7000);
  const errors = [];
  const requests = [];
  page.on('pageerror', (error) => errors.push(error.message));
  page.on('console', (msg) => { if (msg.type() === 'error') errors.push(msg.text()); });
  page.on('request', (request) => requests.push(request.url()));
  t.after(async () => {
    await page.context().close();
    assert.deepEqual(errors, []);
  });
  return { page, requests };
}

const downloadPath = 'examples/sample-cyclonedx.json';
const aibomHeader = ['$schema', 'bomFormat', 'specVersion', 'serialNumber', 'version', 'metadata'];
const bodyText = (page, selector) => page.locator(selector).innerText();
const localRefresh = (page) => page.getByRole('button', { name: 'Refresh local inventory' });
const localAgent = (page) => page.locator('#your-inventories').getByLabel('Agent', { exact: true });
const localCapture = (page) => page.locator('#your-inventories').getByLabel('ACS Capture', { exact: true });
const saveFixture = (directory, name, value) => writeFile(join(directory, name), JSON.stringify(value));

async function assertCaptureGroups(select, expected) {
  const actual = await select.locator('optgroup').evaluateAll((groups) => groups.map(({label, children}) =>
    [label, [...children].map(({text, disabled}) => [text, disabled])]));
  const labels = ['Startup', 'Runtime', 'Capture phase not recorded'];
  assert.deepEqual(actual, labels.map((label, i) =>
    [label, expected[i].length ? expected[i].map((text) => [text, false]) : [['None', true]]]));
}

async function openLocal(page, origin) {
  await page.goto(origin + '/#your-inventories');
  await localCapture(page).waitFor();
}

test('public sample at the nested ACS path, with mobile keyboard review and exact download', async (t) => {
  const origin = await httpViewer(t, { mode: 'public' });
  const { page, requests } = await monitoredPage(t, { viewport: { width: 390, height: 844 }, reducedMotion: 'reduce' });
  await page.goto(origin + docsPath);
  assert.equal(await bodyText(page, '#sample-title'), 'Sample AgBOM');
  assert.equal(await bodyText(page, 'h1'), 'AgBOM Viewer');
  assert.equal(await bodyText(page, '.brand strong'), 'OWASP ACS - AgBOM Viewer');
  assert.equal(await page.getByRole('link', { name: 'Back to Inspect' }).evaluate((link) => link.href),
    origin + '/docs/spec/inspect/');
  assert.equal(JSON.parse(await bodyText(page, '#sample-json')).specVersion, '2.0-dev');
  assert.equal(await page.getByRole('link', { name: 'Local BOMs', exact: true }).count(), 0);
  assert.equal(await page.locator('#your-inventories').count(), 0);
  for (const path of ['/api/agbom', docsPath + 'api/agbom', docsPath + 'local.js']) {
    assert.equal((await page.request.get(origin + path)).status(), 404);
  }
  assert.equal(await page.locator('#agbom').count(), 0);
  assert.equal(await page.getByText('Model AIBOM reference', { exact: true }).count(), 0);
  assert.equal(await page.locator('#agbom-json table').count(), 0);
  assert.equal(await page.getByRole('link', { name: 'Review full mapping' }).getAttribute('href'), '#cyclonedx-mapping/all');
  assert.deepEqual(await page.evaluate(async () => {
    await document.fonts.ready;
    return [...document.fonts].map((font) => font.status);
  }), ['loaded']);
  await page.keyboard.press('Tab');
  assert.equal(await page.locator(':focus').textContent(), 'Skip to viewer');
  await page.getByRole('button', { name: 'Light mode' }).press('Enter');
  assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
  await page.getByRole('link', { name: 'CycloneDX mapping', exact: true }).press('Enter');
  assert.equal(await page.locator(':focus').textContent(), 'CycloneDX mapping');
  assert.equal(await page.locator('#question option:checked').textContent(), 'All mapping rules');
  assert.ok(await page.locator('#evidence .path').first().isVisible());
  await page.getByRole('checkbox', { name: 'Show JSON paths' }).uncheck();
  await page.locator('#evidence .rule-link a').first().click();
  assert.ok(await page.locator('details.rule-card[open]').isVisible());
  assert.equal(await page.locator('.rule-card').count(), 54);
  await page.getByRole('link', { name: 'Field reference', exact: true }).click();
  await page.getByText('CycloneDX document fields', { exact: false }).first().click();
  assert.match(await bodyText(page, '#reference-content'), /serialNumber\s+string\s+Optional/);
  const components = page.locator('#reference-content details').filter({ has: page.locator('summary', { hasText: /^Components/ }) });
  await components.locator('summary').click();
  const region = components.getByRole('region', { name: 'Components' });
  for (const width of [1280, 390]) {
    await page.setViewportSize({ width, height: 844 });
    const layout = await region.evaluate((region) => {
      const rows = [...region.querySelectorAll('tbody tr')];
      const long = rows.find((row) => row.cells[3].innerText.length > 400);
      const multiple = rows.find((row) => row.cells[4].querySelectorAll('a').length > 1);
      const links = [...multiple.cells[4].querySelectorAll('a')];
      const fits = links.every((link) => {
        const range = document.createRange();
        range.selectNodeContents(link);
        const glyphs = [...range.getClientRects()];
        const cell = multiple.cells[4].getBoundingClientRect();
        return glyphs.length === 1 && glyphs[0].right <= cell.right;
      });
      const ruleHeader = region.querySelector('thead th:last-child');
      const range = document.createRange();
      range.selectNodeContents(ruleHeader);
      region.scrollLeft = region.scrollWidth;
      return {
        fits,
        oneLineHeader: range.getClientRects().length === 1,
        descriptionWraps: long.cells[3].getBoundingClientRect().height > 60,
        scrolls: region.scrollLeft > 0,
      };
    });
    assert.deepEqual(layout, { fits: true, oneLineHeader: true, descriptionWraps: true, scrolls: width === 390 });
  }
  const rule = components.getByRole('link', { name: 'View Rule AG-030', exact: true });
  await rule.click();
  assert.match(await bodyText(page, '#AG-030'), /Rule detail/);
  assert.match(await bodyText(page, '#AG-030'), /Description/);
  await page.getByRole('link', { name: 'CycloneDX mapping', exact: true }).click();
  assert.equal(await page.locator('#evidence .path').first().isVisible(), false);
  await page.getByRole('checkbox', { name: 'Show JSON paths' }).check();
  const unresolved = await page.locator('.rule-card').evaluateAll((cards) => cards.map(({id}) => id).filter((id) =>
    ![...document.querySelectorAll('#evidence tr')].some((row) =>
      row.querySelector('a[href="#' + id + '"]') && row.querySelectorAll('td code.literal, td code.inline-code').length >= 2)));
  assert.deepEqual(unresolved, [], 'each rule has positive evidence in the primary example');
  const reference = page.locator('#evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  assert.match(await reference.innerText(), /sample-model\.aibom\.json/);
  assert.ok(await reference.getByRole('cell').first().getByText('N/A for this external reference', { exact: true }).isVisible());
  assert.equal(await reference.getByRole('link', { name: /View Rule/ }).count(), 0);
  await reference.getByRole('button', { name: 'Open AIBOM JSON' }).click();
  assert.match(await bodyText(page, '#aibom-json'), /"specVersion": "1\.7"/);
  await page.getByRole('button', { name: 'Close' }).click();
  const focus = page.locator('#focus-filter');
  for (const kind of ['document', 'model', 'mcp_server', 'a2a_peer', 'tool', 'skill', 'knowledge_source', 'memory_store', 'agent_capability']) {
    await focus.selectOption(kind);
    assert.ok(await page.locator('#evidence tbody tr').count(), kind + ' has matching fields');
  }
  await focus.selectOption('a2a_peer');
  await page.locator('#group-filter').selectOption('Evidence questions');
  assert.match(await bodyText(page, '#evidence'), /Agent card ref/);
  assert.match(await bodyText(page, '#evidence'), /Protocol version/);
  await page.locator('#coverage-filter').selectOption('ACS convention');
  assert.deepEqual([...new Set(await page.locator('#evidence .badge').allTextContents())], ['ACS convention']);
  await page.locator('#coverage-filter').selectOption('');
  await focus.selectOption('document');
  await page.locator('#group-filter').selectOption('Document and agent');
  await focus.selectOption('model');
  assert.equal(await page.locator('#group-filter').inputValue(), '');
  assert.match(await reference.innerText(), /externalReferences\[0\]\.url/);
  await page.locator('#question').selectOption({ label: 'Which AIBOM file describes this model revision?' });
  assert.equal(await page.locator('#evidence tbody tr').count(), 1);
  assert.match(await reference.innerText(), /sample-model\.aibom\.json/);
  await page.getByRole('button', { name: 'All mapping rules' }).click();
  for (const id of ['focus-filter', 'group-filter', 'coverage-filter', 'question']) {
    assert.equal(await page.locator('#' + id).inputValue(), '');
  }
  assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), 390);
  await page.getByRole('link', { name: 'Sample AgBOM', exact: true }).click();
  await page.locator('#sample-component').selectOption('model-1');
  await page.getByRole('button', { name: 'Expected types in JSON' }).click();
  assert.match(await bodyText(page, '#sample-mode-note'), /Reading guide/);
  assert.match(await bodyText(page, '#sample-json'), /<URI for the model AIBOM>/);
  await page.getByRole('link', { name: 'Review this component’s mapping' }).click();
  assert.equal(await page.locator('#focus-filter').inputValue(), 'model');
  await page.locator('#question').selectOption('AG-029');
  assert.equal(await page.locator('#evidence tbody tr').count(), 1);
  const context = page.locator('#evidence tr').filter({ has: page.getByRole('link', { name: 'View Rule AG-029', exact: true }) });
  assert.match(await context.locator('td').nth(0).innerText(), /model_fields\.context_window\s+integer\s+64000/);
  assert.match(await context.locator('td').nth(1).innerText(), /Property acs:model:context_window\s+string containing an integer\s+"64000"/);
  const files = await bodyText(page, '#cyclonedx-mapping');
  assert.match(files, /ACS source\s+examples\/sample-agbom-v0.1.0.json/);
  assert.match(files, /CycloneDX sample\s+examples\/sample-cyclonedx.json/);
  for (const filename of ['sample-agbom-v0.1.0.json', 'sample-cyclonedx.json']) assert.equal(files.split(filename).length - 1, 1);
  assert.ok((await page.locator('#evidence .path').allTextContents()).every((path) => path.startsWith('$')));
  await page.getByRole('link', { name: 'Sample AgBOM', exact: true }).click();
  await page.locator('#sample-component').selectOption('all');
  await page.getByRole('link', { name: 'Review full mapping' }).click();
  assert.equal(await page.locator('#focus-filter').inputValue(), '');
  assert.equal(await page.locator('#question').inputValue(), '');
  await page.getByRole('link', { name: 'Sample AgBOM', exact: true }).click();
  await page.locator('#sample-component').selectOption('model-1');
  const waiting = page.waitForEvent('download');
  await page.getByRole('link', { name: 'Download full CycloneDX 2.0-dev AgBOM JSON' }).click();
  const download = await waiting;
  assert.equal(download.suggestedFilename(), 'sample-cyclonedx.json');
  assert.deepEqual(await readFile(await download.path()), await readFile(join(publicDir, downloadPath)));
  assert.ok(requests.every((url) => url.startsWith(origin + docsPath) && !url.includes('/api/agbom')), requests.join('\n'));
});

for (const mode of ['public', 'local']) {
  test(`Tool Guide opens and navigates by keyboard at 390 px in ${mode} mode`, async (t) => {
    const origin = await httpViewer(t, { mode, roots: [] });
    const { page, requests } = await monitoredPage(t, { viewport: { width: 390, height: 844 }, reducedMotion: 'reduce' });
    await page.goto(origin + (mode === 'public' ? docsPath : '/') + '#tool-guide');
    const nav = page.getByRole('navigation', { name: 'Viewer navigation' });
    const guide = page.getByRole('region', { name: 'AgBOM Viewer Tool Guide' });
    const heading = guide.getByRole('heading', { name: 'AgBOM Viewer Tool Guide' });
    const guideLink = nav.getByRole('link', { name: 'Tool Guide', exact: true });
    const link = (name) => guide.getByRole('link', { name, exact: true });
    assert.ok(await heading.isVisible());
    assert.equal(await guideLink.getAttribute('aria-current'), 'page');
    assert.equal(await bodyText(page, '#about > summary'), 'About');
    assert.equal(await page.locator('footer > a').count(), 0);
    assert.ok(await guide.evaluate((node) => node.scrollWidth <= node.clientWidth &&
      document.documentElement.scrollWidth === window.innerWidth));

    for (const [label, hash] of [
      ['Sample AgBOM', '#agbom-json'], ['Explore Use Cases', '#use-case'], ['CycloneDX mapping', '#cyclonedx-mapping'],
      ['Field reference', '#field-reference'], ['Mapping rules', '#mapping-rules'],
    ]) {
      assert.equal(await link(label).getAttribute('href'), hash);
    }
    for (const [label, url] of [
      ['Inspect Local BOMs', 'https://owasp-genai-acs.org/docs/spec/inspect/agbom_viewer_local/'],
      ['Museum BERT fixture', 'https://github.com/GenAI-Security-Project/agent-control-standard/tree/integration/tests/agbom_viewer/fixtures/museum-collections-hf-bert/'],
      ['Test the Viewer with the Museum BERT pack', 'https://owasp-genai-acs.org/docs/spec/inspect/agbom_viewer_museum/'],
    ]) {
      assert.equal(await link(label).evaluate((anchor) => anchor.href), url);
    }
    if (mode === 'local') {
      assert.equal(await page.getByRole('link', { name: 'Back to Inspect' }).evaluate((anchor) => anchor.href),
        'https://owasp-genai-acs.org/docs/spec/inspect/');
      await link('Local BOMs').press('Enter');
      assert.equal(new URL(page.url()).hash, '#your-inventories');
      assert.equal(await page.locator(':focus').textContent(), 'Local BOMs');
      await page.goBack();
      await heading.waitFor();
    } else {
      assert.equal(await link('Local BOMs').count(), 0);
      assert.match(await guide.innerText(), /Local BOMs is available when you run the Viewer locally/);
    }

    await page.getByRole('button', { name: 'Light mode' }).press('Enter');
    await nav.getByRole('link', { name: 'Sample AgBOM', exact: true }).press('Enter');
    assert.equal(await page.locator(':focus').textContent(), 'Sample AgBOM');
    await guideLink.press('Enter');
    assert.equal(new URL(page.url()).hash, '#tool-guide');
    assert.equal(await page.locator('html').getAttribute('data-theme'), 'light');
    assert.equal(await page.locator(':focus').textContent(), 'AgBOM Viewer Tool Guide');
    await page.keyboard.press('Tab');
    assert.equal(await page.locator(':focus').textContent(), 'Sample AgBOM');
    await page.keyboard.press('Tab');
    assert.equal(await page.locator(':focus').textContent(), 'Explore Use Cases');
    await page.keyboard.press('Enter');

    const scenario = page.getByRole('heading', { name: 'Explore Use Cases', exact: true });
    assert.equal(new URL(page.url()).hash, '#use-case');
    assert.equal(await page.locator(':focus').textContent(), 'Explore Use Cases');
    assert.ok(await page.locator('#case-context').isVisible());
    assert.match(await bodyText(page, '#case-context'), /Ledger assistant/i);
    await page.goBack();
    await heading.waitFor();
    assert.equal(await guideLink.getAttribute('aria-current'), 'page');
    await page.goForward();
    await scenario.waitFor();
    assert.equal(await nav.getByRole('link', { name: 'Explore Use Cases', exact: true }).getAttribute('aria-current'), 'page');
    assert.ok(requests.every((url) => url.startsWith(origin)), requests.join('\n'));
  });
}

test('file URL works offline with the Tool Guide, local font and sample download', async (t) => {
  const { page, requests } = await monitoredPage(t, { offline: true });
  await page.goto(pathToFileURL(join(publicDir, 'index.html')).href + '#tool-guide');
  const guide = page.getByRole('region', { name: 'AgBOM Viewer Tool Guide' });
  assert.match(await guide.innerText(), /Museum BERT fixture comes with the ACS checkout/);
  await guide.getByRole('link', { name: 'Sample AgBOM', exact: true }).press('Enter');
  assert.equal(await page.locator(':focus').textContent(), 'Sample AgBOM');
  assert.deepEqual(await page.evaluate(async () => {
    await document.fonts.ready;
    return [...document.fonts].map((font) => font.status);
  }), ['loaded']);
  const waiting = page.waitForEvent('download');
  await page.getByRole('link', { name: 'Download full CycloneDX 2.0-dev AgBOM JSON' }).click();
  // The offline download comes from the bundle, which normalizes Windows checkout line endings.
  const download = await waiting;
  assert.equal(download.suggestedFilename(), 'sample-cyclonedx.json');
  const sampleJson = await readFile(join(publicDir, downloadPath), 'utf8');
  assert.deepEqual(await readFile(await download.path()), Buffer.from(sampleJson.replaceAll('\r\n', '\n')));
  await page.getByRole('link', { name: 'Explore Use Cases' }).click();
  assert.match(await bodyText(page, '#case-context'), /finance assistant/);
  assert.match(await bodyText(page, '.stage-artifacts'), /example-ledger-agent_startup\.cdx\.json/);
  const compareSection = page.locator('#scenario-content .snapshot-comparison');
  assert.ok(await compareSection.locator(':scope > summary').isVisible());
  assert.equal(await compareSection.getAttribute('open'), null);
  assert.equal(await compareSection.getByLabel('Baseline').isVisible(), false);
  assert.equal(await compareSection.locator('#scenario-baseline').inputValue(), 'ledger-startup');
  assert.equal(await compareSection.locator('#scenario-target').inputValue(), 'ledger-after-discovery');
  assert.ok(await compareSection.evaluate((node) =>
    Boolean(node.compareDocumentPosition(document.querySelector('.stage-investigation')) & Node.DOCUMENT_POSITION_FOLLOWING)));
  const source = page.locator('.stage-artifacts details').filter({ hasText: 'View ACS source inventory' });
  assert.equal(await source.getAttribute('open'), null);
  assert.equal(await source.locator('.artifact-filename').isVisible(), false);
  await source.locator('summary').click();
  assert.match(await source.innerText(), /example-ledger-agent_startup\.acs\.json/);
  const reference = page.locator('.stage-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  assert.match(await reference.innerText(), /example-ledger-model\.aibom\.json/);
  assert.match(await reference.innerText(), /urn:cdx:.*\/1/);
  assert.match(await reference.innerText(), /Document ID .*BOM revision 1/);
  assert.equal(await reference.locator('.badge').count(), 0);
  assert.equal(await page.locator('#investigation-focus-filter option[value="a2a_peer"]').textContent(), 'A2A peer (absent)');
  await page.locator('#investigation-focus-filter').selectOption('model');
  assert.match(await reference.innerText(), /example-ledger-model\.aibom\.json/);
  await page.locator('#investigation-question').selectOption({ label: 'Which AIBOM file describes this model revision?' });
  assert.equal(await page.locator('.stage-evidence tbody tr').count(), 1);
  await reference.getByRole('button', { name: 'Open AIBOM JSON' }).click();
  assert.equal(await bodyText(page, '#aibom-title'), 'example-ledger-model.aibom.json');
  await page.keyboard.press('Escape');
  await page.locator('#scenario-capture').selectOption({label: 'After tool discovery'});
  await page.setViewportSize({width: 390, height: 844});
  await compareSection.locator(':scope > summary').click();
  const comparison = page.getByRole('table', { name: 'Snapshot matrix' });
  assert.match(await comparison.locator('thead').textContent(), /BaselineStartup/);
  assert.match(await comparison.locator('thead').textContent(), /ComparisonAfter tool discovery/);
  assert.equal(await comparison.locator('tbody tr').count(), 2);
  assert.equal(await compareSection.locator('.comparison-source').innerText(), 'Compared using CycloneDX artifacts');
  const added = comparison.getByRole('row', { name: /Component added.*Search/ });
  assert.match(await added.locator('td').nth(0).innerText(), /Absent/);
  assert.match(await added.locator('td').nth(1).innerText(), /Present/);
  assert.equal(await added.getByText('search-tool', {exact: true}).isVisible(), false);
  await added.locator('details > summary').first().press('Enter');
  assert.ok(await added.getByText('search-tool', {exact: true}).isVisible());
  const edge = comparison.getByRole('row', { name: /Relationship added.*Ledger/ });
  assert.ok(await edge.getByText('Added: Search', {exact: true}).isVisible());
  await edge.locator('details > summary').press('Enter');
  assert.ok(await edge.getByText('"search-tool"', {exact: true}).isVisible());
  assert.ok(await edge.getByText('ledger-mcp-server', {exact: true}).isVisible());
  assert.ok(await edge.getByText('acs:exposes-tool', {exact: true}).isVisible());
  assert.ok(await edge.getByText('$.blueprints[0].relationships[0].custom[0].targets[1]', {exact: true}).isVisible());
  assert.match(await bodyText(page, '.stage-artifacts'), /example-ledger-agent_after-discovery\.cdx\.json/);
  assert.ok((await page.locator('.stage-evidence .path').allTextContents()).every((path) => path.startsWith('$')));

  const brief = compareSection.getByRole('button', {name: 'Change brief', exact: true});
  const swap = compareSection.getByRole('button', {name: 'Swap snapshots'});
  await brief.press('Enter');
  assert.equal(await brief.getAttribute('aria-pressed'), 'true');
  assert.ok(await compareSection.evaluate((node) => node.scrollWidth <= node.clientWidth));
  assert.equal(await comparison.count(), 0);
  assert.equal(await compareSection.getByLabel('Baseline').inputValue(), 'ledger-startup');
  assert.equal(await compareSection.getByLabel('Comparison', {exact: true}).inputValue(), 'ledger-after-discovery');
  assert.ok(await compareSection.locator('.brief-group').filter({hasText: 'Ledger MCP server'})
    .getByText('Added: Search', {exact: true}).isVisible());
  await swap.press('Enter');
  assert.equal(await compareSection.getByLabel('Baseline').inputValue(), 'ledger-after-discovery');
  assert.equal(await compareSection.getByLabel('Comparison', {exact: true}).inputValue(), 'ledger-startup');
  assert.ok(await swap.evaluate((button) => button === document.activeElement));
  assert.ok(await compareSection.getByText('Removed: Search', {exact: true}).isVisible());
  await compareSection.getByRole('button', {name: 'Matrix', exact: true}).press('Enter');
  assert.ok(await comparison.getByRole('row', {name: /Component removed.*Search/}).isVisible());
  await swap.press('Enter');
  assert.ok(await added.isVisible());
  await page.locator('#scenario-capture').selectOption({label: 'Startup'});
  await page.locator('#scenario-target').selectOption('ledger-startup');
  assert.equal(await comparison.count(), 0);
  assert.ok(await page.getByRole('heading', { name: 'Investigate this stage · Startup' }).isVisible());
  assert.ok(requests.every((url) => url.startsWith('file:') && !url.includes('/api/agbom')));
});

test('the Financial Filings example compares pinned model revisions and opens both AIBOMs offline', async (t) => {
  const { page, requests } = await monitoredPage(t, { offline: true });
  await page.goto(pathToFileURL(join(publicDir, 'index.html')).href + '#use-case');
  await page.locator('#use-case-choice').selectOption('filings');
  const capture = page.locator('#use-case').getByLabel('ACS Capture', {exact: true});
  await assertCaptureGroups(capture, [['Startup'], ['After model update'], []]);
  assert.equal(await page.getByRole('heading', {name: 'Inventory lifecycle', exact: true}).count(), 0);
  assert.equal(await page.getByRole('button', {name: /After model update/}).count(), 0);
  const panel = page.locator('#scenario-content .snapshot-comparison');
  await panel.locator(':scope > summary').click();
  assert.equal(await panel.getByLabel('Baseline', { exact: true }).inputValue(), 'filings-startup');
  assert.equal(await panel.getByLabel('Comparison', { exact: true }).inputValue(), 'filings-after-model-update');
  const table = page.getByRole('table', { name: 'Snapshot matrix' });
  const version = table.getByRole('row', { name: /Model revision/ });
  assert.deepEqual(await version.locator('.literal').allTextContents(), ['"39fddf34"', '"2f829913"']);
  assert.equal(await table.getByRole('row', { name: /Component added|Component removed|Relationship added|Relationship removed/ }).count(), 0);

  const docs = [];
  for (const [label, revision] of [['Startup', '39fddf34'], ['After model update', '2f829913']]) {
    await capture.selectOption({label});
    assert.ok(await page.getByRole('heading', {name: 'Investigate this stage · ' + label, exact: true}).isVisible());
    await page.locator('#investigation-focus-filter').selectOption('model');
    const row = page.locator('.stage-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
    assert.match(await row.innerText(), /BOM-Link model component.*\$\.\s*components\[0\]/);
    await row.getByRole('button', { name: 'Open AIBOM JSON' }).click();
    const filename = 'example-filings-finbert-' + revision + '.aibom.json';
    assert.equal(await bodyText(page, '#aibom-title'), filename);
    const aibom = JSON.parse(await bodyText(page, '#aibom-json'));
    assert.deepEqual(aibom, JSON.parse(await readFile(join(publicDir, 'examples', filename), 'utf8')));
    assert.deepEqual(Object.keys(aibom).slice(0, aibomHeader.length), aibomHeader);
    assert.equal(aibom.components[0].version, revision);
    docs.push(aibom.serialNumber);
    await page.getByRole('button', { name: 'Close', exact: true }).click();
  }
  assert.notEqual(docs[0], docs[1]);
  assert.ok(requests.every((url) => url.startsWith('file:') && !url.includes('/api/agbom')));
});

test('local captures, comparison, pairing, partial data, events and original AIBOMs', async (t) => {
  const fixture = await temporaryInventory(t);
  const scenario = join(root, 'data', 'examples', 'developer-support');
  const initial = JSON.parse(await readFile(join(scenario, 'session-start.agbom.json'), 'utf8'));
  const latest = JSON.parse(await readFile(join(scenario, 'after-discovery.agbom.json'), 'utf8'));
  const payload = '<img src="https://example.invalid/inert.png" onerror="alert(1)">';
  initial.agent.name = payload;
  initial.agbom_version = '0.0.9';
  delete initial.components.find(({id}) => id === 'internal-review-mcp').mcp_server_fields;
  latest.components.reverse();
  latest.components.find(({id}) => id === 'support-triage-model').version = 'next-revision';
  const save = async (name, obj) => writeFile(join(fixture, name), JSON.stringify(obj));
  for (const folder of ['early', 'later', 'partial']) await mkdir(join(fixture, folder));
  await save('early/my-agent.json', initial);
  await save('later/my-agent.json', latest);
  await save('partial/my-agent.acs.json', { agbom_version: '0.1.0', agent: { agent_id: 'partial' }, components: [
    { id: 'ambiguous', type: 'model', name: '', model_fields: { context_window: 0, args: { flag: false, value: null } } },
    { id: 'ambiguous', type: 'model', name: 'Incomplete' },
  ] });
  const sourceBefore = await readFile(join(fixture, 'later/my-agent.json'));
  await writeFile(join(fixture, 'partial/my-agent.cdx.json'), '{ malformed');
  await save('unassociated.event.json', JSON.parse(await readFile(join(scenario, 'discovery-diff.event.json'), 'utf8')));
  const origin = await httpViewer(t, { roots: [['inventory', fixture]] });
  const { page, requests } = await monitoredPage(t);
  await page.goto(origin);
  const local = page.getByRole('link', { name: 'Local BOMs', exact: true });
  assert.equal(await local.getAttribute('href'), '#your-inventories');
  await local.click();
  assert.ok(await page.getByRole('heading', { name: 'Local BOMs', exact: true }).isVisible());
  assert.match(await bodyText(page, '#your-inventories'),
    /Open ACS captures and CycloneDX AgBOMs from inventory\/ at the root of this checkout/);
  await page.locator('#agbom').waitFor();
  assert.equal(await page.locator('#agbom option:not([disabled])').count(), 2);
  await assertCaptureGroups(localCapture(page), [[], [], ['early/my-agent.json', 'later/my-agent.json']]);
  assert.equal(await page.locator('#personal-history').count(), 0);
  assert.equal(await page.getByRole('heading', {name: 'Snapshot history', exact: true}).count(), 0);
  assert.equal(await page.getByLabel('Capture series', {exact: true}).count(), 0);
  await page.locator('#personal-comparison > details > summary').click();
  await page.locator('#manual-baseline').selectOption('inventory/early/my-agent.json');
  await page.locator('#manual-target').selectOption('inventory/later/my-agent.json');
  assert.match(await bodyText(page, '#personal-comparison'), /next-revision/);
  assert.match(await bodyText(page, '#personal-comparison'), /Added components \(2\)/);
  assert.match(await bodyText(page, '#personal-comparison'), /Changed typed relationships \(1\)/);
  const parentPath = page.locator('#personal-comparison .snapshot-change code.path')
    .filter({ hasText: /^\$\.components\[\d+\]\.mcp_server_fields$/ });
  assert.equal(await parentPath.count(), 2);
  assert.equal(await page.locator('#personal-comparison .snapshot-change > th > strong')
    .filter({ hasText: /Mcp server fields/ }).count(), 0);
  await page.locator('#manual-baseline').selectOption('inventory/later/my-agent.json');
  await page.locator('#manual-target').selectOption('inventory/early/my-agent.json');
  assert.match(await bodyText(page, '#personal-comparison'), /Removed components \(2\)/);
  assert.match(await bodyText(page, '#personal-comparison'), /Changed typed relationships \(1\)/);
  assert.equal(await parentPath.count(), 2);
  await page.locator('#personal-events > details > summary').click();
  assert.match(await bodyText(page, '#personal-events'), /No associated baseline/);
  await page.locator('#agbom').selectOption('inventory/early/my-agent.json');
  assert.match(await bodyText(page, '#personal-artifacts'), /AgBOM schema\s+0\.0\.9/);
  assert.equal(await page.getByRole('link', { name: 'Download sample AgBOM JSON' }).isVisible(), false);
  assert.match(await bodyText(page, '#personal-artifacts .inventory-summary'), /<img src=/);
  assert.equal(await page.locator('img').count(), 0);
  assert.match(await bodyText(page, '#personal-artifacts'), /No CycloneDX export supplied/);
  const goodCdx = { specFormat: 'CycloneDX', specVersion: '2.0-dev', inventories: [{ subject: { refId: latest.agent.agent_id }, components: [] }],
    properties: [{ name: 'acs:generated_at', value: 'different' }] };
  await save('later/my-agent.cdx.json', goodCdx);
  await save('capture-index.json', { series: [{ id: 'explicit', label: 'Manual test series', captures: [
    { file: 'early/my-agent.json', label: 'One' }, { file: 'later/my-agent.json', label: 'Two' }
  ] }] });
  await local.click();
  await page.getByRole('button', { name: 'Refresh local inventory' }).click();
  await localCapture(page).locator('option').filter({hasText: /^One$/}).waitFor({state: 'attached'});
  await localCapture(page).selectOption({label: 'Two'});
  assert.match(await bodyText(page, '#personal-artifacts'), /Pairing mismatch \(snapshot time\)/);
  goodCdx.properties[0].value = latest.generated_at;
  await save('later/my-agent.cdx.json', goodCdx);
  await local.click();
  const updated = page.waitForResponse((response) => response.url().endsWith('/api/agbom'));
  await page.getByRole('button', { name: 'Refresh local inventory' }).click();
  await updated;
  await page.locator('#personal-artifacts').getByText('View CycloneDX JSON').waitFor();
  await page.locator('#personal-artifacts').getByText('View CycloneDX JSON').click();
  assert.match(await bodyText(page, '#personal-artifacts'), /inventory\/later\/my-agent.cdx.json/);
  await localAgent(page).selectOption('agent:partial');
  assert.equal(await localCapture(page).inputValue(), 'inventory/partial/my-agent.acs.json');
  assert.match(await bodyText(page, '#personal-artifacts'), /Expected a valid CycloneDX 2.0-dev export/);
  await page.locator('#inventory-notices summary').click();
  assert.match(await bodyText(page, '#inventory-notices'), /\.provider is required and missing/);
  assert.match(await bodyText(page, '#inventory-notices'), /Ambiguous component ID/);
  await page.getByRole('link', { name: 'Explore Use Cases' }).click();
  await page.locator('#use-case-choice').selectOption('developer');
  assert.match(await bodyText(page, '.stage-artifacts'), /session-start\.cdx\.json/);
  const modelRow = page.locator('.stage-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  assert.match(await modelRow.innerText(), /Qwen_Qwen2\.5-0\.5B-Instruct_aibom_1_7\.json/);
  assert.match(await modelRow.innerText(), /Filename from model-associations\.json/);
  assert.match(await bodyText(page, '#scenario-content'), /7ae55760/);
  assert.match(await bodyText(page, '#scenario-content'), /Agent-selectable triage model/);
  await page.locator('#scenario-capture').selectOption({label: 'After tool discovery'});
  assert.match(await bodyText(page, '#scenario-content'), /2e1fd397/);
  assert.match(await bodyText(page, '#scenario-content'), /Tool backend · Review a code change tool/);
  assert.match(await bodyText(page, '#scenario-content'), /Matching recorded identifier and revision/);
  assert.doesNotMatch(await bodyText(page, '#scenario-content'), /17955505\d+/);
  await page.locator('#scenario-content .snapshot-comparison > summary').click();
  assert.equal(await page.locator('#scenario-content .timeline').count(), 0);
  assert.match(await bodyText(page, '#scenario-content'), /Compared using CycloneDX artifacts/);
  await page.getByText('Reported by ACS change event · Component diff', { exact: true }).click();
  assert.match(await bodyText(page, '#scenario-content'), /Reported component changes agree with/);
  assert.match(await bodyText(page, '#scenario-content'), /mcp-review-list-tools/);
  await page.getByText('Reported by ACS change event · Full snapshot', { exact: true }).click();
  assert.match(await bodyText(page, '#scenario-content'), /Embedded snapshot matches/);
  await page.getByText('agbom/snapshot · Session-start snapshot', { exact: true }).click();
  assert.match(await bodyText(page, '#scenario-content'), /session_start/);
  await save('standalone.cdx.json', { specFormat: 'CycloneDX', specVersion: '2.0-dev', inventories: [
    { subject: { refId: 'independent', name: 'Independent CycloneDX' }, components: [
      { refId: 'model', type: 'machine-learning-model', name: 'Imported model', version: '7ae55760',
        externalReferences: [{ type: 'bom', url: 'https://example.invalid/unknown.json' }] },
      { refId: 'external-server', type: 'service', name: 'Example API', properties: [{name: 'acs:kind', value: 'mcp_server'}] },
      { refId: 'remote-tool-id', type: 'application', name: 'Imported operation', properties: [{name: 'acs:kind', value: 'tool'}] },
    ] },
    { subject: { refId: 'second', name: 'Independent second inventory' }, components: [] },
  ], blueprints: [{relationships: [{ref: 'external-server', custom: [
    {type: 'acs:exposes-tool', targets: ['remote-tool-id', 'missing-tool-id']},
  ]}]}] });
  const localAibom = 'Qwen_Qwen2.5-0.5B-Instruct_aibom_1_7.json';
  await save('imported.aibom.json', JSON.parse(await readFile(join(scenario, 'aiboms', localAibom), 'utf8')));
  await save('metadata-model.json', {
    bomFormat: 'CycloneDX', specVersion: '1.7',
    metadata: { component: { type: 'machine-learning-model', name: 'Metadata model', version: 'abc1234' } },
  });
  await local.click();
  await page.getByRole('button', { name: 'Refresh local inventory' }).click();
  await localAgent(page).locator('option').filter({hasText: 'Independent second inventory'}).waitFor({state: 'attached'});
  assert.equal(await localAgent(page).locator('option').count(), 4);
  await localAgent(page).selectOption({label: 'Independent second inventory'});
  assert.equal(await localCapture(page).inputValue(), 'inventory/standalone.cdx.json#inventory-1');
  await assertCaptureGroups(localCapture(page), [[], [], ['standalone.cdx.json · Inventory 2']]);
  await localAgent(page).selectOption({label: 'Independent CycloneDX'});
  assert.equal(await localCapture(page).inputValue(), 'inventory/standalone.cdx.json#inventory-0');
  await page.locator('#personal-focus-filter').selectOption('model');
  const unresolvable = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  assert.match(await unresolvable.innerText(), /https:\/\/example\.invalid\/unknown\.json/);
  assert.match(await unresolvable.innerText(), /AIBOM file unavailable/);
  assert.match(await unresolvable.innerText(), /externalReferences\[0\]\.url/);
  await page.locator('#personal-focus-filter').selectOption('mcp_server');
  const tools = page.locator('#personal-evidence tr').filter({ has: page.getByRole('link', { name: 'View Rule AG-046', exact: true }) });
  assert.match(await tools.innerText(), /Imported operation tool/);
  assert.match(await tools.innerText(), /Unresolved component reference · missing-tool-id/);
  assert.doesNotMatch(await tools.innerText(), /remote-tool-id/);
  await tools.getByText('Technical details', { exact: true }).click();
  assert.match(await tools.innerText(), /\["remote-tool-id", "missing-tool-id"\]/);
  await localAgent(page).selectOption('agent:' + latest.agent.agent_id);
  await localCapture(page).selectOption('inventory/later/my-agent.json');
  await rm(join(fixture, 'standalone.cdx.json'));
  await localRefresh(page).click();
  await localAgent(page).locator('option').filter({hasText: 'Independent CycloneDX'}).waitFor({state: 'detached'});
  assert.equal(await localAgent(page).locator('option').count(), 2);
  assert.equal(await localCapture(page).inputValue(), 'inventory/later/my-agent.json');
  assert.deepEqual(await readFile(join(fixture, 'later/my-agent.json')), sourceBefore);
  assert.ok(requests.every((url) => url.startsWith(origin)), requests.join('\n'));
});

test('local mapping shows source facts and actual CycloneDX values for resolution, omission and empty lists', async (t) => {
  const directory = await temporaryInventory(t);
  const server = (id, name, fields) => ({ id, name, type: 'mcp_server', ...fields });
  const acs = { agbom_version: '0.1.0', agent: { agent_id: 'ledger', name: 'Ledger' }, components: [
    server('active', 'Active server', { version: 'recorded', mcp_server_fields: { tools: ['balance'] } }),
    server('empty', 'Empty server', { mcp_server_fields: { tools: [] } }),
    server('missing', 'Missing server', {}),
    { id: 'balance', type: 'tool', name: 'Balance' },
    { id: 'search', type: 'tool', name: 'Search' },
  ] };
  const cdx = { specFormat: 'CycloneDX', specVersion: '2.0-dev', inventories: [{ subject: { refId: 'ledger' }, components: [
    { refId: 'active', type: 'service', name: 'Active server', version: 'exported' },
    { refId: 'empty', type: 'service', name: 'Empty server', properties: [{ name: 'acs:empty:exposes-tool', value: 'true' }] },
    { refId: 'missing', type: 'service', name: 'Missing server' },
    { refId: 'balance', type: 'application', name: 'Balance', properties: [{ name: 'acs:kind', value: 'tool' }] },
    { refId: 'search', type: 'application', name: 'Search', properties: [{ name: 'acs:kind', value: 'tool' }] },
  ] }], blueprints: [{ relationships: [{ ref: 'active', custom: [{ type: 'acs:exposes-tool', targets: ['search'] }] }] }] };
  await saveFixture(directory, 'ledger.acs.json', acs);
  await saveFixture(directory, 'ledger.cdx.json', cdx);
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('mcp_server');
  const question = page.locator('#personal-question');
  await question.selectOption('AG-046');
  const evidence = page.locator('#personal-evidence');
  assert.ok(await evidence.getByRole('columnheader', { name: 'CycloneDX actual value' }).isVisible());
  const cells = (rule, subject) => evidence.getByRole('row').filter({ hasText: subject })
    .filter({ has: page.getByRole('link', { name: 'View Rule ' + rule, exact: true }) }).locator('td');
  const active = cells('AG-046', 'Active server');
  assert.deepEqual(await active.locator('.reference-name').allTextContents(), ['Balance tool', 'Search tool']);
  assert.deepEqual(await active.locator('.value .path').allTextContents(), [
    '$.components[0].mcp_server_fields.tools', '$.blueprints[0].relationships[0].custom[0].targets',
  ]);
  const empty = cells('AG-046', 'Empty server');
  assert.match(await empty.nth(0).innerText(), /Empty list \[\]/);
  assert.match(await empty.nth(1).innerText(), /"true"\s+ACS convention for an explicit empty list/);
  assert.deepEqual(await cells('AG-046', 'Missing server').locator('.missing').allTextContents(), ['Field omitted', 'Relationship omitted']);
  await question.selectOption('AG-020');
  assert.deepEqual(await cells('AG-020', 'Active server').locator('.value .literal').allTextContents(), ['"recorded"', '"exported"']);
});

test('local comparison shows the parent path and preserves ordinary fields without duplicating the tool edge', async (t) => {
  const directory = await temporaryInventory(t);
  const server = { id: 'ledger', name: 'Ledger', type: 'mcp_server' };
  const tool = { id: 'search', name: 'Search', type: 'tool' };
  const header = { agbom_version: '0.1.0', agent: { agent_id: 'agent', name: 'Agent' } };
  await saveFixture(directory, 'baseline.acs.json', { ...header, components: [server, tool] });
  await saveFixture(directory, 'runtime.acs.json', { ...header, components: [
    { ...server, mcp_server_fields: { protocol_version: '2025-03-26', tools: ['search'] } }, tool,
  ] });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const comparison = page.locator('#personal-comparison');
  await comparison.locator('summary').first().click();
  for (const [baseline, target, toolSide] of [['baseline', 'runtime', 1], ['runtime', 'baseline', 0]]) {
    await comparison.locator('#manual-baseline').selectOption(`inventory/${baseline}.acs.json`);
    await comparison.locator('#manual-target').selectOption(`inventory/${target}.acs.json`);
    assert.ok(await comparison.getByText('Changed component fields (1)', { exact: true }).isVisible());
    assert.ok(await comparison.getByText('Changed typed relationships (1)', { exact: true }).isVisible());
    const change = (label) => comparison.locator('.snapshot-change').filter({ has: page.locator('strong', { hasText: label }) });
    const ordinary = change(/^Protocol version$/);
    assert.ok(await ordinary.locator('td').nth(toolSide).getByText(/^"?2025-03-26"?$/).isVisible());
    const tools = change(/^Tool references$/);
    assert.equal(await tools.locator('.relationship-delta').innerText(), (toolSide ? 'Added' : 'Removed') + ': Search');
    const details = tools.locator('details');
    assert.equal(await details.getAttribute('open'), null);
    await details.locator('summary').press('Enter');
    const paths = details.locator('code.path').filter({ hasText: /^\$\.components\[0\]\.mcp_server_fields$/ });
    assert.equal(await paths.count(), 2);
    assert.ok(await paths.first().isVisible());
    assert.ok(await paths.last().isVisible());
    assert.equal(await details.locator('.reference-names').innerText(), 'Search tool');
    assert.equal(await details.locator('.value').nth(1 - toolSide).locator('.missing').innerText(), 'Field omitted');
    assert.ok(await details.getByText('acs:exposes-tool', { exact: true }).isVisible());
  }
});

test('local model evidence resolves an equivalent document BOM-Link and flags a different revision', async (t) => {
  const directory = await temporaryInventory(t);
  const uuid = '12345678-abcd-4321-9876-abcdef123456';
  const model = { id: 'model', type: 'model', name: 'Example/Model', version: 'Release-A' };
  const acs = { agbom_version: '0.1.0', agent: { agent_id: 'ledger', name: 'Ledger' }, components: [model] };
  const filename = 'model.aibom.json';
  await saveFixture(directory, filename, {
    bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + uuid, version: 1,
    components: [{ type: 'machine-learning-model', name: model.name, version: model.version, purl: 'pkg:huggingface/' + model.name }],
  });
  const cases = [['equivalent', `urn:cdx:${uuid.toUpperCase()}/1`], ['different', `urn:cdx:${uuid}/2`]];
  await saveFixture(directory, 'model-associations.json', {
    associations: cases.map(([name]) => ({ inventory: `${name}.acs.json`, modelId: model.id, aibom: filename })),
  });
  for (const [name, url] of cases) {
    await saveFixture(directory, `${name}.acs.json`, acs);
    await saveFixture(directory, `${name}.cdx.json`, {
      specFormat: 'CycloneDX', specVersion: '2.0-dev', inventories: [{ subject: { refId: 'ledger' }, components: [
        { refId: model.id, type: 'machine-learning-model', name: model.name, version: model.version, externalReferences: [{ type: 'bom', url }] },
      ] }],
    });
  }
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const row = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  const selector = page.locator('#your-inventories').getByLabel('ACS Capture', { exact: true });
  await selector.selectOption('inventory/different.acs.json');
  assert.ok(await row.getByText('CycloneDX BOM-Link differs from this document UUID or BOM revision.', { exact: true }).isVisible());
  const mismatch = row.locator('.association-evidence > .identity-source');
  assert.deepEqual(await mismatch.locator('.evidence-source').allTextContents(),
    ['CycloneDX AgBOM source · different.cdx.json', 'AIBOM source · model.aibom.json']);
  assert.deepEqual(await mismatch.locator('dd code:visible').allTextContents(), [
    cases[1][1], '$.inventories[0].components[0].externalReferences[0].url',
    'urn:uuid:' + uuid, '$.serialNumber', '1', '$.version',
  ]);
  assert.equal(await row.getByRole('button', { name: 'Open AIBOM JSON' }).count(), 0);
  await selector.selectOption('inventory/equivalent.acs.json');
  await row.getByRole('button', { name: 'Open AIBOM JSON' }).click();
  assert.equal(await page.locator('#aibom-title').innerText(), filename);
  await page.getByRole('button', { name: 'Close', exact: true }).click();
  assert.ok(await row.getByText('The CycloneDX BOM-Link matches this document UUID and BOM revision.', { exact: true }).isVisible());
});

test('component BOM-Links resolve the exact document and model without verifying a wrong fragment', async (t) => {
  const directory = await temporaryInventory(t);
  const uuid = 'abcdef01-2345-6789-abcd-ef0123456789';
  const document = 'urn:cdx:' + uuid.toUpperCase() + '/';
  const target = {
    type: 'machine-learning-model', refId: 'Model-A', name: edgeModel.name, version: edgeModel.version,
    purl: 'pkg:huggingface/' + edgeModel.name,
  };
  const aibom = {
    bomFormat: 'CycloneDX', specVersion: '1.7', serialNumber: 'urn:uuid:' + uuid, version: 1,
    components: [
      { type: 'library', 'bom-ref': 'Library', components: [target] },
      { ...target, refId: 'Model-B', purl: 'pkg:huggingface/Example/Other', version: 'other-revision' },
    ],
  };
  await saveFixture(directory, 'model-one.json', aibom);
  await saveFixture(directory, 'model-two.json', { ...aibom, version: 2 });
  await saveFixture(directory, 'unlinked.aibom.json', { ...aibom, version: 4 });
  const cases = [
    ['exact-target', document + '1#Model-A', document + '1#Model-A'],
    ['without-association', document + '2#Model-A'],
    ['wrong-case', document + '1#model-a', 'Model-A'],
    ['empty-fragment', document + '1#', 'Model-A'],
    ['non-model', document + '1#Library', 'Model-A'],
    ['wrong-model', document + '1#Model-B', 'Model-A'],
    ['wrong-identity', document + '1#Model-B', 'Model-B'],
    ['wrong-revision', document + '3#Model-A', 'Model-A'],
    ['wrong-uuid', 'urn:cdx:ffffffff-2345-6789-abcd-ef0123456789/1#Model-A', 'Model-A'],
  ];
  const associations = [];
  for (const [id, url, selector] of cases) {
    const acs = id + '.acs.json';
    const exportDoc = edgeExport('ledger', edgeModel.version);
    exportDoc.inventories[0].components[0].externalReferences = [{type: 'bom', url}];
    await saveFixture(directory, acs, edgeCapture('ledger', 'Ledger'));
    await saveFixture(directory, id + '.cdx.json', exportDoc);
    if (selector) associations.push({ inventory: acs, modelId: edgeModel.id, aibom: 'model-one.json', aibomComponentRef: selector });
  }
  await saveFixture(directory, 'model-associations.json', { associations });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const notices = page.locator('#local-notices details');
  await notices.locator('summary').click();
  assert.deepEqual(await notices.locator('li').allTextContents(),
    ['inventory/unlinked.aibom.json · No local AgBOM links to this AIBOM.']);
  const selector = page.locator('#your-inventories').getByLabel('ACS Capture', { exact: true });
  const row = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  const action = row.getByRole('button', { name: 'Open AIBOM JSON' });
  const outcome = row.locator('.association-evidence > strong');
  for (const [id, file, revision] of [['exact-target', 'model-one.json', 1], ['without-association', 'model-two.json', 2]]) {
    await selector.selectOption('inventory/' + id + '.acs.json');
    assert.match(await row.innerText(), /BOM-Link model component · \$\.components\[0\]\.components\[0\]/);
    if (id === 'exact-target') {
      assert.equal(await outcome.innerText(), 'Matching recorded identifier and revision');
      const details = row.locator('.identity-details');
      await details.locator('summary').press('Enter');
      assert.deepEqual(await details.locator('dt').allTextContents(), ['Model PURL', 'Component refId']);
      assert.deepEqual(await details.locator('dd code:visible').allTextContents(), [
        target.purl, '$.components[0].components[0].purl', target.refId, '$.components[0].components[0].refId',
      ]);
    }
    await action.click();
    assert.equal(await page.locator('#aibom-title').innerText(), file);
    assert.equal(JSON.parse(await page.locator('#aibom-json').innerText()).version, revision);
    await page.getByRole('button', { name: 'Close', exact: true }).click();
  }
  for (const [id] of cases.slice(2)) {
    await selector.selectOption('inventory/' + id + '.acs.json');
    assert.equal(await outcome.innerText(), 'Mismatch', id);
    assert.doesNotMatch(await row.innerText(), /BOM-Link model component/, id);
    assert.equal(await action.count(), ['wrong-revision', 'wrong-uuid'].includes(id) ? 0 : 1, id);
  }
  await selector.selectOption('inventory/wrong-identity.acs.json');
  const mismatch = row.locator('.association-evidence > .identity-source');
  assert.deepEqual(await mismatch.locator('.evidence-source').allTextContents(),
    ['ACS AgBOM source · wrong-identity.acs.json', 'AIBOM source · model-one.json']);
  assert.deepEqual(await mismatch.locator('dd code:visible').allTextContents(), [
    edgeModel.name, '$.components[0].name', edgeModel.version, '$.components[0].version',
    'Example/Other', '$.components[1].purl', 'other-revision', '$.components[1].version',
  ]);
});

test('AIBOM links collapse byte-identical files and name conflicts when either copy changes', async (t) => {
  const directory = await temporaryInventory(t);
  for (const folder of ['first', 'second']) await mkdir(join(directory, folder));
  const uuid = 'abcdef01-2345-6789-abcd-ef0123456789';
  const filename = 'model.aibom.json';
  const duplicate = join(directory, 'second', filename);
  const doc = {
    bomFormat: 'CycloneDX', specVersion: '1.7', serialNumber: 'urn:uuid:' + uuid, version: 5,
    components: [{
      type: 'machine-learning-model', 'bom-ref': 'Model-A', name: edgeModel.name,
      version: edgeModel.version, purl: 'pkg:huggingface/' + edgeModel.name,
    }],
  };
  const exactBytes = JSON.stringify(doc);
  await writeFile(join(directory, 'first', filename), exactBytes);
  await writeFile(duplicate, exactBytes);
  const cdx = edgeExport('ledger', edgeModel.version);
  cdx.inventories[0].components[0].externalReferences = [{type: 'bom', url: 'urn:cdx:' + uuid.toUpperCase() + '/5#Model-A'}];
  await saveFixture(directory, 'ledger.acs.json', edgeCapture('ledger', 'Ledger'));
  await saveFixture(directory, 'ledger.cdx.json', cdx);
  await saveFixture(directory, 'model-associations.json', { associations: [
    { inventory: 'ledger.acs.json', modelId: edgeModel.id, aibom: 'second/' + filename, aibomComponentRef: 'Model-A' },
  ] });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  const row = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  const open = row.getByRole('button', { name: 'Open AIBOM JSON' });
  const status = row.locator('.association-evidence > strong');
  assert.equal(await open.count(), 1);
  assert.ok(await row.getByText('2 byte-identical files resolve to one AIBOM document.').isVisible());
  assert.equal(await status.innerText(), 'Matching recorded identifier and revision');
  assert.match(await row.innerText(), /BOM revision 5/);
  assert.ok(await row.getByText('The CycloneDX BOM-Link matches this document UUID and BOM revision.', { exact: true }).isVisible());
  await open.click();
  assert.deepEqual(JSON.parse(await page.locator('#aibom-json').innerText()), doc);
  await page.getByRole('button', {name: 'Close', exact: true}).click();

  // A formatting-only difference still represents different file bytes.
  await writeFile(duplicate, exactBytes + '\n');
  await localRefresh(page).click();
  await row.getByText('Conflicting AIBOM copies', {exact: true}).waitFor();
  assert.equal(await open.count(), 0);
  assert.equal(await status.innerText(), 'Insufficient evidence');
  assert.equal(await row.getByText('AIBOM file unavailable', {exact: true}).count(), 0);
  for (const path of ['inventory/first/' + filename, 'inventory/second/' + filename]) {
    assert.ok(await row.getByText(path, {exact: true}).isVisible());
  }
  await page.getByText('Local data notices (1)', {exact: true}).click();
  assert.ok(await page.locator('#local-notices').getByText(/Conflicting AIBOM copies.*\/5.*first.*second/).isVisible());

  const { components, ...header } = doc;
  const reordered = { components, ...header };
  await writeFile(join(directory, 'first', filename), JSON.stringify(reordered));
  await writeFile(duplicate, JSON.stringify(reordered));
  const refreshStatus = page.locator('#inventory-refresh-status');
  const currentCapture = await localCapture(page).inputValue();
  const unblock = Promise.withResolvers();
  await page.route('**/api/agbom', async (route) => {
    await unblock.promise;
    await route.continue();
  }, { times: 1 });
  try {
    await localRefresh(page).click();
    await refreshStatus.getByText('Refreshing local inventory…', { exact: true }).waitFor();
    assert.ok(await localRefresh(page).isDisabled());
  } finally {
    unblock.resolve();
  }
  await refreshStatus.getByText('Local inventory refreshed.', { exact: true }).waitFor();
  assert.ok(await localRefresh(page).isEnabled());
  assert.equal(await localCapture(page).inputValue(), currentCapture);
  assert.equal(await page.locator('#personal-focus-filter').inputValue(), 'model');
  await open.waitFor();
  assert.equal(await row.getByText('Conflicting AIBOM copies', {exact: true}).count(), 0);
  assert.equal(await status.innerText(), 'Matching recorded identifier and revision');
  await open.click();
  assert.equal(Object.keys(JSON.parse(await bodyText(page, '#aibom-json')))[0], 'components');
  await page.getByRole('button', { name: 'Close', exact: true }).click();
});

test('exceeding the inventory size limit opens notices until the oversized file is removed', async (t) => {
  const directory = await temporaryInventory(t);
  const capture = { agbom_version: '0.1.0', agent: { agent_id: 'ledger', name: 'Ledger' }, components: [] };
  await saveFixture(directory, 'accepted.acs.json', capture);
  const oversized = join(directory, 'oversized.acs.json');
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const notice = page.locator('#local-notices details');
  assert.equal(await notice.count(), 0);
  await writeFile(oversized, JSON.stringify(capture).padEnd(1024 * 1024 + 1));
  await localRefresh(page).click();
  await page.getByText('Local data notices (1)', { exact: true }).waitFor();
  assert.equal(await notice.evaluate(({ open }) => open), true);
  assert.ok(await notice.getByText('inventory/oversized.acs.json · Skipped because it exceeds the 1 MiB per-file limit.').isVisible());
  const selector = page.locator('#your-inventories').getByLabel('ACS Capture', { exact: true });
  assert.deepEqual(await selector.locator('option:not([disabled])').evaluateAll((options) => options.map(({ value }) => value)), ['inventory/accepted.acs.json']);
  await selector.selectOption('inventory/accepted.acs.json');
  assert.match(await bodyText(page, '#personal-artifacts'), /Ledger/);
  await rm(oversized);
  await localRefresh(page).click();
  await notice.waitFor({ state: 'detached' });
  assert.equal(await selector.inputValue(), 'inventory/accepted.acs.json');
  assert.match(await bodyText(page, '#personal-artifacts'), /Ledger/);
});

test('exceeding the inventory count limit opens notices while accepted captures remain usable', async (t) => {
  const directory = await temporaryInventory(t);
  const capture = { agbom_version: '0.1.0', agent: { agent_id: 'ledger', name: 'Ledger' }, components: [] };
  await Promise.all(Array.from({ length: 100 }, (_, i) => saveFixture(directory, `capture-${i}.acs.json`, capture)));
  const overflow = 'z-overflow.acs.json';
  await saveFixture(directory, overflow, capture);
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const notice = page.locator('#local-notices details');
  assert.equal(await notice.evaluate(({ open }) => open), true);
  assert.ok(await notice.getByText(/Local inventory limit reached \(100 JSON files per refresh\)/).isVisible());
  const selector = page.locator('#your-inventories').getByLabel('ACS Capture', { exact: true });
  assert.equal(await selector.locator('option:not([disabled])').count(), 100);
  assert.equal(await selector.locator(`option[value="inventory/${overflow}"]`).count(), 0);
  await selector.selectOption('inventory/capture-99.acs.json');
  assert.match(await bodyText(page, '#personal-artifacts'), /Ledger/);
  await rm(join(directory, overflow));
  await localRefresh(page).click();
  await notice.waitFor({ state: 'detached' });
  assert.equal(await selector.inputValue(), 'inventory/capture-99.acs.json');
  assert.equal(await selector.locator('option:not([disabled])').count(), 100);
});

test('Local BOMs shows an empty state when the inventory has models and unsupported or unidentified AgBOMs', async (t) => {
  const directory = await temporaryInventory(t);
  const model = { type: 'machine-learning-model', name: 'Model', 'bom-ref': 'model', version: '1' };
  const header = { bomFormat: 'CycloneDX', specVersion: '1.6' };
  const legacy = { ...header, metadata: { component: { type: 'application', name: 'Legacy ACS agent' } }, components: [
    model, { type: 'data', name: 'Memory store', properties: [{ name: 'acs:kind', value: 'memory_store' }] },
  ] };
  const documents = {
    model: { ...header, components: [model] },
    library: { ...header, components: [model, { type: 'library', name: 'Library' }] },
    framework: { ...header, components: [model, { type: 'framework', name: 'Framework' }] },
    dataset: { ...header, components: [model, { type: 'data', name: 'Dataset' }] },
    legacy,
  };
  const suffixes = ['.json', '.aibom.json'];
  for (const [name, doc] of Object.entries(documents)) {
    for (const suffix of suffixes) await saveFixture(directory, name + suffix, doc);
  }
  await saveFixture(directory, 'missing-id.acs.json', {agbom_version: '0.1.0', agent: {name: 'Hidden agent'}, components: []});
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await page.goto(origin + '/#your-inventories');
  await page.locator('#local-empty').waitFor();
  assert.match(await bodyText(page, '#local-empty'), /No AgBOMs with identifiable agents found/);
  assert.equal(await localAgent(page).locator('option').count(), 0);
  assert.equal(await localCapture(page).isVisible(), false);
  const notices = page.locator('#local-notices details');
  assert.equal(await notices.evaluate(({open}) => open), true);
  assert.deepEqual((await notices.locator('li').allTextContents()).sort(), [
    ...['dataset.aibom.json', 'framework.aibom.json', 'framework.json', 'legacy.aibom.json',
      'library.aibom.json', 'library.json', 'model.aibom.json', 'model.json']
      .map((file) => 'inventory/' + file + ' · No local AgBOM links to this AIBOM.'),
    'inventory/dataset.json · Unsupported standalone CycloneDX 1.6 document.',
    'inventory/legacy.json · Unsupported standalone CycloneDX 1.6 document.',
    'inventory/missing-id.acs.json · ACS capture needs a nonblank agent.agent_id.',
  ].sort());
});

const edgeModel = { id: 'model', type: 'model', name: 'Example/Model', version: 'acs-revision' };
const edgeCapture = (id, name, components = [edgeModel]) => ({
  agbom_version: '0.1.0', agent: { agent_id: id, name }, components,
});

async function openEdgeIdentities(t, metadataVersion, selectors) {
  const directory = await temporaryInventory(t);
  const reference = 'shared-model';
  const entry = { type: 'machine-learning-model', name: edgeModel.name, version: edgeModel.version,
    purl: 'pkg:huggingface/' + edgeModel.name, 'bom-ref': reference };
  const filename = 'model.aibom.json';
  const doc = { bomFormat: 'CycloneDX', specVersion: '1.6', components: [entry] };
  if (metadataVersion) doc.metadata = { component: { ...entry, version: metadataVersion } };
  await saveFixture(directory, filename, doc);
  const associations = [];
  for (const [id, selector] of selectors) {
    const inventory = id + '.acs.json';
    await saveFixture(directory, inventory, edgeCapture(id, id));
    associations.push({ inventory, modelId: edgeModel.id, aibom: filename, aibomComponentRef: selector });
  }
  await saveFixture(directory, 'model-associations.json', { associations });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  const row = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  return { page, row, status: row.locator('.association-evidence > strong') };
}

test('edge identity explains an unmatched selector while keeping the AIBOM inspectable', async (t) => {
  const { page, row, status } = await openEdgeIdentities(t, undefined, [['unknown', 'missing-model']]);
  assert.equal(await status.innerText(), 'Mismatch');
  assert.ok(await row.getByText('No matching machine-learning-model entry.', { exact: true }).isVisible());
  await row.getByRole('button', { name: 'Open AIBOM JSON' }).click();
  assert.equal(await page.locator('#aibom-title').innerText(), 'model.aibom.json');
});

test('edge identity withholds a confident match when the same BOM reference carries conflicting revisions', async (t) => {
  const cases = [['explicit', 'shared-model'], ['implicit', undefined]];
  const { page, row, status } = await openEdgeIdentities(t, 'conflicting-revision', cases);
  for (const [id] of cases) {
    await localAgent(page).selectOption('agent:' + id);
    assert.equal(await status.innerText(), 'Mismatch');
    const evidence = row.locator('.association-evidence .identity-source');
    assert.equal(await evidence.locator('.evidence-source').innerText(), 'AIBOM source · model.aibom.json');
    assert.deepEqual(await evidence.locator('dd code').allTextContents(), [
      'conflicting-revision', '$.metadata.component.version', 'acs-revision', '$.components[0].version',
    ]);
    assert.equal(await evidence.locator('dd code:visible').count(), 4);
  }
});

test('a standalone CycloneDX association compares and credits the CycloneDX model', async (t) => {
  const directory = await temporaryInventory(t);
  const uuid = '3e671687-395b-41f5-a30f-a58921a69b79';
  const entry = { type: 'machine-learning-model', name: edgeModel.name, version: 'aibom-revision',
    purl: 'pkg:huggingface/' + edgeModel.name, 'bom-ref': 'shared-model' };
  await saveFixture(directory, 'model.aibom.json',
    { bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + uuid, version: 1, components: [entry] });
  await saveFixture(directory, 'kiosk.cdx.json', { specFormat: 'CycloneDX', specVersion: '2.0-dev', inventories: [{
    subject: { refId: 'kiosk' }, components: [{ refId: edgeModel.id, type: 'machine-learning-model', name: edgeModel.name,
      version: 'cdx-revision', externalReferences: [{ type: 'bom', url: 'urn:cdx:' + uuid + '/1#shared-model' }] }],
  }] });
  await saveFixture(directory, 'model-associations.json', { associations: [
    { inventory: 'kiosk.cdx.json', modelId: edgeModel.id, aibom: 'model.aibom.json', aibomComponentRef: 'shared-model' },
  ] });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  const row = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  // The CycloneDX model's revision disagrees with the AIBOM's, and the
  // capture has no ACS file, so every model fact must name the CycloneDX file.
  assert.equal(await row.locator('.association-evidence > strong').innerText(), 'Mismatch');
  const sources = await row.locator('.association-evidence .evidence-source').allTextContents();
  assert.ok(sources.includes('CycloneDX AgBOM source · kiosk.cdx.json'), JSON.stringify(sources));
  assert.ok(!sources.some((source) => source.startsWith('ACS AgBOM source')), JSON.stringify(sources));
});

async function openStandaloneAssociation(t, components, extra = []) {
  const directory = await temporaryInventory(t);
  for (const [name, doc] of extra) await saveFixture(directory, name, doc);
  const entry = { type: 'machine-learning-model', name: edgeModel.name, version: 'aibom-revision',
    purl: 'pkg:huggingface/' + edgeModel.name, 'bom-ref': 'shared-model' };
  await saveFixture(directory, 'model.aibom.json', { bomFormat: 'CycloneDX', specVersion: '1.6',
    serialNumber: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79', version: 1, components: [entry] });
  await saveFixture(directory, 'kiosk.cdx.json', { specFormat: 'CycloneDX', specVersion: '2.0-dev',
    inventories: [{ subject: { refId: 'kiosk' }, components }] });
  await saveFixture(directory, 'model-associations.json', { associations: [
    { inventory: 'kiosk.cdx.json', modelId: edgeModel.id, aibom: 'model.aibom.json', aibomComponentRef: 'shared-model' },
  ] });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  return page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
}

test('a standalone CycloneDX association with no BOM-Link compares the CycloneDX model', async (t) => {
  const row = await openStandaloneAssociation(t, [
    { refId: edgeModel.id, type: 'machine-learning-model', name: edgeModel.name, version: 'cdx-revision' },
  ]);
  assert.equal(await row.locator('.association-evidence > strong').innerText(), 'Mismatch');
  const sources = await row.locator('.association-evidence .evidence-source').allTextContents();
  assert.ok(sources.includes('CycloneDX AgBOM source · kiosk.cdx.json'), JSON.stringify(sources));
  assert.ok(!sources.some((source) => source.startsWith('ACS AgBOM source')), JSON.stringify(sources));
});

test('standalone CycloneDX models that share an ID give no verdict on one association', async (t) => {
  const link = (uuid) => [{ type: 'bom', url: 'urn:cdx:' + uuid + '/1#shared-model' }];
  for (const [first, second] of [
    [{ version: 'other-revision', externalReferences: link('11111111-1111-4111-8111-111111111111') },
      { version: 'aibom-revision', externalReferences: link('3e671687-395b-41f5-a30f-a58921a69b79') }],
    [{ version: 'first-revision' }, { version: 'second-revision' }],
    // An identical copy counts too, since each row reads its own links.
    [{ version: 'cdx-revision' }, { version: 'cdx-revision', name: 'OrgA/model' }],
    // A component tagged as a model counts the same as one typed as a model.
    [{ version: 'first-revision' },
      { version: 'second-revision', type: 'library', properties: [{ name: 'acs:kind', value: 'model' }] }],
  ]) {
    const models = [
      { refId: edgeModel.id, type: 'machine-learning-model', name: 'OrgA/model', ...first },
      { refId: edgeModel.id, type: 'machine-learning-model', name: 'OrgB/model', ...second },
    ];
    const row = await openStandaloneAssociation(t, models);
    // Each model gets a row, and neither row may give its own verdict on the
    // one association, or borrow the other model's values.
    assert.equal(await row.count(), 2);
    for (const i of [0, 1]) {
      const text = await row.nth(i).innerText();
      const other = models[1 - i].name;
      assert.ok(text.includes('Insufficient evidence · The association points to an ambiguous AgBOM model ID.'), text);
      assert.ok((other === models[i].name || !text.includes(other)) && !text.includes('ACS AgBOM source'), text);
      // No link on an ambiguous row shows a verdict or a resolved component.
      assert.ok(!text.includes('Matching recorded identifier and revision') && !text.includes('BOM-Link model component')
        && !text.includes('undefined'), text);
    }
  }
});

const edgeExport = (id, revision) => ({
  specFormat: 'CycloneDX', specVersion: '2.0-dev', inventories: [{ subject: { refId: id }, components: [
    { refId: edgeModel.id, type: 'machine-learning-model', name: edgeModel.name, version: revision },
  ] }],
});
test('a standalone model tagged by acs:kind reads its own BOM-Link', async (t) => {
  const row = await openStandaloneAssociation(t, [{ refId: edgeModel.id, type: 'library',
    properties: [{ name: 'acs:kind', value: 'model' }], name: edgeModel.name, version: 'aibom-revision',
    externalReferences: [{ type: 'bom', url: 'urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#other' }] }]);
  // Its link names an entry the association does not, so there is no match.
  assert.equal(await row.locator('.association-evidence > strong').innerText(), 'Mismatch');
  // The loader counts that link too, so it raises no unlinked-AIBOM notice.
  assert.equal(await row.page().getByText('No local AgBOM links to this AIBOM.', { exact: false }).count(), 0);
});

test('an ambiguous row keeps the verdict of a link to an AIBOM without an association', async (t) => {
  const other = '22222222-2222-4222-8222-222222222222';
  const entry = { type: 'machine-learning-model', name: edgeModel.name, version: 'cdx-revision',
    purl: 'pkg:huggingface/' + edgeModel.name, 'bom-ref': 'shared-model' };
  const row = await openStandaloneAssociation(t, [
    { refId: edgeModel.id, type: 'machine-learning-model', name: edgeModel.name, version: 'cdx-revision',
      externalReferences: [{ type: 'bom', url: 'urn:cdx:' + other + '/1#shared-model' }] },
    { refId: edgeModel.id, type: 'machine-learning-model', name: edgeModel.name, version: 'cdx-revision' },
  ], [['other.aibom.json', { bomFormat: 'CycloneDX', specVersion: '1.6', serialNumber: 'urn:uuid:' + other, version: 1,
    components: [entry] }]]);
  const text = await row.nth(0).innerText();
  assert.ok(text.includes('ambiguous AgBOM model ID'), text);
  assert.ok(!text.includes('undefined'), text);
  // The link points at an AIBOM the association does not name, so it keeps
  // its own verdict, here a match on that AIBOM's entry.
  assert.ok(text.includes('BOM-Link model component'), text);
});

test('an ACS model reads BOM-Links from a CycloneDX counterpart tagged as a model', async (t) => {
  const directory = await temporaryInventory(t);
  const uuid = '3e671687-395b-41f5-a30f-a58921a69b79';
  const model = (ref, version) => ({ type: 'machine-learning-model', 'bom-ref': ref, name: edgeModel.name, version,
    purl: 'pkg:huggingface/' + edgeModel.name });
  await saveFixture(directory, 'model.aibom.json', { bomFormat: 'CycloneDX', specVersion: '1.6',
    serialNumber: 'urn:uuid:' + uuid, version: 1, components: [model('e1', 'v1'), model('e2', 'v2')] });
  const cdx = edgeExport('ledger', 'v1');
  const [base] = cdx.inventories[0].components;
  cdx.inventories[0].components = [{ ...base, type: 'library', properties: [{ name: 'acs:kind', value: 'model' }],
    externalReferences: [{ type: 'bom', url: 'urn:cdx:' + uuid + '/1#e2' }] }];
  const { version, ...unversioned } = edgeModel;
  await saveFixture(directory, 'ledger.acs.json', edgeCapture('ledger', 'Ledger', [unversioned]));
  await saveFixture(directory, 'ledger.cdx.json', cdx);
  await saveFixture(directory, 'model-associations.json', { associations: [
    { inventory: 'ledger.acs.json', modelId: edgeModel.id, aibom: 'model.aibom.json', aibomComponentRef: 'e1' },
  ] });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  const row = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  const card = row.locator('.association-evidence');
  assert.equal(await card.locator(':scope > strong').innerText(), 'Mismatch');
  assert.ok(await card.getByText('The BOM-Link fragment and the local association identify different model components.', { exact: true }).isVisible());
  assert.ok(await row.getByRole('button', { name: 'Open AIBOM JSON' }).isVisible());
});

test('an ACS model pairs with the CycloneDX model whose link names the association entry', async (t) => {
  const directory = await temporaryInventory(t);
  const uuid = '3e671687-395b-41f5-a30f-a58921a69b79';
  const model = (ref, version) => ({ type: 'machine-learning-model', 'bom-ref': ref, name: edgeModel.name, version,
    purl: 'pkg:huggingface/' + edgeModel.name });
  await saveFixture(directory, 'model.aibom.json', { bomFormat: 'CycloneDX', specVersion: '1.6',
    serialNumber: 'urn:uuid:' + uuid, version: 1, components: [model('x', edgeModel.version), model('y', 'other-revision')] });
  const cdx = edgeExport('ledger', edgeModel.version);
  const [base] = cdx.inventories[0].components;
  cdx.inventories[0].components = [
    { ...base, externalReferences: [{ type: 'bom', url: 'urn:cdx:' + uuid + '/1#x' }] },
    { ...base, version: 'other-revision', externalReferences: [{ type: 'bom', url: 'urn:cdx:' + uuid + '/1#y' }] },
  ];
  await saveFixture(directory, 'ledger.acs.json', edgeCapture('ledger', 'Ledger'));
  await saveFixture(directory, 'ledger.cdx.json', cdx);
  await saveFixture(directory, 'model-associations.json', { associations: [
    { inventory: 'ledger.acs.json', modelId: edgeModel.id, aibom: 'model.aibom.json', aibomComponentRef: 'x' },
  ] });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  const row = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  // The second CycloneDX model links entry y, which must not make the
  // association's entry x ambiguous.
  assert.equal(await row.locator('.association-evidence > strong').innerText(), 'Matching recorded identifier and revision');
});

const maintenanceUuid = '3e671687-395b-41f5-a30f-a58921a69b79';
const modelLink = (fragment, uuid = maintenanceUuid) => ({type: 'bom', url: `urn:cdx:${uuid}/1#${fragment}`});
const modelEntry = (reference) => ({type: 'machine-learning-model', 'bom-ref': reference,
  name: edgeModel.name, version: edgeModel.version, purl: 'pkg:huggingface/' + edgeModel.name});
const modelDocument = (components, uuid = maintenanceUuid) => ({bomFormat: 'CycloneDX', specVersion: '1.7',
  serialNumber: 'urn:uuid:' + uuid, version: 1, components});

async function openMaintenanceAssociation(t, { links = [], aibom = modelDocument([modelEntry('x')]), selector = 'x',
  acs = [edgeModel], otherInventories = [], extra = {}, includeAssociation = true } = {}) {
  const directory = await temporaryInventory(t);
  const cdx = edgeExport('ledger', edgeModel.version);
  cdx.inventories[0].components[0].externalReferences = links;
  cdx.inventories.push(...otherInventories);
  const inventory = acs ? 'ledger.acs.json' : 'ledger.cdx.json';
  if (acs) await saveFixture(directory, inventory, edgeCapture('ledger', 'Ledger', acs));
  const aibomFile = 'model.aibom.json';
  const files = { [aibomFile]: aibom, 'ledger.cdx.json': cdx, ...extra };
  if (includeAssociation) files['model-associations.json'] = {
    associations: [{inventory, modelId: edgeModel.id, aibom: aibomFile, aibomComponentRef: selector}],
  };
  await Promise.all(Object.entries(files).map(([name, value]) => saveFixture(directory, name, value)));
  const origin = await httpViewer(t, {roots: [['inventory', directory]]});
  const {page} = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  const row = page.locator('#personal-evidence tr').filter({hasText: 'Referenced model AIBOM'});
  return {page, row, status: row.locator('.association-evidence > strong')};
}

test('an unrelated conflicted AIBOM leaves the selected association verifiable', async (t) => {
  const uuid = '22222222-2222-4222-8222-222222222222';
  const other = modelDocument([modelEntry('other')], uuid);
  const {row, status} = await openMaintenanceAssociation(t, {
    links: [modelLink('x'), modelLink('other', uuid)],
    extra: {'other.aibom.json': other, 'other-copy.aibom.json': {...other, description: 'Different bytes'}},
  });
  assert.ok(await row.getByText('Conflicting AIBOM copies', {exact: true}).isVisible());
  assert.equal(await status.innerText(), 'Matching recorded identifier and revision');
});

test('one CycloneDX model linking two entries in the same AIBOM gives one ambiguous verdict', async (t) => {
  const {row, status} = await openMaintenanceAssociation(t, {
    links: [modelLink('x'), modelLink('y')], aibom: modelDocument([modelEntry('x'), modelEntry('y')]),
  });
  assert.equal(await status.innerText(), 'Insufficient evidence');
  assert.ok(await row.getByText('Multiple machine-learning-model entries match.', {exact: true}).isVisible());
  assert.equal(await row.getByText('BOM-Link model component', {exact: false}).count(), 0);
});

test('a broken BOM-Link fragment keeps its mismatch alongside the valid link verdict', async (t) => {
  for (const includeAssociation of [false, true]) {
    await t.test(includeAssociation ? 'with an association' : 'without an association', async (t) => {
      const {row} = await openMaintenanceAssociation(t, {
        includeAssociation, links: [modelLink('missing'), modelLink('x')],
      });
      assert.ok(await row.getByText('Matching recorded identifier and revision', {exact: true}).isVisible());
      assert.ok(await row.getByText('BOM-Link model component', {exact: false}).isVisible());
      assert.ok(await row.getByText('Mismatch', {exact: true}).isVisible());
      assert.ok(await row.getByText('The BOM-Link fragment does not identify a machine-learning-model entry.',
        {exact: true}).isVisible());
      const facts = row.locator('.identity-source').filter({hasText: 'CycloneDX AgBOM source'});
      assert.deepEqual(await facts.locator('dd code').allTextContents(),
        [modelLink('missing').url, '$.inventories[0].components[0].externalReferences[0].url']);
    });
  }
});

test('a whole-link component reference and association selector can name the same foreign reference', async (t) => {
  const foreign = modelLink('model%20ref', '22222222-2222-4222-8222-222222222222');
  const selector = foreign.url.replace('%20', ' ');
  const {row, status} = await openMaintenanceAssociation(t, {
    links: [foreign], aibom: modelDocument([modelEntry(selector)]), selector,
  });
  assert.equal(await status.innerText(), 'Matching recorded identifier and revision');
  assert.ok(await row.getByText('BOM-Link model component', {exact: false}).isVisible());
  assert.ok(await row.getByText('The AIBOM model records the whole CycloneDX BOM-Link.', {exact: true}).isVisible());
});

test('the same model ID in separate CycloneDX inventories is verified within each inventory', async (t) => {
  const [{components}] = edgeExport('second', 'second-revision').inventories;
  const {page, row, status} = await openMaintenanceAssociation(t, {acs: null, links: [modelLink('x')],
    otherInventories: [{subject: {refId: 'second'}, components}]});
  await localAgent(page).selectOption('inventory:inventory/ledger.cdx.json#inventory-0');
  assert.equal(await status.innerText(), 'Matching recorded identifier and revision');
  await localAgent(page).selectOption('inventory:inventory/ledger.cdx.json#inventory-1');
  assert.equal(await status.innerText(), 'Mismatch');
  assert.ok(await row.getByText('$.inventories[1].components[0].version', {exact: true}).isVisible());
});

test('an ACS non-model component with the same ID leaves a single model eligible for the association', async (t) => {
  const {status} = await openMaintenanceAssociation(t, {acs: [edgeModel, {id: edgeModel.id, type: 'tool'}]});
  assert.equal(await status.innerText(), 'Matching recorded identifier and revision');
});

test('a parent-relative model file resolves inside its inventory root', async (t) => {
  const directory = await temporaryInventory(t);
  await mkdir(join(directory, 'captures'));
  await mkdir(join(directory, 'models'));
  await saveFixture(directory, 'models/model.aibom.json', modelDocument([modelEntry('x')]));
  const cdx = edgeExport('ledger', edgeModel.version);
  cdx.inventories[0].components[0].externalReferences = [{type: 'bom', url: '../models/model.aibom.json'}];
  await saveFixture(directory, 'captures/ledger.cdx.json', cdx);
  const roots = [['local/inventory', directory]];
  const origin = await httpViewer(t, {roots});
  const {page} = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  assert.equal(await page.locator('#local-notices details').count(), 0);
  await page.locator('#personal-evidence').getByRole('button', {name: 'Open AIBOM JSON'}).click();
  assert.equal(await page.locator('#aibom-title').innerText(), 'model.aibom.json');
});


test('standalone CycloneDX model associations report the inventory identity and revision as CycloneDX evidence', async (t) => {
  const directory = await temporaryInventory(t);
  const aibom = 'model.aibom.json';
  const revision = 'aibom-revision';
  const inventoryRevision = 'inventory-revision';
  await saveFixture(directory, aibom, { bomFormat: 'CycloneDX', specVersion: '1.7', components: [
    { type: 'machine-learning-model', name: edgeModel.name, version: revision, purl: 'pkg:huggingface/' + edgeModel.name },
  ] });
  const cases = [['model.cdx.json', edgeModel.name], ['renamed.cdx.json', 'Different/Model']];
  for (const [file, name] of cases) {
    const exported = edgeExport(file, inventoryRevision);
    exported.inventories[0].components[0].name = name;
    await saveFixture(directory, file, exported);
  }
  await saveFixture(directory, 'model-associations.json', { associations: cases.map(([inventory]) =>
    ({ inventory, modelId: edgeModel.id, aibom, identifier: edgeModel.name, revision })) });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const {page} = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  const row = page.locator('#personal-evidence tr').filter({hasText: 'Referenced model AIBOM'});
  const card = row.locator('.association-evidence');
  const source = (label) => card.locator(':scope > .identity-source').filter({hasText: label});
  for (const [file, name] of cases) {
    await localAgent(page).selectOption('inventory:inventory/' + file + '#inventory-0');
    assert.equal(await card.locator(':scope > strong').innerText(), 'Mismatch');
    const cdx = source('CycloneDX AgBOM source');
    assert.equal(await cdx.locator('.evidence-source').innerText(), 'CycloneDX AgBOM source · ' + file);
    const prefix = '$.inventories[0].components[0]';
    assert.deepEqual(await cdx.locator('dd code').allTextContents(), [
      ...(name === edgeModel.name ? [] : [name, prefix + '.name']), inventoryRevision, prefix + '.version',
    ]);
    assert.equal(await source('ACS AgBOM source').count(), 0);
  }
  await localAgent(page).selectOption('inventory:inventory/model.cdx.json#inventory-0');
  assert.deepEqual(await source('Association source').locator('dd code').allTextContents(), [revision, '$.associations[0].revision']);
  assert.deepEqual(await source('AIBOM source').locator('dd code').allTextContents(), [revision, '$.components[0].version']);
  await row.getByRole('button', {name: 'Open AIBOM JSON'}).click();
  assert.equal(await page.locator('#aibom-title').innerText(), aibom);
});

async function openEdgePairs(t) {
  const directory = await temporaryInventory(t);
  await saveFixture(directory, 'a-neighbor.acs.json', edgeCapture('neighbor', 'Neighbor'));
  await saveFixture(directory, 'a-neighbor.cdx.json', edgeExport('neighbor', 'neighbor-revision'));
  await saveFixture(directory, 'z-target.acs.json', edgeCapture('target', 'Target'));
  await saveFixture(directory, 'z-target.cdx.json', edgeExport('target', 'previous-revision'));
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const selector = page.locator('#your-inventories').getByLabel('ACS Capture', { exact: true });
  await localAgent(page).selectOption('agent:target');
  await page.locator('#personal-focus-filter').selectOption('model');
  return { directory, page, selector, artifacts: page.locator('#personal-artifacts'),
    evidence: page.locator('#personal-evidence'), exportFile: join(directory, 'z-target.cdx.json') };
}

async function refreshEdgePairs({ page, selector }) {
  const oldOption = await selector.locator('option:not([disabled])').first().elementHandle();
  await localRefresh(page).click();
  await page.waitForFunction((option) => !option.isConnected, oldOption);
  await oldOption.dispose();
}

async function assertEdgeExport({ artifacts, evidence }, revision) {
  assert.ok(await artifacts.getByText('View CycloneDX JSON', { exact: true }).isVisible());
  assert.ok(await evidence.getByText(JSON.stringify(revision), { exact: true }).isVisible());
}

async function assertEdgeUnpaired({ selector, artifacts, evidence }) {
  assert.equal(await selector.inputValue(), 'inventory/z-target.acs.json');
  assert.ok(await artifacts.getByText('View ACS source inventory', { exact: true }).isVisible());
  assert.equal(await artifacts.getByText('View CycloneDX JSON', { exact: true }).count(), 0);
  assert.ok(await evidence.getByRole('columnheader', { name: 'CycloneDX proposed mapping' }).isVisible());
  assert.equal(await evidence.getByText('"previous-revision"', { exact: true }).count(), 0);
}

test('edge refresh drops missing or mismatched export evidence and loads a replacement', async (t) => {
  const pairs = await openEdgePairs(t);
  const { directory, page, selector, artifacts, evidence, exportFile } = pairs;
  await assertEdgeExport(pairs, 'previous-revision');
  await rm(exportFile);
  await refreshEdgePairs(pairs);
  await assertEdgeUnpaired(pairs);
  assert.match(await artifacts.innerText(), /No CycloneDX export supplied/);

  await saveFixture(directory, 'z-target.cdx.json', edgeExport('other-agent', 'wrong-revision'));
  await refreshEdgePairs(pairs);
  await assertEdgeUnpaired(pairs);
  assert.match(await artifacts.innerText(), /Pairing mismatch \(agent ID\)/);
  assert.equal(await evidence.getByText('"wrong-revision"', { exact: true }).count(), 0);
  await localAgent(page).selectOption('agent:neighbor');
  await assertEdgeExport(pairs, 'neighbor-revision');

  await localAgent(page).selectOption('agent:target');
  await saveFixture(directory, 'z-target.cdx.json', edgeExport('target', 'new-revision'));
  await refreshEdgePairs(pairs);
  assert.equal(await selector.inputValue(), 'inventory/z-target.acs.json');
  await assertEdgeExport(pairs, 'new-revision');
  assert.equal(await evidence.getByText('"previous-revision"', { exact: true }).count(), 0);
});

test('edge refresh diagnoses an empty CycloneDX export without treating it as paired evidence', async (t) => {
  const pairs = await openEdgePairs(t);
  const { directory, selector, page, artifacts, evidence } = pairs;
  await assertEdgeExport(pairs, 'previous-revision');
  await saveFixture(directory, 'z-target.cdx.json', { ...edgeExport('target', 'unused'), inventories: [] });
  await refreshEdgePairs(pairs);
  assert.equal(await selector.inputValue(), 'inventory/z-target.acs.json');
  assert.ok(await artifacts.getByText('View ACS source inventory', { exact: true }).isVisible());
  assert.equal(await evidence.getByText('"previous-revision"', { exact: true }).count(), 0);
  const notices = await page.locator('#local-notices li').allTextContents();
  const columns = await evidence.getByRole('columnheader').allTextContents();
  t.diagnostic(JSON.stringify({ notices, columns, artifacts: await artifacts.locator('h3').allTextContents() }));
  assert.deepEqual({
    hasEmptyExportNotice: notices.some((notice) => /z-target\.cdx\.json.*(?:no inventories|no matching .*inventory)/i.test(notice)),
    exportColumn: columns.at(-1),
  }, { hasEmptyExportNotice: true, exportColumn: 'CycloneDX proposed mapping' });
  await assertEdgeUnpaired(pairs);
  const localNotices = page.locator('#local-notices');
  await localNotices.getByText('Local data notices (1)', { exact: true }).click();
  const notice = localNotices.getByText('inventory/z-target.acs.json and inventory/z-target.cdx.json · ' +
    'CycloneDX export contains no inventories to pair with the ACS snapshot', { exact: true });
  assert.ok(await notice.isVisible());

  await saveFixture(directory, 'z-target.cdx.json', edgeExport('target', 'restored-revision'));
  await refreshEdgePairs(pairs);
  assert.equal(await selector.inputValue(), 'inventory/z-target.acs.json');
  await assertEdgeExport(pairs, 'restored-revision');
  assert.equal(await evidence.getByText('"previous-revision"', { exact: true }).count(), 0);
  assert.equal(await localNotices.locator('details').count(), 0);
});

test('local comparison distinguishes string, numeric, boolean and omitted values', async (t) => {
  const directory = await temporaryInventory(t);
  for (const [name, args] of [
    ['before', { threshold: 0, enabled: true, optional: 'Not supplied', description: '' }],
    ['after', { threshold: '0', enabled: 'true', description: 'Text' }],
  ]) {
    const model = { ...edgeModel, model_fields: { context_window: 1, args } };
    await saveFixture(directory, name + '.acs.json', edgeCapture('agent', 'Agent', [model]));
  }
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const comparison = page.locator('#personal-comparison');
  await comparison.locator('summary').first().click();
  await comparison.getByLabel('Baseline').selectOption('inventory/before.acs.json');
  await comparison.getByLabel('Comparison', {exact: true}).selectOption('inventory/after.acs.json');
  await comparison.getByRole('button', { name: 'Change brief' }).press('Enter');
  assert.deepEqual(await comparison.locator('.value-transition').allTextContents(), [
    'Threshold: 0 → "0"', 'Enabled: true → "true"',
    'Optional: "Not supplied" → Field omitted', 'Description: "" → Text',
  ]);
});

test('local model evidence shows a conflicting upstream commit URL only in the mismatch', async (t) => {
  const directory = await temporaryInventory(t);
  const model = { ...edgeModel, version: '1dbc166c' };
  const commitBase = 'https://huggingface.co/' + model.name + '/commit/';
  const matching = commitBase + '1dbc166cf8765166998eff31ade2eb64c8a40076';
  const conflicting = commitBase + '86b5e0934494bd15c9632b12f734a8a67f723594';
  await saveFixture(directory, 'agent.acs.json', edgeCapture('agent', 'Agent', [model]));
  await saveFixture(directory, 'model.aibom.json', {
    bomFormat: 'CycloneDX', specVersion: '1.7',
    components: [{ type: 'machine-learning-model', name: model.name, version: model.version,
      purl: 'pkg:huggingface/' + model.name + '@' + model.version,
      externalReferences: [matching, conflicting].map((url) => ({type: 'vcs', url})) }],
  });
  await saveFixture(directory, 'model-associations.json', { associations: [
    { inventory: 'agent.acs.json', modelId: model.id, aibom: 'model.aibom.json' },
  ] });
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  await page.locator('#personal-focus-filter').selectOption('model');
  const row = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  await row.getByText('Mismatch', { exact: true }).waitFor();
  const inline = row.locator('.association-evidence > .identity-source');
  assert.ok(await inline.getByText(conflicting, { exact: true }).isVisible());
  assert.ok(await inline.getByText('$.components[0].externalReferences[1].url', { exact: true }).isVisible());
  const details = row.locator('.identity-details');
  await details.locator('summary').press('Enter');
  assert.ok(await details.getByText(matching, { exact: true }).isVisible());
  assert.equal(await details.getByText(conflicting, { exact: true }).count(), 0);
});

test('edge comparison ignores reordering and reverses membership and omitted-versus-empty changes', async (t) => {
  const directory = await temporaryInventory(t);
  const tool = (id) => ({ id, name: id, type: 'tool' });
  const server = { id: 'server', name: 'Server', type: 'mcp_server', mcp_server_fields: { tools: ['First', 'Second'] } };
  const capability = { id: 'cap', name: 'Capability', type: 'agent_capability', agent_capability_fields: { description: 'Unchanged' } };
  const reorderedServer = { ...server, mcp_server_fields: { tools: ['Second', 'First'] } };
  const emptyTools = { ...capability, agent_capability_fields: { ...capability.agent_capability_fields, tools: [] } };
  const model = { ...edgeModel, model_fields: { context_window: 1 } };
  const emptyArgs = { ...model, model_fields: { ...model.model_fields, args: {} } };
  const snapshots = {
    original: [server, capability, tool('First'), tool('Second'), tool('Removed')],
    reordered: [tool('Removed'), tool('Second'), tool('First'), capability, reorderedServer],
    changed: [emptyTools, tool('Added'), tool('Second'), reorderedServer, tool('First')],
    'without-args': [model],
    'empty-args': [emptyArgs],
  };
  for (const [id, components] of Object.entries(snapshots)) {
    await saveFixture(directory, id + '.acs.json', edgeCapture('agent', 'Agent', components));
  }
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const panel = page.locator('#personal-comparison');
  await panel.locator('summary').first().click();
  const compare = async (baseline, target) => {
    await panel.getByLabel('Baseline').selectOption('inventory/' + baseline + '.acs.json');
    await panel.getByLabel('Comparison', {exact: true}).selectOption('inventory/' + target + '.acs.json');
    return panel.locator('.comparison-summary li').allTextContents();
  };
  const headings = (components, links, fields = 0) => [`Added components (${components})`, `Removed components (${components})`,
    `Changed component fields (${fields})`, `Changed typed relationships (${links})`, 'Document metadata and agent fields (0)'];
  assert.deepEqual(await compare('original', 'reordered'), headings(0, 0));
  assert.deepEqual(await compare('reordered', 'original'), headings(0, 0));
  for (const [baseline, target, added, removed, omitted] of [
    ['original', 'changed', 'Added', 'Removed', 0], ['changed', 'original', 'Removed', 'Added', 1],
  ]) {
    assert.deepEqual(await compare(baseline, target), headings(1, 1));
    const member = (label) => panel.locator('.snapshot-change').filter({hasText: label});
    assert.match(await member('Component added').innerText(), new RegExp(added + ' tool'));
    assert.match(await member('Component removed').innerText(), new RegExp(removed + ' tool'));
    const relationship = member('Tool references');
    assert.equal(await relationship.locator('.relationship-delta').count(), 0);
    await relationship.locator('summary').press('Enter');
    const values = relationship.locator('.value');
    assert.equal(await values.count(), 2);
    assert.equal(await values.nth(omitted).locator('.missing').innerText(), 'Field omitted');
    assert.ok(await values.nth(1 - omitted).getByText('Empty list', { exact: true }).isVisible());
    assert.equal(await values.nth(1 - omitted).locator('code.inline-code').innerText(), '[]');
  }
  for (const [baseline, target, omitted] of [['without-args', 'empty-args', 0], ['empty-args', 'without-args', 1]]) {
    assert.deepEqual(await compare(baseline, target), headings(0, 0, 1));
    const change = panel.locator('.snapshot-change');
    assert.ok(await change.getByText('Args', { exact: true }).isVisible());
    await change.locator('summary').press('Enter');
    const values = change.locator('.value');
    assert.equal(await values.count(), 2);
    assert.equal(await values.nth(omitted).locator('.missing').innerText(), 'Field omitted');
    assert.equal(await values.nth(1 - omitted).locator('code.literal').innerText(), '{}');
  }
});

for (const [limit, exceed] of [
  ['size', ({ exportFile }) => writeFile(exportFile, JSON.stringify(edgeExport('target', 'previous-revision')).padEnd(1024 * 1024 + 1))],
  ['count', ({ directory }) => Promise.all(Array.from({ length: 97 }, (_, i) =>
    saveFixture(directory, `y-filler-${i}.acs.json`, edgeCapture('filler', 'Filler', []))))],
]) {
  test(`edge paired capture recovers when its CycloneDX export crosses the ${limit} limit`, async (t) => {
    const pairs = await openEdgePairs(t);
    const { page, directory, selector, artifacts } = pairs;
    await assertEdgeExport(pairs, 'previous-revision');
    await exceed(pairs);
    await refreshEdgePairs(pairs);
    const notice = page.locator('#local-notices details');
    assert.ok(await notice.evaluate(({ open }) => open));
    const explanation = await artifacts.innerText();
    await assertEdgeUnpaired(pairs);
    await localAgent(page).selectOption('agent:neighbor');
    await assertEdgeExport(pairs, 'neighbor-revision');

    await localAgent(page).selectOption('agent:target');
    if (limit === 'size') await saveFixture(directory, 'z-target.cdx.json', edgeExport('target', 'restored-revision'));
    else await rm(join(directory, 'y-filler-0.acs.json'));
    await refreshEdgePairs(pairs);
    assert.equal(await notice.count(), 0);
    assert.equal(await selector.inputValue(), 'inventory/z-target.acs.json');
    await assertEdgeExport(pairs, limit === 'size' ? 'restored-revision' : 'previous-revision');

    const reason = limit === 'size' ? /partner skipped because of the 1 MiB/ : /partner skipped because of the 100-file/;
    assert.match(explanation, reason);
    assert.match(explanation, /z-target\.cdx\.json/, 'The limit warning should explain which counterpart was excluded');
  });
}

test('local comparison defaults to capture time and falls back to file modification time', async (t) => {
  const directory = await temporaryInventory(t);
  const first = 'z-first.acs.json';
  const second = 'b-second.acs.json';
  const third = 'a-third.acs.json';
  const capture = edgeCapture('agent', 'Agent', []);
  const save = async (name, captureTime, modified) => {
    await saveFixture(directory, name, { ...capture, generated_at: captureTime });
    const time = new Date(modified);
    await utimes(join(directory, name), time, time);
  };
  await save(first, '2026-11-20T10:00:00Z', '2026-11-20T13:00:00Z');
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await openLocal(page, origin);
  const panel = page.locator('#personal-comparison details').first();
  const baseline = panel.getByLabel('Baseline');
  const target = panel.getByLabel('Comparison', {exact: true});
  assert.equal(await panel.getAttribute('open'), null);
  assert.ok(await panel.evaluate((node) =>
    Boolean(node.compareDocumentPosition(document.querySelector('#personal-evidence')) & Node.DOCUMENT_POSITION_FOLLOWING)));
  await panel.locator('summary').first().click();
  assert.equal(await baseline.inputValue(), 'inventory/' + first);
  assert.equal(await target.inputValue(), 'inventory/' + first);
  await save(second, undefined, '2026-11-20T11:00:00Z');
  await save(third, 'invalid', '2026-11-20T12:00:00Z');
  await localRefresh(page).click();
  await target.locator('option[value="inventory/' + third + '"]').waitFor({ state: 'attached' });
  assert.notEqual(await panel.getAttribute('open'), null);
  assert.equal(await baseline.inputValue(), 'inventory/' + first);
  assert.equal(await target.inputValue(), 'inventory/' + second);
  assert.equal(await target.locator('option:not([disabled])').nth(2).getAttribute('value'), 'inventory/' + third);
  assert.equal(await target.locator('option:checked').textContent(), second);
  assert.equal(await baseline.locator('option:checked').textContent(), first);
  await assertCaptureGroups(localCapture(page), [[], [], [first, second, third]]);
  const metadata = panel.locator('.snapshot-files');
  await metadata.locator('summary').press('Enter');
  assert.match(await metadata.innerText(), /Recorded creation time\s+2026-11-20T10:00:00Z/);
  assert.match(await metadata.innerText(), /File modification time\s+2026-11-20T11:00:00/);
});

test('mixed capture-index labels and duplicate filenames stay selectable in Local BOMs', async (t) => {
  const directory = await temporaryInventory(t);
  const paths = ['early/common.acs.json', 'later/common.acs.json', 'final.acs.json'];
  for (const folder of ['early', 'later']) await mkdir(join(directory, folder));
  for (const [i, filename] of paths.entries()) {
    const model = {...edgeModel, version: String(i + 1)};
    await saveFixture(directory, filename, {...edgeCapture('capture-agent', 'Example assistant', [model]),
      generated_at: '2026-11-20T12:0' + i + ':00Z'});
  }
  await saveFixture(directory, 'fallback.acs.json', edgeCapture('id-fallback', undefined));
  await saveFixture(directory, 'capture-index.json', {series: [
    {captures: [{file: paths[0], label: 'Ready for review'}]},
    {captures: [{file: paths[2]}, {file: paths[2]}, {file: 'missing.acs.json'}]},
  ]});
  const origin = await httpViewer(t, {roots: [['inventory', directory]]});
  const {page} = await monitoredPage(t);
  await openLocal(page, origin);
  await localAgent(page).selectOption('agent:capture-agent');
  const notices = page.locator('#local-notices details');
  await notices.locator('summary').click();
  assert.ok(await notices.getByText('inventory/capture-index.json · $.series[1].captures[2] has an unavailable capture inventory/missing.acs.json.',
    {exact: true}).isVisible());
  assert.equal(await localAgent(page).locator('option:checked').textContent(), 'Example assistant');
  assert.equal(await localAgent(page).locator('option[value="agent:id-fallback"]').textContent(), 'id-fallback');
  const label = async (select, name) => (await select.locator('option:not([disabled])').filter({hasText: name}).textContent()).split(' · ')[0];
  assert.equal(await label(localCapture(page), 'Ready for review'), 'Ready for review');
  assert.equal(await label(localCapture(page), 'later/common.acs.json'), 'later/common.acs.json');
  assert.equal(await label(localCapture(page), 'final.acs.json'), 'final.acs.json');
  await localCapture(page).selectOption({label: 'later/common.acs.json'});
  assert.equal(await localCapture(page).inputValue(), 'inventory/' + paths[1]);

  const panel = page.locator('#personal-comparison');
  await panel.locator('.snapshot-comparison > summary').press('Enter');
  const baseline = panel.getByLabel('Baseline');
  const comparison = panel.getByLabel('Comparison', {exact: true});
  await baseline.selectOption('inventory/' + paths[0]);
  await comparison.selectOption('inventory/' + paths[1]);
  assert.equal(await label(baseline, 'Ready for review'), 'Ready for review');
  assert.equal(await label(comparison, 'later/common.acs.json'), 'later/common.acs.json');
  const matrix = panel.getByRole('table', {name: 'Snapshot matrix'});
  assert.match(await matrix.locator('thead').textContent(), /BaselineReady for review/);
  assert.match(await matrix.locator('thead').textContent(), /Comparisonlater\/common\.acs\.json/);
  await panel.getByText('Files and capture metadata', {exact: true}).press('Enter');
  assert.ok(await panel.getByText('inventory/early/common.acs.json', {exact: true}).isVisible());
  assert.ok(await panel.getByText('inventory/capture-index.json', {exact: true}).isVisible());
});

test('Local BOMs classifies only corroborated lifecycle events or explicit phases', async (t) => {
  const directory = await temporaryInventory(t);
  const capture = (version) => edgeCapture('lifecycle-agent', 'Lifecycle assistant', [{...edgeModel, version}]);
  const initial = capture('1');
  const changed = capture('2');
  const renegotiated = capture('3');
  const duplicate = capture('4');
  const triggerOmitted = capture('5');
  const misleading = {...capture('0'), phase: 'startup'};
  const files = {
    'start-actual.acs.json': initial, 'change.acs.json': changed, 'later.acs.json': renegotiated,
    'renegotiation-copy.acs.json': duplicate, 'session-start-copy.acs.json': duplicate,
    'startup.acs.json': misleading, 'trigger-omitted.acs.json': triggerOmitted,
    'initial.event.json': {agbom: initial, trigger: 'session_start'},
    'change.event.json': {full_snapshot: changed},
    'later.event.json': {agbom: renegotiated, trigger: 'renegotiation'},
    'duplicate.event.json': {agbom: duplicate, trigger: 'session_start'},
    'no-trigger.event.json': {agbom: triggerOmitted},
  };
  for (const [name, payload] of Object.entries(files)) {
    await saveFixture(directory, name, payload);
  }
  for (const [i, name] of Object.keys(files).filter((name) => name.endsWith('.acs.json')).entries()) {
    const time = new Date(Date.UTC(2026, 10, 20, 12, i));
    await utimes(join(directory, name), time, time);
  }
  const origin = await httpViewer(t, {roots: [['inventory', directory]]});
  const {page} = await monitoredPage(t);
  await openLocal(page, origin);
  const select = localCapture(page);
  const unclassified = ['renegotiation-copy.acs.json', 'session-start-copy.acs.json', 'startup.acs.json', 'trigger-omitted.acs.json'];
  await assertCaptureGroups(select, [['start-actual.acs.json'], ['change.acs.json', 'later.acs.json'], unclassified]);

  await saveFixture(directory, 'capture-index.json', {series: [
    {id: 'named', captures: [
      {file: 'startup.acs.json', label: 'Operator label', phase: 'runtime'},
      {file: 'change.acs.json', phase: 'startup'},
      {file: 'trigger-omitted.acs.json', phase: 'Runtime'},
    ]},
    {id: 'overlap', captures: [
      {file: 'start-actual.acs.json', phase: 'startup'},
      {file: 'later.acs.json', phase: 'runtime'},
    ]},
  ]});
  const notice = page.locator('#local-notices details');
  await localRefresh(page).click();
  await notice.waitFor();
  await assertCaptureGroups(select, [['start-actual.acs.json'], ['later.acs.json', 'Operator label'],
    ['change.acs.json', ...unclassified.filter((name) => name !== 'startup.acs.json')]]);
  await notice.locator('summary').press('Enter');
  assert.ok(await notice.getByText(/change\.acs\.json · Conflicting capture phases/).isVisible());
  assert.ok(await notice.getByText(/phase must be "startup" or "runtime"/).isVisible());
});

test('Agent and Capture scope comparisons in Sample AgBOM, Explore Use Cases and Local BOMs', async (t) => {
  const directory = await temporaryInventory(t);
  const file = (name) => 'inventory/' + name + '.acs.json';
  const cases = [
    ['01-alpha-one', 'alpha', 'one', 1], ['02-beta-one', 'beta', 'one', 2],
    ['03-alpha-two', 'alpha', 'two', 3], ['04-alpha-one', 'alpha', 'one', 4],
    ['05-alpha-unknown', 'alpha', undefined, 5], ['06-alpha-one', 'alpha', 'one', 6],
    ['07-beta-one', 'beta', 'one', 7],
  ];
  for (const [name, agent, session, minute] of cases) {
    await saveFixture(directory, name + '.acs.json', {
      ...edgeCapture(agent, 'Shared display name'),
      generated_at: '2026-11-20T12:0' + minute + ':00Z',
      ...(minute === 4 ? {metadata: {session_id: session}} : {session_id: session}),
    });
  }
  const origin = await httpViewer(t, { roots: [['inventory', directory]] });
  const { page } = await monitoredPage(t);
  await page.goto(origin);
  const options = (select) => select.locator('option:not([disabled])').evaluateAll((nodes) => nodes.map(({value}) => value));
  const select = (section, label) => page.locator(section).getByLabel(label, {exact: true});
  await select('#agbom-json', 'Agent').selectOption('agent:agent');
  const sampleCapture = select('#agbom-json', 'ACS Capture');
  await assertCaptureGroups(sampleCapture, [['Startup'], ['After tool discovery'], []]);
  await sampleCapture.selectOption('ledger-after-discovery');
  assert.equal(await sampleCapture.inputValue(), 'ledger-after-discovery');
  await page.locator('#sample-comparison summary').first().click();
  assert.equal(await select('#sample-comparison', 'Baseline').inputValue(), 'ledger-startup');
  assert.equal(await select('#sample-comparison', 'Comparison').inputValue(), 'ledger-after-discovery');
  for (const label of ['Baseline', 'Comparison']) {
    await assertCaptureGroups(select('#sample-comparison', label), [['Startup'], ['After tool discovery'], []]);
  }
  await page.getByRole('link', {name: 'Review full mapping', exact: true}).click();
  assert.match(await bodyText(page, '#mapping-files'), /example-ledger-agent_after-discovery\.acs\.json/);
  assert.ok(await page.locator('#evidence').getByRole('link', {name: 'View Rule AG-001', exact: true}).isVisible());
  await page.getByRole('link', {name: 'Sample AgBOM', exact: true}).click();
  await select('#agbom-json', 'Agent').selectOption('agent:agent-id');
  assert.deepEqual(await options(select('#sample-comparison', 'Baseline')), ['sample']);
  await assertCaptureGroups(select('#agbom-json', 'ACS Capture'), [[], [], ['Sample AgBOM']]);

  await page.getByRole('link', {name: 'Explore Use Cases', exact: true}).click();
  await select('#use-case', 'Agent').selectOption('developer');
  await assertCaptureGroups(select('#use-case', 'ACS Capture'), [['Session start'], ['After tool discovery'], []]);
  await select('#use-case', 'ACS Capture').selectOption({label: 'After tool discovery'});
  for (const label of ['Baseline', 'Comparison']) {
    await assertCaptureGroups(select('#use-case', label), [['Session start'], ['After tool discovery'], []]);
  }
  assert.deepEqual(await options(select('#use-case', 'Baseline')), [
    'data/examples/developer-support/session-start.agbom.json', 'data/examples/developer-support/after-discovery.agbom.json',
  ]);
  assert.ok((await select('#use-case', 'Comparison').inputValue()).endsWith('/after-discovery.agbom.json'));

  await page.getByRole('link', { name: 'Local BOMs', exact: true }).click();
  await localCapture(page).waitFor();
  const panel = page.locator('#personal-comparison');
  await panel.locator('summary').first().click();
  const baseline = panel.getByLabel('Baseline', {exact: true});
  const comparison = panel.getByLabel('Comparison', {exact: true});
  const assertScope = async (names, before, after) => {
    assert.deepEqual(await options(baseline), names.map(file));
    assert.deepEqual(await options(comparison), names.map(file));
    assert.equal(await baseline.inputValue(), file(before));
    assert.equal(await comparison.inputValue(), file(after));
  };
  await assertScope(['01-alpha-one', '04-alpha-one', '05-alpha-unknown', '06-alpha-one'], '01-alpha-one', '04-alpha-one');
  await assertCaptureGroups(localCapture(page), [[], [], cases.filter(([, agent]) => agent === 'alpha').map(([name]) => name + '.acs.json')]);
  for (const selector of [baseline, comparison]) {
    await assertCaptureGroups(selector, [[], [], [
      '01-alpha-one.acs.json', '04-alpha-one.acs.json', '05-alpha-unknown.acs.json', '06-alpha-one.acs.json',
    ]]);
  }
  await localCapture(page).selectOption(file('06-alpha-one'));
  await assertScope(['01-alpha-one', '04-alpha-one', '05-alpha-unknown', '06-alpha-one'], '05-alpha-unknown', '06-alpha-one');
  await localCapture(page).selectOption(file('03-alpha-two'));
  await assertScope(['03-alpha-two', '05-alpha-unknown'], '03-alpha-two', '05-alpha-unknown');
  await localCapture(page).selectOption(file('05-alpha-unknown'));
  await assertScope(['01-alpha-one', '03-alpha-two', '04-alpha-one', '05-alpha-unknown', '06-alpha-one'],
    '04-alpha-one', '05-alpha-unknown');
  await panel.getByRole('button', {name: 'Swap snapshots'}).click();
  assert.equal(await baseline.inputValue(), file('05-alpha-unknown'));
  assert.equal(await comparison.inputValue(), file('04-alpha-one'));
  await baseline.selectOption(file('03-alpha-two'));
  assert.ok(await panel.getByText('Select captures with matching session IDs or a capture without a session ID.').isVisible());
  assert.equal(await panel.getByRole('table', {name: 'Snapshot matrix'}).count(), 0);
  await localAgent(page).selectOption('agent:beta');
  await assertScope(['02-beta-one', '07-beta-one'], '02-beta-one', '07-beta-one');
  await localCapture(page).selectOption(file('07-beta-one'));
  const priorOption = await localCapture(page).locator('option:not([disabled])').first().elementHandle();
  await localRefresh(page).click();
  await page.waitForFunction((option) => !option.isConnected, priorOption);
  await priorOption.dispose();
  assert.equal(await localAgent(page).inputValue(), 'agent:beta');
  assert.equal(await localCapture(page).inputValue(), file('07-beta-one'));
  await assertScope(['02-beta-one', '07-beta-one'], '02-beta-one', '07-beta-one');
});

const museumPack = process.env.VIEWER_MUSEUM_PACK;
test('Museum BERT and user files keep distinct agents, linked AIBOMs, and capture comparisons', async (t) => {
  const pack = process.env.VIEWER_MUSEUM_BERT_PACK ??
    fileURLToPath(new URL('fixtures/museum-collections-hf-bert/', import.meta.url));
  const prefix = 'inventory/museum-collections-hf-bert';
  const user = await temporaryInventory(t);
  for (const folder of ['east', 'west', 'models']) await mkdir(join(user, folder));
  const modelUuid = '2c31461d-238d-4815-9f80-831935c78163';
  const modelRef = 'pkg:huggingface/Example/Variant@release-1';
  const variant = {type: 'machine-learning-model', name: 'Example/Variant', version: 'release-1'};
  const standalone = (subject, components = []) => ({
    specFormat: 'CycloneDX', specVersion: '2.0-dev', inventories: [{subject, components}],
  });
  const shared = {refId: 'agent', name: 'Review assistant'};
  await saveFixture(user, 'operator.acs.json', edgeCapture('agent', undefined, []));
  await saveFixture(user, 'unidentified.acs.json', edgeCapture('  ', 'Excluded ACS capture', []));
  await saveFixture(user, 'east/inspection.cdx.json', standalone(shared, [
    {...variant, refId: 'variant', externalReferences: [{type: 'bom', url: 'urn:cdx:' + modelUuid + '/1#' + modelRef}]},
  ]));
  await saveFixture(user, 'west/inspection.cdx.json', standalone({...shared, version: '2'}));
  await saveFixture(user, 'ref-only.cdx.json', standalone({refId: 'inventory-id'}));
  await saveFixture(user, 'missing-subject.cdx.json', standalone({name: 'Excluded CycloneDX inventory'}));
  await saveFixture(user, 'ambiguous.cdx.json', {specFormat: 'CycloneDX', specVersion: '2.0-dev',
    inventories: ['First ambiguous name', 'Second ambiguous name'].map((name) => ({subject: {refId: 'same-ref', name}}))});
  await saveFixture(user, 'models/variant.aibom.json', {bomFormat: 'CycloneDX', specVersion: '1.7',
    serialNumber: 'urn:uuid:' + modelUuid, version: 1, components: [{...variant, purl: modelRef, 'bom-ref': modelRef}]});

  const origin = await httpViewer(t, {roots: [[prefix, resolve(pack)], ['inventory/user', user]]});
  const {page, requests} = await monitoredPage(t, {viewport: {width: 390, height: 844}});
  await openLocal(page, origin);
  const agents = localAgent(page);
  assert.deepEqual((await agents.locator('option').allTextContents()).sort(), [
    'Museum Collections Assistant (BERT)', 'Museum Kiosk Assistant', 'Review assistant · east/inspection.cdx.json',
    'Review assistant · west/inspection.cdx.json', 'agent', 'inventory-id',
  ].sort());
  const notices = page.locator('#local-notices details');
  await notices.locator('summary').press('Enter');
  assert.deepEqual((await notices.locator('li').allTextContents()).sort(), [
    'inventory/user/ambiguous.cdx.json · Inventory 1 has an ambiguous inventory subject refId "same-ref".',
    'inventory/user/ambiguous.cdx.json · Inventory 2 has an ambiguous inventory subject refId "same-ref".',
    'inventory/user/missing-subject.cdx.json · Inventory 1 needs a nonblank inventory subject refId.',
    'inventory/user/unidentified.acs.json · ACS capture needs a nonblank agent.agent_id.',
  ].sort());
  await agents.selectOption({label: 'agent'});
  await assertCaptureGroups(localCapture(page), [[], [], ['operator.acs.json']]);
  assert.equal(await localCapture(page).inputValue(), 'inventory/user/operator.acs.json');
  await agents.selectOption({label: 'inventory-id'});
  await assertCaptureGroups(localCapture(page), [[], [], ['ref-only.cdx.json']]);
  for (const folder of ['west', 'east']) {
    const label = folder + '/inspection.cdx.json';
    await agents.selectOption({label: 'Review assistant · ' + label});
    await assertCaptureGroups(localCapture(page), [[], [], [label]]);
    assert.equal(await localCapture(page).inputValue(), 'inventory/user/' + label + '#inventory-0');
  }
  await page.locator('#personal-focus-filter').selectOption('model');
  const separateModel = page.locator('#personal-evidence tr').filter({hasText: 'Referenced model AIBOM'});
  await separateModel.getByRole('button', {name: 'Open AIBOM JSON'}).press('Enter');
  assert.equal(await bodyText(page, '#aibom-title'), 'variant.aibom.json');
  assert.equal(JSON.parse(await bodyText(page, '#aibom-json')).components[0].version, 'release-1');
  await page.getByRole('button', {name: 'Close', exact: true}).click();
  await agents.selectOption('agent:museum-collections-assistant-bert');
  const capture = (folder) => prefix + '/' + folder + '/museum-collections.acs.json';
  const selector = localCapture(page);
  const phases = [['Startup'], ['After discovery', 'Public-hours profile'], []];
  await assertCaptureGroups(selector, phases);
  assert.equal(await localAgent(page).getByRole('option', {name: 'Visitor Services Assistant'}).count(), 0);

  const startupUuid = '3c20bea3-4ee5-4100-af5a-8d1c8fd1d3f4';
  const publicHoursUuid = '835698ca-9a84-4627-b65f-88e75313bd8c';
  const captures = [
    ['01-startup', 'Startup', '1dbc166c', startupUuid],
    ['02-after-discovery', 'After discovery', '1dbc166c', startupUuid],
    ['03-public-hours', 'Public-hours profile', '86b5e093', publicHoursUuid],
  ];
  for (const [folder, label, revision, uuid] of captures) {
    await selector.selectOption({label});
    assert.equal(await selector.inputValue(), capture(folder));
    assert.match(await bodyText(page, '#personal-artifacts'), /CycloneDX AgBOM · 2\.0-dev/);
    await page.locator('#personal-focus-filter').selectOption('model');
    const reference = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
    assert.ok(await reference.getByText('Matching recorded identifier and revision', { exact: true }).isVisible());
    assert.ok(await reference.getByText('The CycloneDX BOM-Link matches this document UUID and BOM revision.', { exact: true }).isVisible());
    await reference.getByRole('button', { name: 'Open AIBOM JSON' }).click();
    const filename = 'bert-base-uncased-' + revision + '.aibom.json';
    assert.equal(await bodyText(page, '#aibom-title'), filename);
    const aibom = JSON.parse(await bodyText(page, '#aibom-json'));
    assert.deepEqual(aibom, JSON.parse(await readFile(join(pack, 'models', filename), 'utf8')));
    assert.deepEqual(Object.keys(aibom).slice(0, aibomHeader.length), aibomHeader);
    assert.equal(aibom.specVersion, '1.7');
    assert.equal(aibom.serialNumber, 'urn:uuid:' + uuid);
    assert.equal(aibom.version, 1);
    assert.equal(aibom.components[0].version, revision);
    const json = page.locator('#aibom-json');
    assert.equal(await json.evaluate(({scrollTop}) => scrollTop), 0);
    assert.ok(await json.evaluate((node) => {
      node.scrollTop = node.scrollHeight;
      return node.scrollTop > 0;
    }));
    await page.getByRole('button', { name: 'Close', exact: true }).click();

    const details = reference.locator('.identity-details');
    assert.ok(await details.getByText('Additional identity and association details', { exact: true }).isVisible());
    assert.equal(await details.getAttribute('open'), null);
    await details.locator('summary').press('Enter');
    assert.equal(await details.locator('.evidence-source').innerText(), 'AIBOM source · ' + filename);
    assert.deepEqual(await details.locator('dt').allTextContents(), ['Model PURL and Component bom-ref', 'Upstream commit URL']);
    const model = aibom.components[0];
    const commitIndex = model.externalReferences.findIndex(({url}) => url.includes('/commit/'));
    assert.deepEqual(await details.locator('dd code').allTextContents(), [
      model.purl, '$.components[0].purl · $.components[0]["bom-ref"]',
      model.externalReferences[commitIndex].url, `$.components[0].externalReferences[${commitIndex}].url`,
    ]);
  }

  const comparison = page.locator('#personal-comparison');
  await comparison.locator('summary').first().press('Enter');
  const baseline = comparison.getByLabel('Baseline', { exact: true });
  const target = comparison.getByLabel('Comparison', { exact: true });
  await assertCaptureGroups(baseline, phases);
  await assertCaptureGroups(target, phases);
  const matrix = comparison.getByRole('table', {name: 'Snapshot matrix'});
  const rows = (label) => matrix.locator('tbody tr').filter({hasText: label});
  await baseline.selectOption(capture('01-startup'));
  await target.selectOption(capture('02-after-discovery'));
  assert.equal(await rows('Component added').count(), 2);
  assert.ok(await rows('Component added').filter({hasText: 'Check exhibit status'}).isVisible());
  assert.ok(await rows('Component added').filter({hasText: 'Visitor Services Assistant'}).isVisible());
  assert.ok(await comparison.getByText('Removed components (0)', {exact: true}).isVisible());
  assert.equal(await rows('Model revision').count(), 0);

  await baseline.selectOption({label: 'After discovery'});
  await target.selectOption({label: 'Public-hours profile'});
  assert.deepEqual(await comparison.locator('.comparison-summary li').allTextContents(), [
    'Added components (0)', 'Removed components (1)', 'Changed component fields (3)',
    'Changed typed relationships (2)', 'Document metadata and agent fields (2)',
  ]);
  assert.equal(await comparison.locator('.comparison-source').innerText(), 'Compared using ACS snapshots');
  assert.doesNotMatch(await matrix.locator('thead').textContent(), /2026-11-20/);
  assert.ok(await rows('Component removed').filter({hasText: 'Check exhibit status'}).isVisible());
  assert.deepEqual(await rows('Model revision').locator('td > code').allTextContents(), ['1dbc166c', '86b5e093']);
  assert.deepEqual(await rows('Memory window').locator('td > code').allTextContents(), ['24', '0']);
  const registration = rows('Registration source');
  assert.deepEqual(await registration.locator('td > code').allTextContents(),
    ['configuration/models.json', 'configuration/models-public-hours.json']);
  assert.equal(await registration.locator('mark').innerText(), '-public-hours');

  const removed = rows('Removed: Check exhibit status');
  assert.equal(await removed.count(), 2);
  for (const [subject, field] of [['Collections Catalog', 'mcp_server_fields'], ['Answer exhibit questions', 'agent_capability_fields']]) {
    const row = removed.filter({ hasText: subject });
    assert.ok(await row.getByText('Tool references', { exact: true }).isVisible());
    assert.ok(await row.getByText('Removed: Check exhibit status', { exact: true }).isVisible());
    const details = row.locator('details.technical-details');
    assert.equal(await details.getAttribute('open'), null);
    await details.locator('summary').press('Enter');
    const lists = details.locator('.reference-names');
    assert.deepEqual(await lists.first().locator('li').allTextContents(), ['Look up exhibit tool', 'Check exhibit status tool']);
    assert.deepEqual(await lists.last().locator('li').allTextContents(), ['Look up exhibit tool']);
    assert.ok(await details.getByText('check-exhibit-status-tool', { exact: false }).isVisible());
    assert.equal(await details.locator('code.path').filter({ hasText: '.' + field + '.tools' }).count(), 2);
  }
  const hash = comparison.locator('.snapshot-change').filter({ hasText: 'Snapshot hash changed' });
  const hashes = [
    '3f539fcdd55ed1dbca858c5f600426c14fb0cf07e96a021eaee0f249c18edb4a',
    '96f00d68e6da74b1b5ef6318088b7538c04ab091e09de7cfdcbf2d475692ace9',
  ];
  for (const value of hashes) assert.equal(await hash.getByText(value, { exact: false }).isVisible(), false);
  await hash.locator('summary').press('Space');
  assert.deepEqual(await hash.locator('code.literal:visible').allTextContents(), hashes.map((value) => JSON.stringify(value)));
  assert.ok(await comparison.evaluate((node) => node.scrollWidth <= node.clientWidth));

  const swap = comparison.getByRole('button', {name: 'Swap snapshots'});
  await comparison.getByRole('button', {name: 'Change brief', exact: true}).press('Enter');
  const brief = comparison.locator('.change-brief');
  assert.equal(await baseline.inputValue(), capture('02-after-discovery'));
  assert.equal(await target.inputValue(), capture('03-public-hours'));
  assert.equal(await brief.locator('.value-transition').filter({hasText: /^Model revision:/}).innerText(),
    'Model revision: 1dbc166c → 86b5e093');
  assert.equal(await brief.getByText('Removed: Check exhibit status', {exact: true}).count(), 2);
  await swap.press('Enter');
  assert.equal(await baseline.inputValue(), capture('03-public-hours'));
  assert.equal(await target.inputValue(), capture('02-after-discovery'));
  assert.equal(await selector.inputValue(), capture('03-public-hours'));
  assert.equal(await brief.locator('.value-transition').filter({hasText: /^Model revision:/}).innerText(),
    'Model revision: 86b5e093 → 1dbc166c');
  assert.equal(await brief.getByText('Added: Check exhibit status', {exact: true}).count(), 2);
  assert.ok(await comparison.getByText('Added components (1)', {exact: true}).isVisible());
  assert.ok(await comparison.evaluate((node) => node.scrollWidth <= node.clientWidth));
  await comparison.getByRole('button', {name: 'Matrix', exact: true}).press('Enter');
  assert.deepEqual(await rows('Model revision').locator('td > code').allTextContents(), ['86b5e093', '1dbc166c']);
  await swap.press('Enter');
  assert.equal(await rows('Removed: Check exhibit status').count(), 2);

  await localAgent(page).selectOption({label: 'Museum Kiosk Assistant'});
  assert.ok(await comparison.getByText(/Choose two ACS captures/).isVisible());
  assert.equal(await selector.inputValue(), prefix + '/museum-kiosk.cdx.json#inventory-0');
  await assertCaptureGroups(selector, [[], [], ['museum-kiosk.cdx.json']]);
  await page.locator('#personal-focus-filter').selectOption('model');
  const kioskModel = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
  await kioskModel.getByRole('button', { name: 'Open AIBOM JSON' }).click();
  assert.equal(await bodyText(page, '#aibom-title'), 'bert-base-uncased-1dbc166c.aibom.json');
  assert.equal(JSON.parse(await bodyText(page, '#aibom-json')).serialNumber, 'urn:uuid:' + startupUuid);
  await page.getByRole('button', { name: 'Close', exact: true }).click();
  assert.ok(requests.every((url) => url.startsWith(origin)), requests.join('\n'));
});

test('Museum captures, kiosk, model AIBOMs and snapshot changes', { skip: !museumPack }, async (t) => {
  const prefix = 'inventory/museum-collections-test';
  const origin = await httpViewer(t, { roots: [[prefix, resolve(museumPack)]] });
  const { page, requests } = await monitoredPage(t);
  await page.goto(origin);
  await page.getByRole('link', { name: 'Local BOMs', exact: true }).click();
  await page.locator('#agbom').waitFor();
  const refreshed = page.waitForResponse((response) => response.url().endsWith('/api/agbom'));
  await page.getByRole('button', { name: 'Refresh local inventory' }).click();
  assert.equal((await refreshed).status(), 200);

  const selector = page.locator('#your-inventories').getByLabel('ACS Capture', { exact: true });
  assert.equal(await selector.locator('option:not([disabled])').count(), 3);
  const museumAgent = await localAgent(page).inputValue();
  const capture = (folder) => prefix + '/' + folder + '/museum-collections.acs.json';
  for (const [folder, label, modelRevision, documentRevision] of [
    ['01-startup', 'Startup', '1.0', 1], ['02-after-discovery', 'After discovery', '1.0', 1],
    ['03-public-hours', 'Public-hours profile', '1.1', 2],
  ]) {
    await selector.selectOption({label});
    assert.equal(await selector.inputValue(), capture(folder));
    assert.match(await bodyText(page, '#personal-artifacts'), /CycloneDX AgBOM · 2\.0-dev/);
    assert.match(await bodyText(page, '#personal-artifacts'), /Museum Collections Assistant/);
    await page.locator('#personal-focus-filter').selectOption('model');
    const reference = page.locator('#personal-evidence tr').filter({ hasText: 'Referenced model AIBOM' });
    assert.ok(await reference.getByText('Matching recorded identifier and revision', { exact: true }).isVisible());
    assert.ok(await reference.getByText('The CycloneDX BOM-Link matches this document UUID and BOM revision.', { exact: true }).isVisible());
    await reference.getByRole('button', { name: 'Open AIBOM JSON' }).click();
    assert.equal(await page.locator('#aibom-title').innerText(), `gallery-text-${modelRevision}.aibom.json`);
    const attachment = JSON.parse(await bodyText(page, '#aibom-json'));
    assert.equal(attachment.version, documentRevision);
    assert.equal(attachment.components[0].version, modelRevision);
    await page.getByRole('button', { name: 'Close', exact: true }).click();
  }
  await localAgent(page).selectOption({label: 'Museum Kiosk Assistant'});
  await selector.selectOption(prefix + '/museum-kiosk.cdx.json#inventory-0');
  assert.match(await bodyText(page, '#personal-artifacts'), /Standalone CycloneDX inventory · Museum Kiosk Assistant/);
  assert.equal(await localAgent(page).locator('option').count(), 2);
  await localAgent(page).selectOption(museumAgent);
  await page.locator('#personal-comparison > details > summary').first().click();
  assert.equal(await page.locator('#manual-baseline').inputValue(), capture('01-startup'));
  assert.equal(await page.locator('#manual-target').inputValue(), capture('02-after-discovery'));
  const comparison = await bodyText(page, '#personal-comparison');
  assert.match(comparison, /Added components \(2\)/);
  assert.match(comparison, /Check exhibit status/);
  assert.match(comparison, /Visitor Services Assistant/);
  assert.match(comparison, /Removed components \(0\)/);
  await page.locator('#manual-baseline').selectOption(capture('02-after-discovery'));
  await page.locator('#manual-target').selectOption(capture('03-public-hours'));
  const publicHours = await bodyText(page, '#personal-comparison');
  assert.match(publicHours, /Removed components \(1\)[\s\S]*Check exhibit status/);
  assert.match(publicHours, /Added components \(0\)/);
  await page.locator('#personal-comparison').getByRole('button', {name: 'Change brief', exact: true}).press('Enter');
  assert.equal(await page.locator('#personal-comparison .value-transition').filter({ hasText: /^Model revision:/ }).innerText(),
    'Model revision: 1.0 → 1.1');
  assert.ok(requests.every((url) => url.startsWith(origin)), requests.join('\n'));
});
