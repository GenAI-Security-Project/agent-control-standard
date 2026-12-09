import assert from 'node:assert/strict';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { repoRoot, root } from '../../tools/agbom-viewer/build.mjs';
import { assertPairSemantics } from './mapping-semantics.mjs';
import { canonicalHash, mappingPairs, mappingRules } from './mapping-support.mjs';
import { gitSchemaReader, makeValidator, referenceIssues, schemaDrift, schemaGraph } from './schema-validation.mjs';
import { temporaryInventory } from './support.mjs';

const json = async (file) => JSON.parse(await readFile(file, 'utf8'));
const config = await json(join(root, 'viewer.config.json'));
const rules = await mappingRules();
const acsBase = new URL('https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/');
const cdxBase = new URL('https://cyclonedx.org/schema/');
const acsRoot = 'agbom/document.json';
const cdxVersion = /^v(\d+\.\d+)(?:-|$)/.exec(config.mappingTarget)?.[1];
assert.ok(cdxVersion, 'viewer.config.json must name a CycloneDX major.minor target');
const cdxDocumentVersion = config.mappingTarget.replace(/^v/, '');
const cdxRoot = cdxVersion + '/cyclonedx-' + cdxVersion + '.schema.json';
const cdxRepo = resolve(process.env.VIEWER_CDX_REPO ?? join(repoRoot, '..', 'cyclonedx-specification'));
const acsDir = join(repoRoot, 'specification', 'v0.1.0');

const readDirectory = (directory) => async (file) => {
  try {
    return await json(join(directory, file));
  } catch (error) {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  }
};
const loadAcs = (directory) => schemaGraph(acsBase, acsRoot, readDirectory(directory));
const loadReviewed = () => schemaGraph(acsBase, acsRoot,
  gitSchemaReader(repoRoot, config.acsCommit, 'specification/v0.1.0/'));
const loadCdx = () => schemaGraph(cdxBase, cdxRoot, gitSchemaReader(cdxRepo, config.targetCommit, 'schema/'));

let cdxValidation;
async function cdxValidator() {
  cdxValidation ??= loadCdx().then((graph) => {
    const issues = referenceIssues(graph, rules, 'CDX schema pointer', cdxVersion + '/');
    assert.equal(issues.length, 0, issues.join('\n'));
    return { validate: makeValidator(graph), count: graph.schemas.size };
  });
  return cdxValidation;
}

const assertValid = (validate, document, file) => {
  if (validate(document)) return;
  assert.fail(String(file) + '\n' + validate.errors.map(({ instancePath, schemaPath, message }) =>
    '  ' + (instancePath || '/') + ' ' + message + ' (' + schemaPath + ')').join('\n'));
};

test('ACS mapping pointers and schema contracts match the reviewed pin', async (t) => {
  const [reviewed, candidate] = await Promise.all([loadReviewed(), loadAcs(acsDir)]);
  t.diagnostic('Reviewed ACS ' + config.reviewedAcs + ' at ' + config.acsCommit +
    ', including ' + [...reviewed.schemas.keys()].join(', '));
  const issues = schemaDrift(reviewed, candidate, rules);
  assert.equal(issues.length, 0, 'ACS mapping drift from ' + config.acsCommit + '\n' + issues.join('\n'));
});

test('all shipped pairs validate against the ACS and CycloneDX schema pins and checkout ACS schemas', async (t) => {
  const [reviewed, checkout, cdx, pairs] = await Promise.all([loadReviewed(), loadAcs(acsDir), cdxValidator(), mappingPairs()]);
  const issues = referenceIssues(checkout, rules, 'ACS schema pointer');
  assert.equal(issues.length, 0, issues.join('\n'));
  const validateReviewed = makeValidator(reviewed);
  const validateCheckout = makeValidator(checkout);
  t.diagnostic('CycloneDX ' + config.mappingTarget + ' at ' + config.targetCommit +
    ' with ' + (cdx.count - 1) + ' referenced schemas');
  for (const { acsFile, cdxFile, acs, cdx: exported } of pairs) {
    assertValid(validateReviewed, acs, acsFile);
    assertValid(validateCheckout, acs, acsFile);
    assertValid(cdx.validate, exported, cdxFile);
    assert.equal(exported.specVersion, cdxDocumentVersion, String(cdxFile) + ' declares an unexpected CycloneDX version');
  }
  t.diagnostic(pairs.length + ' shipped pairs validated (' + pairs.map(({ id }) => id).join(', ') + ')');
});

test('the Inspect worked example matches its canonical snapshot and the CycloneDX pin', async () => {
  const path = join(repoRoot, 'docs', 'acs.md');
  const page = await readFile(path, 'utf8');
  const inspect = page.slice(page.indexOf('### Inspectable'));
  const examples = Array.from(inspect.matchAll(/```json\r?\n([\s\S]*?)```/g), ([, body]) => JSON.parse(body));
  const acs = examples.find(({ method }) => method === 'agbom/snapshot').params.payload.agbom;
  const cdx = examples.find(({ specFormat }) => specFormat === 'CycloneDX');
  const [checkout, target] = await Promise.all([loadAcs(acsDir), cdxValidator()]);
  assertValid(makeValidator(checkout), acs, path);
  assertValid(target.validate, cdx, path);
  assert.equal(cdx.specVersion, cdxDocumentVersion);
  assertPairSemantics({ acsFile: path, acs, cdx }, canonicalHash, new Set());
});

test('a minimal inventory preserves empty membership and an absent agent name', async () => {
  const [reviewed, checkout, target] = await Promise.all([loadReviewed(), loadAcs(acsDir), cdxValidator()]);
  const acs = { agbom_version: '0.1.0', agent: { agent_id: 'agent' }, components: [] };
  const cdx = {
    specFormat: 'CycloneDX',
    specVersion: cdxDocumentVersion,
    inventories: [{
      subject: {
        refId: 'agent', type: 'application', name: 'agent',
        properties: [{ name: 'acs:name-is-id', value: 'true' }],
      },
      components: [],
    }],
    properties: [{ name: 'acs:agbom_version', value: '0.1.0' }],
  };
  assertValid(makeValidator(reviewed), acs, 'minimal ACS inventory');
  assertValid(makeValidator(checkout), acs, 'minimal ACS inventory');
  assertValid(target.validate, cdx, 'minimal CycloneDX export');
  assertPairSemantics({ acsFile: 'minimal ACS inventory', acs, cdx }, canonicalHash, new Set());
});

test('a temporary ACS schema-only edit exposes field, requiredness, type and referenced-definition drift', async (t) => {
  const directory = await temporaryInventory(t);
  const reviewed = await loadReviewed();
  for (const [file, schema] of reviewed.schemas) {
    const path = join(directory, file);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, JSON.stringify(schema));
  }
  const document = await json(join(directory, acsRoot));
  document.properties.agent.required.push('name');
  document.properties.agent.properties.vendor.type = 'integer';
  document.properties.agent.properties.new_field = { type: 'string' };
  await writeFile(join(directory, acsRoot), JSON.stringify(document));
  const componentFile = join(directory, 'agbom', 'component.json');
  const component = await json(componentFile);
  delete component.properties.skill_fields.properties.description;
  const modelRule = component.allOf.find((clause) => clause.if?.properties?.type?.const === 'model');
  modelRule.then.required = modelRule.then.required.filter((field) => field !== 'version');
  const contextWindow = component.properties.model_fields.properties.context_window;
  contextWindow.minimum = (contextWindow.minimum ?? 0) + 1;
  await writeFile(componentFile, JSON.stringify(component));
  const provenanceFile = join(directory, 'provenance.json');
  const provenance = await json(provenanceFile);
  provenance.properties.origin.enum.push('new_origin');
  await writeFile(provenanceFile, JSON.stringify(provenance));

  const issues = schemaDrift(reviewed, await loadAcs(directory), rules);
  for (const expected of [
    /AG-041 unresolved ACS schema pointer agbom\/component\.json#\/properties\/skill_fields\/properties\/description/,
    /agbom\/component\.json#\/allOf\/\d+\/then\/required \[AG-020\]/,
    /agbom\/component\.json#\/properties\/model_fields\/properties\/context_window\/minimum \[AG-029\]/,
    /agbom\/document\.json#\/properties\/agent\/required \[AG-004\]/,
    /agbom\/document\.json#\/properties\/agent\/properties\/vendor\/type \[AG-006\] "string" -> "integer"/,
    /agbom\/document\.json#\/properties\/agent\/properties\/new_field \[mapping decision needed\]/,
    /provenance\.json#\/properties\/origin\/enum \[AG-026\].*"new_origin"/,
  ]) assert.ok(issues.some((issue) => expected.test(issue)), expected + '\n' + issues.join('\n'));
  t.diagnostic(issues.join('\n'));
});

test('partial mappings expose refId, version and digest limits in the pinned target', async (t) => {
  const [reviewed, cdx, pairs] = await Promise.all([loadAcs(acsDir), cdxValidator(), mappingPairs()]);
  const validateAcs = makeValidator(reviewed);
  const { acs, cdx: exported } = pairs.find(({ id }) => id === 'sample');
  const model = acs.components.findIndex(({ type }) => type === 'model');
  const skill = acs.components.findIndex(({ skill_fields }) => skill_fields?.definition?.digest?.algorithm === 'sha-256');
  const components = exported.inventories[0].components;
  const modelExport = components.findIndex(({ refId }) => refId === acs.components[model].id);
  const skillExport = components.findIndex(({ refId }) => refId === acs.components[skill].id);
  const definition = components[skillExport].externalReferences.findIndex(({ type }) => type === 'distribution');
  const modelPath = '/inventories/0/components/' + modelExport;
  const digestPath = '/inventories/0/components/' + skillExport + '/externalReferences/' + definition + '/hashes/0/content';
  for (const [ids, value, changeSource, changeExport, instancePath, keyword] of [
    ['AG-003', '', (doc, value) => { doc.agent.agent_id = value; },
      (doc, value) => { doc.inventories[0].subject.refId = value; }, '/inventories/0/subject/refId', 'minLength'],
    ['AG-010', 'urn:cdx:reserved', (doc, value) => { doc.components[model].id = value; },
      (doc, value) => { doc.inventories[0].components[modelExport].refId = value; }, modelPath + '/refId', 'pattern'],
    ['AG-005, AG-020', 'x'.repeat(1025), (doc, value) => { doc.agent.version = doc.components[model].version = value; },
      (doc, value) => { doc.inventories[0].subject.version = doc.inventories[0].components[modelExport].version = value; },
      modelPath + '/version', 'maxLength'],
    ['AG-045', 'not-a-digest', (doc, value) => {
      doc.components[skill].skill_fields.definition.digest.value = value;
    }, (doc, value) => {
      doc.inventories[0].components[skillExport].externalReferences[definition].hashes[0].content = value;
    }, digestPath, 'pattern'],
  ]) {
    const source = structuredClone(acs);
    const output = structuredClone(exported);
    changeSource(source, value);
    changeExport(output, value);
    assertValid(validateAcs, source, ids + ' ACS counterexample');
    assert.equal(cdx.validate(output), false, ids + ' CycloneDX counterexample must fail');
    const errors = cdx.validate.errors;
    assert.ok(errors.some((error) => error.instancePath === instancePath && error.keyword === keyword),
      ids + ' expected ' + instancePath + ' to fail ' + keyword + '\n' + JSON.stringify(errors));
    if (ids.includes('AG-005')) {
      assert.ok(errors.some((error) => error.instancePath === '/inventories/0/subject/version' &&
        error.keyword === 'maxLength'), 'AG-005 expected the subject version to fail maxLength');
    }
  }
  const directory = await temporaryInventory(t);
  const file = join(directory, 'invalid.cdx.json');
  const invalid = structuredClone(exported);
  invalid.inventories[0].components[modelExport].version = 5;
  await writeFile(file, JSON.stringify(invalid));
  assert.equal(cdx.validate(await json(file)), false);
  const error = cdx.validate.errors.find(({ instancePath, keyword }) =>
    instancePath === modelPath + '/version' && keyword === 'type');
  assert.ok(error, JSON.stringify(cdx.validate.errors));
  t.diagnostic('Temporary invalid.cdx.json rejected at ' + error.instancePath + ' (' + error.schemaPath + ')');
});
