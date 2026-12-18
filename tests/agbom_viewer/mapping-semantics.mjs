import assert from 'node:assert/strict';

// Expected carriers and edge directions are independent of the Viewer's CSV reader and renderer.
const carriers = {
  model: ['AG-011', 'machine-learning-model'],
  mcp_server: ['AG-012', 'service'],
  a2a_peer: ['AG-013', 'service'],
  tool: ['AG-014', 'application'],
  knowledge_source: ['AG-015', 'service'],
  memory_store: ['AG-016', 'service'],
  agent_capability: ['AG-017', 'data'],
  skill: ['AG-018', 'application'],
};

const componentProperties = [
  ['AG-029', 'model', 'context_window', 'acs:model:context_window'],
  ['AG-030', 'model', 'args', 'acs:model:args'],
  ['AG-031', 'a2a_peer', 'protocol_version', 'acs:a2a_peer:protocol_version'],
  ['AG-032', 'a2a_peer', 'agent_card_ref', 'acs:a2a_peer:agent_card_ref'],
  ['AG-033', 'tool', 'capability', 'acs:tool:capability'],
  ['AG-034', 'knowledge_source', 'source_type', 'acs:knowledge_source:source_type'],
  ['AG-035', 'knowledge_source', 'schema_ref', 'acs:knowledge_source:schema_ref'],
  ['AG-036', 'memory_store', 'scope', 'acs:memory_store:scope'],
  ['AG-037', 'memory_store', 'store_type', 'acs:memory_store:store_type'],
  ['AG-038', 'memory_store', 'path', 'acs:memory_store:path'],
  ['AG-039', 'memory_store', 'window_size', 'acs:memory_store:window_size'],
  ['AG-040', 'skill', 'declared_capabilities', 'acs:skill:declared_capabilities'],
];

const relationshipRules = [
  ['AG-046', 'mcp_server', 'tools', 'acs:exposes-tool', 'tool'],
  ['AG-047', 'agent_capability', 'tools', 'acs:uses-tool', 'tool'],
  ['AG-048', 'agent_capability', 'mcp_servers', 'acs:uses-mcp-server', 'mcp_server'],
  ['AG-049', 'agent_capability', 'a2a_peers', 'acs:uses-peer', 'a2a_peer'],
  ['AG-050', 'skill', 'tools', 'acs:uses-tool', 'tool'],
  ['AG-051', 'skill', 'mcp_servers', 'acs:uses-mcp-server', 'mcp_server'],
  ['AG-052', 'skill', 'a2a_peers', 'acs:uses-peer', 'a2a_peer'],
  ['AG-053', 'skill', 'models', 'acs:bundles-model', 'model'],
  ['AG-054', 'skill', 'composed_skills', 'acs:may-load-skill', 'skill'],
];

export function assertRuleBindings(rules) {
  const byId = new Map(rules.map((rule) => [rule.id, rule]));
  const target = (module, definition, field) =>
    'modules/cyclonedx-' + module + '-2.0.schema.json#/$defs/' + definition + '/properties/' + field;
  const component = (field) => target('component', 'component', field);
  const propertyValue = target('common', 'property', 'value');
  const edgeTargets = target('blueprint', 'relationship', 'custom/items/properties/targets');
  const bind = (id, schema, field, cdx, { kind = null, property, edge } = {}) => {
    const rule = byId.get(id);
    const acs = schema + '.json#/properties/' + field.split('.').join('/properties/');
    assert.ok(rule, 'Missing mapping rule ' + id);
    assert.deepEqual(
      [rule['ACS schema pointer'], rule['CDX schema pointer'], rule.kind, rule.property, rule.edge],
      [acs, cdx, kind, property, edge], id + ' fixture expectations must match the fields bound by the mapping rule',
    );
  };
  for (const [id, field, cdx, property] of [
    ['AG-001', 'agbom_version', propertyValue, 'acs:agbom_version'],
    ['AG-002', 'components', target('component', 'inventory', 'components')],
    ['AG-003', 'agent.agent_id', component('refId')],
    ['AG-004', 'agent.name', component('name')],
    ['AG-005', 'agent.version', component('version')],
    ['AG-006', 'agent.vendor', propertyValue, 'acs:vendor'],
    ['AG-007', 'agent.description', component('description')],
    ['AG-008', 'generated_at', propertyValue, 'acs:generated_at'],
    ['AG-009', 'agbom_hash', propertyValue, 'acs:agbom_hash'],
  ]) bind(id, 'agbom/document', field, cdx, { property });
  for (const [kind, [id]] of Object.entries(carriers)) {
    if (kind === 'model') bind(id, 'agbom/component', 'type', component('type'), { kind });
    else bind(id, 'agbom/component', 'type', propertyValue, { kind, property: 'acs:kind' });
  }
  for (const [id, field, cdx, property, kind] of [
    ['AG-010', 'id', component('refId')],
    ['AG-019', 'name', component('name')],
    ['AG-020', 'version', component('version')],
    ['AG-021', 'provider', propertyValue, 'acs:provider'],
    ['AG-022', 'endpoint', component('endpoints')],
    ['AG-023', 'endpoint', propertyValue, 'acs:endpoint'],
    ['AG-024', 'registration_provenance', propertyValue, 'acs:provenance:*'],
    ['AG-041', 'skill_fields.description', component('description'), undefined, 'skill'],
    ['AG-042', 'agent_capability_fields.description', component('description'), undefined, 'agent_capability'],
    ['AG-043', 'skill_fields.definition.ref', target('common', 'externalReference', 'url'), undefined, 'skill'],
    ['AG-044', 'skill_fields.definition.digest.algorithm', target('common', 'hash', 'alg'), undefined, 'skill'],
    ['AG-045', 'skill_fields.definition.digest.value', target('common', 'hash', 'content'), undefined, 'skill'],
  ]) bind(id, 'agbom/component', field, cdx, { property, kind });
  for (const [id, field] of [['AG-025', 'provenance_id'], ['AG-026', 'origin'], ['AG-027', 'source_id'], ['AG-028', 'derived_from']]) {
    bind(id, 'provenance', field, propertyValue, { property: 'acs:provenance:' + field });
  }
  for (const [id, kind, field, property] of componentProperties) {
    bind(id, 'agbom/component', kind + '_fields.' + field, propertyValue, { kind, property });
  }
  for (const [id, kind, field, edge] of relationshipRules) {
    bind(id, 'agbom/component', kind + '_fields.' + field, edgeTargets, { kind, edge });
  }
}

const property = (node, name) => {
  const values = (node.properties ?? []).filter((entry) => entry.name === name).map(({ value }) => value);
  assert.ok(values.length <= 1, 'Duplicate property ' + name);
  return values[0];
};

const isContainer = (value) => value !== null && typeof value === 'object';
const hashAlgorithms = { 'sha-256': 'SHA-256', 'sha-512': 'SHA-512' };

export function assertPairSemantics({ acsFile, acs, cdx }, canonicalHash, covered) {
  const check = (rule, actual, expected, present = expected !== undefined) => {
    assert.deepEqual(actual, expected, String(acsFile) + ' ' + rule);
    if (present) covered.add(rule);
  };
  const checkProperty = (rule, target, key, value) => {
    const actual = property(target, key);
    if (isContainer(value)) {
      assert.equal(typeof actual, 'string', String(acsFile) + ' ' + rule + ' uses a JSON string');
      check(rule, JSON.parse(actual), value);
    } else {
      check(rule, actual, value === undefined ? undefined : String(value));
    }
  };
  assert.equal(cdx.inventories.length, 1, String(acsFile));
  const [{ subject, components }] = cdx.inventories;
  const refIds = components.map(({ refId }) => refId);
  checkProperty('AG-001', cdx, 'acs:agbom_version', acs.agbom_version);
  check('AG-002', [...refIds].sort(), acs.components.map(({ id }) => id).sort());
  check('AG-003', subject.refId, acs.agent.agent_id);
  assert.equal(new Set([subject.refId, ...refIds]).size, 1 + refIds.length, 'AG-003 and AG-010 refIds must be unique');
  check('AG-004', subject.name, acs.agent.name ?? acs.agent.agent_id);
  checkProperty('AG-004', subject, 'acs:name-is-id', acs.agent.name === undefined ? true : undefined);
  check('AG-005', subject.version, acs.agent.version);
  checkProperty('AG-006', subject, 'acs:vendor', acs.agent.vendor);
  check('AG-007', subject.description, acs.agent.description);
  checkProperty('AG-008', cdx, 'acs:generated_at', acs.generated_at);
  const { agbom_hash, ...contents } = acs;
  if (agbom_hash) check('AG-009', agbom_hash, canonicalHash(contents));
  checkProperty('AG-009', cdx, 'acs:agbom_hash', agbom_hash);

  const targetKinds = new Map(acs.components.map(({ id, type }) => [id, type]));
  const lineage = new Set(acs.components.map((entry) => entry.registration_provenance?.provenance_id).filter(Boolean));
  const relationships = (cdx.blueprints ?? []).flatMap(({ relationships = [] }) => relationships);
  const actualEdges = relationships.flatMap(({ ref, custom = [] }) =>
    custom.map(({ type, targets }) => ({ ref, type, targets })));
  const expectedEdges = [];
  for (const source of acs.components) {
    const { id, type, registration_provenance: provenance } = source;
    const target = components.find(({ refId }) => refId === id);
    check('AG-010', target?.refId, id);
    const [kindRule, carrier] = carriers[type];
    check(kindRule, target.type, carrier);
    if (type !== 'model') checkProperty(kindRule, target, 'acs:kind', type);
    check('AG-019', target.name, source.name ?? id);
    checkProperty('AG-019', target, 'acs:name-is-id', source.name === undefined ? true : undefined);
    check('AG-020', target.version, source.version);
    checkProperty('AG-021', target, 'acs:provider', source.provider);
    if (carrier === 'service') {
      check('AG-022', target.endpoints, source.endpoint === undefined ? undefined : [source.endpoint]);
    } else {
      checkProperty('AG-023', target, 'acs:endpoint', source.endpoint);
    }
    const hasProvenance = (target.properties ?? []).some(({ name }) => name.startsWith('acs:provenance:'));
    check('AG-024', hasProvenance, Boolean(provenance), Boolean(provenance));
    for (const [rule, field] of [['AG-025', 'provenance_id'], ['AG-026', 'origin'],
      ['AG-027', 'source_id'], ['AG-028', 'derived_from']]) {
      checkProperty(rule, target, 'acs:provenance:' + field, provenance?.[field]);
    }
    assert.ok((provenance?.derived_from ?? []).every((parent) => lineage.has(parent)), 'AG-028 parent IDs must resolve');

    for (const [rule, kind, field, key] of componentProperties) {
      if (kind === type) checkProperty(rule, target, key, source[kind + '_fields']?.[field]);
    }
    if (type === 'agent_capability') check('AG-042', target.description, source.agent_capability_fields?.description);
    if (type === 'skill') {
      check('AG-041', target.description, source.skill_fields?.description);
      const definition = source.skill_fields?.definition;
      const distributions = (target.externalReferences ?? []).filter(({ type }) => type === 'distribution');
      check('AG-043', distributions.map(({ url }) => url), definition ? [definition.ref] : [], Boolean(definition));
      const hashes = distributions.flatMap(({ hashes = [] }) => hashes);
      if (definition?.digest) {
        assert.ok(Object.hasOwn(hashAlgorithms, definition.digest.algorithm), 'AG-044 needs an expected algorithm spelling');
        check('AG-044', hashes.map(({ alg }) => alg), [hashAlgorithms[definition.digest.algorithm]]);
        check('AG-045', hashes.map(({ content }) => content), [definition.digest.value]);
      }
    }
    for (const [rule, kind, field, edge, targetKind] of relationshipRules) {
      if (kind !== type) continue;
      const targets = source[kind + '_fields']?.[field];
      const expected = targets?.length ? [{ ref: id, type: edge, targets }] : [];
      check(rule, actualEdges.filter(({ ref, type }) => ref === id && type === edge), expected, targets !== undefined);
      checkProperty(rule, target, 'acs:empty:' + edge.slice(4), targets?.length === 0 ? true : undefined);
      assert.ok((targets ?? []).every((ref) => targetKinds.get(ref) === targetKind), rule + ' target IDs must resolve to ' + targetKind);
      expectedEdges.push(...expected);
    }
  }
  const edgeKeys = (edges) => edges.map(({ ref, type, targets }) => JSON.stringify([ref, type, targets])).sort();
  assert.deepEqual(edgeKeys(actualEdges), edgeKeys(expectedEdges), String(acsFile) + ' directed relationship inventory');
}
