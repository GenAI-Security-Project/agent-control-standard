import { execFileSync } from 'node:child_process';
import { isDeepStrictEqual } from 'node:util';
import Ajv2020 from 'ajv/dist/2020.js';
import draft7 from 'ajv/dist/refs/json-schema-draft-07.json' with { type: 'json' };
import addFormats from 'ajv-formats';
import addInternationalFormats from 'ajv-formats-draft2019';

const object = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const escape = (key) => key.replaceAll('~', '~0').replaceAll('/', '~1');
const schemaMaps = ['properties', 'patternProperties', '$defs', 'definitions', 'dependentSchemas'];
const subschemas = ['additionalProperties', 'unevaluatedProperties', 'propertyNames', 'items',
  'contains', 'unevaluatedItems', 'not', 'if', 'then', 'else', 'contentSchema'];
const schemaArrays = ['allOf', 'anyOf', 'oneOf', 'prefixItems'];
const annotations = ['title', 'description', '$comment', 'examples', 'deprecated', 'readOnly', 'writeOnly'];

function* schemaNodes(schema, path, base) {
  if (!object(schema)) return;
  const scope = schema.$id ? new URL(schema.$id, base) : base;
  yield { schema, path, scope };
  for (const key of schemaMaps) {
    for (const [name, child] of Object.entries(schema[key] ?? {})) {
      yield* schemaNodes(child, path + '/' + key + '/' + escape(name), scope);
    }
  }
  for (const key of subschemas) yield* schemaNodes(schema[key], path + '/' + key, scope);
  for (const key of schemaArrays) {
    for (const [index, child] of (schema[key] ?? []).entries()) {
      yield* schemaNodes(child, path + '/' + key + '/' + index, scope);
    }
  }
}

function resolvePointer(schema, fragment = '') {
  const pointer = decodeURIComponent(fragment);
  if (pointer && !pointer.startsWith('/')) {
    const node = [...schemaNodes(schema, '', schema?.$id ?? 'https://example.org/')]
      .find(({ schema }) => schema.$anchor === pointer || schema.$dynamicAnchor === pointer);
    return node?.schema;
  }
  if (!pointer) return schema;
  return pointer.slice(1).split('/').reduce((value, token) => {
    const key = token.replaceAll('~1', '/').replaceAll('~0', '~');
    return value && Object.hasOwn(value, key) ? value[key] : undefined;
  }, schema);
}

export function gitSchemaReader(repo, commit, prefix) {
  return (file) => {
    const source = commit + ':' + prefix + file;
    try {
      return JSON.parse(execFileSync('git', ['-C', repo, 'show', source], {
        encoding: 'utf8', env: { ...process.env, GIT_NO_LAZY_FETCH: '1' },
      }));
    } catch (error) {
      throw new Error('Could not read pinned schema ' + source + ' in ' + repo +
        '. Check the local Git objects using the setup in tools/agbom-viewer/README.md.', { cause: error });
    }
  };
}

export async function schemaGraph(base, root, read) {
  const schemas = new Map();
  const references = [];
  async function visit(file) {
    if (schemas.has(file)) return;
    const doc = await read(file);
    schemas.set(file, doc);
    for (const { schema, path, scope } of schemaNodes(doc, '', new URL(file, base))) {
      for (const keyword of ['$ref', '$dynamicRef']) {
        if (!Object.hasOwn(schema, keyword)) continue;
        const url = new URL(schema[keyword], scope);
        const from = file + '#' + path + '/' + keyword;
        if (url.hostname !== base.hostname || !url.pathname.startsWith(base.pathname)) {
          throw new Error(from + ' references a schema outside the pinned directory: ' + url.href);
        }
        const target = decodeURIComponent(url.pathname.slice(base.pathname.length));
        references.push({ from, target, fragment: url.hash.slice(1) });
        await visit(target);
      }
    }
  }
  await visit(root);
  return { base, root, schemas, references };
}

export function referenceIssues(graph, rules, column, prefix = '') {
  const exists = (file, fragment) => {
    const target = resolvePointer(graph.schemas.get(file), fragment);
    return object(target) || typeof target === 'boolean';
  };
  return [
    ...rules.flatMap((rule) => {
      const [file, fragment] = rule[column].split('#');
      return exists(prefix + file, fragment) ? [] : [rule.id + ' unresolved ' + column + ' ' + rule[column]];
    }),
    ...graph.references.flatMap(({ from, target, fragment }) => exists(target, fragment) ? [] :
      [from + ' references missing schema ' + target + '#' + fragment]),
  ];
}

function comparable(schema, base) {
  const copy = structuredClone(schema);
  for (const { schema } of schemaNodes(copy, '', base)) {
    for (const key of annotations) delete schema[key];
    for (const key of ['required', 'enum', 'type']) {
      if (Array.isArray(schema[key])) schema[key].sort((a, b) => JSON.stringify(a).localeCompare(JSON.stringify(b)));
    }
  }
  return copy;
}

function* differences(before, after, path = '') {
  if (isDeepStrictEqual(before, after)) return;
  if (object(before) && object(after)) {
    for (const key of [...new Set([...Object.keys(before), ...Object.keys(after)])].sort()) {
      yield* differences(before[key], after[key], path + '/' + escape(key));
    }
  } else if (Array.isArray(before) && Array.isArray(after) && schemaArrays.includes(path.split('/').at(-1))) {
    for (let index = 0; index < Math.max(before.length, after.length); index++) {
      yield* differences(before[index], after[index], path + '/' + index);
    }
  } else {
    yield { before, after, path };
  }
}

const atOrBelow = (path, parent) => path === parent || path.startsWith(parent + '/');

function affectedRules(rules, file, { before, after, path }) {
  const scoped = rules.filter((rule) => rule['ACS schema pointer'].startsWith(file + '#'));
  const scope = path.split(/\/(?:allOf|anyOf|oneOf)\//)[0];
  const required = path.endsWith('/required');
  const beforeNames = Array.isArray(before) ? before : [];
  const afterNames = Array.isArray(after) ? after : [];
  const anchors = required ? [...beforeNames.filter((key) => !afterNames.includes(key)),
    ...afterNames.filter((key) => !beforeNames.includes(key))]
      .map((field) => scope.replace(/\/required$/, '') + '/properties/' + escape(field)) : [path];
  const direct = scoped.filter((rule) => {
    const field = rule['ACS schema pointer'].slice(file.length + 1);
    return anchors.some((anchor) => atOrBelow(field, anchor) || atOrBelow(anchor, field));
  });
  return direct.length || required || scope === path ? direct :
    scoped.filter((rule) => atOrBelow(rule['ACS schema pointer'].slice(file.length + 1), scope));
}

const display = (value) => value === undefined ? '(absent)' : JSON.stringify(value);

export function schemaDrift(reviewed, candidate, rules) {
  const issues = referenceIssues(candidate, rules, 'ACS schema pointer');
  for (const file of [...new Set([...reviewed.schemas.keys(), ...candidate.schemas.keys()])].sort()) {
    const before = comparable(reviewed.schemas.get(file), reviewed.base);
    const after = comparable(candidate.schemas.get(file), candidate.base);
    for (const change of differences(before, after)) {
      const ids = affectedRules(rules, file, change).map(({ id }) => id);
      const location = file + '#' + change.path;
      if (!change.path) {
        issues.push(location + (change.before === undefined ? ' added schema' : ' removed or replaced schema') +
          (ids.length ? ' [' + ids.join(', ') + ']' : ''));
        continue;
      }
      const newField = change.before === undefined && /\/properties\/[^/]+$/.test(change.path);
      const documented = rules.some((rule) => atOrBelow(rule['ACS schema pointer'], location));
      issues.push(location + (ids.length ? ' [' + ids.join(', ') + ']' : '') +
        (newField && !documented ? ' [mapping decision needed]' : '') +
        ' ' + display(change.before) + ' -> ' + display(change.after));
    }
  }
  return issues;
}

export function makeValidator(graph) {
  // The pinned CycloneDX modules include annotation keywords and older shared schemas.
  const ajv = new Ajv2020({ strict: false, allErrors: true });
  ajv.addMetaSchema(draft7);
  addFormats(ajv);
  addInternationalFormats(ajv);
  // ASCII IRIs use URI syntax. The international format plugin rejects valid BOM-Link URNs.
  const formatChecks = addInternationalFormats(addFormats(new Ajv2020()));
  for (const [iri, uri] of [['iri', 'uri'], ['iri-reference', 'uri-reference']]) {
    const validateAscii = formatChecks.compile({ type: 'string', format: uri });
    const validateInternational = formatChecks.compile({ type: 'string', format: iri });
    ajv.addFormat(iri, (value) => /^[\x00-\x7f]*$/.test(value) ? validateAscii(value) : validateInternational(value));
  }
  for (const [file, schema] of graph.schemas) ajv.addSchema(schema, new URL(file, graph.base).href);
  return ajv.getSchema(new URL(graph.root, graph.base).href);
}
