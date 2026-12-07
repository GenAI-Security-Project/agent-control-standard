import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import vm from 'node:vm';
import { publicDir, root } from '../../tools/agbom-viewer/build.mjs';

const json = async (path) => JSON.parse(await readFile(path, 'utf8'));
const publicExample = (name) => join(publicDir, 'examples', name);

export async function mappingRules(csv) {
  csv ??= await readFile(join(root, 'data', 'mapping.csv'), 'utf8');
  const source = await readFile(join(publicDir, 'viewer.js'), 'utf8');
  return vm.runInNewContext(source.slice(0, source.indexOf('const questions')) + '\nrules',
    { agbomViewerData: { csv } });
}

export async function mappingPairs() {
  const index = await json(publicExample('index.json'));
  return Promise.all(index.map(async ({ id, acs, cdx }) => {
    const acsFile = publicExample(acs);
    const cdxFile = publicExample(cdx);
    return { id, acsFile, cdxFile, acs: await json(acsFile), cdx: await json(cdxFile) };
  }));
}

function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map((key) => JSON.stringify(key) + ':' + canonical(value[key])).join(',') + '}';
  }
  return JSON.stringify(value);
}

export function canonicalHash(value) {
  return createHash('sha256').update(canonical(value)).digest('hex');
}
