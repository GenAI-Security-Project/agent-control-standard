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
  const assets = [
    ...index.map(({ acs, cdx }) => [publicExample(acs), publicExample(cdx)]),
    ...['minimal', 'all-kinds', 'startup', 'runtime'].map((name) => [
      new URL('fixtures/' + name + '.acs.json', import.meta.url),
      new URL('fixtures/' + name + '.cdx.json', import.meta.url),
    ]),
  ];
  return Promise.all(assets.map(async ([acsFile, cdxFile]) => ({
    acsFile, cdxFile, acs: await json(acsFile), cdx: await json(cdxFile),
  })));
}
