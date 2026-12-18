import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, resolve } from 'node:path';

export async function temporaryInventory(t) {
  const base = resolve(tmpdir());
  const directory = await mkdtemp(join(base, 'agbom-viewer-test-'));
  t.after(() => {
    assert.match(relative(base, directory), /^agbom-viewer-test-[a-z0-9]+$/i);
    return rm(directory, { recursive: true, force: true });
  });
  return directory;
}
