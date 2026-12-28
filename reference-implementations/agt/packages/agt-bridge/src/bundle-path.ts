import { readFileSync, statSync } from "node:fs";
import { dirname, isAbsolute, join, posix, resolve } from "node:path";

/**
 * Returns why a manifest's `bundle:` value breaks policy, or `undefined` when
 * the value is safe.
 *
 * Measured through `createBridge`, with `rm -rf /` as the step, on integration
 * at db457a8:
 *
 *   denied as expected:  `lib`, `lib/`, `sub/lib`, an absolute path
 *   allowed, no reason:  `./lib`, `lib/.`, `./lib/`, `lib/./`, `lib/../lib`,
 *                        `sub/../lib`, `../policy/lib`, `.//lib`, `lib//`,
 *                        `sub//lib`
 *   every step denied:   `lib/..`, and `.` when the manifest's directory holds
 *                        no policy files (runtime_error:policy_invocation_failed)
 *   allowed, no reason:  also `.` when that directory holds rego files or a
 *                        `lib/` folder, `data.json` beside the rego included
 *
 * The bridge starts without an error on every value in the allowed group. AGT
 * already refuses an empty value.
 *
 * The rule: no `.` or `..` segment, and no path that `posix.normalize` would
 * change. A trailing slash and an absolute path pass.
 */
export function bundlePathProblem(bundle: string): string | undefined {
  const segments = bundle.split("/");
  if (segments.includes(".") || segments.includes("..")) {
    return 'it has a "." or ".." path segment';
  }
  if (posix.normalize(bundle) !== bundle) {
    return "it is not a normalized path";
  }
  return undefined;
}

/** True when `root` holds a `data.json` file. A directory of that name does not count. */
function hasDataDocument(root: string): boolean {
  try {
    return statSync(join(root, "data.json")).isFile();
  } catch {
    return false;
  }
}

/** A scheme followed by `//`. AGT fetches such an `extends` entry over the network. */
const URL_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;

/**
 * Throws when a policy in the manifest, or in any local file it extends, has a
 * `bundle` that breaks policy. Runs before AGT reads the manifest, so such a
 * manifest gets no bridge.
 *
 * A bundle breaks policy in two ways:
 *
 *   - Its spelling is one `bundlePathProblem` rejects.
 *   - There is no `data.json` at its root. AGT then falls back to an empty
 *     policy config and `default verdict := allow` applies. The bundle is
 *     resolved against the directory of the file that declares it, which is
 *     how AGT resolves it, measured with the declaring file in a
 *     subdirectory. Both the spelling and this file check are needed: `./lib`
 *     holds its `data.json` and still returns `allow`.
 *
 * AGT loads the whole `extends` chain, so the check follows each local
 * `extends` file and checks its policies too. Measured with `rm -rf /` as the
 * step, a manifest that only extends a file declaring `bundle: ./lib` returns
 * `allow`, also two files deep. An `extends` URL is refused, because AGT
 * fetches it and this check cannot read it. AGT itself refuses an `extends`
 * that is not a list or that resolves outside the manifest's directory.
 *
 * A manifest or an `extends` file that does not exist is left to AGT, which
 * throws `runtime_error:manifest_invalid`. A file this check cannot parse is
 * refused here, so a parse error cannot skip the check. A file the chain
 * reaches twice is checked once, so a cycle ends.
 */
export function assertManifestBundlesSafe(manifestPath: string): void {
  checkManifest(manifestPath, new Set());
}

function checkManifest(manifestPath: string, seen: Set<string>): void {
  const file = resolve(manifestPath);
  if (seen.has(file)) return;
  seen.add(file);

  let text: string;
  try {
    text = readFileSync(file, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return;
    throw error;
  }

  let manifest: unknown;
  try {
    manifest = Bun.YAML.parse(text);
  } catch (error) {
    throw new Error(`${manifestPath}: could not read the manifest to check its bundle paths: ${(error as Error).message}`);
  }

  const policies = (manifest as { policies?: unknown } | null)?.policies;
  if (policies !== null && typeof policies === "object") {
    for (const [id, policy] of Object.entries(policies)) {
      const bundle = (policy as { bundle?: unknown } | null)?.bundle;
      if (typeof bundle !== "string") continue;
      const problem = bundlePathProblem(bundle);
      if (problem !== undefined) {
        throw new Error(
          `${manifestPath}: policy "${id}" has bundle "${bundle}", and ${problem}. With a value like this AGT either ` +
            `allows steps the policy should deny or denies every step. Write the bundle as a plain relative path ` +
            `such as "lib".`,
        );
      }
      const root = isAbsolute(bundle) ? bundle : resolve(dirname(file), bundle);
      if (!hasDataDocument(root)) {
        throw new Error(
          `${manifestPath}: policy "${id}" has bundle "${bundle}", which resolves to ${root}, and there is no ` +
            `data.json at its root. Without it AGT falls back to an empty policy config and allows steps the ` +
            `policy should deny. Point the bundle at the directory that holds data.json.`,
        );
      }
    }
  }

  const extended = (manifest as { extends?: unknown } | null)?.extends ?? undefined;
  if (extended === undefined) return;
  if (!Array.isArray(extended)) {
    throw new Error(
      `${manifestPath}: "extends" is ${JSON.stringify(extended)}, and it must be a list of manifest files. ` +
        `This check cannot follow anything else.`,
    );
  }
  for (const entry of extended) {
    if (typeof entry !== "string") {
      throw new Error(
        `${manifestPath}: "extends" holds ${JSON.stringify(entry)}, and each entry must be a file path. ` +
          `This check cannot follow anything else.`,
      );
    }
    if (URL_SCHEME.test(entry)) {
      throw new Error(
        `${manifestPath}: "extends" names the URL "${entry}". AGT fetches it, and this check cannot read it, so ` +
          `it cannot tell whether that manifest's bundles break policy. Copy the file next to this manifest and ` +
          `extend the copy.`,
      );
    }
    checkManifest(resolve(dirname(file), entry), seen);
  }
}
