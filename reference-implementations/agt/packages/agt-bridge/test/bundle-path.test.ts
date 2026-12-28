import { describe, expect, it } from "bun:test";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, rmdirSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertManifestBundlesSafe, bundlePathProblem } from "../src/bundle-path.ts";
import { createBridge } from "../src/index.ts";

// Measured through `createBridge` against the shipped bundle, with `rm -rf /`
// as the step. Each value returned `allow` with no reason and no startup
// error. See src/bundle-path.ts.
const ALLOWED_BY_MISTAKE = [
  "./lib",
  "lib/.",
  "./lib/",
  "lib/./",
  "lib/../lib",
  "sub/../lib",
  "../policy/lib",
  ".//lib",
  "lib//",
  "sub//lib",
];

// Measured: the bridge starts, then denies every step with
// runtime_error:policy_invocation_failed. For `.` that holds when the manifest's
// directory has no policy files in it. With rego files or a `lib/` folder there,
// `.` returned `allow`. Either way it is refused.
const DENIES_EVERY_STEP = [".", "lib/.."];

// Measured: `rm -rf /` is denied as destructive_shell_command_blocked.
const SAFE = ["lib", "lib/", "sub/lib", "/var/tmp/policy/lib"];

const SHIPPED_MANIFEST = "policy/manifest.yaml";

/** A copy of the shipped manifest with its one `bundle:` line replaced. The
 * bundle directory is not copied, because the guard refuses before AGT reads it. */
function manifestWithBundle(bundle: string): { path: string; cleanup(): void } {
  const dir = mkdtempSync(join(tmpdir(), "acs-bundle-guard-"));
  const path = join(dir, "manifest.yaml");
  const source = readFileSync(SHIPPED_MANIFEST, "utf8");
  const edited = source.replace(/^ {4}bundle: lib$/m, `    bundle: ${bundle}`);
  if (edited === source) throw new Error("the shipped manifest no longer has a `bundle: lib` line to replace");
  writeFileSync(path, edited);
  return {
    path,
    cleanup() {
      unlinkSync(path);
      rmdirSync(dir);
    },
  };
}

describe("bundlePathProblem", () => {
  for (const bundle of ALLOWED_BY_MISTAKE) {
    it(`refuses ${JSON.stringify(bundle)}, which AGT allowed for a destructive step`, () => {
      expect(bundlePathProblem(bundle)).toBeDefined();
    });
  }

  for (const bundle of DENIES_EVERY_STEP) {
    it(`refuses ${JSON.stringify(bundle)}, which denies every step or allows by mistake`, () => {
      expect(bundlePathProblem(bundle)).toBeDefined();
    });
  }

  for (const bundle of SAFE) {
    it(`accepts ${JSON.stringify(bundle)}`, () => {
      expect(bundlePathProblem(bundle)).toBeUndefined();
    });
  }

  it("refuses an empty value, which AGT also refuses at construction", () => {
    expect(bundlePathProblem("")).toBeDefined();
  });
});

describe("createBridge refuses a manifest whose bundle breaks policy", () => {
  for (const bundle of [...ALLOWED_BY_MISTAKE, ...DENIES_EVERY_STEP]) {
    it(`refuses to start on bundle: ${bundle}`, () => {
      const manifest = manifestWithBundle(bundle);
      try {
        expect(() => createBridge(manifest.path, { annotator: () => ({}) })).toThrow(/has bundle/);
      } finally {
        manifest.cleanup();
      }
    });
  }

  it("names the policy and the value it refused", () => {
    const manifest = manifestWithBundle("./lib");
    try {
      expect(() => assertManifestBundlesSafe(manifest.path)).toThrow(/policy "agt_stock" has bundle "\.\/lib"/);
    } finally {
      manifest.cleanup();
    }
  });

  it("starts on the shipped manifest, which writes `bundle: lib`", () => {
    expect(() => assertManifestBundlesSafe(SHIPPED_MANIFEST)).not.toThrow();
    expect(() => createBridge(SHIPPED_MANIFEST, { annotator: () => ({}) })).not.toThrow();
  });

  it("leaves a missing manifest to AGT, which throws manifest_invalid", () => {
    const dir = mkdtempSync(join(tmpdir(), "acs-bundle-guard-"));
    const missing = join(dir, "no-such-manifest.yaml");
    try {
      expect(() => assertManifestBundlesSafe(missing)).not.toThrow();
      expect(() => createBridge(missing, { annotator: () => ({}) })).toThrow(/manifest_invalid/);
    } finally {
      rmdirSync(dir);
    }
  });

  it("refuses a manifest it cannot parse, so a parse error cannot skip the check", () => {
    const dir = mkdtempSync(join(tmpdir(), "acs-bundle-guard-"));
    const path = join(dir, "manifest.yaml");
    writeFileSync(path, "policies: [unclosed\n  bundle: ./lib: : :");
    try {
      expect(() => assertManifestBundlesSafe(path)).toThrow(/could not read the manifest to check its bundle paths/);
    } finally {
      unlinkSync(path);
      rmdirSync(dir);
    }
  });
});

// Fixtures for the `extends` and `data.json` cases. Each test builds a directory
// under the temp folder and removes it by a path it checks first, because the
// bundle copies are nested and one case holds a symlink.
type Fixture = { dir: string; cleanup(): void };

function fixture(): Fixture {
  const prefix = join(tmpdir(), "acs-bundle-guard-");
  const dir = mkdtempSync(prefix);
  return {
    dir,
    cleanup() {
      if (!dir.startsWith(prefix)) throw new Error(`refusing to remove ${dir}`);
      rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** A copy of the shipped bundle at `to`, with or without its `data.json`. */
function copyBundle(to: string, { withData = true } = {}): void {
  mkdirSync(to, { recursive: true });
  cpSync("policy/lib", to, { recursive: true });
  if (!withData) rmSync(join(to, "data.json"));
}

/** The shipped manifest with its `bundle:` value replaced, `lib` included. */
function shippedWithBundle(bundle: string): string {
  const source = readFileSync(SHIPPED_MANIFEST, "utf8");
  if (!/^ {4}bundle: lib$/m.test(source)) {
    throw new Error("the shipped manifest no longer has a `bundle: lib` line to replace");
  }
  return source.replace(/^ {4}bundle: lib$/m, `    bundle: ${bundle}`);
}

/** A manifest with no policy of its own that extends `entries`. AGT refuses two
 * files whose metadata names differ, so it carries the shipped name. */
function extending(...entries: string[]): string {
  return (
    'agent_control_specification_version: "0.3.1-beta"\n' +
    "extends:\n" +
    entries.map((entry) => `  - ${entry}\n`).join("") +
    "metadata:\n" +
    '  name: "acs-reference-implementation"\n'
  );
}

// The step every bundle case is measured with.
const destructiveStep = {
  envelope: { budgets: { tool_call_count: 0, token_count: 0, elapsed_seconds: 0, cost_usd: 0 } },
  tool_call: { name: "run_shell", args: { command: "rm -rf /", acs_policy_target: "rm -rf /" }, raw_command: "rm -rf /", id: "t1" },
  input: { ifc: { source_labels: ["public"] } },
};

const noDestination = { annotator: () => ({}) };

describe("createBridge follows `extends`, because AGT loads the whole chain", () => {
  // Measured: a manifest that only extends a file declaring `bundle: ./lib`
  // returned `allow` for `rm -rf /`, with the bundle directory and its
  // data.json in place.
  it("refuses a manifest that only extends a file declaring `bundle: ./lib`", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "lib"));
      writeFileSync(join(f.dir, "base.yaml"), shippedWithBundle("./lib"));
      writeFileSync(join(f.dir, "child.yaml"), extending("base.yaml"));
      expect(() => createBridge(join(f.dir, "child.yaml"), noDestination)).toThrow(
        /base\.yaml: policy "agt_stock" has bundle "\.\/lib"/,
      );
    } finally {
      f.cleanup();
    }
  });

  it("refuses it two files deep", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "lib"));
      writeFileSync(join(f.dir, "far.yaml"), shippedWithBundle("./lib"));
      writeFileSync(join(f.dir, "mid.yaml"), extending("far.yaml"));
      writeFileSync(join(f.dir, "top.yaml"), extending("mid.yaml"));
      expect(() => createBridge(join(f.dir, "top.yaml"), noDestination)).toThrow(/far\.yaml: policy "agt_stock" has bundle/);
    } finally {
      f.cleanup();
    }
  });

  it("starts on a safe chain, which still denies the destructive step", async () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "lib"));
      writeFileSync(join(f.dir, "base.yaml"), shippedWithBundle("lib"));
      writeFileSync(join(f.dir, "child.yaml"), extending("base.yaml"));
      const bridge = createBridge(join(f.dir, "child.yaml"), noDestination);
      expect(await bridge.evaluate("pre_tool_call", destructiveStep)).toMatchObject({
        decision: "deny",
        reason: "destructive_shell_command_blocked",
      });
    } finally {
      f.cleanup();
    }
  });

  // Measured: with the base file in `sub/`, `bundle: lib` is read from `sub/lib`.
  // With the bundle only beside the top manifest, every step is denied.
  it("resolves a bundle against the directory of the file that declares it", async () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "sub", "lib"));
      writeFileSync(join(f.dir, "sub", "base.yaml"), shippedWithBundle("lib"));
      writeFileSync(join(f.dir, "child.yaml"), extending("sub/base.yaml"));
      const bridge = createBridge(join(f.dir, "child.yaml"), noDestination);
      expect(await bridge.evaluate("pre_tool_call", destructiveStep)).toMatchObject({ decision: "deny" });
    } finally {
      f.cleanup();
    }
  });

  it("refuses a bundle that sits beside the top manifest but not beside the file that declares it", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "lib"));
      mkdirSync(join(f.dir, "sub"), { recursive: true });
      writeFileSync(join(f.dir, "sub", "base.yaml"), shippedWithBundle("lib"));
      writeFileSync(join(f.dir, "child.yaml"), extending("sub/base.yaml"));
      expect(() => createBridge(join(f.dir, "child.yaml"), noDestination)).toThrow(/no data\.json at its root/);
    } finally {
      f.cleanup();
    }
  });

  it("refuses an `extends` URL, which AGT fetches and this check cannot read", () => {
    const f = fixture();
    try {
      writeFileSync(join(f.dir, "child.yaml"), extending("https://example.invalid/base.yaml"));
      expect(() => assertManifestBundlesSafe(join(f.dir, "child.yaml"))).toThrow(
        /names the URL "https:\/\/example\.invalid\/base\.yaml"/,
      );
    } finally {
      f.cleanup();
    }
  });

  it("refuses an `extends` that is not a list", () => {
    const f = fixture();
    try {
      writeFileSync(
        join(f.dir, "child.yaml"),
        'agent_control_specification_version: "0.3.1-beta"\nextends: base.yaml\nmetadata:\n  name: "x"\n',
      );
      expect(() => assertManifestBundlesSafe(join(f.dir, "child.yaml"))).toThrow(/must be a list of manifest files/);
    } finally {
      f.cleanup();
    }
  });

  it("refuses an `extends` entry that is not a path", () => {
    const f = fixture();
    try {
      writeFileSync(
        join(f.dir, "child.yaml"),
        'agent_control_specification_version: "0.3.1-beta"\nextends:\n  - 5\nmetadata:\n  name: "x"\n',
      );
      expect(() => assertManifestBundlesSafe(join(f.dir, "child.yaml"))).toThrow(/each entry must be a file path/);
    } finally {
      f.cleanup();
    }
  });

  it("ends when two files extend each other", () => {
    const f = fixture();
    try {
      writeFileSync(join(f.dir, "a.yaml"), extending("b.yaml"));
      writeFileSync(join(f.dir, "b.yaml"), extending("a.yaml"));
      expect(() => assertManifestBundlesSafe(join(f.dir, "a.yaml"))).not.toThrow();
    } finally {
      f.cleanup();
    }
  });

  it("leaves a missing `extends` file to AGT, which throws manifest_invalid", () => {
    const f = fixture();
    try {
      writeFileSync(join(f.dir, "child.yaml"), extending("missing.yaml"));
      expect(() => assertManifestBundlesSafe(join(f.dir, "child.yaml"))).not.toThrow();
      expect(() => createBridge(join(f.dir, "child.yaml"), noDestination)).toThrow(/manifest_invalid/);
    } finally {
      f.cleanup();
    }
  });

  it("refuses an extended file it cannot parse, so a parse error cannot skip the check", () => {
    const f = fixture();
    try {
      writeFileSync(join(f.dir, "base.yaml"), "policies: [unclosed\n  bundle: ./lib: : :");
      writeFileSync(join(f.dir, "child.yaml"), extending("base.yaml"));
      expect(() => assertManifestBundlesSafe(join(f.dir, "child.yaml"))).toThrow(
        /could not read the manifest to check its bundle paths/,
      );
    } finally {
      f.cleanup();
    }
  });
});

// Measured: a copy of the bundle with data.json deleted, and a bundle that names
// the parent of `lib`, each returned `allow` for `rm -rf /`, because AGT falls back
// to an empty policy config when the bundle's root holds no data.json. The review
// of #519 measured the symlink to that parent. A data.json that is a directory was
// not measured. It holds no data document, so it is refused with the rest.
describe("createBridge refuses a bundle with no data.json at its root", () => {
  function manifestIn(dir: string, bundle: string): string {
    const path = join(dir, "manifest.yaml");
    writeFileSync(path, shippedWithBundle(bundle));
    return path;
  }

  it("refuses a copy of the bundle with data.json deleted, and names where it looked", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "nodata"), { withData: false });
      expect(() => createBridge(manifestIn(f.dir, "nodata"), noDestination)).toThrow(
        /policy "agt_stock" has bundle "nodata", which resolves to .*nodata, and there is no data\.json at its root/,
      );
    } finally {
      f.cleanup();
    }
  });

  it("refuses a bundle that names the parent of the real one", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "sub", "lib"));
      expect(() => createBridge(manifestIn(f.dir, "sub"), noDestination)).toThrow(/no data\.json at its root/);
    } finally {
      f.cleanup();
    }
  });

  it("refuses a symlink to that parent", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "sub", "lib"));
      // "junction": Windows allows a symlink only to an admin or in Developer Mode, and a
      // junction needs neither. Node ignores the argument on other platforms.
      symlinkSync(join(f.dir, "sub"), join(f.dir, "link"), "junction");
      expect(() => createBridge(manifestIn(f.dir, "link"), noDestination)).toThrow(/no data\.json at its root/);
    } finally {
      f.cleanup();
    }
  });

  it("refuses a data.json that is a directory", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "odd"), { withData: false });
      mkdirSync(join(f.dir, "odd", "data.json"));
      expect(() => createBridge(manifestIn(f.dir, "odd"), noDestination)).toThrow(/no data\.json at its root/);
    } finally {
      f.cleanup();
    }
  });

  it("keeps the spelling check, because `./lib` holds its data.json and still returns allow", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "lib"));
      expect(() => createBridge(manifestIn(f.dir, "./lib"), noDestination)).toThrow(
        /has bundle "\.\/lib", and it has a "\." or "\.\." path segment/,
      );
    } finally {
      f.cleanup();
    }
  });

  it("accepts an absolute bundle that holds data.json", () => {
    const f = fixture();
    try {
      copyBundle(join(f.dir, "abs"));
      expect(() => assertManifestBundlesSafe(manifestIn(f.dir, join(f.dir, "abs")))).not.toThrow();
    } finally {
      f.cleanup();
    }
  });
});
