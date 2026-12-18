# AGT bridge

The one place this tree touches Microsoft's Agent Governance Toolkit. It constructs the AGT SDK runtime from a manifest, makes the bundled OPA binary reachable from the current process, and exposes AGT as two small roles the rest of the tree depends on. Nothing here knows what a host is. That boundary is enforced by [`test/invariants.test.ts`](../../test/invariants.test.ts) at the root of the tree.

## Get started

```ts
import { createBridge } from "agt-bridge";

const bridge = createBridge("policy/manifest.yaml");
const verdict = await bridge.evaluate("pre_tool_call", snapshot);
// verdict.decision is "allow", "deny", "warn", "escalate" or "transform"
```

Construct once at startup. Call `evaluate` once per decision. The bridge keeps nothing between calls.

The snapshot is AGT's policy input document for that intervention point. The [Guardian](../guardian/README.md) assembles it, and this package only constrains it to be a JSON object. The manifest path is resolved by AGT relative to the manifest's own directory, which is why `policy/manifest.yaml` names its bundle as `lib`.

`createBridge` answers with two roles:

| Role | Method | Who depends on it |
|---|---|---|
| `PolicyBridge` | `evaluate(point, snapshot)` returns the verdict | The Guardian |
| `EvidenceBridge` | `evaluateWithEvidence(point, snapshot)` returns the verdict plus AGT's own policy input and its identity strings | The conformance harness |

The narrow answer is derived from the wide one, so there is exactly one path into the SDK.

An `annotator` option supplies the function AGT calls for every `annotators.<name>` entry a manifest declares. Its return value lands at `input.annotations.<name>` in the policy input. The deployment's annotator, which extracts an egress destination from a shell command, lives in the Guardian's `src/deployment-bridge.ts`, not here. A manifest that declares an annotator and is evaluated by a bridge with no annotator denies every call, so the Guardian always supplies one.

## OPA

AGT's native core spawns `opa`. The SDK ships it as a per-platform optional dependency and tries to put it on `PATH` by assigning `process.env`, which under Bun on Linux and macOS changes nothing a spawned process can see. This package resolves the binary the SDK's own way and publishes it into the real process environment as `ACS_OPA_PATH`.

On Linux and macOS it publishes through libc and reads the value back. If the readback disagrees, construction throws. A process that cannot reach OPA never gets a bridge, so a Guardian refuses to start rather than starting and denying everything.

On Windows a Bun `process.env` write reaches the real environment, so this package writes `ACS_OPA_PATH` there and loads no C library. Nothing reads the value back. If that write were ever lost, the Guardian would still start, and every evaluation would deny on `runtime_error:policy_invocation_failed`.

| Variable | What it does |
|---|---|
| `ACS_OPA_PATH` | An explicit OPA executable. It is authoritative: a value that names nothing stops construction. Unset, the bundled binary is used, then `opa` on `PATH` |

## The manifest path

`createBridge` refuses a manifest path that contains `/./`. AGT joins the path verbatim. Measured with `rm -rf /` as the step, a `/./` in the manifest path did not disable policy, so the refusal is a precaution and not a fix for a measured fail-open.

A manifest's `bundle:` value can disable policy. `createBridge` reads the manifest (`src/bundle-path.ts`) and refuses a `bundle` in two cases.

- **Spelling.** A `bundle` with a `.` or `..` segment, or a path that is not normalized. Measured with `rm -rf /` as the step: `./lib`, `lib/.`, `./lib/`, `lib/./`, `lib/../lib`, `sub/../lib`, `../policy/lib`, `.//lib`, `lib//` and `sub//lib` returned `allow`. `lib`, `lib/`, `sub/lib` and an absolute path denied the step, as expected. `.` depends on what the manifest's directory holds. With no policy files in it, every step is denied. With rego files or a `lib/` folder in it, the step is allowed, also when `data.json` sits beside the rego. `lib/..` denied every step.
- **No `data.json`.** A `bundle` whose root holds no `data.json`. AGT then falls back to an empty policy config and allows the step. This covers a copy of `lib` with the file deleted, a `bundle` that names the parent of `lib`, and a symlink to that parent. The bundle is resolved against the directory of the file that declares it.

The check follows `extends`. AGT loads the whole chain, and a manifest that only extends a file declaring `bundle: ./lib` returned `allow`, also two files deep, so `createBridge` checks every local file in the chain. It refuses an `extends` URL, because AGT fetches the URL and the check cannot read it. A missing `extends` file is left to AGT, which throws `runtime_error:manifest_invalid`.

## The pin

`agt.lock` at the root of the tree records the AGT commit, the bundle path inside that commit, and the SDK version this bridge is built against. `policy/lib/` is that commit's stock bundle, byte for byte, plus one `data.json` this project wrote. `bun run verify:pin` re-clones the commit and diffs the two.

## Files

| File | What it holds |
|---|---|
| `src/index.ts` | `createBridge`, the two roles, and the verdict, evidence and annotator types |
| `src/bundle-path.ts` | The manifest check: bundle spelling, `data.json` at the bundle root, and the `extends` chain |
| `src/opa-path.ts` | The OPA resolution, the publish, and the Linux and macOS readback |

## Tests

```bash
bun test packages/agt-bridge
```

Three files. One drives the real SDK against the pinned bundle and confirms the shape of what it returns. One builds a bridge in a process with no `opa` on its `PATH` and still evaluates policy, and confirms that an explicit `ACS_OPA_PATH` naming nothing stops construction. One checks the manifest guard against bundle spellings, missing `data.json` files and `extends` chains.
