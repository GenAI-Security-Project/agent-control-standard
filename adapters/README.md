# ACS Adapters

Govern an agent you didn't write, without changing its code. This directory holds the Python side of ACS release 0.1.6: hook adapters that wire Claude Code, Codex, Cursor and NVIDIA NAT to a Guardian through **configuration only**, a teaching Guardian to run them against, a gateway that governs an unmodified OpenAI Responses API client, and the tools that check the result. Everything here speaks the ACS wire contract of specification v0.1.0.

## What ships here

Pick the row that matches what you want to do. Each one links the page that owns the detail.

| Piece | What it does | How you run it | Read more |
|---|---|---|---|
| Hook adapters | Turn a host's hook event into a signed ACS request, and the Guardian's answer back into the host's own allow or block. Claude Code, Codex and Cursor run a hook process per event, and NAT runs middleware inside the agent. A step with no usable answer is denied by default. | `acs-claude-code-wire`, `acs-cursor-wire` or `acs-nat-wire` writes the host's own config. For Codex, configure `.codex/hooks.json` manually. | [Claude Code](docs/claude_code/README.md), [Codex](docs/codex/README.md), [Cursor](docs/cursor/README.md), [NAT](docs/nat/README.md) |
| Protocol library | `acs.core` builds, signs and checks envelopes with no I/O. `acs.client` runs the handshake, the round trip, the fail posture and the audit lines. Every other piece here uses the two. | Imported | [Directory layout](#directory-layout), [signing.md](docs/signing.md) |
| Example Guardian | A small Guardian with a toy deterministic policy, for local runs and tests. Not for production. | `acs-example-guardian` | [Example Guardian](docs/guardian/README.md) |
| OPA backend | Opt-in. The example Guardian hands `steps/toolCallRequest` and `steps/toolCallResult` to an [Open Policy Agent](https://www.openpolicyagent.org/) server, and every OPA failure denies. A lab convention, off by default. | `ACS_POLICY_BACKEND=opa` and `ACS_OPA_URL` | [OPA backend](docs/guardian/README.md#opa-backend-lab-convention) |
| ML-DSA-65 decision signing | Opt-in and experimental. The example Guardian signs each answer with its own ML-DSA-65 key and serves the public key document at `GET /keys`, so someone holding only the shared HMAC secret can't forge a decision. Needs the `pqc` extra. Off by default, and it makes no ACS-Crypto claim. | `python -m acs.guardian.decision_keys` writes a key, then `ACS_RESPONSE_SIGNING=ML-DSA-65` | [Decision signing](docs/guardian/README.md#decision-signing-lab-convention), [signing.md](docs/signing.md) |
| Gateway, `acs-gateway` | Point an OpenAI Responses API client's `OPENAI_BASE_URL` at it, and every tool call and tool result passes the Guardian first. Off, shadow and enforce modes. It always fails closed. Its own uv project in `gateway/`. | `cd gateway && uv run acs-gateway`, configured by environment variables only | [Gateway README](gateway/README.md) |
| `acs-verify` | Checks a gateway transcript offline: the audit chain, every decision signature, each answer's binding to its request, and the key's validity. | `python -m acs.testing.verify` | [acs-verify](docs/acs-verify.md) |
| Signature benchmark | Measures signature size and signing and verification time for HMAC-SHA256, ML-DSA-65 and ECDSA-P256, through the same library calls an adapter makes. | `uv run --extra pqc python -m benchmarks.signatures` | [Signature benchmark](../docs/topics/signature-benchmark.md) |
| Test and conformance suites | `run_conformance.py` runs the emission-conformance check, and separate suites cover the Guardian, the Go interop check and the gateway. | `uv run python run_conformance.py claude` | [Run the checks](#run-the-checks) |

Two more Guardians live in [`reference-implementations/`](../reference-implementations/README.md): a TypeScript Guardian and a Go Guardian, both evaluating AGT policy. The adapters here also work with the Go Guardian, as its [adapter guide](../reference-implementations/agt-go/docs/adapters.md) shows. The TypeScript Guardian signs with HMAC-SHA256 too, but no guide or test connects these adapters to it. It works with its own Claude Code and OpenCode shims.

## What is a Guardian?

The **Guardian** is the policy enforcement point: a long-running HTTP service that receives every ACS envelope from the adapter, evaluates it against the deployment's policy, and returns one of five dispositions (allow / deny / modify / ask / defer). It's the "decider"; the adapter is the "messenger."

Two roles in any deployment:

- **Production Guardian** — your real policy engine. Typically OPA/Rego, Cedar, or a vendor SDK plugged in behind an HTTP server that speaks the ACS wire protocol. The adapter doesn't care what's inside; only the wire contract matters.
- **`acs.guardian.example_guardian`** (the `acs-example-guardian` command) in this repo. A teaching artifact and test substrate. Implements the full wire protocol (handshake, envelope schema validation, HMAC signing, rolling chain, replay protection, skew rejection, dispositions, `system/ping`) but with a deliberately tiny deterministic policy: denies a short list of destructive shell commands, writes to system paths, subagent spawns (unless `ACS_ALLOW_SUBAGENT=1`) and unknown methods, and allows the rest. Two opt-in lab modes sit on top: the OPA backend hands tool calls and tool results to an OPA server, and ML-DSA-65 decision signing signs every answer with the Guardian's own key. Useful for local testing. **not for production**.

Production deployments swap the policy code in the example Guardian's `evaluate_step(method, params, request_id, chain_hash)` function with their real engine and keep the wire-protocol scaffolding.

Running the Guardian, in a terminal window, under `launchd` or `systemd`, or in a container, is the operator's responsibility. The adapter expects it to be reachable at `$ACS_GUARDIAN_URL`. If it isn't, the §6.4 fail posture applies, which denies the step by default, and an `ACS_AUDIT` event is emitted. The specification text still names `proceed` as the default posture. The shipped code denies, as [D-036](../docs/decisions/index.md#d-036-default-the-failure-posture-to-deny) decided, and only the hook's own environment can opt into proceed ([D-045](../docs/decisions/index.md#d-045-only-the-observed-agents-own-configuration-can-opt-into-proceed)).

## Windows: the secret-file check

Windows reports ordinary file modes as `0o666`, so the shared permission check reads the secret file's owner and NTFS DACL through the descriptor it already opened, with `GetSecurityInfo`. The file must be owned by the user the process runs as, `SYSTEM` (`S-1-5-18`) or `Administrators` (`S-1-5-32-544`), since an owner can rewrite the ACL; access for the same three principals is accepted. An entry for anyone else, an entry the check cannot evaluate, and a file with no DACL at all (a NULL DACL) are refused, and so is an ACL the check cannot read. FAT32 and exFAT store no ACLs: Windows reports a NULL DACL there and names `Everyone` as the owner, so a secret on such a volume is refused and has to move to NTFS. The file's parent directory is not checked on Windows. A file created for a single user looks like this:

```bat
icacls "%ACS_HMAC_SECRET_FILE%" /inheritance:r /grant:r "%USERNAME%:R"
```

```powershell
icacls $env:ACS_HMAC_SECRET_FILE /inheritance:r /grant:r "${env:USERNAME}:R"
```

`ACS_ALLOW_UNCHECKED_KEY_PERMS=1` applies only when Windows will not give the ACL to the check at all, for example when `GetSecurityInfo` fails: it then lets the process start and prints a warning to stderr. It does not override an ACL that was read. Another trustee, a NULL DACL (including FAT32 and exFAT) and an owner outside the three principals are still refused.

## Secret and trusted files

`acs.client.read_trusted_file` is the one reader for every secret or trusted file: `ACS_HMAC_SECRET_FILE`, the example Guardian's ML-DSA-65 seed (`ACS_GUARDIAN_SIGNING_KEY_FILE`), and its key document (`ACS_GUARDIAN_KEYS`). It opens the file's directory once and the file inside it, without following a symlink and without blocking on a FIFO, and checks those descriptors, never the path a second time.

- It must be a regular file.
- For a secret, the file and its directory must be owned by the user the process runs as, or by root. The key document follows the same owner rule unless `ACS_GUARDIAN_KEY_FINGERPRINT` pins its key. With the pin set, a client running as another user, as in a container that reads the Guardian's document, may read a document it doesn't own, since the pin already catches a swapped key. Without either, the client refuses to start and names both fixes.
- Its directory must not be world-writable, unless the directory is sticky, as `/tmp` is. A group-writable directory is fine, since `mkdir` under the common umask 002 gives 0775. Directories above it aren't checked.
- A secret must be owner-only (0600 or 0400). A key document may be readable by anyone, but no group or other may write it.
- The HMAC secret is read up to 64 KiB, the seed up to 128 bytes, and the key document up to 1 MiB. The seed must then hold exactly 64 lowercase hex characters and at most one newline. A larger file is refused as unreadable, and for the HMAC secret that is audited like a file that can't be opened.

If you set up a secret before this release, the reader now also checks the file's directory, which it didn't before. A secret in a directory another user owns is refused. A world-writable directory without the sticky bit is refused. A directory the process can't open for reading, such as a root-owned directory with mode 0711, is refused as unreadable, since the reader opens the directory before the file. The file itself must now be a regular file, so a FIFO is refused, and a file larger than its cap is refused as unreadable. A root-owned secret is now accepted. Move a refused secret into a directory you own, for example one made with `mkdir -p -m 700 ~/.acs`.

On Windows, `ACS_ALLOW_UNCHECKED_KEY_PERMS=1` no longer lets through a secret whose ACL names other users. If you relied on it, run the `icacls` command in the refusal message, which also removes the entry it names.

Windows has no owner, group, or other bits. For a secret the reader checks the file's DACL instead, as described above; for a key document no write check runs there.

## ML-DSA-65 signing: the `pqc` extra

ML-DSA-65 signing and keyring verification live behind the `pqc` extra, which installs `cryptography` 50. Nothing installs or imports it by default, so an install without the extra signs and verifies HMAC-SHA256 exactly as before. [`docs/signing.md`](docs/signing.md) covers the API, the ML-DSA variant, and the context string.

```bash
uv sync --locked --extra pqc --group test
```

The `pqc` and `nat` extras can't be installed together, and that is a lab convention. `nvidia-nat-core` pins `cryptography` below 47, and ML-DSA-65 needs a newer release, so `pyproject.toml` declares the two extras as conflicting. A NAT deployment therefore signs with HMAC-SHA256 only. A move from NAT to NVIDIA NeMo Relay is planned, and it would remove the conflict. CI tests the extra in its own `tests-pqc` job.

## Run the checks

CI runs each of these checks in `.github/workflows/adapter_tests.yml`, and `run_conformance.py` runs only the first. Run the ones that cover what you changed before you open a pull request:

| Check | Command, from `adapters/` unless noted | What it covers |
|---|---|---|
| Emission conformance | `uv sync --locked --group test`, then `uv run python run_conformance.py claude codex cursor` (add `--extra nat` to the sync and `nat` to the command for NAT) | The shared Guardian, library and package checks and the adapter suites you name, described below |
| Example Guardian | `uv run pytest tests/guardian -q` | The OPA backend, decision signing, the `GET /keys` route and `acs-verify` |
| Import boundaries | `uv run lint-imports` | `integrations` imports `client`, which imports `core`, and none of them imports `guardian`, `examples` or `testing` |
| ML-DSA-65 and Go interop | `uv sync --locked --extra pqc --group test`, then `ACS_REQUIRE_GO_INTEROP=1 uv run --extra pqc python -m pytest tests/interop -q` | Go's own `crypto/mldsa` verifies the library's signatures. Needs Go 1.27 or later. See [signing.md](docs/signing.md) |
| Gateway | `cd gateway && uv sync --locked && uv run pytest -v && uv run lint-imports` | The gateway's own suite, against an example Guardian and a fake model upstream on free localhost ports |

CI also builds the wheel and checks it outside the repository with `scripts/check_wheel.py`.

### The ACS v0.1.0 emission-conformance check

**What this proves, and what it does not.** This suite proves **emission conformance**: the reference adapters, driven through their real production entry points, emit schema-valid, signed ACS v0.1.0 Core traffic and honor the decisions it tests. It is **not** a requirement-by-requirement audit of every ACS-Core MUST :  `docs/spec/conformance.md` and the sections it cites contain far more normative requirements (handshake/negotiation edge cases, full decision semantics, two-sided live payload validation, hook-completeness, Wrapped MCP) than are checked here. A full ACS-Core deployment-conformance claim also spans the Guardian, the framework wiring, and production configuration. Not the adapter alone. No requirement-by-requirement ledger or behavioral test suite for that larger program exists yet. Do not read a green run here as "ACS-Core conformant."

Known limitations kept in view: Cursor's real-framework wiring is a manual GUI procedure, and Wrapped MCP is validated for namespace shape only, not full wrapping. ACS-Core requires `protocols/MCP/*` for any session that involves MCP and lets only MCP `tools/call` collapse into the generic tool hooks. These adapters perform that collapse and wrap no other MCP surface, so a session that uses MCP falls short of ACS-Core there. The adapters also emit no Trace events and do not claim ACS-Trace: `ACS_AUDIT` lines are local audit records, not OpenTelemetry or OCSF output.

One command runs the shared Guardian checks, shared-library tests, and the adapter suites you name. It is the conformance gate, not every test: the table above lists the suites it leaves out. At least one platform is required, and there is no implicit run-all default. Name one or more platforms in any order:

```bash
cd adapters
uv sync --locked --group test       # add --extra nat to run the NAT suite

# One platform
uv run python run_conformance.py cursor

# Two platforms
uv run python run_conformance.py claude cursor

# All platforms. NAT needs the nat extra, or its skips count as
# unexpected and fail.
uv run python run_conformance.py claude codex cursor nat
```

`claude-code` is also accepted as an alias for `claude`. Repeating a platform does not run it twice. The Guardian, shared-library (`_common`), `core`, `client`, `package` and `benchmarks` checks run once for every command, regardless of the platform selection.

It prints every skip by name and reason. It fails on any failure and on any skip that isn't on the exact allowlist. The allowlist names three kinds of skip. The first is the manual Cursor GUI procedure. The second is the live Claude Code tests, which call the real `claude` CLI and run only with `ACS_LIVE_CLAUDE=1`. The third is the five test modules that need the `pqc` extra: `core.test_pqc_signing`, `client.test_pqc_verification`, `client.test_key_document`, `client.test_response_keys` and `benchmarks.test_signature_benchmark`. Each skips as a whole without the extra, so all five always skip in the nat environment. A dependency-gated test that skips anywhere else is a failure, never a pass. NAT is the example: with `nvidia-nat-core` installed, a skipped NAT test fails the run. `--strict` also fails on the allowlisted skips, for a fully provisioned gate.

Under the hood it drives two complementary layers:

**Scope of the single-file Core suite:** `test_acs_core_conformance.py` drives the **claude-code and cursor** adapters end-to-end (its live-disposition and prompt-gate classes spawn those two subprocesses). **NAT is covered separately**: its conformance evidence lives in `adapters/tests/integrations/nat/` (emission, live dispositions, lifecycle, security, run against the real `nvidia-nat-core`) and runs in CI's `tests` job, which installs the NAT extra. Adding NAT to the single-file Core suite is a tracked follow-up: it needs in-process middleware harnessing where the suite today drives shell subprocesses.

**1. Guardian checks.** `uv run python -m unittest tests.conformance.test_acs_core_conformance` exercises the Core requirements enumerated in `docs/spec/conformance.md`'s summary (handshake incl. forward-compat + malformed-ClientHello refusal, envelope shape, the minimum hook set, dispositions, rolling chain, replay + skew rejection, HMAC-SHA256 baseline incl. signed errors, decision honoring + fail-open audit + audit-cause differentiation) **plus reference-stack coverage of SHOULD/conditional items** (MODIFY, system/ping, the `protocols/MCP/*` namespace shape). These are the summary-level Core checks, **not** an enumeration of all normative MUST occurrences in the linked sections. No requirement-by-requirement ledger exists yet. A deployment that legitimately omits a SHOULD/conditional item is not non-conformant for failing those specific tests. Each test docstring quotes the spec line it falsifies. A `CitationGuard` class checks that the ten ACS-Core bullet names the tests cite are still in `conformance.md`, in order, so a renamed, added or removed requirement turns the suite red. It does not compare wording, so when a requirement's text changes, a person re-reads the tests that cite it.

**2. Emission conformance.** Each adapter's `tests/integrations/<framework>/test_emission.py` runs the **production adapter** (the real subprocess for Claude Code / Cursor. The real `pre_invoke` / `post_invoke` / lifecycle-observer middleware for NAT) against a validating **CaptureGuardian** and asserts the *exact bytes it sends* pass the canonical schemas. Two layers of checks:

- *Per-event:* each Core method is emitted exactly once, envelope + payload validate against the canonical schemas, and per-envelope invariants hold — UUID `request_id`, RFC 3339 `timestamp`, `agent_id`/`session_id`/`platform` metadata, the `{value: …}` argument wrapper, and an **independently-recomputed** HMAC-SHA256 signature (a from-scratch HKDF+HMAC+JCS verifier in `acs/testing/capture_guardian.py`, *not* the adapters' own `acs.core` signing code, so a shared signing+verifying bug can't pass both sides; pinned by a frozen known-answer vector).
- *Per-session* (`*SequentialSession`, one Guardian + one handshake cache across an ordered sequence): the handshake fires exactly once, all `request_id`s are unique, `toolCallResult.request_id_ref` links back to its `toolCallRequest`, and — the real honesty check — the handshake's advertised `methods_implemented` **equals** the set of methods **actually emitted in the run** (equality, not just subset: catches over- *and* under-advertising), not merely methods that happen to have a schema.

Breaking any adapter's method mapping, envelope/payload field, or signing turns the suite red against the schema files themselves. The oracle is proven non-vacuous by `tests/common/test_capture_guardian.py` (feed it broken envelopes, assert it flags each defect class + the signature KAT). Schemas load from the copy bundled in the package, or from `specification/v0.1.0/` in a source checkout (`ACS_SPEC_DIR` overrides); missing schemas are a hard FAIL. Format checking (`uuid`, `date-time`) is enforced via `rfc3339-validator`.

**Where the emission tests run.** The Claude Code, Codex and Cursor suites start the adapters as subprocesses locally and in CI. NAT's tests drive the middleware and require `nvidia-nat-core`. The CI `tests` job installs the NAT extra, and both that job and `run_conformance.py nat` fail on an unexpected NAT skip. To verify the host wiring, follow the [live Codex CLI check](docs/codex/README.md#verify-enforcement-in-the-real-codex-cli) or the [manual Cursor procedure](docs/cursor/live_verification.md).

**Wrapped MCP caveat.** The suite verifies the wire-format *shape* of `protocols/MCP/*` only (a harness-built envelope validates, the Guardian returns a structured response, no crash). Nothing here demonstrates real MCP **wrapping**: the adapters flatten MCP onto `steps/toolCallRequest`/`Result` (Cursor's `beforeMCPExecution`, Claude's `mcp__*` tools) rather than emitting the wrapped `protocols/MCP/*` form, and the example Guardian does not implement intact wrapping, version negotiation, or request/result correlation for it. **Do not read any of this as "we wrap MCP."** ACS-Core states the requirement directly. Deployments whose sessions involve MCP at any point MUST implement `protocols/MCP/*`. MCP `tools/call` MAY instead flow through `steps/toolCallRequest` and `steps/toolCallResult` when tool-level policy suffices, but capability negotiation, prompt fetches, resource reads, and notifications MUST be wrapped. These adapters cover the `tools/call` case only: they flatten MCP tool calls onto `steps/toolCallRequest` and `steps/toolCallResult` and send nothing for the other MCP surfaces. A Claude Code or Cursor session that uses MCP therefore falls short of ACS-Core on those surfaces, a known limitation. See `test_acs_core_conformance.py::Core10_WrappedMcp`.

## How adapters work

The adapters are **translators**. Each one speaks its framework's hook protocol on one side and ACS JSON-RPC on the other. The framework's agent code is untouched. The Guardian's policy code is untouched. The adapter is the bilingual layer between them.

### The general pattern (same for every adapter)

For each event the framework fires:

```mermaid
sequenceDiagram
    participant F as Framework
    participant A as Adapter
    participant G as Guardian
    F->>A: hook event, in the framework's own JSON or call
    A->>G: signed ACS JSON-RPC request
    Note over G: evaluate policy, append to the audit chain
    alt a usable answer arrives
        G-->>A: signed ACS decision
        Note over A: verify the signature and the binding to the request
        A-->>F: the decision, in the framework's own response shape
        Note over F: applies the decision
    else a refusal, or an answer that fails verification
        A-->>F: deny under any posture, plus an ACS_AUDIT line on stderr
    else no usable answer (timeout, transport error)
        A-->>F: deny by default, plus an ACS_AUDIT line on stderr
    end
```

Six steps:

1. Framework fires its hook with a payload in its own format.
2. Adapter receives that payload, translates to an ACS JSON-RPC request, and signs it.
3. Adapter POSTs to the Guardian endpoint.
4. Guardian evaluates against policy, returns a signed ACS decision (`allow` / `deny` / `modify` / `ask` / `defer`).
5. Adapter verifies the answer's signature and that it answers this request, then translates the decision back to whatever the framework expects to receive. An answer that fails verification, or a Guardian refusal, denies the step under any posture. No answer at all denies it by default. Either way the adapter writes an `ACS_AUDIT` line.
6. Framework applies the decision (run / block / modify the action).

### Concrete walkthrough: Claude Code, ALLOW path

You ask Claude Code to `echo hello`.

For brevity, this walkthrough shows the envelope SHAPES and omits the
HMAC-SHA256 `signature` block on each envelope and the once-per-session
`handshake/hello` round-trip that precedes the first content-bearing
event. Both are present in real envelopes — run `uv run python tests/integrations/claude_code/e2e_check.py`
from `adapters/` to see verbatim envelopes including signatures.

**Step 1.** Claude Code is about to call its Bash tool. Before it runs, Claude Code's hook system fires `PreToolUse`. Your `settings.json` configures `PreToolUse` to run `acs-claude-code-hook`. Claude Code spawns that process and pipes the event to stdin:

```json
{
  "session_id": "abc-123",
  "hook_event_name": "PreToolUse",
  "tool_name": "Bash",
  "tool_input": {"command": "echo hello"},
  "tool_use_id": "...",
  "cwd": "/tmp/...",
  "permission_mode": "default"
}
```

**Step 2.** The adapter reads that JSON, builds an ACS JSON-RPC request conforming to v0.1.0 `request-envelope.json` and `hooks/tool-call-request.json`:

```json
{
  "jsonrpc": "2.0",
  "id": "<uuid>",
  "method": "steps/toolCallRequest",
  "params": {
    "acs_version": "0.1.0",
    "request_id": "<uuid>",
    "timestamp": "2026-06-17T12:34:56.789Z",
    "metadata": {
      "agent_id": "claude-code:a1b2c3d4",
      "session_id": "abc-123",
      "cwd": "/tmp/...",
      "platform": "claude-code"
    },
    "payload": {
      "tool": {"name": "Bash"},
      "arguments": {"command": {"value": "echo hello"}}
    }
  }
}
```

Notice the shape: `acs_version` / `request_id` / `timestamp` / `metadata` live inside `params`, not at the envelope root (the envelope schema's `additionalProperties: false` rejects unknown top-level keys). Each tool argument is wrapped as `{value: ...}` so ACS-Provenance can attach provenance per-argument without changing the schema.

**Step 3.** The adapter POSTs to the Guardian endpoint (`http://127.0.0.1:8787/acs`).

**Step 4.** The Guardian evaluates. Our example Guardian's deterministic policy: `echo hello` doesn't match the destructive-Bash regex. Returns a response conforming to `response-envelope.json`:

```json
{
  "jsonrpc": "2.0",
  "id": "<uuid>",
  "result": {
    "type": "final",
    "acs_version": "0.1.0",
    "request_id": "<uuid>",
    "decision": "allow",
    "chain_hash": "..."
  }
}
```

**Step 5.** The adapter prints nothing. An allow leaves Claude Code's own permission rules in charge; a `permissionDecision` of `"allow"` would skip the user's permission prompt.

**Step 6.** Claude Code applies its own permission rules. `echo` is one of its read-only commands, which run without a prompt, so the Bash tool runs and you see `hello` printed.

**Hook overhead.** Claude Code, Codex and Cursor start a Python process and load its imports for each event. Previous measurements on Claude Code and Cursor took about 60–90 ms per event on an M-series MacBook with a warm cache and a local Guardian. Policy evaluation took single-digit milliseconds. Hardware and Python version affect those numbers. The first event of a session also makes the `handshake/hello` round trip and caches the answer. NAT runs in-process, so it pays only for the HTTP round trip.

**Degraded-Guardian behavior.** The first event of a session handshakes, and the answer decides the whole session (§4.1). A Guardian that refuses (`SESSION_REFUSED`, `UNSUPPORTED_VERSION`, `PROVENANCE_REQUIRED`) refuses every step of that session. When no answer arrives within `ACS_HANDSHAKE_TIMEOUT_SECONDS` (default 5s), the session has no negotiated Guardian for its lifetime, and each hook's `ACS_STARTUP_POSTURE` decides: `proceed` lets the step run, audited, with nothing sent to the Guardian, and `refuse`, the default, denies it. With a negotiated Guardian, a step that gets no usable decision is denied unless the hook's own environment sets `ACS_DEFAULT_DENY=0`, and a ServerHello that declares `on_decision_failure: deny` overrides that opt-in, so the Guardian can only tighten the posture. A dead Guardian costs one timeout per session, and the next session handshakes again. **Incident procedure:** set `ACS_DISABLED=1` in the adapter's environment to bypass all hooks immediately (one stderr line per event, no Guardian traffic); unset to re-enable. This is faster and more reversible than editing hook config files per machine mid-incident.

### DENY path differs only in steps 4–6

Same as above, but with `command: "rm -rf /home/u"`:

- **Step 4:** Guardian returns `{"decision": "deny", "reasoning": "destructive Bash pattern in: rm -rf /home/u"}`
- **Step 5:** Adapter emits `{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "destructive Bash pattern in: rm -rf /home/u", "additionalContext": "ACS blocked this tool call: destructive Bash pattern in: rm -rf /home/u"}, "systemMessage": "ACS blocked this tool call: destructive Bash pattern in: rm -rf /home/u"}`
- **Step 6:** Claude Code reads `permissionDecision: "deny"`, does not execute the Bash tool, and surfaces the reason: *"The command was blocked: a policy denied the Bash tool call, so it never ran."*

### What changes across the adapters

The general pattern is identical. The framework-specific translation differs:

| | Claude Code | Codex | Cursor | NAT |
|---|---|---|---|---|
| **Where the adapter lives** | Separate shell process spawned per hook | Separate shell process spawned per hook | Separate shell process spawned per hook | In-process Python class, same memory space as the agent |
| **How the framework sends the event** | JSON on stdin; event type is a field inside the JSON (`hook_event_name`) | JSON on stdin; event type is a field inside the JSON (`hook_event_name`); only `PreToolUse` is mapped | JSON on stdin; event type passed as a CLI argument (one command per event in `hooks.json`) | Python method call: `pre_invoke(context)` with `context.function_context.name` |
| **Native event field names** | `tool_name`, `tool_input`, `tool_response` | `tool_name`, `tool_input`, `tool_use_id`, `turn_id` | `tool_name`, `tool_input`, `tool_output`, `command` (for shell) | `context.function_context.name`, the input in `context.modified_args[0]` or `context.modified_kwargs` |
| **Native allow/deny output** | Nothing on allow; `{"hookSpecificOutput": {"permissionDecision": "deny"}}` on stdout to block | Nothing on allow; `{"hookSpecificOutput": {"permissionDecision": "deny"}}` on stdout to block | `{}` on allow for a tool call, `{"permission": "deny"}` on stdout to block, `{"continue": false}` for a prompt, exit code 0 | Raise `ACSGuardianDenied`, or set `context.action = InvocationAction.SKIP` where NAT has it |
| **Native modify mechanism** | `hookSpecificOutput.updatedInput` with `permissionDecision: "ask"` | `hookSpecificOutput.updatedInput` with `permissionDecision: "allow"`, since Codex has no `ask` | `updated_input` | Rewrite the input in `context.modified_args[0]` when it is passed positionally, else in `context.modified_kwargs`; replace `context.output` for output |
| **Process model** | OS spawns a Python process for every hook event | OS spawns a Python process for every hook event | OS spawns a Python process for every hook event | Zero IPC; everything in the same Python interpreter |

The Guardian-side wire format is **the same** for every adapter. The adapter is bilingual: it knows the framework's protocol on one side and ACS on the other.

### Decision honoring is a framework property

Under §6.4, the framework MUST wait for the Guardian's verdict and apply it before the action executes. A framework that continues before the verdict arrives can still leave an audit record of a decision it never applied. Each adapter's README describes which hooks the framework waits for and where enforcement depends on host behavior.

### The key insight

ACS standardizes the wire format and the decision contract. Adapters live where the boundary is: between the framework and the Guardian. Each adapter:

1. Knows the framework's hook protocol (the framework's JSON shape, response field names, exit codes).
2. Knows ACS (always the same).
3. Translates between them.

The framework's agent code is untouched. The Guardian's policy code is untouched. The adapter is the bilingual translator that makes them speak. **One Guardian, one ACS contract, and one adapter per framework protocol, each translating into that contract.** Add a new framework, write a new adapter, the Guardian doesn't change.

---

## Directory layout

The adapters, the example Guardian and the checking tools are one Python package, `acs`, distributed as `acs-adapters`. The gateway is a second package in its own uv project:

```
adapters/
├── pyproject.toml                  # distribution, extras (nat, pqc), console scripts, entry points
├── uv.lock                         # exact dependency versions, with hashes
├── run_conformance.py              # the emission-conformance gate
├── src/acs/
│   ├── core/                       # no I/O: envelopes, HMAC and ML-DSA-65 signing, the keyring, decisions, error codes, bundled schemas
│   ├── client/                     # I/O: settings and fail posture, the trusted-file reader, the handshake, the round trip, key documents, session state and turns, audit
│   ├── integrations/<framework>/
│   │   ├── hook.py                 # the installed hook command (Claude Code, Codex, Cursor)
│   │   ├── adapter.py              # the hook, or the NAT middleware
│   │   └── wire.py                 # writes the framework's own config (except Codex)
│   ├── guardian/
│   │   ├── example_guardian.py     # the example Guardian: wire handling, replay, skew, the session chain, GET /keys
│   │   ├── opa_backend.py          # the opt-in OPA backend
│   │   ├── decision_keys.py        # writes and loads the ML-DSA-65 decision key and its key document
│   │   └── _response_signing.py    # reads ACS_RESPONSE_SIGNING, the setting that turns ML-DSA-65 answers on
│   ├── examples/destructive_bash.py  # the example Guardian's toy policy
│   └── testing/
│       ├── capture_guardian.py     # CaptureGuardian, the independent oracle for the emission check
│       ├── harness.py, e2e_report.py  # the shared test harness and the e2e_check output helpers
│       └── verify.py               # acs-verify
├── benchmarks/signatures/          # the signature benchmark and its committed results
├── tests/                          # common/, core/, client/, package/, benchmarks/, conformance/, guardian/, integrations/<framework>/, interop/ (Go ML-DSA check)
├── docs/<framework>/               # README, mapping.md, example config, example payloads
├── docs/guardian/README.md         # the example Guardian, its OPA backend and decision signing
├── docs/signing.md                 # ML-DSA-65 signing, the keyring, the variant and the context
├── docs/acs-verify.md              # checking a transcript offline
├── scripts/check_wheel.py          # installs a built wheel outside the repo and checks it
└── gateway/                        # acs-gateway, its own pyproject.toml, uv.lock, src/acs_gateway/ and tests/
```

Imports flow `integrations → client → core`, and none of the three imports `guardian`, `examples` or `testing`; `uv run lint-imports` checks both rules in CI.

Installing the package (`uv tool install ./adapters`, or `pip install ./adapters`) puts these commands on your PATH: `acs-claude-code-hook`, `acs-codex-hook`, `acs-cursor-hook <event>`, `acs-claude-code-wire`, `acs-cursor-wire`, `acs-nat-wire` and `acs-example-guardian`. For NAT, install the `nat` extra (`pip install './adapters[nat]'`). NAT then finds `_type: acs_guardian` through the package's `nat.components` entry point. Two more tools run as modules, with no command of their own: `python -m acs.testing.verify` is `acs-verify`, and `python -m acs.guardian.decision_keys` writes the ML-DSA-65 decision key, which needs the `pqc` extra. The gateway's `acs-gateway` command comes from its own project: run `uv sync --locked` in `adapters/gateway/`.

---

## Contributing a new adapter

1. Add `docs/<framework>/` with a README and a `mapping.md` documenting how the framework's hook events map to ACS `steps/*` methods, and how the framework's response shape relates to ACS dispositions.
2. (Optional but encouraged) Write the adapter in `src/acs/integrations/<framework>/`, with tests in `tests/integrations/<framework>/`. The Claude Code adapter is the template.
3. For a hook command, add a standard-library-only `hook.py` that calls `acs.integrations._bootstrap.run_hook` (see `claude_code/hook.py`), and install that as the command, so an adapter whose dependencies fail to import still writes an audit record and denies the step unless the hook sets both `ACS_DEFAULT_DENY=0` and `ACS_STARTUP_POSTURE=proceed`.
4. Register it in `pyproject.toml`: an entry in the `acs.integrations` entry-point group, and its commands under `[project.scripts]`. An integration in another distribution registers in the same group.
5. Add its suite to `PLATFORM_SUITES` in `run_conformance.py`, so `run_conformance.py <framework>` runs it.
6. Open a pull request against the `integration` branch of `GenAI-Security-Project/agent-control-standard`, as [CONTRIBUTING.md](../CONTRIBUTING.md) describes.

Keep module-level state constant or set once at startup. Read `ACS_GUARDIAN_URL`, `ACS_DEFAULT_DENY`, `ACS_STARTUP_POSTURE`, `ACS_REQUIRE_PROFILES`, `ACS_HANDSHAKE` and `ACS_DISABLED` once with `acs.client.Config.from_env` at the entry point, pass the `Config` and `FailPosture` down, gate each step on `Config.gate(open_session(...))`, build envelopes with `acs.core.request_envelope` and send them unsigned to `acs.client.round_trip`, which signs as the last step and returns either the decision or the `FailPosture.resolve` resolution to write in the host's shape, and keep the open turn with `acs.client.open_turn` / `current_turn` / `close_turn`.

The bar for "reference implementation" status is: round-trip tests pass against the example Guardian, documented configuration for users, and an explicit conformance posture statement matching the format in the Claude Code adapter's README.
