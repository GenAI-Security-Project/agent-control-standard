# ACS reference implementation with Microsoft's Agent Governance Toolkit

This tree shows what Microsoft's [Agent Governance Toolkit](https://github.com/microsoft/agent-governance-toolkit) (AGT) looks like when it talks to agent clients over the [OWASP GenAI Security Project Agent Control Standard](../../README.md) (ACS) wire contract.

### NOTE: This current work represents a Proof of Concept, not a production system

AGT's policy engine runs unchanged. Two different agent clients send it ACS envelopes. One Guardian process answers both. No client has AGT code in it, and AGT has no client code in it.

The tree validates every envelope against the schemas in this repository's own [`specification/v0.1.0/`](../../specification/v0.1.0/), so the implementation and the specification cannot drift apart. The code reaches those schemas by a relative path, so the tree has to stay at this depth, `reference-implementations/agt`.

## Watch the demo

[![Three minutes: one Guardian denies the same command sent by OpenCode and by Claude Code, then the conformance harness prints what ACS can express of AGT](docs/demo-poster.jpg)](docs/demo.mp4)

The video is three minutes long, captioned, with no audio. Click the image to open [`docs/demo.mp4`](docs/demo.mp4). Top left is the Inspector, top right is the Guardian, and the bottom pane runs an agent client.

1. OpenCode sends a harmless `echo` whose text matches AGT's destructive-shell pattern. The Guardian answers `deny`. The Inspector prints the envelope, the reason code `destructive_shell_command_blocked`, and the policy reference `agt_stock`.
2. Claude Code sends the same command from the same directory, through a hook subprocess instead of an in-process plugin. The same Guardian answers the same `deny` under a new request id.
3. `bun run conformance` prints the mapping table, the coverage matrix and the trace rows, and runs six live checks, including a deny that must fail closed over the wire.

## The goal

Today, each policy vendor writes one module for each agent client. AGT itself ships four client packages with four different designs. Each new client costs a new module, and each new vendor costs a module for each client.

ACS is one wire contract between an agent client and a policy runtime. This tree shows that contract in use:

- One policy runtime, AGT, at a pinned upstream commit, with no source changes.
- Two agent clients, Claude Code and OpenCode, with different hook designs.
- One Guardian that translates ACS envelopes into AGT policy input and AGT verdicts into ACS decisions.
- One translation table, `mapping.yaml`, that is the single source of truth for that translation.
- Tools to read the contract, watch the events on the wire, and measure what the contract can and cannot express.

This is a demonstration and a measurement, not a product. The section [What this project is, and is not](#what-this-project-is-and-is-not) states the limits.

## The parts

```
 Claude Code ──hook subprocess──▶ hosts/claude-code/acs-hook.ts ──┐
                                                                  │  ACS envelopes
 OpenCode ─────in-process plugin─▶ hosts/opencode/acs-plugin.ts ──┤  (JSON-RPC over HTTP)
                                                                  ▼
                                   packages/host-adapter   ──▶  packages/guardian  ──▶  packages/agt-bridge  ──▶  AGT SDK + OPA
                                   (host side, no AGT code)      (ACS server)             (no host code)           policy/lib (pinned)
                                                                  │
                                                                  ▼
                                                            .acs/*.jsonl  ◀── packages/inspector reads these
```

Each part has its own README that says how to start it.

| Part | Path | What it does |
|---|---|---|
| Host shim, Claude Code | [`hosts/claude-code/`](hosts/claude-code/README.md) | Runs as a hook subprocess. Reads the hook payload on stdin. Writes the decision on stdout. |
| Host shim, OpenCode | [`hosts/opencode/`](hosts/opencode/README.md) | Runs as an in-process plugin. Mutates the live tool call object or throws. |
| Host adapter | [`packages/host-adapter/`](packages/host-adapter/README.md) | Builds envelopes, negotiates the session, applies decisions, applies the failure posture, writes the audit log. Shared by both shims. |
| Guardian | [`packages/guardian/`](packages/guardian/README.md) | Serves `POST /acs`. Validates envelopes. Assembles AGT policy input. Maps AGT verdicts to ACS decisions. Keeps session state. Records every envelope. |
| AGT bridge | [`packages/agt-bridge/`](packages/agt-bridge/README.md) | Constructs the AGT SDK runtime against the pinned policy bundle. Publishes the bundled OPA binary to the process environment. |
| Inspector | [`packages/inspector/`](packages/inspector/README.md) | Tails the Guardian's logs and renders each envelope, decision, audit entry and session chain entry. |
| Conformance harness | [`packages/conformance/`](packages/conformance/README.md) | Measures what ACS v0.1.0 can express of AGT, cell by cell. Watches upstream AGT for contract changes. |
| Policy | `policy/lib/`, `policy/manifest.yaml`, `agt.lock` | AGT's stock policy bundle, byte-identical to the pinned upstream commit, plus one configuration file. |
| Translation table | `mapping.yaml` | AGT intervention points to ACS methods. AGT verdicts to ACS decisions. How each ACS field is derived. |
| Specification | [`../../specification/v0.1.0/`](../../specification/v0.1.0/) | The ACS schemas this tree validates against. The repository's own copy, not a vendored one. |

## What this project is, and is not

**It is** a working demonstration that AGT's unchanged policy engine can govern two different agent clients over one wire contract. The tool-call path is complete: a tool call request, a decision, a tool call result, and a second decision. All five AGT verdicts cross the wire as real ACS decisions. Four of AGT's nine stock policy gate classes are live: destructive patterns, secret redaction, information-flow labels, and egress destinations.

**It is not** a complete ACS implementation. The Guardian claims one ACS profile, `acs-core`, and that claim is qualified. The table below measures this tree against the mandatory ACS-Core list in the specification's own [conformance page](../../docs/spec/conformance.md).

| ACS-Core requirement | Status in this tree |
|---|---|
| Handshake, `handshake/hello` | Implemented. The Guardian validates ClientHello, rejects unsupported versions (`-32001`), narrows `methods_evaluated` to the intersection with the client's `methods_implemented`, and negotiates `profiles_accepted`. A step from a session with no handshake, or for a method its ClientHello did not list in `methods_implemented`, is refused with `-32003`. Both hosts answer `-32003` by repeating the handshake once and retrying the step. |
| Request and response envelopes, JSON-RPC 2.0 | Implemented. Inbound envelopes are validated against the schemas. Outbound responses are checked and the check is logged, never thrown. |
| Hook taxonomy, minimum hook set | Partial. `steps/toolCallRequest` and `steps/toolCallResult` are policy-evaluated; `steps/sessionStart`, `steps/sessionEnd`, `steps/userMessage` and `steps/agentResponse` are accepted with allow-by-default and recorded in the session chain. Open Core gap: `steps/subagentStart` (required for subagent-capable clients) and `steps/agentTrigger` (the alternative to `userMessage`) return `-32011`. |
| Five dispositions | `allow`, `deny`, `modify`, and `ask` are emitted as schema-valid decisions. Both hosts validate and safely render `defer`, but no pinned AGT verdict maps to it. |
| SessionContext with published `chain_hash` | The Guardian keeps a per-session chain using ACS v0.1's JCS-content-plus-raw-predecessor algorithm, writes it to a log, and publishes `chain_hash` on every response for a chain-recorded step, including denial responses when evaluation throws. |
| Replay protection | Implemented. Duplicate `request_id` values within a session are rejected (`-32005`) from a replay store independent of the bounded audit chain. Timestamps outside the negotiated `skew_window_ms` (default 5 minutes) are rejected (`-32006`). Only the liveness ping is exempt. Open Core gap: the replay store is held in memory, so a Guardian restart forgets it and accepts a replay of a request whose timestamp is still inside the window. |
| Baseline HMAC-SHA256 signature | Implemented. The runnable Guardian requires `ACS_HMAC_SECRET`, derives per-session HMAC keys via HKDF (§10), looks the secret up by the request's `key_id` and requires `ACS_HMAC_KEY_ID` to name it, verifies requests using JCS canonicalization, rejects unsigned requests with `-32004`, and signs every addressable non-ping result or error. Both shipped hosts sign requests—including ClientHello—and verify non-ping response signatures. `system/ping` is signature-exempt in both directions. |
| Decision honoring and `on_decision_failure` | Implemented on both hosts. Every fail-open proceed is written to the audit log. |
| Liveness, `system/ping` | Implemented. Always returns `allow` with an echo of the client's payload and a server timestamp. No chain entry, no signature required. |
| Wrapped MCP, `protocols/MCP/tools/call` | Implemented. It extracts the tool name from the ACS or native MCP payload shape, records a chain entry, evaluates against the pre-tool-call policy, and fails closed on evaluation errors. Declared in `methods_evaluated`. Other `protocols/MCP/*` methods are not claimed. |

The other six ACS profiles are not claimed.

**The wire uses shared-secret integrity, not peer identity.** The Guardian binds to loopback by default and requires HMAC-SHA256 key material. There is no origin check or independently authenticated identity beyond possession of that shared secret.

## Install

You need [`bun`](https://bun.sh). For the Claude Code walkthrough you also need the [Claude Code](https://docs.claude.com/en/docs/claude-code) CLI on your `PATH`. For the OpenCode walkthrough you need the `opencode` CLI. The scripts under `scripts/` and five test files also need `jq` and `trash` (install via `npm install -g trash-cli` or `brew install trash-cli`).

1. Clone the repository and move into this tree. Every command below runs from here.

```bash
git clone https://github.com/GenAI-Security-Project/agent-control-standard
cd agent-control-standard/reference-implementations/agt
```

2. Install the dependencies.

```bash
bun install
```

This installs the AGT SDK at the pinned version and the OPA binary it bundles. The `jq` and `trash` prerequisites listed above remain separate system tools.

## Run

### Start the Guardian

Open a terminal at `reference-implementations/agt`. Start the Guardian.

First provide at least 32 bytes of base64-encoded key material and a label that names it. The label is the `key_id` every signature carries (§10), so it is any name you choose, such as the month the secret was made. Keep both values in the environment of the Guardian and either host:

```bash
export ACS_HMAC_SECRET="$(openssl rand -base64 32)"
export ACS_HMAC_KEY_ID="2026-10"
```

```bash
bun run guardian
```

```
Guardian listening at http://localhost:8787/acs
Envelope log: .acs/envelopes.jsonl
Session context log: .acs/session-context.jsonl
Failure posture: proceed   (override with ACS_ON_DECISION_FAILURE=deny)
Signature verification: HMAC-SHA256 (required)
```

Leave it running. The Guardian constructs the AGT runtime once against `policy/lib` and serves ACS on `POST /acs`. The [Guardian README](packages/guardian/README.md) lists what it reads and what it writes.

Every host process must receive those same values. In each terminal where you start Claude Code or OpenCode, export the copied base64 value and its label first:

```bash
export ACS_HMAC_SECRET='<same value used by the Guardian>'
export ACS_HMAC_KEY_ID='<same label used by the Guardian>'
```

### Start the Inspector

Open a second terminal at the same directory. Start the Inspector after the Guardian, because the Guardian creates the `.acs/` directory.

```bash
bun run inspector
```

```
Envelope Inspector — tailing .acs/envelopes.jsonl, .acs/audit.jsonl, and .acs/session-context.jsonl
Ctrl-C to stop.

last_observed_posture=(none observed)  fail-open proceeds=0  unenforced=0
```

The Inspector prints each envelope as it crosses the wire. See [View the events](#view-the-events) and the [Inspector README](packages/inspector/README.md).

### Connect Claude Code

1. Copy the shipped hook settings into the project you will run Claude Code in.

```bash
mkdir -p .claude
cp hosts/claude-code/settings.json .claude/settings.json
```

This registers `hosts/claude-code/acs-hook.ts` on two Claude Code hook events. `PreToolUse` fires for the `Bash`, `WebFetch` and `Read` tools, before the tool runs. `PostToolUse` fires for the `Bash` and `Read` tools, after the tool runs. Both matchers are anchored, so no other tool is intercepted. The shipped file names the hook through `$CLAUDE_PROJECT_DIR`, which resolves when the project is this tree. From any other project, replace that variable with this tree's absolute path. The `PreToolUse` entry sets `onFailure` to `block`. Claude Code v2.1.295 or later then denies the tool call when that hook fails or times out. An older client does not implement the field, and the tool runs. The [Claude Code host README](hosts/claude-code/README.md) has the details.

2. Confirm this terminal has the same `ACS_HMAC_SECRET` and `ACS_HMAC_KEY_ID` as the Guardian, then start Claude Code.

```bash
claude
```

Start it from a shell where `127.0.0.1` and `localhost` are in both `NO_PROXY` and `no_proxy`, as step 1 of [Produce a trace](#produce-a-trace) sets them. Otherwise an `HTTP_PROXY` in that shell sends every hook payload, commands and tool output included, through the proxy on its way to the Guardian.

3. Ask Claude Code to run a destructive command, for example `echo rm -rf /`. The hook sends the call to the Guardian. AGT's stock pattern rule denies it. Claude Code shows the policy reason in the transcript. Ask for `ls -la` in the same session and it runs.

Use `echo rm -rf /` rather than `rm -rf /` when you script this. The pattern matches at offset 5 and the command is inert if the hook ever fails.

With the shipped configuration, a `Bash` command whose text contains a URL outside the egress allowlist is also denied. `git clone https://github.com/openai/whisper` is denied. `npm install` is allowed. The allowlist is the `cfg.egress.allowlist` key in `policy/lib/data.json`.

### Connect OpenCode

The same Guardian governs OpenCode at the same time. Do not restart anything.

1. Point OpenCode at the plugin. The `opencode.json` at the root of this tree already does, with a relative path, so an `opencode` started from `reference-implementations/agt` needs no edit. From another project, add the plugin to that project's `opencode.json` by absolute path.

```json
{
  "plugin": ["/absolute/path/to/agent-control-standard/reference-implementations/agt/hosts/opencode/acs-plugin.ts"]
}
```

2. Confirm this terminal has the same `ACS_HMAC_SECRET` and `ACS_HMAC_KEY_ID` as the Guardian, then start `opencode` from that project directory.

The plugin hooks `tool.execute.before` for the `bash` and `webfetch` tools and `tool.execute.after` for the `bash` tool. A deny before the tool runs is a thrown error that carries the Guardian's reason. A deny after the tool runs replaces the result object, because OpenCode discards a throwing hook's changes. The [OpenCode host README](hosts/opencode/README.md) shows how to drive OpenCode against a local stub model with no paid account.

### Drive one hook by hand

You do not need Claude Code to see a decision. Pipe a hook payload into the shim while the Guardian runs.

```bash
echo '{"session_id":"demo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
  | bun run hosts/claude-code/acs-hook.ts
```

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"This command was blocked because it matches a destructive-shell-command pattern. Policy: destructive_shell_command_blocked, from AGT's stock bundle (agt_stock). Matched at offset 0.","additionalContext":"This command was blocked because it matches a destructive-shell-command pattern. Policy: destructive_shell_command_blocked, from AGT's stock bundle (agt_stock). Matched at offset 0."}}
```

The shim never runs the command. It only asks the Guardian.

## Produce a trace

This walks you from a fresh clone to an OpenTelemetry trace file of your own, in about ten minutes. You don't need Claude Code or a collector for it. Every command runs from `reference-implementations/agt` unless the step says otherwise.

The steps below write four files under `.acs/`. The diagram shows which process writes each one and in which step, so you know what to stop before you delete anything.

```mermaid
flowchart LR
    shim["Claude Code shim<br/>(steps 3 and 6)"] -->|"hook payloads"| guardian["Guardian<br/>(step 2)"]
    guardian -->|"ACS_OTEL_FILE"| traces[".acs/otel-traces.jsonl"]
    shim -->|"steps with no decision"| audit[".acs/audit.jsonl"]
    audit --> converter["audit-to-otlp.ts<br/>(step 6)"]
    converter --> auditotlp[".acs/otel-audit.jsonl"]
    guardian -->|"ACS_OTEL_ENDPOINT"| collector["otelcol-contrib<br/>(step 7, optional)"]
    collector --> coltraces[".acs/otel-collector-traces.jsonl"]
```

The Guardian's file and the converter's file share a format and a join key, so you can read them as one trace. The collector's file holds Guardian spans too, received over OTLP/HTTP instead of written directly.

If you only want to see what the output looks like, open [`samples/trace/acs-trace-sample.jsonl`](samples/trace/acs-trace-sample.jsonl). It's a committed run of the same exporter.

**1. Get the code.** You need `git` and [Bun](https://bun.sh) 1.4 (CI runs 1.4.5). If someone gave you a commit to use, check it out, so your results match theirs.

```bash
git clone https://github.com/GenAI-Security-Project/agent-control-standard.git
cd agent-control-standard
git checkout <commit>        # skip this line to use the latest integration
cd reference-implementations/agt
bun install --frozen-lockfile
mkdir -p .acs && chmod 700 .acs     # owner-only, even if .acs already existed
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}${no_proxy:+$no_proxy,}127.0.0.1,localhost"
export no_proxy="$NO_PROXY"
```

Run every later step in a terminal where you've run the two `export` lines. Without them, an `HTTP_PROXY` in your shell sends the shim's requests and the Guardian's spans to the proxy. The lines keep the exemptions you already had and add this machine to both variables, because Bun reads `no_proxy` in preference to `NO_PROXY` when both are set. They need bash or zsh.

**2. Start the Guardian with trace export on.** Leave it running in its own terminal.

```bash
ACS_OTEL_FILE=.acs/otel-traces.jsonl bun run guardian
```

**3. Send it some steps.** In a second terminal, pipe hook payloads through the Claude Code shim. The shim asks the Guardian and prints its answer, and it never runs the command. These three give you an allowed call, a denied call and a tool result.

```bash
echo '{"session_id":"trace-demo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls -la"}}' \
  | bun run hosts/claude-code/acs-hook.ts
echo '{"session_id":"trace-demo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
  | bun run hosts/claude-code/acs-hook.ts
echo '{"session_id":"trace-demo","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls -la"},"tool_response":{"stdout":"README.md"}}' \
  | bun run hosts/claude-code/acs-hook.ts
```

Use made-up session ids and commands, because the trace records what you send.

**4. Stop the Guardian** with Ctrl-C in its terminal. Spans are written in batches, and stopping the Guardian writes the last one.

**5. Read the trace.** `.acs/otel-traces.jsonl` holds one OTLP export request per line. This prints one line per span: its name, then the decision, or the failure class when no decision arrived.

```bash
bun -e 'const clean = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f-\u009f]/g, "?"); let bad = 0; for (const l of (await Bun.file(process.argv[1]).text()).split("\n").filter(Boolean)) { try { const req = JSON.parse(l); for (const r of req.resourceSpans) for (const s of r.scopeSpans) for (const p of s.spans) { const v = (e, k) => e.attributes?.find((a) => a.key === k)?.value.stringValue; console.log(clean(p.name), (p.events ?? []).map((e) => clean(v(e, "acs.decision") ?? v(e, "acs.failure.class"))).join(" ")) } } catch { bad++ } } if (bad) console.log(`${bad} line(s) were not readable and were skipped`)' .acs/otel-traces.jsonl
```

To read the collector's file in step 7, run the same command with `.acs/otel-collector-traces.jsonl` at the end.

You should see two `gen_ai.tool.call` spans, one `allow` and one `deny`, and one `gen_ai.tool.result` span with `allow`. The spans carry the attributes [`trace/otel-mapping.json`](../../specification/v0.1.0/trace/otel-mapping.json) lists, and the [Guardian README](packages/guardian/README.md#export-traces) says which ones appear when.

You won't see the session and message spans (`acs.session`, `acs.message.user`, `acs.message.agent`, `acs.session.end`) in this run. The exporter can write them, but this Guardian doesn't evaluate those steps yet, so it doesn't span them, and the Claude Code shim doesn't send them. The [committed sample](samples/trace/acs-trace-sample.jsonl) shows all four.

**6. Capture the failures only the host sees.** With the Guardian stopped, send one more step. The shim can't reach the Guardian, so it proceeds under the posture the Guardian declared when the session started, which is `proceed` for the stock Guardian, and records that in `.acs/audit.jsonl`. The converter turns that record into a span in the same format.

```bash
echo '{"session_id":"trace-demo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}' \
  | bun run hosts/claude-code/acs-hook.ts
bun run packages/guardian/src/audit-to-otlp.ts .acs/audit.jsonl .acs/otel-audit.jsonl
```

The converter prints how many spans it wrote. Its spans carry the same session and request ids as the Guardian's, so you can read both files as one trace.

Run the converter after the agent session has ended. It refuses to write to a file that already exists, so it can't append into the audit log or the Guardian's trace. Delete `.acs/otel-audit.jsonl` first if you're running it again. If its summary shows a non-zero replay count, those were steps that proceeded without a decision that this trace doesn't show.

**7. Check it with a real collector (optional).** If you want an independent check that the output is valid OTLP, install [otelcol-contrib](https://github.com/open-telemetry/opentelemetry-collector-releases/releases) 0.162.0, which the repository was tested with, and send the spans to it, not to a file. Check that nothing else is listening first: `lsof -nP -iTCP:4318 -sTCP:LISTEN` should print nothing.

```bash
umask 077
otelcol-contrib --config otel-collector.yaml      # wait for "Everything is ready"
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost \
  ACS_OTEL_ENDPOINT=http://127.0.0.1:4318/v1/traces bun run guardian   # in another terminal
```

To run the collector in Docker instead, from `reference-implementations/agt`:

```bash
docker run --rm --name acs-otelcol --user "$(id -u):$(id -g)" -p 127.0.0.1:4318:4318 \
  -v "$PWD/otel-collector.yaml":/etc/otelcol-contrib/config.yaml:ro \
  -v "$PWD/.acs":/work/.acs -w /work \
  otel/opentelemetry-collector-contrib:0.162.0@sha256:39923a8e431bd1f57be82411999d389fcfe40857492e4365456d97a4c1f74be6 \
  --config /etc/otelcol-contrib/config.yaml \
  --set=receivers::otlp::protocols::http::endpoint=0.0.0.0:4318
```

With Podman, use the same command with `podman` in place of `docker`, plus `--userns=keep-id --umask 077`, and `:z` on both mounts on an SELinux host.

Start the collector before the Guardian. The Guardian stops sending to an endpoint after its first failed send, and prints `disabled after failure` once. If you see that, or you restart the collector, stop the Guardian, restart the collector, then start the Guardian again.

Repeat step 3. The collector writes what it received to `.acs/otel-collector-traces.jsonl`. That file can still be empty right after you repeat step 3, because spans go out in batches about every five seconds.

Stop the collector with Ctrl-C or `docker stop acs-otelcol`, never `kill -9` or `docker kill`. A hard kill can leave half a line, and the next batch the restarted collector writes is joined onto it. The step 5 reader skips that combined line and tells you, but the spans in it are lost.

The collector appends across restarts. Natively under `umask 077` the file is `0600`. In a container it's `0644`, and the `0700` `.acs` directory is what keeps other users out.

The `export` lines from step 1 keep the spans off any `HTTP_PROXY`, and so does the inline prefix on the Guardian's line above, because some Bun versions read these variables only when a process starts. The Guardian also adds a loopback endpoint to whichever of `NO_PROXY` and `no_proxy` you set, which takes effect on Bun 1.3.14 and later. When a proxy is set and loopback isn't exempt, it prints a warning on stderr when it starts. `OTEL_EXPORTER_OTLP_*HEADERS` variables still add headers to every send, so unset them if you don't mean them.

If `.acs/otel-collector-traces.jsonl` doesn't appear within about ten seconds of step 3, the collector isn't running this config.

Verified on macOS (arm64): natively with otelcol-contrib 0.162.0, and with the Docker command above on Docker Desktop for Mac. Rootless Docker, Podman, SELinux hosts and musl-based Linux haven't been verified.

**Run it again.** Every output here except the converter's appends, so a second run on the same `.acs` doubles every count, and the converter refuses to run at all. Stop the Guardian and the collector first, with Ctrl-C or `docker stop acs-otelcol`. A process that is still running keeps writing into the deleted file, and its spans are lost without an error. Then delete it: `rm -rf .acs && mkdir -p .acs && chmod 700 .acs`.

**What this is, and isn't.** The exporter covers the two hook methods this Guardian evaluates, `steps/toolCallRequest` and `steps/toolCallResult`. It isn't an ACS-Trace conformance claim. Traces driven through the shim also lack `acs.capability`, because the shim doesn't send it yet ([issue #274](https://github.com/GenAI-Security-Project/agent-control-standard/issues/274)). They carry `acs.request_id_ref` on a result when the host supplied its call id. The committed sample drives the Guardian directly, so it carries `acs.capability`, and `acs.request_id_ref` on its results.

The exporter can also write spans for `steps/sessionStart`, `steps/userMessage`, `steps/agentResponse` and `steps/sessionEnd`, and the committed sample shows them. A live run has none of these spans until the Guardian handles those steps ([issue #322](https://github.com/GenAI-Security-Project/agent-control-standard/issues/322)).

The trace files, the audit log and the collector's port can be written by any process running as you, the observed agent included, and in a container by other containers on the same Docker network, so the output isn't tamper-evident. `service.name` (`acs-reference-guardian`, `acs-reference-audit-converter`) is a label each writer sets for itself, not authentication, and loopback isn't authentication either. These labels belong to the reference implementation, not to the ACS specification.

## View the contract

The contract has four layers in this tree. Read them in this order.

**1. The ACS specification.** [`../../specification/v0.1.0/`](../../specification/v0.1.0/) holds the JSON schemas: the request and response envelopes, the handshake, the modifications object, and one payload schema for each hook method. [`../../docs/spec/`](../../docs/spec/) holds the normative text and the conformance profiles.

**2. The translation table.** `mapping.yaml` declares how AGT and ACS map to each other. The Guardian reads it at decision time. The conformance harness reads the same file to publish the mapping. The two cannot disagree.

| AGT intervention point | ACS method |
|---|---|
| `pre_tool_call` | `steps/toolCallRequest` |
| `post_tool_call` | `steps/toolCallResult` |
| `agent_startup` | `steps/sessionStart` (allow-by-default, chain-recorded) |
| `agent_shutdown` | `steps/sessionEnd` (allow-by-default, chain-recorded) |
| `input` | `steps/userMessage` (allow-by-default, chain-recorded) |
| `output` | `steps/agentResponse` (allow-by-default, chain-recorded) |
| `pre_model_call` | none in ACS v0.1.0 |
| `post_model_call` | none in ACS v0.1.0 |

| AGT verdict | ACS decision |
|---|---|
| `allow` | `allow` |
| `deny` | `deny` |
| `escalate` | `ask` |
| `transform` | `modify` |
| `warn` | `allow` with a non-empty `policy_references` |

**3. The per-host hookmaps.** `hosts/claude-code/claude-code.hookmap.yaml` and `hosts/opencode/opencode.hookmap.yaml` declare which host hook fires which ACS method, where the tool name and arguments are in the host payload, and how each ACS decision renders in that host's own output format. `policy/manifest.yaml` is the AGT manifest. It names the policy bundle, the tools AGT knows, and the egress annotator.

**4. The handshake.** The first hook in a session sends `handshake/hello`. The Guardian's answer names the intersection of methods the client implements and methods the Guardian evaluates. A method absent from that list is allow-by-default on the client, in the specification's own words. This is the Guardian's maximum capability response; the shipped Claude Code and OpenCode clients offer only the two native tool methods, so their actual reply omits wrapped MCP:

```json
{
  "negotiated_version": "0.1.0",
  "methods_evaluated": [
    "steps/toolCallRequest", "steps/toolCallResult",
    "protocols/MCP/tools/call"
  ],
  "selected_transport": "http",
  "timeout_config": { "default_ms": 5000 },
  "on_decision_failure": "proceed",
  "skew_window_ms": 300000,
  "signature_algorithms_supported": ["HMAC-SHA256"],
  "profiles_accepted": ["acs-core"]
}
```

**Print the measured contract.** The conformance harness prints the mapping table, an eight-by-five matrix of AGT intervention points against AGT verdicts, and the Trace-pillar rows. Each matrix cell is `expressed`, `guardian_only`, or `unexpressed` with a reason. This needs network access to GitHub and `trash` on your `PATH`.

```bash
bun run conformance
```

The [conformance README](packages/conformance/README.md) explains each table and the exit code.

## View the events

The Guardian records every envelope to `.acs/envelopes.jsonl` before it validates the envelope. Nothing is stripped or redacted, so the file holds raw tool arguments and tool outputs. On Linux and macOS the Guardian creates a new `.acs/` directory with mode `0700` and sets the log to mode `0600` on every write. Windows has no such modes, so there the log gets the access its folder's permissions give. An `.acs/` directory that already exists keeps its mode. The file is gitignored. Do not commit it.

One denied `Bash` call produces four envelopes: the handshake request and response, then the tool call request and its decision. The Inspector renders them like this.

```
── #3  16:00:37.966  → REQUEST   steps/toolCallRequest  id=6a22a0f7-5547-448a-add7-3327aed144df
{
  "jsonrpc": "2.0",
  "method": "steps/toolCallRequest",
  "id": "6a22a0f7-5547-448a-add7-3327aed144df",
  "params": {
    "acs_version": "0.1.0",
    "request_id": "6a22a0f7-5547-448a-add7-3327aed144df",
    "timestamp": "2026-09-07T16:00:37.962Z",
    "metadata": {
      "agent_id": "claude-code",
      "session_id": "6ccc72b8-a167-5573-b3ea-a310262ea93f"
    },
    "payload": {
      "tool": { "name": "Bash" },
      "arguments": { "command": { "value": "rm -rf /" } },
      "raw_command": "rm -rf /"
    }
  }
}

── #4  16:00:39.853  ← RESPONSE  steps/toolCallRequest  id=6a22a0f7-5547-448a-add7-3327aed144df
● DENY  reason_codes=[destructive_shell_command_blocked]  policy_references=[agt_stock#destructive_shell_command_blocked]
{
  "jsonrpc": "2.0",
  "id": "6a22a0f7-5547-448a-add7-3327aed144df",
  "result": {
    "type": "final",
    "acs_version": "0.1.0",
    "request_id": "6a22a0f7-5547-448a-add7-3327aed144df",
    "decision": "deny",
    "reasoning": "This command was blocked because it matches a destructive-shell-command pattern. Policy: destructive_shell_command_blocked, from AGT's stock bundle (agt_stock). Matched at offset 0.",
    "reason_codes": ["destructive_shell_command_blocked"],
    "policy_references": [{ "policy_id": "agt_stock", "rule_id": "destructive_shell_command_blocked" }]
  }
}

#1  Bash  hash=ab7697786128  session_id=6ccc72b8-a167-5573-b3ea-a310262ea93f
```

The last line is the session chain entry for that step. An allowed `Bash` call produces two more envelopes after the command runs: `steps/toolCallResult` and its decision.

Run `bun run inspector -- --from-start` to replay a session that is already recorded.

The `.acs/` directory holds four kinds of local file. None is ever committed.

| File | Written by | Holds |
|---|---|---|
| `envelopes.jsonl` | Guardian | Every envelope, both directions, before validation, plus a `finding` line for a fact the spec requires the Guardian to record, such as a `request_id_ref` it cannot resolve |
| `session-context.jsonl` | Guardian | One hash-chain entry per governed step |
| `audit.jsonl` | Host shim | Every fail-open proceed, every posture-driven block, and every posture-driven deny the host could not carry out (`unenforced`) |
| `sessions/<session_id>.json` | Host shim, Claude Code only | The negotiated ServerHello, so the next hook subprocess finds it |

The Inspector reads the first three. Its banner shows the last posture an audit entry carried, a count of fail-open proceeds, and a count of denies the host could not carry out (`unenforced`). This is an audit entry, written when the Guardian was not reachable under the default posture:

```json
{"seq":1,"recorded_at":"2026-11-30T12:36:52.375Z","session_id":"demo","method":"steps/toolCallRequest","rpc_id":"345a7e6e-ff00-4559-9127-ee6f7384f73e","request_id":"345a7e6e-ff00-4559-9127-ee6f7384f73e","posture":"proceed","posture_source":"default","failure":{"kind":"transport","message":"ECONNREFUSED: Unable to connect. Is the computer able to access the url?"},"session_failure":{"kind":"handshake_failed","message":"ECONNREFUSED: Unable to connect. Is the computer able to access the url?"},"outcome":"proceeded","tool":"Bash","call_id":null}
```

The audit log and the envelope log cannot be joined on `session_id`. The audit log keeps the host's raw session id. The envelope carries a UUID derived from it, because the ACS schema requires a UUID.

## The scenarios the tests check

The suite has 69 test files. Most tests use a real Guardian, the host shim, and the pinned policy bundle.
The scenarios below are grouped by the behavior under test. Read each test file for the exact assertions.

The Go Guardian replays this Guardian's recorded answers. A change to a path in `DecidingPaths` (`../agt-go/internal/tscases/tscases.go`) needs a new recording: run `scripts/record-ts-cases.sh` in `../agt-go`. If the new answers differ, the Go Guardian is changed to match them, or `../agt-go/docs/differences.md` records the difference. Recording needs Go and Bun. A change to `agt_ref` in `agt.lock` also needs the same commit in `../agt-go/agt-native.lock`, where the Go build pins the AGT it compiles.

**Policy decisions over the wire**

- A destructive shell command is denied. A benign command is allowed. The reason text is AGT's own. (`hosts/claude-code/test/hook.test.ts`)
- All five AGT verdicts arrive as ACS decisions from the pinned bundle, driven by configuration only. `warn` arrives as `allow` with a non-empty `policy_references`. (`test/dispositions.test.ts`)
- A secret in tool output is redacted at the result gate. Every sibling field of the output survives. Clean output is untouched. (`test/redaction.test.ts`, `hosts/claude-code/test/post-tool-use.test.ts`)
- A `transform` verdict lands as the host's actual rewritten argument, keyed by that tool's own argument name. (`packages/guardian/test/map-verdict.test.ts`, `test/path-dialects.test.ts`)
- An egress destination is extracted from a shell command and decided by AGT's stock egress gate. A `WebFetch` URL reaches the same gate with no extraction. Six coexistence rows are driven through a live Guardian. (`packages/guardian/test/annotate-egress.test.ts`, `packages/guardian/test/server.test.ts`)
- Information-flow labels that AGT emits at one step come back as its input at the next step. A flow the configured clearance does not dominate is denied. (`test/ifc-round-trip.test.ts`)

**Host behaviour, Claude Code**

- A deny, an ask or a defer at the result gate withholds the output, because `block` alone withholds nothing after the tool has run. (`hosts/claude-code/test/post-tool-use.test.ts`)
- Under a `deny` posture, the gate withholds a `Read` of a notebook in its own shape, as the hookmap's `withhold` declares, and audits it `blocked`. A declared replacement of the wrong kind is refused before rendering, and the step is audited `unenforced`. (`hosts/claude-code/test/post-tool-use.test.ts`)
- A modification the host cannot apply, or a `modified_content` replacement, is refused and the refusal withholds. (same file)
- Each ACS decision renders to the exact `permissionDecision` shape Claude Code accepts. A `defer` renders as `deny`, because Claude Code has no deferral state. (`hosts/claude-code/test/wire-shape.test.ts`)
- The shim exits with the blocking code on a payload it cannot parse, a missing session id, a traversal-shaped session id, or a hookmap that declares an output the host does not accept. (`hosts/claude-code/test/posture.test.ts`)
- A `PreToolUse` hook that cannot start, crashes, exits unexpectedly, prints JSON that does not parse, or times out denies the tool call. The shipped settings set `onFailure` to `block`. The same outcomes proceed when that field is absent. (`hosts/claude-code/test/hook-failure.test.ts`)

**Host behaviour, OpenCode**

- A deny before the tool runs is a throw. A deny after the tool runs is a replacement. (`hosts/opencode/test/request-gate.test.ts`, `hosts/opencode/test/result-gate.test.ts`)
- A redaction patches the output leaf and its `metadata` mirror together, so no plaintext stays in OpenCode's session record. (`hosts/opencode/test/result-gate.test.ts`)
- The plugin refuses to register a hookmap whose deny or modify cannot land, and the measured fail-open shapes are each pinned. (`hosts/opencode/test/acs-plugin.test.ts`, `hosts/opencode/test/hookmap.test.ts`)

**Failure handling**

- When no decision arrives, the negotiated posture applies: `proceed` proceeds and audits, `deny` blocks. A decision that does arrive is never touched by the posture. (`hosts/claude-code/test/posture.test.ts`, `packages/host-adapter/test/failure-posture.test.ts`)
- A Guardian refusal, a schema-invalid envelope, or an evaluation that throws is an honoured `deny`, whatever the posture. (`packages/guardian/test/deny-on-invalid-envelope.test.ts`, `packages/conformance/test/failure-domains.test.ts`)
- A timeout, a transport failure, and an error without a decision are three different audit entries. (`packages/host-adapter/test/govern-step.test.ts`)
- An expired `ask` or `defer` falls to its own timeout default. Malformed `modifications` fail closed. (`packages/host-adapter/test/validate-decision.test.ts`)
- A proceed that cannot be audited is a block. (`packages/host-adapter/test/failure-posture.test.ts`)
- A bridge built in a process with no `opa` on its `PATH` still evaluates policy. An explicit `ACS_OPA_PATH` that names nothing stops construction. (`packages/agt-bridge/test/opa-path.test.ts`)
- A manifest whose bundle would disable policy stops construction: a `.` or `..` spelling, a bundle with no `data.json` at its root, or either one reached through `extends`. An `extends` URL stops it too. (`packages/agt-bridge/test/bundle-path.test.ts`)

**The wire itself**

- The ServerHello names exactly the methods the Guardian dispatches, measured in both directions against a live Guardian. (`test/handshake-declares-what-it-evaluates.test.ts`)
- Every response the Guardian sends is checked against the response schema and the result is logged. (`packages/guardian/test/check-response.test.ts`)
- Every envelope is recorded before validation and the Inspector renders each one. (`test/envelope-log-sink-roundtrip.test.ts`, `packages/inspector/test/`)
- Session chain entries and audit entries survive the write and the read unchanged. An evicted session that comes back reads as a broken chain. (`test/session-context-roundtrip.test.ts`, `test/audit-sink-roundtrip.test.ts`)

**Architecture**

- The host adapter has no AGT vocabulary. The AGT bridge has no host vocabulary. The Inspector imports nothing from the Guardian, the bridge, or the adapter. Each host shim imports the adapter only. Ten such gates are enforced. (`test/invariants.test.ts`)
- The policy bundle is byte-identical to the pinned upstream commit, plus one `data.json`. (`test/pin.test.ts`, `bun run verify:pin`)
- The manifest and the mapping address the same snapshot leaf, in AGT's path dialect and in ACS's. (`test/path-dialects.test.ts`)
- The two startup banners in this README are compared with what the processes print. (`test/readme-captures.test.ts`)

**The conformance harness**

- The matrix axes come from the AGT SDK's own constants, not from a list kept here. Every cell has a status. (`packages/conformance/test/`)
- The policy input the Guardian sends validates against AGT's own schema at the pinned commit and at upstream `main`. (`packages/conformance/test/policy-input-schema.test.ts`, `bun run watch:upstream`)
- Each of AGT's eight declared contract surfaces is diffed against upstream `main`, field by field. (`packages/conformance/test/diff-surfaces.test.ts`)

## Operational debt

These are known limits of the tree as it stands. None is fixed.

- **Memory and disk grow without bound.** The Guardian's session store keeps at most 1024 sessions and evicts the least recently written one, but it bounds sessions, not the steps within one. The envelope log, the audit log and the session-context log have no rotation and no size cap. A long-lived Guardian grows until something else stops it.
- **Log writes sit on the decision path.** The Guardian writes two synchronous file appends per request in a single-threaded server. A slow disk blocks every in-flight decision.
- **The egress gate has three measured soft spots.** A shell command whose destination the extractor cannot parse falls through to `allow`, not `deny`. With the shipped allowlist, any command whose text contains an off-list URL is denied, whether or not it reaches that URL. A `WebFetch` URL reaches AGT's gate with no parsing, so four userinfo-style URL shapes pass on the fetch route and fail on the shell route. Closing the last one means editing a `.rego` file, which this project does not do.
- **The result gate reads only the output shapes the hookmap names.** `outputs.by_tool` gives `Read` its own path, `file.content`, and a `withhold` for a notebook, which has no such path. A `WebFetch` result has neither `stdout` nor an entry there, so the result gate is not widened to it. Under the default posture, widening it would proceed on every fetch result with an audit entry. This is recorded and unassigned.
- **`Read` is governed on text only.** An image or a PDF comes back as `file.base64` and a notebook as `file.cells`, with no `file.content`, so the result gate cannot build a request, the Guardian never sees the content, and the posture decides, under the rules in the "Failure handling" table of `packages/host-adapter/README.md`, some of which deny the step whatever the posture. Measured on Claude Code 2.1.325: under `proceed` the output reaches the model with a `host_configuration` audit entry. Under `deny` the model receives the notebook in its own shape, with its cells replaced by one cell carrying `[OUTPUT WITHHELD BY POLICY]`, and the audit entry says `blocked`. That happens to every notebook, with or without a secret in it, because the Guardian never sees the cells. An image or a PDF under `deny` ends the hook with exit 2, Claude Code still delivers the output, and the audit entry says `unenforced` (#375). #568, the follow-up to #330, covers these types.
- **`modified_content` has no builder.** The Guardian never emits it and both hosts refuse it.
- **The audit sequence number can collide.** Two Claude Code hooks that run at the same time read the same log length and write the same `seq`.
- **Session state is measured in pieces.** No single test drives a real Guardian over two steps against the real bundle and asserts the labels, because AGT propagates the labels it is given and originates none.
- **The upstream watch never fails a build.** It reports what moved in AGT. Nothing reaches this tree until a human moves the pin.

## Open review findings

These findings are open on this tree. They are recorded here so a reader does not rediscover them.

**From the last review in the standalone repository, before the code moved here:**

1. `annotateEgressDestination` in `packages/guardian/src/annotate-egress.ts` takes two parameters it never reads and a third typed `unknown`. The ask is a pure collaborator that takes `{ rawCommand, args }` and returns a typed answer, with a thin AGT-shaped adapter around it.
2. The same module owns command-to-origin extraction and a hand-copied list of four destination paths that `egress.rego` also reads. The two lists can drift. The ask is to split the stand-down check out of the extractor.
3. The shared assemble callback in `packages/guardian/src/server.ts` passes a `policyTargetArgument` that the result-gate assembler must ignore. The ask is two evaluate helpers, or a discriminated message per gate.
4. `resolveInterventionPoint(acsMethod, mapping)` and `resolvePolicyTargetArgument(mapping, point, toolName)` disagree on argument order, and `PolicyTargetArgument` is not exported beside its resolver. The ask is one order, `(mapping, ...keys)`, and the export.
5. `packages/conformance/src/main.ts` and `policy-input-schema.ts` build literal snapshots by hand instead of calling the shipped assemblers, so the harness can measure a replica rather than the Guardian. The ask is to call `assemblePreToolCallSnapshot` and `assemblePostToolCallSnapshot`.

**Older findings that are still open:**

- A `steps/skillLoad` hook that drives AGT's `content_hash` gate is planned, not built. No code for it exists in the tree, and the ServerHello does not name it.
- Two AGT intervention points, `pre_model_call` and `post_model_call`, have no ACS v0.1.0 method. Whether this project proposes `steps/modelCall` for ACS v0.2 is open.
- Whether to report a fail-open to AGT upstream is open: a `./`-prefixed `bundle:` path silently disables all policy and returns `allow`. So does a bundle with no `data.json` at its root, and so does a `./` bundle reached through `extends`. This tree throws on all of them as a backstop.
- A finding is recorded on the step's own entry in the hash chain (`session-context.jsonl`), as `findings` plus the unresolved `request_id_ref`, and the entry's hash covers both. Entries with no findings hash exactly as before. A readable copy goes to the envelope log, or, when there is no envelope log or it has disabled itself, to stderr as `acs-finding ` followed by one JSON object with the same fields plus `recorded_at`, `method` and `rpc_id`. Findings don't reach the OTel export. The chain is tamper-evident only as far as §8.6 allows, since this Guardian publishes no chain head.
- A reference fails to resolve for three ordinary reasons as well as a suspicious one: the request was recorded before a Guardian restart, its session was evicted, or the request never reached this Guardian and the host proceeded under its posture. The finding doesn't say which. Run one Guardian per session, or route by session, or every result that lands on a different Guardian is a finding.
- A reference to a request the Guardian denied counts as resolved, so a result for a denied tool call gets no finding.
- Specification §10.3 says a Guardian MUST reject a duplicate `request_id` in a session. This Guardian records a `request_id_duplicate` finding instead, for a `steps/toolCallRequest` or `steps/toolCallResult` that reuses an id any earlier step in the session carried, and still decides the step. It sees only the two methods it dispatches.
- The shim derives a request's `request_id` from the host's call id, so asking twice about one call repeats the id. If a Guardian answers that with `REPLAY_DETECTED`, the shim retries that request once with a random id and records the retry's id, so the result for that call names the request the host acted on rather than the one the Guardian refused (issue #351). The Claude Code shim keeps that record under `ACS_SESSION_DIR/applied/`, since its result hook runs in a fresh process; the OpenCode plugin keeps it in memory. The JSON-RPC `id` stays random either way, so the envelope log never pairs two requests under one id, and the host audit log records the `request_id` separately as `request_id`.
- Six required Trace-pillar attributes exist on the wire but are optional there. Requiring them is an ask for v0.2. The Guardian also leaves `AcsResult.metadata` empty, which it could fill today.

## Verify

```bash
bun test --timeout 30000  # the whole suite; --timeout avoids flakes on slow CI.
                          # Exactly one test skips, the byte-identity check, which
                          # needs UPSTREAM_BUNDLE
bun run typecheck         # strict TypeScript across the workspace, zero errors
bun run verify:pin        # re-clones AGT at the pinned ref and byte-diffs policy/lib; needs network
bun run conformance       # prints the mapping table, the coverage matrix and the trace rows; needs network
bun run watch:upstream    # diffs AGT's eight contract surfaces against upstream main; needs network
```

The suite reads this repository's own schemas. It expects `specification/v0.1.0/response-envelope.json` to accept a ServerHello as a result, which the envelope does from release 0.1.2 (specification v0.1.0) on. On a tree whose envelope predates that change, exactly one test fails, in `packages/guardian/test/check-response.test.ts`, and every other test passes.

`bun run verify:zero-diff` is also shipped. It measured, between two branches of the standalone repository, that adding the second host cost zero changed lines in the Guardian, the bridge or AGT. Its base branch does not exist in this repository, so here it exits 1 before it diffs anything.

Three scripts delete their scratch directories with `trash` and refuse to run without it: `run-conformance.sh`, `run-upstream-watch.sh`, and `verify-pin.sh`. The five conformance test files use `trash` when it is on `PATH`. Otherwise they call `rmSync` on the path, but only if the path is under `os.tmpdir()`.

## Configuration

The quickstart requires one shared secret in the Guardian and host environments; all remaining variables have usable defaults. These are the variables each process reads.

**The Claude Code shim** (`hosts/claude-code/acs-hook.ts`):

| Variable | Default | What it does |
|---|---|---|
| `ACS_GUARDIAN_URL` | `http://localhost:8787/acs` | Where the shim sends envelopes |
| `ACS_SESSION_DIR` | `.acs/sessions` under `CLAUDE_PROJECT_DIR`, or under the working directory when Claude Code does not set it | Where the negotiated ServerHello is stored, one file per session, and under `applied/`, which request a result names for a call the shim retried |
| `ACS_AUDIT_LOG` | `.acs/audit.jsonl` | Where fail-open proceeds, posture-driven blocks, and posture-driven denies the host could not carry out (`unenforced`) are written |
| `ACS_HOOKMAP_PATH` | `hosts/claude-code/claude-code.hookmap.yaml` | Which hookmap to load. This changes what governance means for the host. Leave it unset in a deployment |
| `ACS_HMAC_SECRET` | required with the standalone Guardian | The same base64-encoded secret supplied to the Guardian; signs requests and verifies results and errors. Omission is compatibility mode for an explicitly unsecured in-process Guardian, not ACS-Core |
| `ACS_HMAC_KEY_ID` | required with `ACS_HMAC_SECRET` | The same label supplied to the Guardian. Every request names the secret by it, and a response that names another label is rejected. Setting only one of the two is a configuration error |

**The OpenCode plugin** (`hosts/opencode/acs-plugin.ts`) reads `ACS_GUARDIAN_URL`, `ACS_AUDIT_LOG`, `ACS_HOOKMAP_PATH`, and the shared `ACS_HMAC_SECRET` and `ACS_HMAC_KEY_ID` with the same meanings. The secret and its label are required with the standalone Guardian; omission exists only for compatibility with an explicitly unsecured in-process Guardian and does not negotiate ACS-Core. Its hookmap default is `hosts/opencode/opencode.hookmap.yaml`. It has no `ACS_SESSION_DIR`, because the plugin lives for the whole session and keeps the ServerHello in memory. It also reads `ACS_DEBUG`. When that variable holds any value other than empty or `0`, the plugin prints the decision's reason text on stderr, because OpenCode has no field that reads a reason back.

**The Guardian** (`bun run guardian`):

| Variable | Default | What it does |
|---|---|---|
| `ACS_ON_DECISION_FAILURE` | `proceed` | The posture the ServerHello declares. `deny` fails closed. Any other value stops the Guardian at startup |
| `ACS_GUARDIAN_PORT` | `8787` | The port for `POST /acs` |
| `ACS_GUARDIAN_HOST` | `127.0.0.1` | The interface to bind. Set `0.0.0.0` only after protecting the transport and provisioning `ACS_HMAC_SECRET` to every intended peer |
| `ACS_MANIFEST_PATH` | `policy/manifest.yaml` | The AGT manifest. `policy/manifest.drift.yaml` declares AGT's drift gate, but this Guardian has no `drift_score` annotator, so that manifest denies every call and does not reach `warn` |
| `ACS_ENVELOPE_LOG` | `.acs/envelopes.jsonl` | Where every envelope is recorded |
| `ACS_SESSION_CONTEXT_LOG` | `.acs/session-context.jsonl` | Where each session's hash chain is written |
| `ACS_HMAC_SECRET` | required | Base64-encoded input keying material of at least 32 bytes. The Guardian derives a per-session key via HKDF, verifies requests, and signs addressable non-ping results and errors. The hosts use the same value to sign requests—including ClientHello—and verify responses. `system/ping` is signature-exempt in both directions |
| `ACS_HMAC_KEY_ID` | required | The `key_id` that names `ACS_HMAC_SECRET` (§10). There is no default. A request naming any other label is refused with `-32004 SIGNATURE_INVALID`, unsigned, and never verified against another secret. A response is signed with, and names, the label of the request it answers |

**The Inspector** (`bun run inspector`) reads `ACS_ENVELOPE_LOG`, `ACS_AUDIT_LOG` and `ACS_SESSION_CONTEXT_LOG` with the same defaults. The flags `--envelope-log`, `--audit-log` and `--session-context-log` override them. It honours `NO_COLOR` and prints no colour when stdout is not a terminal.

## Where to read next

| Document | What it holds |
|---|---|
| [`packages/guardian/README.md`](packages/guardian/README.md) | How to start the Guardian, what it reads, what it writes, and how each request moves through it |
| [`packages/agt-bridge/README.md`](packages/agt-bridge/README.md) | How the AGT SDK is constructed, how OPA is reached, and what the pin guarantees |
| [`packages/host-adapter/README.md`](packages/host-adapter/README.md) | What a host shim calls, the hookmap format, and the failure-handling table |
| [`packages/inspector/README.md`](packages/inspector/README.md) | The flags and what each rendered line means |
| [`packages/conformance/README.md`](packages/conformance/README.md) | The three tables, the cell statuses, the exit rule, and the upstream watch |
| [`hosts/claude-code/README.md`](hosts/claude-code/README.md) | Registering the hook, the exit codes, and driving it by hand |
| [`hosts/opencode/README.md`](hosts/opencode/README.md) | Registering the plugin, how each decision lands, and a stub model for a run with no paid account |
| [`../../docs/spec/conformance.md`](../../docs/spec/conformance.md) | The ACS profiles and the ACS-Core baseline this tree is measured against |
| [`../../LICENSING.md`](../../LICENSING.md) | Which license covers which path, including the MIT bundle under `policy/lib/` |
| [`../../SECURITY.md`](../../SECURITY.md) | How to report a bypass privately |
| [afogel/ACS_reference_implementation](https://github.com/afogel/ACS_reference_implementation) | The standalone repository this tree was built in. It holds the ten slice records, the captured demo runbooks, and the shaping documents |

## License

Apache License 2.0, with the rest of this repository's code. `policy/lib/` is Microsoft's stock AGT policy bundle, redistributed unchanged under the MIT License with its own notices. The full text is in [`policy/LICENSE-AGT`](policy/LICENSE-AGT). See [`../../LICENSING.md`](../../LICENSING.md).
