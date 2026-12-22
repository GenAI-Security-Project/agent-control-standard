# Claude Code host shim

`acs-hook.ts` is Claude Code's hook subprocess. Claude Code starts it once per hook event, writes the hook payload to its stdin, and reads one JSON decision from its stdout. The shim builds an ACS envelope from that payload with the [host adapter](../../packages/host-adapter/README.md), posts it to the Guardian, and renders the decision in the shape Claude Code accepts. It never runs the command, and it contains no AGT code.

## Get started

1. Start the Guardian from `reference-implementations/agt`. The [tree README](../../README.md#start-the-guardian) shows the command. Export the same `ACS_HMAC_SECRET` and `ACS_HMAC_KEY_ID` values in the terminal that starts Claude Code.

2. Register the hook in the project you run Claude Code in.

```bash
mkdir -p .claude
cp hosts/claude-code/settings.json .claude/settings.json
```

The shipped `settings.json` names the hook as `bun run "$CLAUDE_PROJECT_DIR/hosts/claude-code/acs-hook.ts"`. That resolves when the project is this tree. From any other project, replace `$CLAUDE_PROJECT_DIR/hosts/claude-code/acs-hook.ts` with this file's absolute path.

It registers two events. `PreToolUse` fires for `Bash`, `WebFetch` and `Read`, before the tool runs. `PostToolUse` fires for `Bash` and `Read`, after the tool has run. Both matchers are anchored, so no other tool is intercepted.

The `PreToolUse` command sets `"onFailure": "block"`. Claude Code's hooks reference requires v2.1.295 or later for that field. From that version on, a hook that cannot start, exits with a code other than 0 or 2, prints JSON that does not parse, or reaches its timeout blocks the tool call. A missing file, a missing `bun`, or a script that throws while loading fails inside `bun`, before `acs-hook.ts` reaches `main`, so the shim's exit 2 and the negotiated `on_decision_failure` posture never see it. A timeout is Claude Code cancelling the process, and `onFailure` is what makes that cancellation block the tool call. A wrong path in a copied `settings.json` is a missing file, so fix the path if you want a decision rather than a block.

A client older than v2.1.295 does not implement `onFailure`. A failed or timed-out hook stays non-blocking on those versions, and the tool runs with no decision and no audit entry. Install v2.1.295 or later before you rely on this file as a gate.

`PostToolUse` leaves the field unset. Exit 2 on that event only shows stderr to Claude, because the tool has already run. `onFailure` cannot withhold the output, so it does not replace the result gate.

3. Start `claude` and ask it to run `echo rm -rf /`. The hook sends the call to the Guardian, AGT's stock pattern rule denies it, and Claude Code shows the reason in the transcript. `ls -la` in the same session runs.

## Drive it by hand

You do not need Claude Code to see a decision. Pipe a payload into the shim while the Guardian runs.

```bash
echo '{"session_id":"demo","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' \
  | bun run hosts/claude-code/acs-hook.ts
```

```json
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"This command was blocked because it matches a destructive-shell-command pattern. Policy: destructive_shell_command_blocked, from AGT's stock bundle (agt_stock). Matched at offset 0.","additionalContext":"This command was blocked because it matches a destructive-shell-command pattern. Policy: destructive_shell_command_blocked, from AGT's stock bundle (agt_stock). Matched at offset 0."}}
```

The first hook of a session sends `handshake/hello` and stores the Guardian's answer under `.acs/sessions/<session_id>.json`, so the next subprocess for that session finds it and skips the handshake. When a `PreToolUse` hook has to retry a call under a fresh `request_id` after `REPLAY_DETECTED`, it stores the retry's id under `.acs/sessions/applied/<derived request_id>.json`, so the `PostToolUse` subprocess for the same call names the request this host acted on.

## What it reads

| Variable | Default | What it does |
|---|---|---|
| `ACS_GUARDIAN_URL` | `http://localhost:8787/acs` | Where the shim sends envelopes |
| `ACS_SESSION_DIR` | `.acs/sessions` under `CLAUDE_PROJECT_DIR`, or under the working directory when Claude Code does not set it | Where the negotiated ServerHello is stored, one file per session, and under `applied/`, which request a result names for a call the shim retried |
| `ACS_AUDIT_LOG` | `.acs/audit.jsonl` | Where fail-open proceeds, posture-driven blocks, and posture-driven denies the shim could not carry out (`unenforced`) are written |
| `ACS_HOOKMAP_PATH` | `claude-code.hookmap.yaml`, beside the shim | Which hookmap to load. This changes what governance means for the host. Leave it unset in a deployment |
| `ACS_HMAC_SECRET` | required with the standalone Guardian | The same base64-encoded secret supplied to the Guardian; signs ClientHello and step requests and verifies non-ping responses. Omission is compatibility mode for an explicitly unsecured in-process Guardian, not ACS-Core |
| `ACS_HMAC_KEY_ID` | required with `ACS_HMAC_SECRET` | The same label supplied to the Guardian; names the secret as `key_id` in every request and must match the label on every verified response. Setting only one of the two is a configuration error |

## Exit codes

Claude Code reads the exit code before it reads stdout, so the shim uses exactly two.

| Exit | When |
|---|---|
| `0`, with a decision on stdout | Every real outcome, including `deny`. The deny travels in the JSON body, not the exit code. A Guardian that is down, a timeout, or a decision the host cannot render are all resolved by the negotiated `on_decision_failure` posture and audited |
| `2`, with stderr only | The shim cannot trust its own input or configuration: stdin is not JSON, the payload has no string `hook_event_name` or `session_id`, the session id is unsafe as a path segment, the hookmap fails to load, or the hookmap declares an output Claude Code does not accept. Also a posture `deny` at `PostToolUse` that no replacement can be built for, such as a `Read` of an image: Claude Code still delivers the output, so it is audited `unenforced`, not `blocked` (#568) |

Exit `1` does not come from this shim. The process Claude Code starts is the `bun run` command in `settings.json`, and `bun` exits 1 when it cannot load the script. On Claude Code v2.1.295 or later the shipped `PreToolUse` hook's `onFailure` turns that exit into a blocked tool call. On an older client the same exit is non-blocking, and the tool runs.

## When another hook answers the same call

Claude Code runs every matching hook in parallel. A project that already has its own `PreToolUse` hook on `Bash` runs it beside this shim. A deny from either one blocks the call. But when several hooks deny, the model reads the denial reason of only the hook that finishes last, whether it denied by JSON or by exit 2 (issue #109, measured on Claude Code 2.1.285 and 2.1.311). Claude Code's [hooks documentation](https://code.claude.com/docs/en/hooks) agrees: an allow's `permissionDecisionReason` goes only to the debug log, and Claude receives every hook's `additionalContext`.

So the request gate also writes the Guardian's `reasoning` to `additionalContext` on `deny`, `defer` and `modify`. Claude Code keeps that field from every hook, and the model reads it as `PreToolUse:Bash hook additional context: …`, so the Guardian's reasoning arrives even when another hook's denial is the one in the tool result. When the shim is the only hook, a deny's reasoning arrives twice. An `allow` does not write it: under `on_decision_failure: proceed`, a fail-open proceed is an allow whose reasoning says the Guardian is unreachable, and the model must not read that before the step runs. A fail-open proceed is still recorded in the host's audit log. The result gate needs no such step: Claude Code passes every hook's `block` reason to the model.

## The result gate

At `PostToolUse` the tool has already run, and Claude Code's `block` alone withholds nothing. So a `deny`, an `ask` or a `defer` at the result gate replaces the output, and a `modify` applies the redaction to the output the model will see. A modification the host cannot apply, or a `modified_content` replacement, is refused, and the refusal withholds. A `defer` renders as `deny` at both gates, because Claude Code has no deferral state.

A `Read` result with no text leaf can still be withheld in its own shape when the hookmap's `withhold` has a case for its `type`. The notebook has one: its cells become one cell carrying `[OUTPUT WITHHELD BY POLICY]`, the shape Claude Code 2.1.325 accepts for a notebook (#568). An image or a PDF has no case yet, so under a `deny` posture one ends the hook with exit 2 and is audited `unenforced`.

A withholding keeps every other field of the result, so a field a later Claude Code version adds to a notebook result would be delivered as it is. The loader checks the shape of a `withhold`, and the gate refuses a replacement of another kind than the field it replaces. Neither checks that `from` is the field holding the content, or the items of a list: the hookmap is trusted configuration.

## The hookmap

`claude-code.hookmap.yaml` is the only file in this tree, besides the shim, that is specific to Claude Code. It is pure data. It maps `PreToolUse` to `steps/toolCallRequest` and `PostToolUse` to `steps/toolCallResult`, says where the tool name, the arguments and the output sit in Claude Code's payload, and declares how each ACS decision renders at each event. Its comments record what was measured about Claude Code's hook protocol.

## Files

| File | What it holds |
|---|---|
| `acs-hook.ts` | The shim |
| `claude-code.hookmap.yaml` | The hookmap |
| `settings.json` | The hook registration to copy into a project |

## Tests

```bash
bun test hosts/claude-code
```

`hook.test.ts` drives the shim as a real subprocess against a live Guardian and the pinned bundle. `post-tool-use.test.ts` covers the result gate. `posture.test.ts` covers every failure inside the shim and its audit entry. `wire-shape.test.ts` pins the exact output shape Claude Code accepts at each event. `pairing.test.ts` checks that a result names the request it answers. `hook-failure.test.ts` runs the shipped `PreToolUse` command and checks that a hook which cannot start, crashes, exits unexpectedly, times out, or prints malformed JSON denies the tool call.
