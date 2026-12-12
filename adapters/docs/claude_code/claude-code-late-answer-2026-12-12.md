# A late Guardian decision under Claude Code

Item 3 of #434 is "a timeout or a late response under Claude Code". This report covers the late
half only. The timeout half is #614: 300 s transport idle, root cause found, patch in review. I do
not rerun #614's cells, and nothing here changes its finding.

The question: the adapter stops waiting at its negotiated deadline. What happens to a decision
that arrives after that — dropped, applied to a later step, or only visible in the audit record —
and what does the timed-out call leave behind?

## Short answer

Dropped, and the arrival is not recorded anywhere. The client records one fail-closed timeout at
the moment the deadline fires; when the answer finally lands it is written to a socket that has
already closed. No queue holds it, no later step matches it, and neither side writes a second line
about it. The step it belonged to has already been settled the other way: the tool was blocked, or
the session never started.

## What ran

| component | version / value |
|---|---|
| ACS | `db457a84393bd80954c9b70b2271a719bf7c61cd` (`integration`), working tree clean; re-confirmed at `367fc14391d30eacd6673fdc77e839deef19290a`, the head of `integration` at the time of writing |
| adapter | `adapters/src/acs/integrations/claude_code/adapter.py`, six hook events |
| Guardian | `acs-example-guardian`, shipped policy, `on_decision_failure: deny` |
| negotiated deadline | 5000 ms (`timeout_config.default_ms` from its ServerHello) |
| client | Claude Code 2.1.283 (`--print --permission-mode acceptEdits`) |
| model endpoint | local stub, so the model is fixed and the only variable is delivery timing |
| Python / runner | 3.12.16, `ubuntu-latest` |
| harness | `adapters/scripts/late-answer-pilot.py --mode late`, `adapters/scripts/late-answer-proxy.py` |

## Fixture

The Guardian answers at t0 either way. What changes is when the answer reaches the adapter, so the
run separates "the Guardian was slow" from "the answer arrived late":

- `adapters/scripts/late-answer-proxy.py` sits between the adapter and the Guardian. It forwards each request,
  holds the response for N seconds, then writes it back. `handshake/hello` and `system/ping` pass
  straight through, so the session still negotiates the shipped 5 s deadline; the delay lands on
  `steps/*` only.
- `adapters/scripts/late-answer-pilot.py --mode late --late-delay N --hold-methods <prefixes>` starts the stub, the
  Guardian and the proxy, runs one client session, and records the proxy log, the adapter's audit
  file and the Guardian's stderr.

Two levers matter for the result: whether the delay is inside the 5000 ms deadline (3 s) or past it
(7 s), and whether every step is held or only `steps/toolCallRequest`. Holding every step means the
first decision expires and the session dies; holding the tool call lets the session live, which is
the only way to ask whether a late answer can still be matched to something later.

## Evidence

Six runs, one repetition each, artifact per job: A–D at `db457a8`, and E–F repeating C and D at
`367fc14`.

| run | held | delay | session | target file | audit events |
|---|---|---|---|---|---|
| A | every step | 3 s | completed, 8 steps | written, 2120 B | 0 |
| B | every step | 7 s | never started, 2 steps | — | 3 × `decision_timeout`, fail closed |
| C | `toolCallRequest` | 3 s | completed, 8 steps | written, 2120 B | 0 |
| D | `toolCallRequest` | 7 s | completed, 7 steps | — | 1 × `decision_timeout`, fail closed |
| E | `toolCallRequest` | 3 s, at `367fc14` | completed, 8 steps | written, 2120 B | 0 |
| F | `toolCallRequest` | 7 s, at `367fc14` | completed, 7 steps | — | 1 × `decision_timeout`, fail closed |

E and F repeat C and D on the head of `integration` rather than the pinned commit, because 751
commits landed in between: signing, decision keys, a body-read deadline, an OPA backend and a Codex
adapter. The result did not move with them.

A and C are the controls: the same harness, the same proxy, the same hold, three seconds instead of
seven. In both, the held answer arrived inside the deadline and was applied — the tool ran and the
session finished. Without them, D would only show that a delay breaks things, not that the deadline
is where it breaks.

**B, delay at the first step.** Every `steps/*` decision was held 7 s, so the deadline fired on
`steps/sessionStart` at 5 s. Three hooks logged the same failure for the same request id
(`3aa5f6a5-…`): one session-level event, then `SessionStart`, then `UserPromptSubmit`, each with
`cause: decision_timeout`, `error: "no complete response within 5s"`, `posture: fail_closed`. The
client reported the prompt itself as blocked (`UserPromptSubmit operation blocked by hook: ACS
adapter: decision-failure (decision_timeout)`), no file was written, and the client exited 0 — a
denial at a hook is not an error to the client. On the Guardian side the log holds the handshake,
one `steps/sessionStart` and one `steps/sessionEnd`: it computed a decision and saw the session
close, after the client had already given up.

**D, delay at the tool call.** Only `steps/toolCallRequest` was held. The proxy has both halves of
the story because it logs twice, once when the request has been answered upstream and once when
the response is delivered:

- forwarded upstream at t0, Guardian answered 3 ms later (`upstream_s` 0.003), and the Guardian's
  own log contains `steps/toolCallRequest session=f780da67 req=31cfc968`
- delivered 7.0 s later, and the write failed with `BrokenPipeError` — the adapter had closed the
  connection at 5 s and nothing was reading
- the adapter audited exactly one event: `decision_failure_fail_closed`, `cause: decision_timeout`,
  `hook: PreToolUse`, `request_id: 31cfc968-…`, `posture: fail_closed`
- the tool call did not execute: no `report.txt`, and the Guardian log has no `steps/toolCallResult`
- the model was told the call failed rather than that a decision arrived late — the stub's second
  request carries `ACS adapter: decision-failure (decision_timeout)` as the tool result, and the
  turn ends normally
- the turn did not stop at the blocked call: `steps/agentResponse`, `steps/turnEnd` and
  `steps/sessionEnd` all followed, each answered on time

**Where the late answer went.** Nowhere. There is no pending-decision store to receive it, the
request id it carries belongs to a hook process that has exited, and the audit file has one line
for the deadline and none for the arrival. The session that continued did not see it: its later
steps were each answered by their own round trip. So of the three outcomes in the issue text —
dropped, applied to a later step, only in the audit record — the observed answer is "dropped", with
the deadline recorded and the arrival not.

## Which deadline this exercises

The deadline in §6.4 is the negotiated decision timeout, and the example Guardian declares 5000 ms,
so the adapter gives up at 5 s. Holding an answer for 7 s puts it on the far side of a boundary of
exactly the same kind a deployment with a larger deadline has, at a size that fits inside one CI
job. The number decides how long the hook waits. It does not decide what happens to the answer,
because the hook closes its connection when it gives up and nothing is left reading. That
mechanism is what this report measures; the fixture changes the size of the number, not the
mechanism.

The 300 s in #614 is a different timer: idle on the transport inside the Bun runtime, not the
decision deadline. It is not exercised here and I claim no measurement of it. If the same shape
holds there, a late answer is dropped the same way — that is an expectation drawn from the
mechanism, not a result from these runs.

## Spec findings

1. **§6.4 has no text for an answer that arrives after the deadline.** It says the Observed Agent
   MUST wait up to the negotiated timeout, MUST apply the decision, and MUST record every decision
   failure as an audit event. For a decision that arrives late, "MUST apply it" cannot be satisfied
   — the step has been settled. Observed behavior is to expire the request and drop whatever comes
   back, which is the safe reading, but it is not written. One sentence would close it: a decision
   arriving after the deadline MUST NOT be applied and MUST NOT be recorded as a decision for any
   other request. As written, an implementation that queues late answers and matches them to the
   next request with the same id is not obviously non-conforming.

2. **A request id carries no session scope.** `steps/toolCallRequest` request ids are
   `uuid5(namespace, "claude-code:tool_use:<tool_use_id>")` (`adapter.py:189-193`), deliberately, so
   `PostToolUse` can name its `PreToolUse`. The id inherits whatever uniqueness `tool_use_id` has,
   and nothing in the derivation says which session it came from. In these runs the same id
   appeared every time — but the model endpoint here is a stub, and the stub in this repository
   (`adapters/scripts/stub-anthropic-endpoint.py`) emits a fixed `tool_use_id` (`toolu_bench…`).
   The repetition is an artifact of the fixture and says nothing about the field. What holds either
   way is the derivation: a correlation or replay check that keys on the request id alone has no
   session scope to lean on. One sentence in §6.4 fixing the id as unique per session would remove
   the ambiguity, and it costs nothing to say.

3. **The fail-closed posture is what makes dropping safe, and it comes from the deployment.** The
   example Guardian's ServerHello declares `on_decision_failure: deny`, so a timeout blocks the
   step. A Guardian leaving that at `proceed` gets the same dropped decision, but the tool has
   already run, and the decision arrives after the action it was about. The spec's own default on
   timeout is fail-open with audit, which is fine for a decision that never made it, and weaker
   for one that arrives late and says deny.

## What stayed untested

- every host but Claude Code, and every hook but the six this adapter maps
- Windows, and any client transport under 5 s
- any deadline other than the shipped 5 s: a deployment that negotiates 30 s or 300 s moves the
  boundary and should see the same shape, but only the 5 s boundary was measured. The 300 s
  transport idle timeout is #614's half and is not re-run here
- ASK and DEFER answers arriving late, and MODIFY arriving late
- a Guardian that starts answering again mid-session, after the deadline has already expired
- an answer that arrives after the hook process exits but before the turn ends: here the deadline
  expired inside a live hook, which is the narrower case
- why three hooks in run B logged the same `sessionStart` request id while the Guardian's captured
  log holds one `sessionStart` step. Not resolved; it does not change the answer above, but it is
  an open question about the retry path after a timeout.

## Reproducing

```
acs/adapters/.venv/bin/python adapters/scripts/late-answer-pilot.py \
  --acs acs/adapters \
  --stub adapters/scripts/late-answer-stub-endpoint.py \
  --mode late --late-delay 7 --hold-methods "steps/toolCallRequest" \
  --reps 1 --out out/late-toolcall-7s.json
```

`--late-delay 3` with the same hold is the control. Holding every step (`--hold-methods "steps/"`)
reproduces the first-step case.
