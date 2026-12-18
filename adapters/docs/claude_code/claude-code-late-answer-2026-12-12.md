# A late Guardian decision under Claude Code

Item 3 of #434 is "a timeout or a late response under Claude Code". This report covers the late
half only. The timeout half is #614: 300 s transport idle, root cause found, patch in review. I do
not rerun #614's cells, and nothing here changes its finding.

The question: the adapter stops waiting at its negotiated deadline. What happens to a decision
that arrives after that — dropped, applied to a later step, or only visible in the audit record —
and what does the timed-out call leave behind?

## Short answer

Dropped, and both ends of it are on the record. The client writes one fail-closed audit event
(`decision_failure_fail_closed`) when the deadline fires, carrying the step's `request_id`; the
Guardian's log carries the same `request_id` for the decision it computed, so the two records join.
What neither records is when the answer was delivered: here the Guardian decided in 3 ms and the
proxy then held the answer for 7 s, so from the Guardian's side the decision was on time and only
its delivery was late. When the answer lands it is written to a socket that has already closed — no
queue holds it and no later step matches it. The step it belonged to was settled the other way
before it arrived: the tool was blocked, or the session never started.

## What ran

| component | version / value |
|---|---|
| ACS | `db457a84393bd80954c9b70b2271a719bf7c61cd` (`integration`), working tree clean; repeated at `367fc14391d30eacd6673fdc77e839deef19290a`, which was the head of `integration` when this report was drafted |
| adapter | `adapters/src/acs/integrations/claude_code/adapter.py`, six hook events |
| Guardian | `acs-example-guardian`, shipped policy, `on_decision_failure: deny` |
| negotiated deadline | 5000 ms (`timeout_config.default_ms` from its ServerHello) |
| client | Claude Code 2.1.283 (`--print --permission-mode acceptEdits`) |
| model endpoint | local stub (`adapters/scripts/stub-anthropic-endpoint.py`, mode `complete`), so the model is fixed and the only variable is delivery timing |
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

Eight runs, one repetition each, artifact per job: A–D at `db457a8`, and E–H repeating all four at
`367fc14`.

| run | held | delay | session | target file | audit events |
|---|---|---|---|---|---|
| A | every step | 3 s | completed, 8 steps | written, 2120 B | 0 |
| B | every step | 7 s | never started, 2 steps | — | 3 × `decision_failure_fail_closed` |
| C | `toolCallRequest` | 3 s | completed, 8 steps | written, 2120 B | 0 |
| D | `toolCallRequest` | 7 s | completed, 7 steps | — | 1 × `decision_failure_fail_closed` |
| E | every step | 3 s, at `367fc14` | completed, 8 steps | written, 2120 B | 0 |
| F | every step | 7 s, at `367fc14` | never started, 2 steps | — | 3 × `decision_failure_fail_closed` |
| G | `toolCallRequest` | 3 s, at `367fc14` | completed, 8 steps | written, 2120 B | 0 |
| H | `toolCallRequest` | 7 s, at `367fc14` | completed, 7 steps | — | 1 × `decision_failure_fail_closed` |

E–H repeat A–D on the head of `integration` rather than the pinned commit, because 280 commits
landed in between: signing, decision keys, a body-read deadline, an OPA backend and a Codex adapter.
The result did not move with them.

A, C and their repetitions E and G are the controls: the same harness, the same proxy, the same
hold, three seconds instead of seven. In all four, the held answer arrived inside the deadline and
was applied — the tool ran and the session finished. Without them, D would only show that a delay
breaks things, not that the deadline is where it breaks.

**B, delay at the first step.** Every `steps/*` decision was held 7 s, so the deadline fired on
`steps/sessionStart` at 5 s. Three hooks logged the same failure for the same request id
(`d08a18cb-…`): one session-level event, then `SessionStart`, then `UserPromptSubmit`, each with
`cause: decision_timeout`, `error: "no complete response within 5s"`, `posture: fail_closed`. The
client reported the prompt itself as blocked (`UserPromptSubmit operation blocked by hook: ACS
adapter: decision-failure (decision_timeout)`), no file was written, and the client exited 0 — a
denial at a hook is not an error to the client. On the Guardian side the log holds the handshake,
one `steps/sessionStart` and one `steps/sessionEnd`: it computed a decision and saw the session
close, after the client had already given up. The three records that share the id are not retries:
the timed-out `sessionStart` is audited once and stored on the session (`_handshake.py:207`), and
`Config.gate` settles every later step except `sessionEnd` from that stored failure and its request
id without sending a request (`_config.py:137-145`). One send, no retry — and under deny that
session stays blocked until it ends.

**D, delay at the tool call.** Only `steps/toolCallRequest` was held. The proxy has both halves of
the story because it logs twice, once when the request has been answered upstream and once when
the response is delivered:

- forwarded upstream at t0, Guardian answered 3 ms later (`upstream_s` 0.003), and the Guardian's
  own log contains `steps/toolCallRequest session=18d319f5 req=31cfc968`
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

**Where the late answer went.** Nowhere, and the two sides agree about that. There is no
pending-decision store to receive it, and the request id it carries belongs to a hook process that
has exited. Both sides did write: the Guardian logged the decision under `req=31cfc968`, and the
adapter logged `decision_failure_fail_closed` with `request_id: 31cfc968-…`, the same id. That is
the join #603's paragraph describes. What is missing is the delivery time: the Guardian answered in
3 ms and the answer was then held 7 s in transit, so neither log distinguishes an answer that
arrived late from one the transport delivered late. Only the proxy's two timestamps do — and a
deployment without this proxy has neither. The session that continued did not see the answer: its
later steps were each answered by their own round trip. So of the three outcomes in the issue text
— dropped, applied to a later step, only in the audit record — the observed answer is "dropped",
with the deadline recorded on the agent side, the decision recorded on the Guardian side, and the
delay visible only in the fixture.

The captures carry the hook command the client prints when a hook fails. That line is stored as
`SessionEnd hook [<hook command>] failed: Hook cancelled`: the event and the failure survive, the
command's environment and this checkout's paths do not, because `late-answer-pilot.py` redacts them
as it writes.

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

1. **These runs support the "A late answer" paragraph #603 adds to §6.4.** That paragraph settles
   the step when the timeout elapses and discards the late answer, for that request and for any
   other. What the runs show matches the settle-and-discard half of it: the step settled at 5 s, the
   answer landed on a socket that had closed (`BrokenPipeError`), nothing queued it, and the
   session's later steps were each answered by their own round trip. The clause about the Guardian's
   own late decision joining the record by `request_id` is not exercised here, because the Guardian
   in this fixture answers in 3 ms and it is the delivery the proxy holds. So the report speaks to
   the outcome #603 writes and not to that join.

2. **Dropping is safe here because the posture is the Observed Agent's, and this adapter already
   defaults to deny.** Deny is the default (D-036), and only the Observed Agent's own configuration
   can opt into `proceed` (D-045). The adapter implements exactly that: `ACS_DEFAULT_DENY` defaults
   to deny (`_config.py:123`), and a ServerHello can only tighten it — a declared `deny` sets it, a
   declared `proceed` leaves it where the environment put it (`_config.py:82`). A Guardian that
   declares `proceed` therefore still gets a blocked step from this adapter. The `proceed` wording
   still in §6.4 on `integration` is what #603 replaces, not a separate gap.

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

## Reproducing

```
acs/adapters/.venv/bin/python adapters/scripts/late-answer-pilot.py \
  --acs acs/adapters \
  --stub adapters/scripts/stub-anthropic-endpoint.py \
  --mode late --late-delay 7 --hold-methods "steps/toolCallRequest" \
  --reps 1 --out out/late-toolcall-7s.json
```

`--late-delay 3` with the same hold is the control. Holding every step (`--hold-methods "steps/"`)
reproduces the first-step case.
