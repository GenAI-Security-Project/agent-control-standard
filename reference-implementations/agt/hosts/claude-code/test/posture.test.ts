import { afterEach, describe, expect, it } from "bun:test";
import { existsSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { deriveSessionKey, signResponseHmacSha256, startGuardian } from "guardian";
// The adapter's own rule for which dispositions withhold at a result gate,
// read rather than restated: a copy here could pass a shipped hookmap the
// shim's gate would refuse, or miss one it would accept.
import { withholdsAtResultGate } from "host-adapter";

const SHIM = fileURLToPath(new URL("../acs-hook.ts", import.meta.url));
const MANIFEST = fileURLToPath(new URL("../../../policy/manifest.yaml", import.meta.url));
/** The hookmap this deployment actually ships -- the same default the shim
 * resolves when ACS_HOOKMAP_PATH is unset. */
const REAL_HOOKMAP = fileURLToPath(new URL("../claude-code.hookmap.yaml", import.meta.url));

const dirs: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "acs-posture-"));
  dirs.push(dir);
  return dir;
}

/**
 * Removes exactly the files/directories a run of this suite can produce
 * under a scratch dir -- by name, never recursively. Every test in this
 * file uses the session id "sess-1" (the `payload()` default), so the only
 * paths any test can leave behind are `<dir>/audit.jsonl` and
 * `<dir>/sessions/sess-1.json`; each is removed only if it exists. Anything
 * left over after that is unexpected, and `rmdirSync` below throws loudly on
 * it rather than swallowing the failure the way a blanket try/catch would --
 * a real leak (e.g. a stray temp file from a crashed `set()`) should fail
 * the test, not vanish.
 */
function cleanupScratch(dir: string): void {
  const sessionsDir = join(dir, "sessions");
  for (const file of [join(dir, "audit.jsonl"), join(sessionsDir, "sess-1.json")]) {
    if (existsSync(file)) {
      unlinkSync(file);
    }
  }
  if (existsSync(sessionsDir)) {
    rmdirSync(sessionsDir);
  }
  rmdirSync(dir);
}

afterEach(() => {
  while (dirs.length > 0) {
    cleanupScratch(dirs.pop() as string);
  }
});

function payload(command: string, sessionId = "sess-1"): string {
  return JSON.stringify({
    session_id: sessionId,
    hook_event_name: "PreToolUse",
    tool_name: "Bash",
    tool_input: { command },
  });
}

/**
 * The result gate's payload, with `Bash`'s real `tool_response` shape as
 * Claude Code 2.1.227 delivers it (`{stdout, stderr, interrupted, isImage,
 * noOutputExpected}`) -- prose in `stdout` and flags beside it.
 *
 * Most posture claims in this file test `PreToolUse`. Two of them are
 * properties of the shim itself rather than of a particular gate, so they
 * are asked of both here: whether a parsed payload can still end in a
 * non-zero exit with nothing on stdout, and whether a hookmap this host
 * cannot carry out blocks rather than proceeding.
 */
function resultPayload(stdout: string, sessionId = "sess-1"): string {
  return JSON.stringify({
    session_id: sessionId,
    hook_event_name: "PostToolUse",
    tool_name: "Bash",
    tool_input: { command: "cat .env" },
    tool_response: { stdout, stderr: "", interrupted: false, isImage: false, noOutputExpected: false },
  });
}

async function runShim(
  stdin: string,
  env: Record<string, string>,
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn(["bun", "run", SHIM], {
    stdin: new TextEncoder().encode(stdin),
    env: { ...process.env, ...env },
    stdout: "pipe",
    stderr: "pipe",
  });
  const [stdout, stderr] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text()]);
  return { exitCode: await proc.exited, stdout, stderr };
}

type ShimRun = { exitCode: number; stdout: string; stderr: string };

/**
 * Asserts the successful shape in full -- exit 0, a decision on stdout, and
 * nothing on stderr -- and returns the parsed hookSpecificOutput.
 *
 * The stderr check matters: without it, a shim that started printing a
 * warning (or a stack trace) on every hook would go unnoticed by the whole
 * suite, since a test could assert the exit code and the decision and say
 * nothing about stderr. This hook runs as a Claude Code subprocess whose
 * stderr a human sees, and "the decision was right and it also printed
 * something alarming" is not a pass. Exactly one test here legitimately
 * writes to stderr -- the one whose audit sink cannot be written -- and it
 * asserts what it prints rather than using this helper.
 *
 * `toEqual` on both fields at once, so a failure prints the offending
 * stderr text instead of only "expected 0, got 2".
 */
function expectQuietDecision(out: ShimRun): Record<string, unknown> {
  expect({ exitCode: out.exitCode, stderr: out.stderr }).toEqual({ exitCode: 0, stderr: "" });
  return JSON.parse(out.stdout).hookSpecificOutput as Record<string, unknown>;
}

describe("acs-hook — the negotiated posture, end to end", () => {
  it("handshakes on the first hook and leaves the negotiated session config on disk for the next process", async () => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST });
    try {
      const env = {
        ACS_GUARDIAN_URL: guardian.url,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      };
      const first = await runShim(payload("ls -la"), env);
      expect(expectQuietDecision(first).permissionDecision).toBe("allow");
      expect(existsSync(join(dir, "sessions", "sess-1.json"))).toBe(true);
      expect(JSON.parse(readFileSync(join(dir, "sessions", "sess-1.json"), "utf8")).on_decision_failure)
        .toBe("proceed");
    } finally {
      await guardian.close();
    }
  });

  it("still denies a destructive command — the posture never touches an arriving decision", async () => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST });
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: guardian.url,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      });
      const hook = expectQuietDecision(out);
      expect(hook.permissionDecision).toBe("deny");
      expect(hook.permissionDecisionReason).toContain("destructive_shell_command_blocked");
      // Nothing failed to be delivered, so nothing is audited.
      expect(existsSync(join(dir, "audit.jsonl"))).toBe(false);
    } finally {
      await guardian.close();
    }
  });

  it("proceeds and audits when the Guardian is gone under the proceed posture (§6.4)", async () => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST });
    const env = {
      ACS_GUARDIAN_URL: guardian.url,
      ACS_SESSION_DIR: join(dir, "sessions"),
      ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
    };
    try {
      // Hook 1 negotiates while the Guardian is alive...
      await runShim(payload("ls -la"), env);
    } finally {
      // ...then the Guardian dies, and hook 2 is a fresh process with only the file.
      await guardian.close();
    }

    const out = await runShim(payload("rm -rf /"), env);
    const hook = expectQuietDecision(out);
    expect(hook.permissionDecision).toBe("allow");
    // The reason says the Guardian is unreachable and steps go through
    // unchecked. It must not reach the model as additional context, where an
    // injected agent could read it and time its next calls (PR #475 review).
    expect(hook.additionalContext).toBeUndefined();
    // Byte-for-byte what the v3 runbook of the standalone repository
    // (github.com/afogel/ACS_reference_implementation, docs/demos/v3-runbook.md) captures
    // for this step. The
    // session note for an unpersistable config must not leak into the
    // healthy path, where hook 2 reads the config hook 1 stored and never
    // re-handshakes at all.
    //
    // The transport cause's spelling belongs to the runtime, not to the
    // spec: Bun 1.4.4 prefixes the same failure with `ECONNREFUSED: ` while
    // 1.4.3 does not, so an exact-string comparison fails on a toolchain
    // upgrade that changes nothing about this behaviour. Pin the whole
    // sentence in one anchored match, tolerating only the runtime's optional
    // errno prefix: loosening the glue (`;` -> `,`) or dropping the cause's
    // closing `)` still has to fail.
    expect(hook.permissionDecisionReason).toMatch(
      /^no decision arrived from the guardian for steps\/toolCallRequest \(transport: (?:[A-Z]+: )?Unable to connect\. Is the computer able to access the url\?\); the session's negotiated posture applies -- on_decision_failure=proceed, so this step was proceeded\.$/,
    );

    const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({ session_id: "sess-1", posture: "proceed", outcome: "proceeded" });
    // A dead Guardian is §6.4's commonest delivery failure, so the durable
    // record must actually say "transport" here, not "unknown".
    expect(audit[0].failure.kind).toBe("transport");
  });

  it("blocks when the Guardian is gone under the deny posture", async () => {
    const dir = scratch();
    // This Guardian process under test declares `deny` explicitly, via
    // startGuardian's own option -- not via process.env, which would leak
    // across every other test in this file.
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, onDecisionFailure: "deny" });
    const env = {
      ACS_GUARDIAN_URL: guardian.url,
      ACS_SESSION_DIR: join(dir, "sessions"),
      ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
    };
    try {
      await runShim(payload("ls -la"), env);
    } finally {
      await guardian.close();
    }

    const out = await runShim(payload("ls -la"), env);
    expect(expectQuietDecision(out).permissionDecision).toBe("deny");
    const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(audit[0]).toMatchObject({ posture: "deny", outcome: "blocked" });
  });

  it("applies the ACS default when the Guardian was never reachable at all", async () => {
    const dir = scratch();
    const out = await runShim(payload("rm -rf /"), {
      ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
      ACS_SESSION_DIR: join(dir, "sessions"),
      ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
    });
    expect(expectQuietDecision(out).permissionDecision).toBe("allow");
    const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(audit[0]).toMatchObject({ posture: "proceed", outcome: "proceeded" });
    expect(existsSync(join(dir, "sessions", "sess-1.json"))).toBe(false);
  });

  // Exiting non-zero with empty stdout is the shape of a fail-open: Claude
  // Code reads it as "non-blocking error" and proceeds, unaudited and
  // undeclared. It must never happen once a hook payload has parsed.
  it("never exits non-zero with empty stdout at the request gate, once a hook payload has parsed", async () => {
    const dir = scratch();
    const out = await runShim(payload("ls -la"), {
      ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
      ACS_SESSION_DIR: join(dir, "sessions"),
      ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
    });
    expect(out.stdout.length).toBeGreaterThan(0);
    expect({ exitCode: out.exitCode, stderr: out.stderr }).toEqual({ exitCode: 0, stderr: "" });
  });

  // Malformed per JSON-RPC (a response carries one of `result`/`error`, never
  // both), and audited whenever it happens, so this is never a silent bypass.
  // A decision that arrives is always honoured over the posture, with no
  // exception for a malformed envelope.
  it("exits 2 with empty stdout at the result gate when a fail-closed deny has no output to withhold", async () => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, onDecisionFailure: "deny" });
    let out: ShimRun;
    try {
      out = await runShim(
        JSON.stringify({
          session_id: "sess-1",
          hook_event_name: "PostToolUse",
          tool_name: "Bash",
          tool_input: { command: "cat .env" },
          tool_response: "TOKEN=ghp_ABCDEF123456",
        }),
        {
          ACS_GUARDIAN_URL: guardian.url,
          ACS_SESSION_DIR: join(dir, "sessions"),
          ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        },
      );
    } finally {
      await guardian.close();
    }
    expect({ exitCode: out.exitCode, stdout: out.stdout }).toEqual({ exitCode: 2, stdout: "" });
    expect(out.stderr).toContain("$.tool_response");
    const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(audit).toHaveLength(1);
    // Not `blocked`: exit 2 at PostToolUse does not withhold, so the output
    // reached the model (#568).
    expect(audit[0]).toMatchObject({ posture: "deny", outcome: "unenforced" });
  });
  it("honours a deny that arrives alongside an error, rather than answering with the posture", async () => {
    const dir = scratch();
    const stub = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as { id: string | number; method: string };
        if (body.method === "handshake/hello") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              negotiated_version: "0.1.0",
              methods_evaluated: ["steps/toolCallRequest"],
              selected_transport: "http",
              timeout_config: { default_ms: 5000 },
              // The posture that would have answered instead, had the error
              // branch won: a plain allow.
              on_decision_failure: "proceed",
            },
          });
        }
        return Response.json({
          jsonrpc: "2.0",
          id: body.id,
          error: { code: -32020, message: "evaluation failed" },
          result: { decision: "deny", reasoning: "blocked by policy" },
        });
      },
    });
    try {
      const out = await runShim(payload("ls -la"), {
        ACS_GUARDIAN_URL: `http://localhost:${stub.port}/acs`,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      });
      const hook = expectQuietDecision(out);
      expect(hook.permissionDecision).toBe("deny");
      expect(hook.permissionDecisionReason).toBe("blocked by policy");
      // A decision arrived, so nothing was a delivery failure and nothing is
      // audited as one.
      expect(existsSync(join(dir, "audit.jsonl"))).toBe(false);
    } finally {
      stub.stop(true);
    }
  });

  it("still exits 0 with a decision when the Guardian returns a decision this hookmap cannot render", async () => {
    const dir = scratch();
    // A stub, not a real Guardian: answers handshake/hello honestly (so
    // this hook negotiates a real "proceed" posture), then answers
    // steps/toolCallRequest with a decision no hookmap entry names.
    // validateDecision passes an unrecognised decision through unchanged,
    // so an unguarded renderDecision would throw after the shim's last
    // try/catch, main().catch would exit 1 with empty stdout, and Claude
    // Code would proceed -- ungoverned and unaudited. Same shape as every
    // other fail-open this project has found.
    const stub = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as { id: string | number; method: string };
        if (body.method === "handshake/hello") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              negotiated_version: "0.1.0",
              methods_evaluated: ["steps/toolCallRequest"],
              selected_transport: "http",
              timeout_config: { default_ms: 5000 },
              on_decision_failure: "proceed",
            },
          });
        }
        return Response.json({ jsonrpc: "2.0", id: body.id, result: { decision: "quarantine" } });
      },
    });
    try {
      const out = await runShim(payload("ls -la"), {
        ACS_GUARDIAN_URL: `http://localhost:${stub.port}/acs`,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      });
      expect(out.stdout.length).toBeGreaterThan(0);
      const hook = expectQuietDecision(out);
      // The negotiated posture was "proceed", so the undeliverable decision
      // resolves to a plain allow, and it is audited like any other
      // fail-open proceed (§6.4's MUST).
      expect(hook.permissionDecision).toBe("allow");
      const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit).toHaveLength(1);
      expect(audit[0]).toMatchObject({ posture: "proceed", outcome: "proceeded" });
      // A decision did arrive here and was honoured in principle -- only this
      // host's rendering of it failed. Auditing that as a delivery failure
      // ("no decision arrived from the guardian", kind "unknown") would send
      // an incident reviewer to look at a Guardian that answered correctly --
      // the same misattribution `host_configuration` guards against one step
      // earlier in the exchange.
      expect(audit[0].failure.kind).toBe("decision_unrenderable");
      expect(JSON.parse(out.stdout).hookSpecificOutput.permissionDecisionReason)
        .toMatch(/a decision arrived from the guardian .* and was honoured/i);
    } finally {
      stub.stop(true);
    }
  });

  /** A stub Guardian that negotiates `proceed` and then answers every step
   * with `error` and no result -- nothing that names a decision. The code is
   * the variable, because whether the host reads it as the Guardian refusing
   * this envelope or as an error it does not recognise is the whole
   * distinction under test. */
  function refusingStub(code: number) {
    return Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as { id: string | number; method: string };
        if (body.method === "handshake/hello") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              negotiated_version: "0.1.0",
              methods_evaluated: ["steps/toolCallRequest"],
              selected_transport: "http",
              timeout_config: { default_ms: 5000 },
              on_decision_failure: "proceed",
            },
          });
        }
        return Response.json({ jsonrpc: "2.0", id: body.id, error: { code, message: "evaluation failed" } });
      },
    });
  }

  // The finding this test exists for, end to end through a real subprocess:
  // the Guardian is UP and refusing, the deployment declared `proceed`, and
  // the step must still be denied. Before the refusal axis, this exact
  // exchange let `rm -rf /` through -- the Guardian's own "no" classified as
  // a delivery failure and answered with the fail-open posture. Run under
  // `proceed` deliberately: under `deny` it would pass unfixed.
  it("denies a step the Guardian refused, even though the negotiated posture is proceed", async () => {
    const dir = scratch();
    const stub = refusingStub(-32020);
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: `http://localhost:${stub.port}/acs`,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      });
      expect(expectQuietDecision(out).permissionDecision).toBe("deny");

      const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit).toHaveLength(1);
      // `posture: "proceed"` beside `outcome: "blocked"` is the pair no
      // posture-driven entry can produce, and `refused` names it outright.
      expect(audit[0]).toMatchObject({
        posture: "proceed",
        posture_source: "negotiated",
        outcome: "blocked",
        failure: { kind: "refused" },
      });
      // The Guardian's own error code and message survive into the record,
      // which is the only thing that makes the entry actionable.
      expect(audit[0].failure.message).toContain("-32020");
      expect(audit[0].failure.message).toContain("evaluation failed");
    } finally {
      stub.stop(true);
    }
  });

  // D-040, end to end: a generic JSON-RPC code is a refusal too. Under
  // `proceed`, `rm -rf /` used to run on a -32601 or a -32602.
  it.each([-32601, -32602, -32603])("blocks an unsigned %i under proceed, as a refusal", async (code) => {
    const dir = scratch();
    const stub = refusingStub(code);
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: `http://localhost:${stub.port}/acs`,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      });
      expect(expectQuietDecision(out).permissionDecision).toBe("deny");

      const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit).toHaveLength(1);
      expect(audit[0]).toMatchObject({
        posture: "proceed",
        posture_source: "negotiated",
        outcome: "blocked",
        failure: { kind: "refused" },
      });
      expect(audit[0].failure.message).toContain(String(code));
    } finally {
      stub.stop(true);
    }
  });

  // The runbook demonstrates both postures against a killed Guardian, so both
  // captures show failure.kind "transport". The case §6.4 actually defines a
  // decision failure by -- a Guardian that accepts the connection and stays
  // silent past the negotiated timeout, which is why the client needs an
  // AbortSignal.timeout at all -- appears nowhere else end to end, and an
  // unexercised classification path is not something to take on trust.
  it("classifies a Guardian that accepts and never answers as a timeout, not a transport failure", async () => {
    const dir = scratch();
    // Answers the handshake honestly -- declaring a short negotiated timeout,
    // so this test costs milliseconds rather than the ACS default's 5s -- then
    // accepts the step request and never answers it.
    const stub = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as { id: string | number; method: string };
        if (body.method === "handshake/hello") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              negotiated_version: "0.1.0",
              methods_evaluated: ["steps/toolCallRequest"],
              selected_transport: "http",
              timeout_config: { default_ms: 120 },
              on_decision_failure: "proceed",
            },
          });
        }
        // Tied to the request's own signal, never a bare timer: once the hook
        // times out and `stub.stop(true)` aborts the in-flight request, this
        // clears the timer instead of holding the event loop open past the
        // test.
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, 30_000);
          req.signal.addEventListener("abort", () => {
            clearTimeout(timer);
            resolve();
          });
        });
        return Response.json({ jsonrpc: "2.0", id: body.id, result: { decision: "allow" } });
      },
    });
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: `http://localhost:${stub.port}/acs`,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      });
      expect(expectQuietDecision(out).permissionDecision).toBe("allow");

      const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit).toHaveLength(1);
      expect(audit[0]).toMatchObject({
        posture: "proceed",
        posture_source: "negotiated",
        outcome: "proceeded",
        failure: { kind: "timeout" },
      });
      // The negotiated timeout, not the ACS default -- which is also what
      // proves the bound came from the handshake rather than from anywhere
      // else this hook could have got a number.
      expect(audit[0].failure.message).toContain("120ms");
    } finally {
      stub.stop(true);
    }
  });

  // With ACS_AUDIT_LOG pointing at a path under a regular file, both mkdir
  // and append fail. §6.4 makes the entry a MUST for a step that proceeds
  // without a decision, so an unauditable proceed is a silent bypass and
  // blocks instead.
  it("blocks rather than proceeding when the audit entry cannot be written", async () => {
    const dir = scratch();
    // Parent path is a regular file, so both mkdir and append fail.
    const blocker = join(dir, "blocker");
    writeFileSync(blocker, "x");
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(blocker, "audit.jsonl"),
      });
      expect(out.exitCode).toBe(0);
      const hook = JSON.parse(out.stdout).hookSpecificOutput;
      expect(hook.permissionDecision).toBe("deny");
      expect(hook.permissionDecisionReason).toMatch(/could not be recorded/i);
      // The one exit-0 case in this file that legitimately writes to stderr,
      // so it says what it writes rather than using `expectQuietDecision`.
      // The sink's default reporter is the only voice here, and a human
      // watching a Claude Code session needs to see it: the entry §6.4
      // requires could not be written, which is why the step blocked.
      expect(out.stderr).toContain("audit sink disabled");
    } finally {
      unlinkSync(blocker);
    }
  });

  // The three members of "this shim cannot read its own input" all exit 2,
  // never 1: exit 1 is "non-blocking error", which Claude Code reads as "the
  // hook did not fire" and proceeds past, ungoverned and unaudited. A
  // governance hook that cannot read its own input has no honest reason to
  // prefer proceed to block, and the sibling case -- a session_id that is
  // present but unsafe -- already blocks, so treating these differently
  // would put two halves of one class on opposite sides of the fail-open
  // line.
  it("exits 2 (blocking) on a payload that is not JSON at all", async () => {
    const out = await runShim("{not json", { ACS_SESSION_DIR: scratch() });
    expect(out.exitCode).toBe(2);
    expect(out.stdout).toBe("");
    expect(out.stderr.length).toBeGreaterThan(0);
  });

  it("exits 2 (blocking) on a payload with no session_id", async () => {
    const out = await runShim(
      JSON.stringify({ hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "rm -rf /" } }),
      { ACS_SESSION_DIR: scratch() },
    );
    expect(out.exitCode).toBe(2);
    expect(out.stdout).toBe("");
    expect(out.stderr).toContain("session_id");
  });

  it("exits 2 (blocking) on a session_id that is not a string", async () => {
    const out = await runShim(
      JSON.stringify({ session_id: 17, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: {} }),
      { ACS_SESSION_DIR: scratch() },
    );
    expect(out.exitCode).toBe(2);
    expect(out.stdout).toBe("");
    expect(out.stderr).toContain("session_id");
  });

  it("exits 2 (blocking) on a payload with no hook_event_name", async () => {
    const out = await runShim(JSON.stringify({ session_id: "sess-1", tool_name: "Bash", tool_input: {} }), {
      ACS_SESSION_DIR: scratch(),
    });
    expect(out.exitCode).toBe(2);
    expect(out.stdout).toBe("");
    expect(out.stderr).toContain("hook_event_name");
  });

  it("rejects a traversal-shaped session_id without writing outside the session dir, exiting 2 (blocking) not 1", async () => {
    const dir = scratch();
    const out = await runShim(payload("ls -la", "../escape"), {
      ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
      ACS_SESSION_DIR: join(dir, "sessions"),
      ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
    });
    // Exit 2 ("blocking error"), not 1: a hook payload did parse here, so
    // this must not read to Claude Code as the non-blocking "hook didn't
    // fire" that exit 1 means -- an unsafe session_id is a broken
    // deployment, and stops the tool call loudly instead.
    expect(out.exitCode).toBe(2);
    expect(out.stdout).toBe("");
    expect(existsSync(join(dir, "escape.json"))).toBe(false);
    // The exit code alone does not test the diagnostic: exit 2 with an
    // empty or unhelpful stderr blocks the tool call and tells the human
    // nothing about why. The rejected value has to appear, since the point of
    // blocking here is that the deployment's `session_id` is unusable.
    expect(out.stderr).toContain("../escape");
    expect(out.stderr).toMatch(/not a safe path segment/i);
  });

  it("exits 2 (blocking) when the hookmap itself fails to load, with a message on stderr and nothing on stdout", async () => {
    const dir = scratch();
    // The same exit-2 mechanism as the session_id case above, reached from
    // a different throw site: loadHookmap (not createFileSessionConfigStore)
    // fails first here, before this shim can trust its own configuration
    // enough to make a governed decision at all. ACS_HOOKMAP_PATH points at
    // a file that does not exist -- no separate fixture needed.
    const out = await runShim(payload("ls -la"), {
      ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
      ACS_SESSION_DIR: join(dir, "sessions"),
      ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      ACS_HOOKMAP_PATH: join(dir, "does-not-exist.yaml"),
    });
    expect(out.exitCode).toBe(2);
    expect(out.stdout).toBe("");
    expect(out.stderr.length).toBeGreaterThan(0);
    // Nothing was written either -- the hookmap failed before the session
    // store was ever built.
    expect(existsSync(join(dir, "sessions"))).toBe(false);
  });

  // A hookmap whose `permissionDecision` is a well-formed string that Claude
  // Code does not accept. Mutating the real hookmap's `deny` entry to
  // declare `{ value: dney }` renders a real policy deny for `rm -rf /` as
  // {"hookSpecificOutput":{...,"permissionDecision":"dney",
  // "permissionDecisionReason":"matched pattern ... at offset 0"}} with exit
  // 0 -- and Claude Code, which accepts only allow/deny/ask, reads that as no
  // decision at all and proceeds. A policy that fired and denied becomes an
  // allowed tool call behind plausible JSON and a success exit code.
  //
  // loadHookmap cannot catch it: it checks that every entry renders
  // something and stops there, because the adapter must not know any host's
  // decision enum -- or, since the output shape is generic, any host's field
  // names at all. That boundary is enforced by test/invariants.test.ts's
  // vocabulary gate. The check belongs in this shim, which is host-specific
  // by definition.
  it("exits 2 (blocking) on a hookmap permissionDecision Claude Code does not accept, rather than emitting it", async () => {
    const dir = scratch();
    const hookmapPath = join(dir, "typo-hookmap.yaml");
    // The real hookmap's decisions block with one character changed in
    // `deny`'s literal -- the mutation that was actually reproduced.
    writeFileSync(
      hookmapPath,
      "host: claude-code\n" +
        "hooks:\n" +
        "  PreToolUse:\n" +
        "    acs_method: steps/toolCallRequest\n" +
        "    tool_name: $.tool_name\n" +
        "    arguments: $.tool_input\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.permissionDecision: { value: allow } } }\n" +
        "      deny: { output: { hookSpecificOutput.permissionDecision: { value: dney } } }\n",
    );
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HOOKMAP_PATH: hookmapPath,
      });
      expect(out.exitCode).toBe(2);
      expect(out.stdout).toBe("");
      // The offending entry and its value are both named, so a reader of the
      // stderr line knows which line of YAML to fix.
      expect(out.stderr).toContain("decisions.deny");
      expect(out.stderr).toContain("dney");
      // Nothing was written: the gate runs before the session store is built.
      expect(existsSync(join(dir, "sessions"))).toBe(false);
    } finally {
      unlinkSync(hookmapPath);
    }
  });

  // The result gate's own arm of the same gate: rendering deny as Claude
  // Code's documented {"decision":"block","reason":…} delivers the real
  // stdout to the model along with the block reason. The tool has already
  // run at this event, so `block` alone reports a withholding that did not
  // happen -- the same "reported but never took effect" hazard as any
  // decision that claims a change without producing one. Only the replacing
  // output actually withholds.
  //
  // loadHookmap cannot catch this either: the entry below is perfectly
  // renderable, and which host field a renderable entry has to name is not the
  // adapter's business.
  it("exits 2 (blocking) on a PostToolUse deny that declares block without a replacing output", async () => {
    const dir = scratch();
    const hookmapPath = join(dir, "reports-a-withholding.yaml");
    writeFileSync(
      hookmapPath,
      "host: claude-code\n" +
        "hooks:\n" +
        "  PreToolUse:\n" +
        "    acs_method: steps/toolCallRequest\n" +
        "    tool_name: $.tool_name\n" +
        "    arguments: $.tool_input\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.permissionDecision: { value: allow } } }\n" +
        "      deny: { output: { hookSpecificOutput.permissionDecision: { value: deny } } }\n" +
        "  PostToolUse:\n" +
        "    acs_method: steps/toolCallResult\n" +
        "    tool_name: $.tool_name\n" +
        "    outputs: { from: $.tool_response.stdout, within: $.tool_response }\n" +
        "    exit_status: { literal: success }\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.additionalContext: { from: reasoning, type: string } } }\n" +
        // Renderable, plausible, and a log line pretending to be a suppression.
        "      deny: { output: { decision: { value: block }, reason: { from: reasoning, type: string } } }\n",
    );
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HOOKMAP_PATH: hookmapPath,
      });
      expect(out.exitCode).toBe(2);
      expect(out.stdout).toBe("");
      expect(out.stderr).toContain("hooks.PostToolUse.decisions.deny");
      expect(out.stderr).toContain("updatedToolOutput");
      expect(existsSync(join(dir, "sessions"))).toBe(false);
    } finally {
      unlinkSync(hookmapPath);
    }
  });

  // The other half of the same two-part rule: a result-gate deny declaring
  // the replacement without the block. The replacement withholds, so this
  // one is not a fail-open -- it is a withholding that happens with nothing
  // in the transcript saying why, which is the mirror of the case above and
  // the reason the rule is two-part rather than either field alone. Checked
  // at the gate, not only against the shipped file: the data-level assertion
  // below reads what this deployment declares, which says nothing about what
  // the gate would accept.
  it("exits 2 (blocking) on a PostToolUse deny that declares a replacing output without the block", async () => {
    const dir = scratch();
    const hookmapPath = join(dir, "withholds-without-saying.yaml");
    writeFileSync(
      hookmapPath,
      "host: claude-code\n" +
        "hooks:\n" +
        "  PreToolUse:\n" +
        "    acs_method: steps/toolCallRequest\n" +
        "    tool_name: $.tool_name\n" +
        "    arguments: $.tool_input\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.permissionDecision: { value: allow } } }\n" +
        "      deny: { output: { hookSpecificOutput.permissionDecision: { value: deny } } }\n" +
        "  PostToolUse:\n" +
        "    acs_method: steps/toolCallResult\n" +
        "    tool_name: $.tool_name\n" +
        "    outputs: { from: $.tool_response.stdout, within: $.tool_response }\n" +
        "    exit_status: { literal: success }\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.additionalContext: { from: reasoning, type: string } } }\n" +
        "      deny: { output: { hookSpecificOutput.updatedToolOutput: { from: applied_output } } }\n",
    );
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HOOKMAP_PATH: hookmapPath,
      });
      expect(out.exitCode).toBe(2);
      expect(out.stdout).toBe("");
      expect(out.stderr).toContain("hooks.PostToolUse.decisions.deny");
      // The message names the missing literal and the value it must carry, so a
      // reader of the stderr line knows which line of YAML to add.
      expect(out.stderr).toContain('"decision"');
      expect(out.stderr).toContain("block");
      expect(existsSync(join(dir, "sessions"))).toBe(false);
    } finally {
      unlinkSync(hookmapPath);
    }
  });

  // The third way the same rule can be broken, and the one that is not about
  // `deny` at all: an entry for a disposition this event cannot carry out,
  // declaring a DELIVERY. `additionalContext` alone is a perfectly renderable
  // rule -- `loadHookmap` accepts it, the shim writes it, and Claude Code reads
  // it and hands the model the output the tool produced with a note attached.
  // For an `ask` that is a fail-open with a receipt: the Guardian said a human
  // should see this first, and the model read it anyway.
  //
  // So the gate asks the adapter which dispositions withhold here rather than
  // checking `deny` by name. Nothing about this hookmap is malformed, which is
  // why nothing else would catch it: the two tests above both need an entry
  // that says "block", and this one never does.
  it("exits 2 (blocking) on a PostToolUse ask that declares a delivery instead of a withholding", async () => {
    const dir = scratch();
    const hookmapPath = join(dir, "ask-that-delivers.yaml");
    writeFileSync(
      hookmapPath,
      "host: claude-code\n" +
        "hooks:\n" +
        "  PreToolUse:\n" +
        "    acs_method: steps/toolCallRequest\n" +
        "    tool_name: $.tool_name\n" +
        "    arguments: $.tool_input\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.permissionDecision: { value: allow } } }\n" +
        "      deny: { output: { hookSpecificOutput.permissionDecision: { value: deny } } }\n" +
        "  PostToolUse:\n" +
        "    acs_method: steps/toolCallResult\n" +
        "    tool_name: $.tool_name\n" +
        "    outputs: { from: $.tool_response.stdout, within: $.tool_response }\n" +
        "    exit_status: { literal: success }\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.additionalContext: { from: reasoning, type: string } } }\n" +
        "      deny:\n" +
        "        output:\n" +
        "          decision:                             { value: block }\n" +
        "          hookSpecificOutput.updatedToolOutput: { from: applied_output }\n" +
        // Renderable, honest-looking, and a delivery: the question is asked and
        // the answer is handed over before anyone answers it.
        "      ask: { output: { hookSpecificOutput.additionalContext: { from: reasoning, type: string } } }\n",
    );
    try {
      const out = await runShim(resultPayload("TOKEN=ghp_ABCDEF123456"), {
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HOOKMAP_PATH: hookmapPath,
      });
      expect(out.exitCode).toBe(2);
      expect(out.stdout).toBe("");
      // Named by entry, not by the gate alone: the whole point is that the
      // offending entry is the `ask` and not the `deny` beside it.
      expect(out.stderr).toContain("hooks.PostToolUse.decisions.ask");
      expect(out.stderr).toContain('"decision"');
      expect(out.stderr).toContain("block");
      expect(existsSync(join(dir, "sessions"))).toBe(false);
    } finally {
      unlinkSync(hookmapPath);
    }
  });

  // A fail-open, end to end. A result-gate `deny` withholds by carrying a
  // replacement for the output, and a leaf that is not prose is a leaf no
  // replacement can be expressed for. Discovering that at the render, with the
  // decision already in hand, is too late: it would exit 0 with the full
  // unredacted tool_response delivered, the Guardian's deny dropped, and an
  // audit entry saying the decision "was honoured". The hookmap below is the
  // same shipped file with `outputs.from`
  // moved one field along, from `stdout` to the boolean `interrupted` -- so
  // `buildEnvelope` still builds a clean envelope and a decision would still come
  // back. It is refused before either happens.
  //
  // The Guardian URL is deliberately unreachable, which makes the posture the ACS
  // default `proceed` -- the posture that would have proceeded. Nothing is
  // audited, because nothing proceeded and no decision was ever sought.
  it("exits 2 (blocking) on a result gate whose named output no replacement can be built for", async () => {
    const dir = scratch();
    const hookmapPath = join(dir, "unpatchable-leaf.yaml");
    writeFileSync(
      hookmapPath,
      "host: claude-code\n" +
        "hooks:\n" +
        "  PreToolUse:\n" +
        "    acs_method: steps/toolCallRequest\n" +
        "    tool_name: $.tool_name\n" +
        "    arguments: $.tool_input\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.permissionDecision: { value: allow } } }\n" +
        "      deny: { output: { hookSpecificOutput.permissionDecision: { value: deny } } }\n" +
        "  PostToolUse:\n" +
        "    acs_method: steps/toolCallResult\n" +
        "    tool_name: $.tool_name\n" +
        // Present in the payload, resolvable, under `within`, and a boolean.
        "    outputs: { from: $.tool_response.interrupted, within: $.tool_response }\n" +
        "    exit_status: { literal: success }\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.additionalContext: { from: reasoning, type: string } } }\n" +
        "      deny:\n" +
        "        output:\n" +
        "          decision:                             { value: block }\n" +
        "          hookSpecificOutput.updatedToolOutput: { from: applied_output }\n",
    );
    try {
      const out = await runShim(resultPayload("TOKEN=ghp_ABCDEF123456"), {
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HOOKMAP_PATH: hookmapPath,
      });
      expect(out.exitCode).toBe(2);
      expect(out.stdout).toBe("");
      // The stderr line says which hook, which path, and why no replacement of
      // that shape can be written -- the three things a hookmap author needs.
      expect(out.stderr).toContain("PostToolUse");
      expect(out.stderr).toContain("$.tool_response.interrupted");
      expect(out.stderr).toMatch(/is a string where this tool produced a boolean/);
      // Nothing proceeded, so nothing was audited as having proceeded: a
      // regression that let this proceed silently would still write an audit
      // entry, and this assertion is what catches it.
      expect(existsSync(join(dir, "audit.jsonl"))).toBe(false);
    } finally {
      unlinkSync(hookmapPath);
    }
  });

  // An unexpected hookmap entry throws, at the gate. A hook this shim has no
  // expectation for is a hook whose declared decisions nothing checks and
  // whose rendered output nothing checks, at an event whose semantics this
  // shim has never been taught -- so it is refused rather than skipped. A
  // skip here would be a fail-open of exactly the same shape as the others
  // in this file: the hook fires, the host reads no honoured decision, and
  // the step runs ungoverned.
  it("exits 2 (blocking) on a hookmap mapping a hook this shim has no expectation for, rather than skipping it", async () => {
    const dir = scratch();
    const hookmapPath = join(dir, "unknown-hook.yaml");
    writeFileSync(
      hookmapPath,
      "host: claude-code\n" +
        "hooks:\n" +
        "  PreToolUse:\n" +
        "    acs_method: steps/toolCallRequest\n" +
        "    tool_name: $.tool_name\n" +
        "    arguments: $.tool_input\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.permissionDecision: { value: allow } } }\n" +
        "      deny: { output: { hookSpecificOutput.permissionDecision: { value: deny } } }\n" +
        // Everything loadHookmap asks of a hook, at an event nothing here knows.
        "  SessionStart:\n" +
        "    acs_method: steps/sessionStart\n" +
        "    tool_name: $.tool_name\n" +
        "    arguments: $.tool_input\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.permissionDecision: { value: allow } } }\n" +
        "      deny: { output: { hookSpecificOutput.permissionDecision: { value: deny } } }\n",
    );
    try {
      const out = await runShim(payload("ls -la"), {
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HOOKMAP_PATH: hookmapPath,
      });
      expect(out.exitCode).toBe(2);
      expect(out.stdout).toBe("");
      expect(out.stderr).toContain("SessionStart");
      expect(existsSync(join(dir, "sessions"))).toBe(false);
    } finally {
      unlinkSync(hookmapPath);
    }
  });

  // The other half of the gate: it must not fire on the hookmap this
  // deployment actually ships. Asserted twice over -- against the file's own
  // data (so adding a fourth value, e.g. a `defer` entry that declares
  // `{ value: defer }`, fails here rather than at runtime) and through a
  // real subprocess run that reaches a decision.
  //
  // Reading the literal out of the output path is the same reach the shim's
  // own gate makes, and it also covers an entry that declares no permission
  // field at all: `value` comes back undefined, which is not one of the
  // three, so the entry fails here exactly as the shim would fail it.
  //
  // V4: per hook, and the two gates are checked against DIFFERENT expectations,
  // because Claude Code accepts different things at them. `PostToolUse` has no
  // permission to grant -- the tool has already run -- so requiring a
  // permissionDecision of it would be requiring a field that event does not
  // have. What each of its WITHHOLDING entries needs instead is both halves of a
  // withholding, and which entries those are is not a list this test keeps: it
  // reads the adapter's own rule, the same one the shim's gate reads and the
  // same one that decides which arriving decisions carry a replacing output. A
  // shipped entry for a disposition that cannot be delivered at this event and
  // declares no block fails here rather than at runtime -- which is exactly how
  // `ask` and `defer` went missing from this block in the first place.
  it("still loads the real hookmap: every value each hook declares is one Claude Code accepts at that event", async () => {
    const declared = Bun.YAML.parse(readFileSync(REAL_HOOKMAP, "utf8")) as {
      hooks: Record<string, { decisions?: Record<string, { output?: Record<string, { value?: unknown }> }> }>;
    };

    // Pinned to the exact hook list, so a hook added to the shipped hookmap
    // without an expectation in this file (and in the shim's own
    // HOOK_EXPECTATIONS) fails here rather than going unchecked.
    expect(Object.keys(declared.hooks).sort()).toEqual(["PostToolUse", "PreToolUse"]);

    const preToolUse = Object.entries(declared.hooks.PreToolUse?.decisions ?? {}).map(([decision, rule]) => ({
      decision,
      accepted: ["allow", "deny", "ask"].includes(
        rule.output?.["hookSpecificOutput.permissionDecision"]?.value as string,
      ),
    }));
    expect(preToolUse).toEqual(preToolUse.map(({ decision }) => ({ decision, accepted: true })));
    expect(preToolUse.length).toBeGreaterThan(0);

    // Every entry that withholds, not `deny` alone. `block` without the
    // replacement reports a withholding that did not happen -- the tool has
    // already run -- and the replacement without the block withholds while the
    // transcript says nothing: both halves, or the entry is a log line
    // pretending to be a suppression (Evidence 3).
    const postToolUse = Object.entries(declared.hooks.PostToolUse?.decisions ?? {})
      .filter(([decision]) => withholdsAtResultGate(decision))
      .map(([decision, rule]) => ({
        decision,
        block: rule.output?.decision?.value,
        withholds: rule.output?.["hookSpecificOutput.updatedToolOutput"] !== undefined,
      }));
    // The list itself, so a disposition dropped from the shipped file fails here
    // -- an absent entry declares nothing, so a check that only walked what is
    // present would pass on the very gap this pins.
    expect(postToolUse.map(({ decision }) => decision).sort()).toEqual(["ask", "defer", "deny"]);
    expect(postToolUse).toEqual(
      postToolUse.map(({ decision }) => ({ decision, block: "block", withholds: true })),
    );

    const dir = scratch();
    const out = await runShim(payload("ls -la"), {
      ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
      ACS_SESSION_DIR: join(dir, "sessions"),
      ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
    });
    expect(expectQuietDecision(out).permissionDecision).toBe("allow");
  });

  // The handshake reaches the Guardian and returns `on_decision_failure:
  // deny`, but the local write of that ServerHello fails. The negotiated
  // posture must still govern the very step that negotiated it: if the write
  // failure silently discarded the value, `store.get()` would stay
  // undefined, the ACS default (`proceed`) would apply instead, and a
  // deployment that declared `deny` would fail open on every hook, forever,
  // since every hook re-handshakes and every write fails again.
  it("applies a ServerHello it could not persist to the step that negotiated it", async () => {
    const dir = scratch();
    // A regular file where the session directory should be: `mkdirSync`
    // throws ENOTDIR, reliably and cross-platform, so `set()` throws while
    // `get()` (total by design) still returns undefined.
    const sessionsAsFile = join(dir, "sessions");
    writeFileSync(sessionsAsFile, "x");
    const stub = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as { id: string | number; method: string };
        if (body.method === "handshake/hello") {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              negotiated_version: "0.1.0",
              methods_evaluated: ["steps/toolCallRequest"],
              selected_transport: "http",
              timeout_config: { default_ms: 5000 },
              // The posture the deployment declared, and the whole point of
              // the test: it must reach this step, not just the next one.
              on_decision_failure: "deny",
            },
          });
        }
        // A delivery failure for the step itself, so the posture is what
        // decides the outcome. It must not be a JSON-RPC error: the host
        // reads every one of those as the Guardian refusing this envelope
        // (D-040), so the step would be denied whatever the posture said and
        // this test would pass without the negotiated `deny` ever reaching
        // it -- which is the one thing it exists to prove.
        return new Response("bad gateway", { status: 502 });
      },
    });
    try {
      const out = await runShim(payload("ls -la"), {
        ACS_GUARDIAN_URL: `http://localhost:${stub.port}/acs`,
        ACS_SESSION_DIR: sessionsAsFile,
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      });
      const hook = expectQuietDecision(out);
      // Denied, not proceeded: the negotiated posture applied.
      expect(hook.permissionDecision).toBe("deny");

      const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit).toHaveLength(1);
      expect(audit[0]).toMatchObject({
        posture: "deny",
        // Negotiated, not defaulted -- the distinction the durable record
        // exists to carry.
        posture_source: "negotiated",
        outcome: "blocked",
        failure: { kind: "unknown" },
      });
      // And the persistence failure stays visible rather than being papered
      // over by the value having been usable anyway -- under its own kind,
      // not the one a Guardian-down session stamps on every single entry.
      expect(audit[0].session_failure.kind).toBe("session_config_unstored");
      expect(audit[0].session_failure.message).toContain("could not be stored");
    } finally {
      stub.stop(true);
      unlinkSync(sessionsAsFile);
    }
  });

  it("exits 2 (blocking) when the hookmap's decisions block is malformed, not merely absent", async () => {
    const dir = scratch();
    // A hookmap where "allow" is a key in `decisions`, but its value is
    // `null`, not a renderable rule: loadHookmap's presence check alone
    // would let this through. It must fail at load time (exit 2), not at
    // render time deep inside the shim's own fallback, which would be a
    // third route to exit 1 with empty stdout -- the exact fail-open this
    // file exists to prevent.
    const hookmapPath = join(dir, "bad-hookmap.yaml");
    writeFileSync(
      hookmapPath,
      "host: claude-code\n" +
        "hooks:\n" +
        "  PreToolUse:\n" +
        "    acs_method: steps/toolCallRequest\n" +
        "    tool_name: $.tool_name\n" +
        "    arguments: $.tool_input\n" +
        "    decisions:\n" +
        "      allow: null\n" +
        "      deny: { output: { hookSpecificOutput.permissionDecision: { value: deny } } }\n",
    );
    try {
      const out = await runShim(payload("ls -la"), {
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HOOKMAP_PATH: hookmapPath,
      });
      expect(out.exitCode).toBe(2);
      expect(out.stdout).toBe("");
      expect(out.stderr).toContain("decisions.allow");
      expect(existsSync(join(dir, "sessions"))).toBe(false);
    } finally {
      unlinkSync(hookmapPath);
    }
  });

  // `outputs.mirrors` is validated inside `loadHookmap`, by
  // `assertMirrorsWellFormed` -- called before `governStep` and therefore
  // before any posture is ever consulted. This matters because a
  // `governStep` call whose `buildEnvelope` throws is answered by the
  // deployment's negotiated delivery posture (which can be `proceed`), not
  // by this shim's hard stop: a hookmap this malformed, checked only inside
  // `buildEnvelope`, would render exit 0, `posture: proceed`,
  // `outcome: proceeded` -- a hookmap that provably cannot express a
  // withholding, governing the step anyway. Checking at `loadHookmap`
  // instead closes that: this must exit 2, like every other load-time
  // hookmap fault above, not proceed.
  it("exits 2 (blocking) on a PostToolUse hookmap whose outputs.mirrors is malformed, rather than proceeding", async () => {
    const dir = scratch();
    const hookmapPath = join(dir, "malformed-mirrors.yaml");
    writeFileSync(
      hookmapPath,
      "host: claude-code\n" +
        "hooks:\n" +
        "  PostToolUse:\n" +
        "    acs_method: steps/toolCallResult\n" +
        "    tool_name: $.tool_name\n" +
        "    outputs: { from: $.tool_response.stdout, within: $.tool_response, mirrors: 42 }\n" +
        "    exit_status: { literal: success }\n" +
        "    decisions:\n" +
        "      allow: { output: { hookSpecificOutput.additionalContext: { from: reasoning, type: string } } }\n" +
        "      deny:\n" +
        "        output:\n" +
        "          decision:                             { value: block }\n" +
        "          reason:                               { from: reasoning, type: string }\n" +
        "          hookSpecificOutput.updatedToolOutput: { from: applied_output }\n",
    );
    try {
      const out = await runShim(resultPayload("total 0\n"), {
        // Unreachable on purpose: a proceeding shim would never even try to
        // dial this, and a blocking one must not either -- the refusal has
        // to happen before governStep is reached at all.
        ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HOOKMAP_PATH: hookmapPath,
      });
      expect(out.exitCode).toBe(2);
      expect(out.stdout).toBe("");
      expect(out.stderr).toContain("outputs.mirrors");
      // Nothing governed, nothing audited: loadHookmap runs before the
      // session store is ever built, the same shape every load-time refusal
      // above has.
      expect(existsSync(join(dir, "sessions"))).toBe(false);
      expect(existsSync(join(dir, "audit.jsonl"))).toBe(false);
    } finally {
      unlinkSync(hookmapPath);
    }
  });

  // Under Bun 1.4.x on Windows, `await Bun.stdin.text()` inside `main()` does
  // not keep the event loop alive while waiting on piped stdin: the subprocess
  // exits 0 with empty stdout and empty stderr before `JSON.parse` or
  // `main().catch` runs, which Claude Code reads as a silent proceed (#111).
  // Spawning with `stdin: "pipe"` and writing through the pipe tests the real
  // host invocation shape for both an unparseable payload (exit 2) and a
  // governed payload (exit 0 with a decision on stdout).
  it("reads piped stdin to completion before exiting -- blocking garbage with exit 2 and governing a valid payload (#111)", async () => {
    const dir = scratch();
    const runPiped = async (input: string) => {
      const proc = Bun.spawn([process.execPath, "run", SHIM], {
        stdin: "pipe",
        stdout: "pipe",
        stderr: "pipe",
        env: {
          ...process.env,
          ACS_GUARDIAN_URL: "http://127.0.0.1:1/acs",
          ACS_SESSION_DIR: join(dir, "sessions"),
          ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        },
      });
      // Awaited so a write to a child that already exited (the #111 failure) fails
      // here, on this assertion's await chain, rather than as an unhandled rejection.
      await proc.stdin.write(input);
      await proc.stdin.end();
      const [stdout, stderr, exitCode] = await Promise.all([
        new Response(proc.stdout).text(),
        new Response(proc.stderr).text(),
        proc.exited,
      ]);
      return { exitCode, stdout, stderr };
    };

    const bad = await runPiped("not json");
    expect({ exitCode: bad.exitCode, stdout: bad.stdout }).toEqual({ exitCode: 2, stdout: "" });
    expect(bad.stderr.length).toBeGreaterThan(0);

    const good = await runPiped(payload("ls -la"));
    expect(expectQuietDecision(good).permissionDecision).toBe("allow");
  });
});

/**
 * Turning HMAC on must never turn a deny into an allow. The Guardian cannot
 * sign a refusal it issues before any session key exists, so these pin what
 * the host DECIDES when such a refusal arrives unsigned, not merely which
 * error the client raised on the way.
 */
describe("acs-hook — an unsigned refusal under HMAC still refuses", () => {
  const GUARDIAN_KEY = Buffer.alloc(32, 0x61).toString("base64");

  it("withholds a keyed tool result over the Guardian's 1 MiB request cap, as guardian_refused", async () => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, hmacSecret: GUARDIAN_KEY, hmacKeyId: "test-key" });
    try {
      const env = {
        ACS_GUARDIAN_URL: guardian.url,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HMAC_SECRET: GUARDIAN_KEY,
        ACS_HMAC_KEY_ID: "test-key",
      };
      const secret = "TOKEN=ghp_ABCDEF123456\n";
      const out = await runShim(resultPayload(secret + "x".repeat(2 * 1024 * 1024)), env);
      const decision = JSON.parse(out.stdout) as Record<string, unknown>;
      expect(decision.decision).toBe("block");
      expect(out.stdout).not.toContain("ghp_ABCDEF123456");
      const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit.at(-1)).toMatchObject({ outcome: "blocked", failure: { kind: "refused" } });
      expect(audit.at(-1).reason_codes ?? []).not.toContain("on_decision_failure_proceed");
    } finally {
      await guardian.close();
    }
  });

  it("denies a keyed tool call whose input is too deep to sign, under the proceed posture", async () => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, hmacSecret: GUARDIAN_KEY, hmacKeyId: "test-key" });
    try {
      const deep = "[".repeat(20_000) + "]".repeat(20_000);
      const stdin = JSON.stringify({
        session_id: "sess-1",
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command: "ls -la" },
      }).replace('"ls -la"}', `"ls -la","extra":${deep}}`);
      const out = await runShim(stdin, {
        ACS_GUARDIAN_URL: guardian.url,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HMAC_SECRET: GUARDIAN_KEY,
        ACS_HMAC_KEY_ID: "test-key",
      });
      expect(expectQuietDecision(out).permissionDecision).toBe("deny");
      const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit.at(-1)).toMatchObject({ posture: "proceed", outcome: "blocked", failure: { kind: "unsignable" } });
    } finally {
      await guardian.close();
    }
  });

  it("denies rm -rf / from a host whose key does not match a deny-posture Guardian's", async () => {
    const dir = scratch();
    const guardian = await startGuardian({
      port: 0,
      manifestPath: MANIFEST,
      hmacSecret: GUARDIAN_KEY,
      hmacKeyId: "test-key",
      onDecisionFailure: "deny",
    });
    try {
      const out = await runShim(payload("rm -rf /"), {
        ACS_GUARDIAN_URL: guardian.url,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HMAC_SECRET: Buffer.alloc(32, 0x62).toString("base64"),
        ACS_HMAC_KEY_ID: "test-key",
      });
      expect(expectQuietDecision(out).permissionDecision).toBe("deny");
      const audit = readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
      expect(audit.at(-1)).toMatchObject({ outcome: "blocked", failure: { kind: "refused" } });
    } finally {
      await guardian.close();
    }
  });
});

type Rpc = Record<string, any>;

/**
 * A proxy between the shim and a real Guardian that rewrites the Guardian's
 * replies, the way an on-path attacker could. `tamper` sees each request and
 * the reply it got, and returns the reply to send on, or a Response to send
 * instead. Close it with `stop(true)`.
 */
function tamperingProxy(target: string, tamper: (request: Rpc, reply: Rpc) => Rpc | Response | Promise<Response>) {
  return Bun.serve({
    port: 0,
    async fetch(req) {
      const body = await req.text();
      const request = JSON.parse(body) as Rpc;
      const upstream = await fetch(target, { method: "POST", headers: { "content-type": "application/json" }, body });
      const out = await tamper(request, (await upstream.json()) as Rpc);
      return out instanceof Response ? out : Response.json(out);
    },
  });
}

/** Re-signs `reply` with `secret`, as the Guardian holding it would. */
function resign(reply: Rpc, request: Rpc, secret: string): Rpc {
  const carrier = reply.result ?? reply.error;
  delete carrier.signature;
  const key = deriveSessionKey(Buffer.from(secret, "base64"), request.params.metadata.session_id);
  carrier.signature = { algorithm: "HMAC-SHA256", key_id: "test-key", value: signResponseHmacSha256(reply, key) };
  return reply;
}

const isHello = (request: Rpc) => request.method === "handshake/hello";

const KEY = Buffer.alloc(32, 0x61).toString("base64");
const env = (dir: string, url: string) => ({
  ACS_GUARDIAN_URL: url,
  ACS_SESSION_DIR: join(dir, "sessions"),
  ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
  ACS_HMAC_SECRET: KEY,
  ACS_HMAC_KEY_ID: "test-key",
});
const lastAudit = (dir: string) =>
  readFileSync(join(dir, "audit.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l)).at(-1);

// Issue #308: a reply that fails verification blocks the step whatever the
// posture, and is recorded as signature_invalid. Each case runs under the
// shipped `proceed`, on a command the policy allows, so only that rule can
// turn it into a deny.
describe("acs-hook — a reply that fails verification blocks the step under proceed", () => {
  async function viaProxy(tamper: (request: Rpc, reply: Rpc) => Rpc | Response, stdin = payload("ls -la")) {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, hmacSecret: KEY, hmacKeyId: "test-key" });
    const proxy = tamperingProxy(guardian.url, tamper);
    try {
      const out = await runShim(stdin, env(dir, `http://localhost:${proxy.port}/acs`));
      return { decision: expectQuietDecision(out).permissionDecision, audit: lastAudit(dir) };
    } finally {
      proxy.stop(true);
      await guardian.close();
    }
  }

  it("blocks an allow whose signature was stripped", async () => {
    const { decision, audit } = await viaProxy((request, reply) => {
      if (!isHello(request)) delete reply.result.signature;
      return reply;
    });
    expect(decision).toBe("deny");
    expect(audit).toMatchObject({ posture: "proceed", outcome: "blocked", failure: { kind: "signature_invalid" } });
  });

  it("blocks an allow signed with a key other than the host's", async () => {
    const { decision, audit } = await viaProxy((request, reply) =>
      isHello(request) ? reply : resign(reply, request, Buffer.alloc(32, 0x62).toString("base64")),
    );
    expect(decision).toBe("deny");
    expect(audit).toMatchObject({ outcome: "blocked", failure: { kind: "signature_invalid" } });
  });

  it("blocks an earlier signed allow replayed as the answer to a later step", async () => {
    let captured: Rpc | undefined;
    const tamper = (request: Rpc, reply: Rpc) => {
      if (isHello(request)) return reply;
      captured ??= structuredClone(reply);
      return structuredClone(captured);
    };
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, hmacSecret: KEY, hmacKeyId: "test-key" });
    const proxy = tamperingProxy(guardian.url, tamper);
    try {
      const url = `http://localhost:${proxy.port}/acs`;
      expect(expectQuietDecision(await runShim(payload("ls -la"), env(dir, url))).permissionDecision).toBe("allow");
      const second = await runShim(payload("rm -rf /"), env(dir, url));
      expect(expectQuietDecision(second).permissionDecision).toBe("deny");
      expect(lastAudit(dir)).toMatchObject({ outcome: "blocked", failure: { kind: "signature_invalid" } });
    } finally {
      proxy.stop(true);
      await guardian.close();
    }
  });

  it("blocks a step reply whose signature algorithm is not a string", async () => {
    const { decision, audit } = await viaProxy((request, reply) => {
      if (!isHello(request)) reply.result.signature = { algorithm: { toString: 0 } };
      return reply;
    });
    expect(decision).toBe("deny");
    expect(audit).toMatchObject({ posture: "proceed", outcome: "blocked", failure: { kind: "signature_invalid" } });
  });

  it("blocks a stalled step after a hello whose signature algorithm is not a string", async () => {
    const { decision } = await viaProxy((request, reply) => {
      if (isHello(request)) {
        reply.result.signature = { algorithm: { toString: 0 } };
        return reply;
      }
      return new Response("bad gateway", { status: 502 });
    });
    expect(decision).toBe("deny");
  });

  // Replies that make the signature check itself throw. Each must block as a
  // bad signature, not follow the posture as a transport failure.
  const deep = (depth: number) => "[".repeat(depth) + "]".repeat(depth);
  const raw = (body: string) => new Response(body, { headers: { "content-type": "application/json" } });

  it("blocks a step reply whose body is JSON null", async () => {
    const { decision, audit } = await viaProxy((request, reply) => (isHello(request) ? reply : raw("null")));
    expect(decision).toBe("deny");
    expect(audit).toMatchObject({ outcome: "blocked", failure: { kind: "signature_invalid" } });
  });

  it("blocks a stalled step after a hello whose body is JSON null", async () => {
    const { decision } = await viaProxy((request) => (isHello(request) ? raw("null") : new Response("bad gateway", { status: 502 })));
    expect(decision).toBe("deny");
  });

  it("blocks a step reply nested too deep to canonicalise", async () => {
    const { decision, audit } = await viaProxy((request, reply) => {
      if (isHello(request)) return reply;
      const signature = JSON.stringify({ ...reply.result.signature, algorithm: "HMAC-SHA256", key_id: "test-key" });
      return raw(`{"jsonrpc":"2.0","id":${JSON.stringify(request.id)},"result":{"x":${deep(100000)},"signature":${signature}}}`);
    });
    expect(decision).toBe("deny");
    expect(audit).toMatchObject({ outcome: "blocked", failure: { kind: "signature_invalid" } });
  });

  it("blocks an unsigned error whose message or id is nested too deep to print", async () => {
    for (const field of ["message", "id"]) {
      const { decision } = await viaProxy((request, reply) => {
        if (isHello(request)) return reply;
        const id = field === "id" ? deep(100000) : JSON.stringify(request.id);
        const message = field === "message" ? deep(100000) : '"refused"';
        return raw(`{"jsonrpc":"2.0","id":${id},"error":{"code":-32000,"message":${message}}}`);
      });
      expect(decision).toBe("deny");
    }
  });

  it("blocks an unsigned allow from a Guardian that holds no key", async () => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST });
    try {
      const out = await runShim(payload("ls -la"), env(dir, guardian.url));
      expect(expectQuietDecision(out).permissionDecision).toBe("deny");
      expect(lastAudit(dir)).toMatchObject({ outcome: "blocked", failure: { kind: "signature_invalid" } });
    } finally {
      await guardian.close();
    }
  });
});

// A hello this host rejects, or cannot verify, must not downgrade a
// declared deny to the ACS default proceed. The step's reply is replaced
// with a gateway error, so the posture is what decides.
describe("acs-hook — a rejected or unverifiable hello keeps the step from proceeding", () => {
  const badGateway = () => new Response("bad gateway", { status: 502 });

  async function stepUnderPosture(guardian: { url: string; close(): Promise<void> }, tamperHello: (request: Rpc, reply: Rpc) => Rpc) {
    const dir = scratch();
    const proxy = tamperingProxy(guardian.url, (request, reply) => (isHello(request) ? tamperHello(request, reply) : badGateway()));
    try {
      const out = await runShim(payload("ls -la"), {
        ACS_GUARDIAN_URL: `http://localhost:${proxy.port}/acs`,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
        ACS_HMAC_SECRET: KEY,
        ACS_HMAC_KEY_ID: "test-key",
      });
      return expectQuietDecision(out).permissionDecision;
    } finally {
      proxy.stop(true);
      await guardian.close();
    }
  }

  it("keeps a deny-posture Guardian's posture when its signed hello lacks acs-core", async () => {
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, hmacSecret: KEY, hmacKeyId: "test-key", onDecisionFailure: "deny" });
    const decision = await stepUnderPosture(guardian, (request, reply) => {
      reply.result.profiles_accepted = [];
      return resign(reply, request, KEY);
    });
    expect(decision).toBe("deny");
  });

  it("blocks a keyed host's step when the deny-posture Guardian holds no key, so its hello is unsigned", async () => {
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, onDecisionFailure: "deny" });
    expect(await stepUnderPosture(guardian, (_request, reply) => reply)).toBe("deny");
  });

  // The hello is refused outright: this host holds the wrong key, so the
  // Guardian answers -32004 and no ServerHello arrives. The step then stalls
  // past the timeout. With no posture negotiated the default `proceed` used
  // to answer, and `ls -la` ran against a Guardian that declares `deny`.
  it("blocks a stalled step after the deny-posture Guardian refused a wrong-key hello", async () => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, hmacSecret: KEY, hmacKeyId: "test-key", onDecisionFailure: "deny" });
    let helloReply: Rpc | undefined;
    const proxy = tamperingProxy(guardian.url, (request, reply) => {
      if (!isHello(request)) return new Promise<Response>(() => {});
      helloReply = reply;
      return reply;
    });
    try {
      const out = await runShim(payload("ls -la"), {
        ...env(dir, `http://localhost:${proxy.port}/acs`),
        ACS_HMAC_SECRET: Buffer.alloc(32, 0x62).toString("base64"),
      });
      expect(helloReply?.error?.code).toBe(-32004);
      expect(expectQuietDecision(out).permissionDecision).toBe("deny");
      expect(lastAudit(dir)).toMatchObject({
        posture_source: "default",
        outcome: "blocked",
        failure: { kind: "timeout" },
        session_failure: { kind: "handshake_failed" },
      });
    } finally {
      proxy.stop(true);
      await guardian.close();
    }
  }, 20_000);

  // The other side, so the test above cannot pass by blocking everything: a
  // keyless host has no key to be wrong about, and its refused hello still
  // leaves the default posture to answer the stalled step.
  it("leaves a keyless host on the default posture when its hello is refused", async () => {
    const dir = scratch();
    const stub = Bun.serve({
      port: 0,
      async fetch(req) {
        const body = (await req.json()) as Rpc;
        if (!isHello(body)) return new Response("bad gateway", { status: 502 });
        return Response.json({ jsonrpc: "2.0", id: body.id, error: { code: -32004, message: "SIGNATURE_INVALID" } });
      },
    });
    try {
      const out = await runShim(payload("ls -la"), {
        ACS_GUARDIAN_URL: `http://localhost:${stub.port}/acs`,
        ACS_SESSION_DIR: join(dir, "sessions"),
        ACS_AUDIT_LOG: join(dir, "audit.jsonl"),
      });
      expect(expectQuietDecision(out).permissionDecision).toBe("allow");
      expect(lastAudit(dir)).toMatchObject({ posture_source: "default", outcome: "proceeded" });
    } finally {
      stub.stop(true);
    }
  });

  // D-040's one exception, end to end: the Guardian signs a -32603, so the
  // negotiated posture answers. The same error with its signature stripped
  // is a refusal and blocks.
  it.each([
    ["signed", "allow", "error_without_decision"],
    ["unsigned", "deny", "refused"],
  ] as const)("ends a %s -32603 in %s under proceed", async (signing, decision, kind) => {
    const dir = scratch();
    const guardian = await startGuardian({ port: 0, manifestPath: MANIFEST, hmacSecret: KEY, hmacKeyId: "test-key" });
    const proxy = tamperingProxy(guardian.url, (request, reply) => {
      if (isHello(request)) return reply;
      const internal: Rpc = { jsonrpc: "2.0", id: request.id, error: { code: -32603, message: "internal error" } };
      return signing === "signed" ? resign(internal, request, KEY) : internal;
    });
    try {
      const out = await runShim(payload("ls -la"), env(dir, `http://localhost:${proxy.port}/acs`));
      expect(expectQuietDecision(out).permissionDecision).toBe(decision);
      expect(lastAudit(dir)).toMatchObject({ posture: "proceed", posture_source: "negotiated", failure: { kind } });
    } finally {
      proxy.stop(true);
      await guardian.close();
    }
  });
});

