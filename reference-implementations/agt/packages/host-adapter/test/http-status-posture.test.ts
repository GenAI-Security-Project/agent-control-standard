import { describe, expect, it } from "bun:test";
import type { AuditEvent } from "../src/audit-sink.ts";
import { buildEnvelope, loadHookmap, type Hookmap } from "../src/build-envelope.ts";
import { applyFailurePosture } from "../src/failure-posture.ts";
import { createGuardianClient } from "../src/guardian-client.ts";

const hookmap: Hookmap = loadHookmap("hosts/claude-code/claude-code.hookmap.yaml");
type Posture = "proceed" | "deny";
type Reply = (envelope: ReturnType<typeof buildEnvelope>) => Response;

function payload(): Record<string, unknown> {
  return { session_id: "http-status-test", transcript_path: "/tmp/t.jsonl", cwd: "/tmp",
    hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "rm -rf /" } };
}

function decisionResponse(envelope: ReturnType<typeof buildEnvelope>, decision: Record<string, unknown>) {
  return { jsonrpc: "2.0", id: envelope.id, result: { type: "final", acs_version: "0.1.0",
    request_id: envelope.params.request_id, ...decision } };
}

async function exercise(status: number, posture: Posture, reply: Reply) {
  const mock = Bun.serve({ port: 0, async fetch(req) {
    const envelope = (await req.json()) as ReturnType<typeof buildEnvelope>;
    return reply(envelope);
  }});
  try {
    const envelope = buildEnvelope("PreToolUse", payload(), hookmap);
    const outcome = await createGuardianClient(`http://localhost:${mock.port}/acs`).requestDecision(envelope);
    return { outcome, ...resolve(outcome, envelope, posture) };
  } finally { mock.stop(true); }
}

function resolve(
  outcome: Awaited<ReturnType<ReturnType<typeof createGuardianClient>["requestDecision"]>>,
  envelope: ReturnType<typeof buildEnvelope>,
  posture: Posture,
) {
  const events: AuditEvent[] = [];
  const decision = outcome.decisionArrived ? outcome.decision : applyFailurePosture({
    failure: outcome.failure,
    session: { config: { negotiated_version: "0.1.0", methods_evaluated: ["steps/toolCallRequest"],
      selected_transport: "http", timeout_config: { default_ms: 5000 }, on_decision_failure: posture },
      failure: undefined },
    sessionId: "sess-http-status", method: envelope.method, rpcId: envelope.id,
    audit: { path: "test", write: (event) => (events.push(event), true) },
  });
  return { decision, events };
}

describe("HTTP status and JSON-RPC response shape", () => {
  for (const status of [408, 500, 503, 599]) {
    for (const posture of ["proceed", "deny"] as const) {
      it(`makes non-RPC HTTP ${status} posture-controlled under ${posture}`, async () => {
        const { decision, events } = await exercise(status, posture, () =>
          Response.json({ message: "gateway response, not JSON-RPC" }, { status }));
        expect(decision.decision).toBe(posture === "proceed" ? "allow" : "deny");
        expect(events).toHaveLength(1);
        expect(events[0]).toMatchObject({ posture,
          outcome: posture === "proceed" ? "proceeded" : "blocked",
          failure: { kind: "error_without_decision" } });
      });
    }
  }

  for (const status of [300, 302, 304, 401, 403, 429, 499]) {
    for (const posture of ["proceed", "deny"] as const) {
      it(`makes HTTP ${status} a body-independent refusal under ${posture}`, async () => {
        const { decision, events } = await exercise(status, posture, (envelope) => status === 304
          ? new Response(null, { status })
          : Response.json(decisionResponse(envelope, { decision: "allow" }), { status }));
        expect(decision.decision).toBe("deny");
        expect(events[0]).toMatchObject({ outcome: "blocked", failure: { kind: "refused" } });
      });
    }
  }

  it("does not follow a redirect to a valid allow response", async () => {
    let targetHits = 0;
    const target = Bun.serve({ port: 0, async fetch(req) {
      targetHits += 1;
      const envelope = (await req.json()) as ReturnType<typeof buildEnvelope>;
      return Response.json(decisionResponse(envelope, { decision: "allow" }));
    }});
    const redirect = Bun.serve({ port: 0, fetch() {
      return new Response(null, { status: 302,
        headers: { location: `http://localhost:${target.port}/target` } });
    }});
    try {
      const envelope = buildEnvelope("PreToolUse", payload(), hookmap);
      const outcome = await createGuardianClient(`http://localhost:${redirect.port}/acs`).requestDecision(envelope);
      const { decision, events } = resolve(outcome, envelope, "proceed");
      expect(targetHits).toBe(0);
      expect(decision.decision).toBe("deny");
      expect(events[0]).toMatchObject({ outcome: "blocked", failure: { kind: "refused" } });
    } finally {
      redirect.stop(true);
      target.stop(true);
    }
  });

  it("makes an empty HTTP 429 a refusal", async () => {
    const { decision, events } = await exercise(429, "proceed", () => new Response(null, { status: 429 }));
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ outcome: "blocked", failure: { kind: "refused" } });
  });

  it("fails JSON null from HTTP 200 closed as invalid_response", async () => {
    const { decision, events } = await exercise(200, "proceed", () => Response.json(null));
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ failure: { kind: "invalid_response" }, outcome: "blocked" });
  });
  it("does not let HTTP 503 mask a genuine JSON-RPC id mismatch", async () => {
    const { decision, events } = await exercise(503, "proceed", (envelope) =>
      Response.json({ ...decisionResponse(envelope, { decision: "allow" }), id: "another-request" }, { status: 503 }));
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ failure: { kind: "invalid_response" }, outcome: "blocked" });
  });

  for (const [name, value] of [
    ["null", null],
    ["array", ["gateway unavailable"]],
    ["mixed array", [{ jsonrpc: "2.0", id: "x", result: {} }, "gateway unavailable"]],
    ["nested array", [[{ jsonrpc: "2.0", id: "x", result: {} }]]],
    ["primitive", "gateway unavailable"],
  ] as const) {
    it(`treats HTTP 503 JSON ${name} as a posture-controlled delivery failure`, async () => {
      const { decision, events } = await exercise(503, "proceed", () => Response.json(value, { status: 503 }));
      expect(decision.decision).toBe("allow");
      expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
    });
  }

  it("treats malformed HTTP 503 text as a posture-controlled delivery failure", async () => {
    const { decision, events } = await exercise(503, "proceed", () =>
      new Response("<html>gateway unavailable</html>", { status: 503, headers: { "content-type": "text/html" } }));
    expect(decision.decision).toBe("allow");
    expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
  });

  it("treats an empty HTTP 503 body as a posture-controlled delivery failure", async () => {
    const { decision, events } = await exercise(503, "proceed", () => new Response(null, { status: 503 }));
    expect(decision.decision).toBe("allow");
    expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
  });

  for (const [name, reply] of [
    ["object without JSON-RPC shape", () => Response.json({ message: "not JSON-RPC" })],
    ["array", () => Response.json(["not JSON-RPC"])],
    ["primitive", () => Response.json("not JSON-RPC")],
    ["malformed text", () => new Response("not JSON", { headers: { "content-type": "application/json" } })],
  ] as const) {
    it(`fails a 2xx ${name} closed as invalid_response`, async () => {
      const { decision, events } = await exercise(200, "proceed", reply);
      expect(decision.decision).toBe("deny");
      expect(events[0]).toMatchObject({ failure: { kind: "invalid_response" }, outcome: "blocked" });
    });
  }

  it("does not let HTTP 503 mask a result.request_id mismatch", async () => {
    const { decision, events } = await exercise(503, "proceed", (envelope) =>
      Response.json(decisionResponse(envelope, { decision: "allow", request_id: "another-request" }), { status: 503 }));
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ failure: { kind: "invalid_response" }, outcome: "blocked" });
  });

  it("does not let HTTP 503 mask a schema-invalid JSON-RPC response", async () => {
    const { decision, events } = await exercise(503, "proceed", (envelope) =>
      Response.json({ jsonrpc: "2.0", id: envelope.id, result: { decision: "allow" } }, { status: 503 }));
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ failure: { kind: "invalid_response" }, outcome: "blocked" });
  });

  it("accepts a valid correlated JSON-RPC decision even when HTTP is 503", async () => {
    const { outcome, decision, events } = await exercise(503, "proceed", (envelope) =>
      Response.json(decisionResponse(envelope, { decision: "allow" }), { status: 503 }));
    expect(outcome.decisionArrived).toBe(true);
    expect(decision.decision).toBe("allow");
    expect(events).toHaveLength(0);
  });

  it("accepts a valid correlated JSON-RPC allow over HTTP 503 under deny posture", async () => {
    const { outcome, decision, events } = await exercise(503, "deny", (envelope) =>
      Response.json(decisionResponse(envelope, { decision: "allow" }), { status: 503 }));
    expect(outcome.decisionArrived).toBe(true);
    expect(decision.decision).toBe("allow");
    expect(events).toHaveLength(0);
  });

  it("honours a valid correlated JSON-RPC deny over HTTP 503", async () => {
    const { outcome, decision, events } = await exercise(503, "proceed", (envelope) =>
      Response.json(decisionResponse(envelope, {
        decision: "deny", reasoning: "blocked by policy", reason_codes: ["policy"],
      }), { status: 503 }));
    expect(outcome.decisionArrived).toBe(true);
    expect(decision.decision).toBe("deny");
    expect(events).toHaveLength(0);
  });

  it("judges valid JSON regardless of response content-type over HTTP 503", async () => {
    const { outcome, decision } = await exercise(503, "proceed", (envelope) =>
      new Response(JSON.stringify(decisionResponse(envelope, { decision: "allow" })), {
        status: 503, headers: { "content-type": "text/plain" },
      }));
    expect(outcome.decisionArrived).toBe(true);
    expect(decision.decision).toBe("allow");
  });

  it("lets a correlated JSON-RPC internal error follow proceed even on HTTP 503", async () => {
    const { decision, events } = await exercise(503, "proceed", (envelope) => Response.json({
      jsonrpc: "2.0", id: envelope.id, error: { code: -32603, message: "internal error" },
    }, { status: 503 }));
    expect(decision.decision).toBe("allow");
    expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
  });

  it("makes a 503 object with jsonrpc but no id posture-controlled", async () => {
    const { decision, events } = await exercise(503, "proceed", () =>
      Response.json({ jsonrpc: "2.0", error: { code: -32603, message: "missing id" } }, { status: 503 }));
    expect(decision.decision).toBe("allow");
    expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
  });

  it("makes a bad-version 503 object posture-controlled", async () => {
    const { decision, events } = await exercise(503, "proceed", () =>
      Response.json({ jsonrpc: "1.0", id: "x", error: { code: -32603, message: "bad version" } }, { status: 503 }));
    expect(decision.decision).toBe("allow");
    expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
  });

  it("makes a JSON-RPC-marked 503 batch posture-controlled", async () => {
    const { decision, events } = await exercise(503, "proceed", (envelope) =>
      Response.json([decisionResponse(envelope, { decision: "allow" })], { status: 503 }));
    expect(decision.decision).toBe("allow");
    expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
  });

  it("keeps a marker-free 503 id-only object posture-controlled", async () => {
    const { decision, events } = await exercise(503, "proceed", () =>
      Response.json({ id: "gateway-request", message: "busy" }, { status: 503 }));
    expect(decision.decision).toBe("allow");
    expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
  });

  it("makes a 503 object with both result and error posture-controlled", async () => {
    const { decision, events } = await exercise(503, "proceed", (envelope) => Response.json({
      ...decisionResponse(envelope, { decision: "allow" }),
      error: { code: -32603, message: "also error" },
    }, { status: 503 }));
    expect(decision.decision).toBe("allow");
    expect(events[0]).toMatchObject({ failure: { kind: "error_without_decision" }, outcome: "proceeded" });
  });

  it("keeps schema validation after the D-056 503 response-object gate", async () => {
    const { decision, events } = await exercise(503, "proceed", (envelope) => Response.json({
      jsonrpc: "2.0", id: envelope.id, result: { type: "final", decision: "allow" },
    }, { status: 503 }));
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ failure: { kind: "invalid_response" }, outcome: "blocked" });
  });

  it("lets HTTP 429 override a valid correlated JSON-RPC allow", async () => {
    const { outcome, decision, events } = await exercise(429, "proceed", (envelope) =>
      Response.json(decisionResponse(envelope, { decision: "allow" }), { status: 429 }));
    expect(outcome.decisionArrived).toBe(false);
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ failure: { kind: "refused" }, outcome: "blocked" });
  });

  it("lets HTTP 429 override a mismatched JSON-RPC body without reclassifying it", async () => {
    const { decision, events } = await exercise(429, "proceed", (envelope) => Response.json({
      ...decisionResponse(envelope, { decision: "allow", request_id: "another-request" }),
      id: "another-id",
    }, { status: 429 }));
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ failure: { kind: "refused" }, outcome: "blocked" });
  });

  it("fails a bad-version 2xx response closed", async () => {
    const { decision, events } = await exercise(200, "proceed", (envelope) => Response.json({
      ...decisionResponse(envelope, { decision: "allow" }), jsonrpc: "1.0",
    }));
    expect(decision.decision).toBe("deny");
    expect(events[0]).toMatchObject({ failure: { kind: "invalid_response" }, outcome: "blocked" });
  });

});
