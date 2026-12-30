// #167: steps/sessionStart establishes the session's identity, policy mode, and
// canonical Intent, keeps them for later hooks on the same session_id, and
// rejects a sessionStart that would change them or whose Intent.scope_mode
// differs from policy_mode (hooks/session-start.json).
import { describe, expect, it, beforeAll, afterAll } from "bun:test";
import { startGuardian, createMemorySessionContextStore, loadSessionContext } from "../src/index.ts";
import { checkSessionStart, sameIntent, sessionStartFields } from "../src/session-start.ts";
import { makeEnvelope, toolCallEnvelope } from "./helpers/envelopes.ts";
import { handshakeFor } from "../../../test/helpers/handshake.ts";

type Result = {
  decision?: string;
  reason_codes?: string[];
  reasoning?: string;
  policy_references?: unknown[];
  chain_hash?: string;
};
type Response = { result?: Result; error?: { code: number } };

const baseOptions = { port: 0, manifestPath: "policy/manifest.yaml" } as const;

const store = createMemorySessionContextStore();
let url: string;
let close: () => Promise<void>;

beforeAll(async () => {
  const guardian = await startGuardian({ ...baseOptions, sessionContextStore: store });
  url = guardian.url;
  close = guardian.close;
});

afterAll(async () => close());

async function post(body: Record<string, unknown>): Promise<Response> {
  await handshakeFor(url, body);
  const res = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return (await res.json()) as Response;
}

function start(sessionId: string, payload: Record<string, unknown>, id = 1) {
  return post(makeEnvelope("steps/sessionStart", payload, { sessionId, id }));
}

const summarize = { raw: "summarize the report", scope_mode: "strict" };
const identity = { user_id: "user-1", roles: ["analyst"], authentication_method: "oidc" };

describe("#167 steps/sessionStart over HTTP", () => {
  it("still allows an empty sessionStart, which only marks the session boundary", async () => {
    const r = await start(crypto.randomUUID(), {});
    expect(r.error).toBeUndefined();
    expect(r.result?.decision).toBe("allow");
  });

  it("keeps identity, policy_mode, and the canonical Intent for later hooks on the session", async () => {
    const sessionId = crypto.randomUUID();
    const r = await start(sessionId, { user_identity: identity, policy_mode: "strict", intent: summarize });
    expect(r.result?.decision).toBe("allow");
    expect(store.established(sessionId)).toEqual({ user_identity: identity, policy_mode: "strict", intent: summarize });
  });

  it("rejects a later sessionStart in the same session with a different Intent", async () => {
    const sessionId = crypto.randomUUID();
    const first = await start(sessionId, { intent: summarize, policy_mode: "strict" });
    expect(first.result?.decision).toBe("allow");
    const second = await start(sessionId, { intent: { raw: "delete every file", scope_mode: "strict" }, policy_mode: "strict" }, 2);
    expect(second.result?.decision).toBe("deny");
    expect(second.result?.reason_codes).toEqual(["intent_mismatch"]);
    expect(second.result?.policy_references).toEqual([]);
    expect(typeof second.result?.reasoning).toBe("string");
    // The established Intent is unchanged.
    expect(store.established(sessionId)?.intent).toEqual(summarize);
  });

  it("still appends a rejected sessionStart to the chain", async () => {
    const sessionId = crypto.randomUUID();
    await start(sessionId, { intent: summarize });
    const second = await start(sessionId, { intent: { raw: "something else" } }, 2);
    const entries = loadSessionContext(store, sessionId).entries;
    expect(entries).toHaveLength(2);
    expect(second.result?.chain_hash).toBe(entries[1]!.hash);
  });

  it("allows a retry that repeats the established Intent", async () => {
    const sessionId = crypto.randomUUID();
    await start(sessionId, { intent: summarize, policy_mode: "strict" });
    const retry = await start(sessionId, { intent: { ...summarize }, policy_mode: "strict" }, 2);
    expect(retry.result?.decision).toBe("allow");
  });

  it("rejects an Intent whose scope_mode differs from policy_mode", async () => {
    const sessionId = crypto.randomUUID();
    const r = await start(sessionId, { intent: { raw: "x", scope_mode: "permissive" }, policy_mode: "strict" });
    expect(r.result?.decision).toBe("deny");
    expect(r.result?.reason_codes).toEqual(["intent_mismatch"]);
    // Nothing is established from a rejected step.
    expect(store.established(sessionId)).toBeUndefined();
  });

  it("rejects a later sessionStart that relaxes the declared policy_mode", async () => {
    const sessionId = crypto.randomUUID();
    await start(sessionId, { policy_mode: "strict" });
    const r = await start(sessionId, { policy_mode: "permissive" }, 2);
    expect(r.result?.decision).toBe("deny");
    expect(store.established(sessionId)?.policy_mode).toBe("strict");
  });

  it("keeps sessions apart: one session's Intent does not bind another's", async () => {
    await start(crypto.randomUUID(), { intent: summarize });
    const other = await start(crypto.randomUUID(), { intent: { raw: "a different task" } });
    expect(other.result?.decision).toBe("allow");
  });

  it("governs tool calls inside the established session as before", async () => {
    const sessionId = crypto.randomUUID();
    await start(sessionId, { intent: summarize, policy_mode: "strict" });
    const r = await post(toolCallEnvelope("ls", { sessionId, id: 2 }));
    expect(r.error).toBeUndefined();
    expect(r.result?.decision).toBeDefined();
    expect(loadSessionContext(store, sessionId).entries.map(e => e.method)).toEqual([
      "steps/sessionStart",
      "steps/toolCallRequest",
    ]);
  });
});

describe("checkSessionStart", () => {
  it("passes a first sessionStart whose scope_mode equals policy_mode", () => {
    expect(checkSessionStart({ policy_mode: "moderate", intent: { raw: "x", scope_mode: "moderate" } }, undefined)).toBeUndefined();
  });

  it("passes a sessionStart that carries no Intent and no policy_mode", () => {
    expect(checkSessionStart({}, { policy_mode: "strict", intent: summarize })).toBeUndefined();
  });

  it("passes an Intent with no scope_mode", () => {
    expect(checkSessionStart({ policy_mode: "strict", intent: { raw: "x" } }, undefined)).toBeUndefined();
  });

  it("rejects a later policy_mode that contradicts the established Intent's scope_mode", () => {
    expect(checkSessionStart({ policy_mode: "permissive" }, { intent: summarize })?.reasonCode).toBe("intent_mismatch");
  });

  it("rejects a later Intent whose scope_mode contradicts the established policy_mode", () => {
    expect(checkSessionStart({ intent: { raw: "x", scope_mode: "permissive" } }, { policy_mode: "strict" })?.reasonCode).toBe(
      "intent_mismatch",
    );
  });

  it("lets a first Intent be set by a later sessionStart when the first carried none", () => {
    expect(checkSessionStart({ intent: summarize }, { policy_mode: "strict" })).toBeUndefined();
  });
});

describe("sameIntent", () => {
  const parsedA = { tool: "read_file", operation: "read", resource: "report.pdf" };
  const parsedB = { tool: "summarize", operation: "invoke", resource: "report.pdf" };
  const provenance = { provenance_id: "p1", origin: "user_input" };

  it("ignores the order of parsed capabilities", () => {
    expect(
      sameIntent(
        { raw: "r", parsed: [parsedA, parsedB], parser_provenance: provenance },
        { raw: "r", parsed: [parsedB, parsedA], parser_provenance: provenance },
      ),
    ).toBe(true);
  });

  it("ignores key order", () => {
    expect(sameIntent({ raw: "r", scope_mode: "strict" }, { scope_mode: "strict", raw: "r" })).toBe(true);
  });

  it("tells apart Intents that differ in a parsed capability", () => {
    expect(sameIntent({ raw: "r", parsed: [parsedA] }, { raw: "r", parsed: [parsedB] })).toBe(false);
  });

  it("tells apart Intents that differ in scope_mode", () => {
    expect(sameIntent({ raw: "r", scope_mode: "strict" }, { raw: "r", scope_mode: "moderate" })).toBe(false);
  });
});

describe("sessionStartFields", () => {
  it("reads only the three members it keeps, and omits absent ones", () => {
    expect(sessionStartFields({ policy_mode: "strict", platform_context: { ide: "x" } })).toEqual({ policy_mode: "strict" });
  });
});

describe("SessionContextStore.establish / established", () => {
  it("is first-write-wins per field", () => {
    const s = createMemorySessionContextStore();
    s.establish("sess-a", { policy_mode: "strict" });
    s.establish("sess-a", { policy_mode: "permissive", intent: summarize });
    expect(s.established("sess-a")).toEqual({ policy_mode: "strict", intent: summarize });
  });

  it("answers undefined for a session that never started, without creating it", () => {
    const s = createMemorySessionContextStore();
    expect(s.established("never")).toBeUndefined();
    expect(s.context("never").entries).toHaveLength(0);
  });

  it("copies on the way in and on the way out", () => {
    const s = createMemorySessionContextStore();
    const intent = { raw: "r", parsed: [{ tool: "t" }] };
    s.establish("sess-a", { intent });
    intent.raw = "edited by the caller";
    const read = s.established("sess-a")!;
    expect(read.intent?.raw).toBe("r");
    (read.intent as Record<string, unknown>).raw = "edited by the reader";
    expect(s.established("sess-a")?.intent?.raw).toBe("r");
  });
});
