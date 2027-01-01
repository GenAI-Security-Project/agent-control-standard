import { describe, expect, it } from "bun:test";
import { startGuardian, createMemorySessionContextStore, loadSessionContext } from "../src/index.ts";
import { sessionIdentityDigest } from "../src/session-identity.ts";
import type { AcsRequestParams } from "../src/validate-envelope.ts";

// Regression coverage for issue #166.
// A controlled policy bridge isolates session handling from policy decisions.
describe("session identity binding over loopback HTTP", () => {
  for (const method of ["steps/toolCallRequest", "steps/toolCallResult"]) {
  for (const scenario of ["same-agent", "different-agent", "changed-user", "changed-roles", "changed-auth", "changed-tenant", "separate-session"] as const) {
    it(`${method}: ${scenario}`, async () => {
      const store = createMemorySessionContextStore();
      let evaluations = 0;
      const guardian = await startGuardian({
        port: 0, manifestPath: "policy/manifest.yaml", sessionContextStore: store,
        bridge: { async evaluate() { evaluations++; return { decision: "allow" }; } },
      });
      const session = crypto.randomUUID();
      const otherSession = scenario === "separate-session" ? crypto.randomUUID() : session;
      const ids: string[] = [];
      async function send(agent: string, sid: string, user: string, expected: "allow" | "deny" = "allow") {
        const requestId = crypto.randomUUID();
        ids.push(requestId);
        const response = await fetch(guardian.url, {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: ids.length, method,
            params: { acs_version: "0.1.0", request_id: requestId, timestamp: new Date().toISOString(),
              tenant_id: ids.length === 2 && scenario === "changed-tenant" ? "other" : "tenant-a",
              metadata: { agent_id: agent, session_id: sid,
                user_context: { user_id: user, roles: ids.length === 2 && scenario === "changed-roles" ? ["admin"] : ["reader"], authentication_method: ids.length === 2 && scenario === "changed-auth" ? "other" : "test" } },
              payload: method === "steps/toolCallResult"
                ? { tool: { name: "run_shell" }, exit_status: "success", outputs: [{ value: "synthetic" }] }
                : { tool: { name: "run_shell" }, arguments: { command: { value: "echo synthetic" } } },
            },
          }),
        });
        expect(response.status).toBe(200);
        const body = await response.json() as { result?: { decision?: string } };
        expect(body.result?.decision).toBe(expected);
      }
      try {
        await send("agent-a", session, "user-a");
        await send(scenario === "different-agent" ? "agent-b" : "agent-a", otherSession,
          scenario === "changed-user" ? "user-b" : "user-a",
          scenario === "different-agent" || scenario === "changed-tenant" ? "deny" : "allow");
        const rejected = scenario === "different-agent" || scenario === "changed-tenant";
        expect(evaluations).toBe(rejected ? 1 : 2);
        const original = loadSessionContext(store, session).entries;
        expect(original.map(e => e.request_id)).toEqual(scenario === "separate-session" || rejected ? [ids[0]!] : ids);
        if (scenario === "separate-session") {
          expect(loadSessionContext(store, otherSession).entries.map(e => e.request_id)).toEqual([ids[1]!]);
        } else if (!rejected) {
          expect(original[1]!.prev_hash).toBe(original[0]!.hash);
        }
      } finally { await guardian.close(); }
    });
  }
  }
});

describe("identity binding lifetime", () => {
  it("evicts identity bindings with session state so long-running stores keep accepting sessions", () => {
    const store = createMemorySessionContextStore({ maxSessions: 1, onEvict() {} });
    store.bindIdentity("a", "identity-a");
    store.append("a", { method: "steps/toolCallRequest", request_id: "a", tool_name: "x" });
    store.bindIdentity("b", "identity-b");
    store.append("b", { method: "steps/toolCallRequest", request_id: "b", tool_name: "x" });
    expect(store.context("a").entries).toHaveLength(0);
    // Once its state is evicted, the ID has a new session lifecycle.
    expect(() => store.bindIdentity("a", "new-session-identity")).not.toThrow();
    for (let i = 0; i < 65_540; i++) {
      store.bindIdentity(`session-${i}`, `identity-${i}`);
    }
    expect(() => store.bindIdentity("fresh", "fresh-identity")).not.toThrow();
  });

  it("refuses to adopt pre-existing state with an unknown identity", () => {
    const store = createMemorySessionContextStore();
    store.append("a", { method: "steps/toolCallRequest", request_id: "a", tool_name: "x" });
    expect(() => store.bindIdentity("a", "identity-a")).toThrow("no identity binding");
  });

  it("keeps user context request-scoped and distinguishes tenant absence", () => {
    const params = { metadata: { agent_id: "a", session_id: "s", user_context: { user_id: "alice", roles: ["reader"], authentication_method: "test" } } } as AcsRequestParams;
    const digest = sessionIdentityDigest(params);
    params.metadata.user_context = { user_id: "bob", roles: ["admin"], authentication_method: "other" };
    expect(sessionIdentityDigest(params)).toBe(digest);
    delete params.metadata.user_context;
    expect(sessionIdentityDigest(params)).toBe(digest);
    params.tenant_id = "";
    expect(sessionIdentityDigest(params)).not.toBe(digest);
  });

  it("rejects a competing identity while the first evaluation awaits", async () => {
    const store = createMemorySessionContextStore();
    let entered!: () => void;
    let release!: () => void;
    const started = new Promise<void>(resolve => { entered = resolve; });
    const pending = new Promise<void>(resolve => { release = resolve; });
    let evaluations = 0;
    const guardian = await startGuardian({ port: 0, manifestPath: "policy/manifest.yaml", sessionContextStore: store,
      bridge: { async evaluate() { evaluations++; entered(); await pending; return { decision: "allow" }; } },
    });
    const session = crypto.randomUUID();
    const send = (agent: string, method = "steps/toolCallRequest") => fetch(guardian.url, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: agent, method, params: {
        acs_version: "0.1.0", request_id: crypto.randomUUID(), timestamp: new Date().toISOString(),
        metadata: { agent_id: agent, session_id: session },
        payload: method === "handshake/hello" ? {} : { tool: { name: "run_shell" }, arguments: { command: { value: "echo synthetic" } } },
      } }),
    }).then(response => response.json()) as Promise<any>;
    try {
      expect((await send("a", "handshake/hello")).result).toBeDefined();
      const first = send("a");
      await started;
      const competing = await send("b");
      expect(competing.result.reason_codes).toEqual(["session_identity_mismatch"]);
      const refused = await send("b", "handshake/hello");
      expect(refused.error.code).toBe(-32000);
      expect(evaluations).toBe(1);
      expect(store.context(session).entries).toHaveLength(1);
      release();
      expect((await first).result.decision).toBe("allow");
    } finally { release(); await guardian.close(); }
  });
});

describe("in-flight evaluation lifecycle", () => {
  for (const replacement of ["different-agent", "same-agent", "no-replacement"] as const) {
    it(`does not persist a retired verdict: ${replacement}`, async () => {
      const store = createMemorySessionContextStore({ maxSessions: 1, onEvict() {} });
      let entered!: () => void;
      let release!: () => void;
      const started = new Promise<void>(resolve => { entered = resolve; });
      const pending = new Promise<void>(resolve => { release = resolve; });
      let evaluations = 0;
      const guardian = await startGuardian({
        port: 0, manifestPath: "policy/manifest.yaml", sessionContextStore: store,
        bridge: { async evaluate() {
          if (++evaluations === 1) {
            entered();
            await pending;
            return { decision: "allow", result_labels: ["secret"] };
          }
          return { decision: "allow", result_labels: ["public"] };
        } },
      });
      const session = crypto.randomUUID();
      const other = crypto.randomUUID();
      const send = async (agent: string, sid: string, method = "steps/toolCallRequest") => {
        const response = await fetch(guardian.url, {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: crypto.randomUUID(), method, params: {
            acs_version: "0.1.0", request_id: crypto.randomUUID(), timestamp: new Date().toISOString(),
            metadata: { agent_id: agent, session_id: sid },
            payload: method === "handshake/hello" ? {} : { tool: { name: "run_shell" }, arguments: { command: { value: "echo synthetic" } } },
          } }),
        });
        return await response.json() as { result?: { decision?: string } };
      };
      try {
        const first = send("agent-a", session);
        await started;
        expect((await send("agent-c", other)).result?.decision).toBe("allow");
        expect(store.context(session).entries).toHaveLength(0);
        if (replacement !== "no-replacement") {
          const agent = replacement === "same-agent" ? "agent-a" : "agent-b";
          expect((await send(agent, session)).result?.decision).toBe("allow");
        }
        expect(store.sourceLabels(session)).toEqual(["public"]);
        release();
        expect((await first).result?.decision).toBe("allow");
        expect(store.sourceLabels(session)).toEqual(["public"]);
        expect(store.context(session).entries).toHaveLength(replacement === "no-replacement" ? 0 : 1);
        if (replacement === "no-replacement") {
          expect(store.context(other).entries).toHaveLength(1);
        }
      } finally { release(); await guardian.close(); }
    });
  }

  it("still persists labels when the same lifecycle remains current", async () => {
    const store = createMemorySessionContextStore();
    const guardian = await startGuardian({
      port: 0, manifestPath: "policy/manifest.yaml", sessionContextStore: store,
      bridge: { async evaluate() { return { decision: "allow", result_labels: ["confidential"] }; } },
    });
    const session = crypto.randomUUID();
    try {
      const response = await fetch(guardian.url, {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "steps/toolCallRequest", params: {
          acs_version: "0.1.0", request_id: crypto.randomUUID(), timestamp: new Date().toISOString(),
          metadata: { agent_id: "agent-a", session_id: session },
          payload: { tool: { name: "run_shell" }, arguments: { command: { value: "echo synthetic" } } },
        } }),
      });
      expect((await response.json() as { result?: { decision?: string } }).result?.decision).toBe("allow");
      expect(store.sourceLabels(session)).toEqual(["confidential"]);
    } finally { await guardian.close(); }
  });
});
