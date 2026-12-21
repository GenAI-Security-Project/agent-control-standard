import { describe, expect, it } from "bun:test";
import {
  outcomeMessageOf,
  renderAuditEntry,
  renderDecisionBadge,
  renderEnvelopeLogEntry,
  renderOutcome,
  renderPostureBadge,
  renderRpcError,
  type OutcomeMessage,
  type RenderOptions,
} from "../src/render.ts";
import type { EnvelopeLogEntry } from "../src/tail-envelope-log.ts";

function entry(overrides: Partial<EnvelopeLogEntry>): EnvelopeLogEntry {
  return {
    seq: 3,
    recorded_at: "2026-08-09T12:04:31.221Z",
    direction: "response",
    method: "steps/toolCallRequest",
    rpc_id: 1,
    envelope: {},
    ...overrides,
  };
}

function response(result: Record<string, unknown>): EnvelopeLogEntry {
  return entry({ envelope: { jsonrpc: "2.0", id: 1, result } });
}

/** The message renderEnvelopeLogEntry would build for this envelope-log
 * line, for the badge tests that assert the rendered string end to end.
 * Throws rather than asserting non-null inline, so a line that stopped
 * carrying an outcome fails as itself instead of as a confusing `toBe`
 * diff. */
function messageOf(line: EnvelopeLogEntry): OutcomeMessage {
  const message = outcomeMessageOf(line);
  if (message === null) {
    throw new Error("expected this entry to carry a decision or an error");
  }
  return message;
}

function badgeFor(result: Record<string, unknown>, options?: RenderOptions): string {
  return renderOutcome(messageOf(response(result)), options);
}

describe("outcomeMessageOf -- what the renderers are told about", () => {
  it("has nothing to say about a request", () => {
    expect(outcomeMessageOf(entry({ direction: "request", envelope: { jsonrpc: "2.0", id: 1 } }))).toBeNull();
  });

  it("has nothing to say about a response with no decision -- a ServerHello", () => {
    expect(outcomeMessageOf(response({ negotiated_version: "0.1.0", on_decision_failure: "proceed" }))).toBeNull();
  });

  // The badge is handed ACS fields, not a log row to dig through, so
  // everything it renders is decided here.
  it("narrows the ACS fields the badge renders, and drops the rest of the envelope", () => {
    expect(
      outcomeMessageOf(
        response({
          decision: "deny",
          reason_codes: ["blocked", 7],
          policy_references: [{ policy_id: "agt_stock", rule_id: "blocked" }, "not an object"],
          reasoning: "ignored by the badge",
        }),
      ),
    ).toEqual({
      kind: "decision",
      decision: "deny",
      reason_codes: ["blocked"],
      policy_references: [{ policy_id: "agt_stock", rule_id: "blocked" }],
    });
  });

  it("reports a JSON-RPC error as an error message, with a null code when it is not a number", () => {
    expect(outcomeMessageOf(entry({ envelope: { jsonrpc: "2.0", id: 1, error: { code: "nope" } } }))).toEqual({
      kind: "error",
      code: null,
      message: "",
    });
  });

  // The discriminant is the point: a caller can tell an outcome that IS a
  // decision from one that stood in for the absence of one without
  // inspecting which fields happen to be present.
  it("discriminates a decision from an error, so nothing has to infer which arm it holds", () => {
    expect(outcomeMessageOf(response({ decision: "allow" }))?.kind).toBe("decision");
    expect(outcomeMessageOf(entry({ envelope: { jsonrpc: "2.0", id: 1, error: { code: -32010 } } }))?.kind).toBe(
      "error",
    );
  });
});

describe("renderDecisionBadge", () => {
  // The renderer needs no envelope log at all now: anything that can build
  // the message can use the badge.
  it("renders a message built by hand, with no log entry anywhere in sight", () => {
    expect(renderDecisionBadge({ decision: "deny", reason_codes: [], policy_references: [] })).toBe("● DENY");
  });

  it("badges a deny, with reason_codes and policy_references", () => {
    const badge = badgeFor({
      decision: "deny",
      reason_codes: ["destructive_shell_command_blocked"],
      policy_references: [{ policy_id: "agt_stock", rule_id: "destructive_shell_command_blocked" }],
    });

    expect(badge).toBe(
      "● DENY  reason_codes=[destructive_shell_command_blocked]  " +
        "policy_references=[agt_stock#destructive_shell_command_blocked]",
    );
  });

  it("badges a plain allow", () => {
    expect(badgeFor({ decision: "allow" })).toBe("○ ALLOW");
  });

  // The reason this badge exists: a policy that fired and let the action
  // proceed arrives as an ACS `allow` with a non-empty policy_references,
  // and the badge is what keeps it from being buried.
  //
  // This package carries no policy-runtime vocabulary, so the label says
  // only what ACS itself reports -- not the policy engine's own name for
  // the case -- and the last assertion holds that line.
  it("distinguishes an allow that carries policy_references, without naming a disposition ACS lacks", () => {
    const badge = badgeFor({
      decision: "allow",
      reason_codes: ["drift_detected"],
      policy_references: [{ policy_id: "agt_stock", rule_id: "drift_detected" }],
    });

    expect(badge).toBe(
      "◐ ALLOW (policy fired)  reason_codes=[drift_detected]  policy_references=[agt_stock#drift_detected]",
    );
    expect(badge).not.toBe(badgeFor({ decision: "allow" }));
    expect(badge).not.toContain("warn");
  });

  // Pins current behaviour: ACS's schemas do not require `rule_id` on a
  // policy_reference, so this is a real shape, not a hypothetical one.
  // Dropping to the bare policy_id here is a deliberate degradation, not a
  // bug -- this test exists so a future change to it is a decision, not an
  // accident.
  it("renders a policy_reference with no rule_id as the bare policy_id", () => {
    const badge = badgeFor({ decision: "deny", policy_references: [{ policy_id: "agt_stock" }] });

    expect(badge).toBe("● DENY  policy_references=[agt_stock]");
  });

  it("badges modify, ask, and defer", () => {
    expect(badgeFor({ decision: "modify" })).toBe("◆ MODIFY");
    expect(badgeFor({ decision: "ask" })).toBe("◆ ASK");
    expect(badgeFor({ decision: "defer" })).toBe("◆ DEFER");
  });

  // Renders through `renderOutcome`, which is what the stream renderer
  // calls: an error reaches `renderRpcError`, never the decision badge.
  // `renderDecisionBadge` cannot be handed one at all -- `DecisionMessage`
  // has no error arm to pass it.
  it("renders a JSON-RPC error as an error, not as a decision badge", () => {
    const line = renderOutcome(
      messageOf(entry({ envelope: { jsonrpc: "2.0", id: 1, error: { code: -32010, message: "ACS envelope failed" } } })),
    );

    expect(line).toBe("✖ ERROR -32010  ACS envelope failed");
  });

  // Pins the fallback the old renderer had inline: a code that is not a
  // number reaches the message as null and still renders as `?`.
  it("renders an error whose code is not a number", () => {
    expect(renderRpcError({ code: null, message: "unreadable" })).toBe("✖ ERROR ?  unreadable");
  });

  it("emits ANSI only when colour is asked for", () => {
    const plain = badgeFor({ decision: "deny" }, { color: false });
    const coloured = badgeFor({ decision: "deny" }, { color: true });

    expect(plain).toBe("● DENY");
    expect(coloured).toContain("\u001b[");
    expect(coloured).toContain("DENY");
  });

  // With color:true, painting only the glyph and decision label would make
  // a coloured badge read as one coloured half and one plain half. The
  // appended segments are painted dim so the whole badge reads as one unit;
  // color:false stays byte-identical to the exact-string tests above.
  it("paints the appended reason_codes/policy_references segments dim when coloured", () => {
    const coloured = badgeFor(
      {
        decision: "deny",
        reason_codes: ["destructive_shell_command_blocked"],
        policy_references: [{ policy_id: "agt_stock", rule_id: "destructive_shell_command_blocked" }],
      },
      { color: true },
    );

    expect(coloured).toContain("\u001b[2mreason_codes=[destructive_shell_command_blocked]\u001b[0m");
    expect(coloured).toContain("\u001b[2mpolicy_references=[agt_stock#destructive_shell_command_blocked]\u001b[0m");
  });
});

describe("renderEnvelopeLogEntry", () => {
  it("labels a finding so it reads apart from the request and response it concerns", () => {
    const rendered = renderEnvelopeLogEntry(
      entry({
        direction: "finding",
        seq: 2,
        method: "steps/toolCallResult",
        envelope: { finding: "request_id_ref_unresolved", request_id_ref: "6b1f2c9e-4d7a-4e3b-8a51-9c0d2e7f1a36" },
      }),
    );

    expect(rendered.split("\n")[0]).toBe("── #2  12:04:31.221  ! FINDING   steps/toolCallResult  id=1");
    expect(rendered).toContain('"finding": "request_id_ref_unresolved"');
    expect(rendered).not.toContain("●");
  });

  it("renders a request as a header line plus pretty JSON, with no badge", () => {
    const rendered = renderEnvelopeLogEntry(
      entry({
        direction: "request",
        seq: 1,
        envelope: { jsonrpc: "2.0", method: "steps/toolCallRequest", id: 1 },
      }),
    );

    expect(rendered.split("\n")[0]).toBe("── #1  12:04:31.221  → REQUEST   steps/toolCallRequest  id=1");
    expect(rendered).toContain('"jsonrpc": "2.0"');
    expect(rendered).not.toContain("●");
  });

  it("renders a response as a header line, a badge line, then pretty JSON", () => {
    const rendered = renderEnvelopeLogEntry(response({ decision: "deny", reason_codes: ["blocked"] }));
    const lines = rendered.split("\n");

    expect(lines[0]).toBe("── #3  12:04:31.221  ← RESPONSE  steps/toolCallRequest  id=1");
    expect(lines[1]).toBe("● DENY  reason_codes=[blocked]");
    expect(lines[2]).toBe("{");
  });

  it("labels an unpaired response -- the malformed-body case -- without an id or a method", () => {
    const rendered = renderEnvelopeLogEntry(
      entry({ method: null, rpc_id: null, envelope: { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } } }),
    );

    expect(rendered.split("\n")[0]).toBe("── #3  12:04:31.221  ← RESPONSE  (no method)  (unpaired)");
  });

  // What this checks is that the JSON *value* round trips: nothing stripped,
  // nothing reordered, only whitespace reshaped. Not that the bytes round trip
  // -- the envelope log stores the value the Guardian parsed, not the bytes
  // the host sent.
  it("changes nothing but whitespace -- the envelope value round trips through the renderer", () => {
    const envelope = { jsonrpc: "2.0", id: 1, result: { decision: "allow", nested: { deep: [1, 2] } } };
    const rendered = renderEnvelopeLogEntry(entry({ envelope }));
    const jsonStart = rendered.indexOf("{");

    expect(JSON.parse(rendered.slice(jsonStart))).toEqual(envelope);
  });

  // `isEnvelopeLogEntryShape` deliberately does not constrain `envelope`, so
  // a hand-written or truncated log line reaches the renderer with the key
  // missing entirely. `JSON.stringify(undefined)` returns `undefined`,
  // which `join` would coerce into a blank line indistinguishable from a
  // real empty body.
  it("marks an entry whose envelope key is absent, instead of emitting a blank body", () => {
    const withoutEnvelope = {
      seq: 3,
      recorded_at: "2026-08-09T12:04:31.221Z",
      direction: "response",
      method: "steps/toolCallRequest",
      rpc_id: 1,
    } as unknown as EnvelopeLogEntry;

    const lines = renderEnvelopeLogEntry(withoutEnvelope).split("\n");

    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe("── #3  12:04:31.221  ← RESPONSE  steps/toolCallRequest  id=1");
    expect(lines[1]).toBe("(no envelope recorded)");
  });
});

describe("renderPostureBadge", () => {
  it("shows the last observed posture and a zero count before anything fails", () => {
    expect(renderPostureBadge({ posture: "proceed", proceeds: 0, unenforced: 0 }, { color: false }))
      .toBe("last_observed_posture=proceed  fail-open proceeds=0  unenforced=0");
  });

  // The number that matters. A fail-open bypass is invisible unless something
  // counts it, and §6.4 exists because it must not be invisible.
  it("counts audited fail-open proceeds", () => {
    expect(renderPostureBadge({ posture: "proceed", proceeds: 3, unenforced: 0 }, { color: false }))
      .toBe("last_observed_posture=proceed  fail-open proceeds=3  unenforced=0");
  });

  // A label of "posture=(not negotiated)" would be false in the healthiest
  // case there is -- a session that negotiated `deny` and had zero delivery
  // failures writes no audit entry at all, so the badge would say "not
  // negotiated" forever while the negotiated value sat in the session
  // store. The badge reports what it can actually see: the last posture
  // observed in the audit log, and its absence.
  it("says nothing has been observed yet, rather than claiming nothing was negotiated", () => {
    const badge = renderPostureBadge({ posture: null, proceeds: 0, unenforced: 0 }, { color: false });
    expect(badge).toBe("last_observed_posture=(none observed)  fail-open proceeds=0  unenforced=0");
    expect(badge).not.toContain("negotiated");
  });

  it("paints a non-zero proceed count as a warning and zero as clean", () => {
    expect(renderPostureBadge({ posture: "proceed", proceeds: 1, unenforced: 0 }, { color: true })).toContain(String.fromCharCode(27) + "[33m");
    expect(renderPostureBadge({ posture: "proceed", proceeds: 0, unenforced: 0 }, { color: true })).not.toContain(String.fromCharCode(27) + "[33m");
  });

  // Under `deny` a deny the host could not carry out (#568) leaves the proceed
  // count at zero, so a badge without this number would read clean while the
  // agent received the output. Counted apart, because it is not a fail-open.
  it("counts unenforced denies apart from proceeds, and paints a non-zero count as a warning", () => {
    expect(renderPostureBadge({ posture: "deny", proceeds: 0, unenforced: 2 }, { color: false }))
      .toBe("last_observed_posture=deny  fail-open proceeds=0  unenforced=2");
    expect(renderPostureBadge({ posture: "deny", proceeds: 0, unenforced: 1 }, { color: true })).toContain(String.fromCharCode(27) + "[33m");
    expect(renderPostureBadge({ posture: "deny", proceeds: 0, unenforced: 0 }, { color: true })).not.toContain(String.fromCharCode(27) + "[33m");
  });

  it("paints the deny posture distinctly from proceed", () => {
    const deny = renderPostureBadge({ posture: "deny", proceeds: 0, unenforced: 0 }, { color: true });
    const proceed = renderPostureBadge({ posture: "proceed", proceeds: 0, unenforced: 0 }, { color: true });
    expect(deny).not.toBe(proceed);
  });

  it("is byte-identical with color off, whatever the state", () => {
    for (const posture of ["proceed", "deny", null] as const) {
      for (const proceeds of [0, 1, 42]) {
        const out = renderPostureBadge({ posture, proceeds, unenforced: 0 }, { color: false });
        expect(out).not.toContain(String.fromCharCode(27));
      }
    }
  });
});

describe("renderAuditEntry", () => {
  it("renders a proceeded entry with the failure that caused it", () => {
    const line = renderAuditEntry(
      {
        seq: 1,
        recorded_at: "2026-08-10T12:00:00.000Z",
        session_id: "sess-1",
        method: "steps/toolCallRequest",
        rpc_id: "req-1",
        posture: "proceed",
        posture_source: "negotiated",
        outcome: "proceeded",
        failure: { kind: "timeout", message: "no response within 5000ms" },
      },
      { color: false },
    );
    expect(line).toContain("PROCEEDED");
    expect(line).toContain("steps/toolCallRequest");
    expect(line).toContain("timeout");
  });

  it("renders a blocked entry distinctly", () => {
    const line = renderAuditEntry(
      { seq: 2, recorded_at: "2026-08-10T12:00:01.000Z", session_id: "s", method: "m", rpc_id: null,
        posture: "deny", posture_source: "negotiated", outcome: "blocked",
        failure: { kind: "transport", message: "gone" } },
      { color: false },
    );
    expect(line).toContain("BLOCKED");
  });

  // The deny was not carried out and the agent received the output (#568), so
  // the line must not read as a block.
  it("renders an unenforced entry under its own label, never as blocked", () => {
    const line = renderAuditEntry(
      { seq: 3, recorded_at: "2026-08-10T12:00:02.000Z", session_id: "s", method: null, rpc_id: null,
        posture: "deny", posture_source: "negotiated", outcome: "unenforced",
        failure: { kind: "host_configuration", message: "no value at the output leaf" }, tool: "Read" },
      { color: false },
    );
    expect(line).toContain("UNENFORCED");
    expect(line).toContain('unenforced="Read":');
    expect(line).not.toContain("BLOCKED");
    expect(line).toContain("posture=deny/negotiated");
    expect(line).toContain("failure=host_configuration");
  });

  const postureEntry = { seq: 5, recorded_at: "2026-08-10T12:00:04.000Z", session_id: "s", method: null, rpc_id: null,
    posture: "deny", posture_source: "negotiated", failure: { kind: "host_configuration", message: "x" } } as const;
  const render = (rest: object): string => renderAuditEntry({ ...postureEntry, ...rest } as Parameters<typeof renderAuditEntry>[0], { color: false });
  const labelLine = (labels: object): string => render({ outcome: "blocked", ...labels }).split("\n")[1] ?? "";

  // With no request built the header reads `(no method)`. The host's own names
  // for the call are what an operator pairs the entry by (#568). Some rows are
  // a tool label made to look like a tool and an id. Others differ from `Read`,
  // or from no label, by a character that the quotes and the escapes show. The
  // backslash row is the text of an escape, which must not print as the escape.
  it("prints the tool and the call id as two named, quoted fields", () => {
    const zeroWidthSpace = String.fromCodePoint(0x200b);
    const backslash = String.fromCodePoint(0x5c);
    const rows: [object, string][] = [
      [{ tool: "Read", call_id: "toolu_01" }, 'tool="Read" call_id="toolu_01"'],
      [{ tool: "Read toolu_01" }, 'tool="Read toolu_01"'],
      [{ tool: 'Read" call_id="toolu_01' }, 'tool="Read\\u0022 call_id=\\u0022toolu_01"'],
      [{ tool: "Read" }, 'tool="Read"'],
      [{ call_id: "toolu_01" }, 'call_id="toolu_01"'],
      [{ tool: "" }, 'tool=""'],
      [{ call_id: "" }, 'call_id=""'],
      [{ tool: "Read" + zeroWidthSpace }, 'tool="Read\\u200b"'],
      [{ tool: String.fromCodePoint(0x202e) + "Read" }, 'tool="\\u202eRead"'],
      [{ tool: " Read" }, 'tool=" Read"'],
      [{ tool: zeroWidthSpace }, 'tool="\\u200b"'],
      [{ tool: "Read" + backslash + "u200b" }, 'tool="Read\\u005cu200b"'],
    ];
    for (const [labels, line] of rows) {
      expect(labelLine(labels)).toBe(line);
    }
  });

  // A line break or a terminal control character in a value read from the log
  // would start what looks like another entry. An empty label is still a label
  // the log has. A missing or null one prints no field, and reads as unknown
  // on the unenforced line.
  it("prints every label on one line, an empty one too, and no field for a missing one", () => {
    expect(labelLine({ tool: "Re\nad", call_id: "a\u001bEb" })).toBe('tool="Re\\u000aad" call_id="a\\u001bEb"');
    expect(labelLine({ tool: "\n", call_id: "toolu_01" })).toBe('tool="\\u000a" call_id="toolu_01"');
    expect(render({ outcome: "unenforced", tool: "Re\nad", call_id: "c" })).toContain('unenforced="Re\\u000aad":');
    expect(render({ outcome: "unenforced", tool: "" })).toContain('unenforced="":');
    expect(render({ outcome: "unenforced", tool: null })).toContain("unenforced=(unknown tool):");
    expect(render({ outcome: "unenforced" })).toContain("unenforced=(unknown tool):");
    const unnamed = render({ outcome: "blocked", tool: null, call_id: null });
    expect(unnamed).not.toContain("tool=");
    expect(unnamed).not.toContain("call_id=");
  });

  // Every code point, lone surrogates included, in blocks of 4096, at the three
  // places a label prints: the tool, the call id and the unenforced line. A
  // quoted text is printable ASCII with no quote and no backslash but the one
  // of an escape, so it always parses, and a block that prints anything else is
  // named. Measured with Bun 1.4.5 on 2 CPUs: 1.72 s and 1.85 s inside the
  // full suite. The limit is for a slower runner.
  it("prints any label in printable ASCII, and the quoted text reads back as the label", () => {
    const quotedText = /"(?:[\x20\x21\x23-\x5b\x5d-\x7e]|\\u[0-9a-f]{4})*"/.source;
    const labelLineShape = new RegExp(`^tool=(${quotedText}) call_id=(${quotedText})$`);
    const unenforcedLineShape = new RegExp(`^unenforced=(${quotedText}): the deny `);
    const wrong: string[] = [];
    for (let start = 0; start <= 0x10ffff; start += 0x1000) {
      const label = String.fromCodePoint(...Array.from({ length: 0x1000 }, (_, offset) => start + offset));
      const unenforcedLine = render({ outcome: "unenforced", tool: label }).split("\n")[1] ?? "";
      const printed = [
        ...(labelLineShape.exec(labelLine({ tool: label, call_id: label })) ?? []).slice(1),
        ...(unenforcedLineShape.exec(unenforcedLine) ?? []).slice(1),
      ];
      if (printed.length !== 3 || printed.some((text) => JSON.parse(text) !== label)) {
        wrong.push(`U+${start.toString(16)}`);
      }
    }
    expect(wrong).toEqual([]);
  }, 30_000);

  // The unenforced line names the tool, so the line under it names only the id.
  it("prints an unenforced entry's tool on its own line and the call id under it", () => {
    expect(render({ outcome: "unenforced", tool: "Read", call_id: "toolu_01" }).split("\n").slice(1)).toEqual([
      'unenforced="Read": the deny could not be carried out, and the agent received the output',
      'call_id="toolu_01"',
      "failure=host_configuration: x",
    ]);
  });

  // Rendering `method` verbatim from the entry would print a host's event
  // name at runtime: the writer puts its own hook event name there when no
  // request was ever built, and this package's whole claim is that it
  // names no host, even though the grep gate over its own source would
  // stay green. It reads null instead, and this is the fallback.
  it("labels an entry with no ACS method rather than printing whatever was in the field", () => {
    const line = renderAuditEntry(
      { seq: 1, recorded_at: "2026-08-10T12:00:00.000Z", session_id: "s", method: null, rpc_id: null,
        posture: "proceed", posture_source: "default", outcome: "proceeded",
        failure: { kind: "host_configuration", message: "no entry for this hook" } },
      { color: false },
    );
    expect(line).toContain("(no method)");
    expect(line).not.toContain("null");
  });

  it("renders a session_failure on its own labelled line, and nothing when absent", () => {
    const base = {
      seq: 1,
      recorded_at: "2026-08-10T12:00:00.000Z",
      session_id: "s",
      method: "steps/toolCallRequest",
      rpc_id: null,
      posture: "proceed",
      posture_source: "default",
      outcome: "proceeded",
      failure: { kind: "timeout", message: "no response within 5000ms" },
    } as const;

    const withSessionFailure = renderAuditEntry(
      { ...base, session_failure: { kind: "session_config_unstored", message: "EACCES: permission denied" } },
      { color: false },
    );
    expect(withSessionFailure.split("\n")).toHaveLength(3);
    expect(withSessionFailure).toContain("session_failure=session_config_unstored: EACCES: permission denied");
    // The step's own failure is still reported as the step's own.
    expect(withSessionFailure).toContain("failure=timeout: no response within 5000ms");

    expect(renderAuditEntry(base, { color: false }).split("\n")).toHaveLength(2);
  });

  // The third outcome, and the two things that must NOT appear on its line:
  // a posture (none was consulted -- printing this session's declared one
  // would read as "the deployment chose to proceed") and a failure (nothing
  // failed; the hookmap asked for the skip).
  it("renders an ungoverned entry with the tool and the list that declined it, and no posture", () => {
    const line = renderAuditEntry(
      {
        seq: 3,
        recorded_at: "2026-08-10T12:00:02.000Z",
        session_id: "sess-1",
        method: "steps/toolCallResult",
        rpc_id: null,
        outcome: "ungoverned",
        ungoverned: { tool: "read", tools: ["bash"] },
      },
      { color: false },
    );
    expect(line).toContain("UNGOVERNED");
    expect(line).toContain("steps/toolCallResult");
    expect(line).toContain("ungoverned=read: not in this gate's tools [bash]");
    expect(line).not.toContain("posture=");
    expect(line).not.toContain("failure=");
    // Header plus the one explanatory line, the same two-line shape a
    // posture-resolved entry with no session failure renders as.
    expect(line.split("\n")).toHaveLength(2);
  });

  // A gate whose entry declares no `tools` list never skips, so an empty list
  // reaches this renderer only from a hand-built or corrupted line. `[]`
  // would render as `[]` and read as a list that names nothing, which is
  // true but says nothing; `(none)` says it out loud.
  it("names an empty tools list rather than rendering an empty bracket", () => {
    const line = renderAuditEntry(
      {
        seq: 1,
        recorded_at: "2026-08-10T12:00:00.000Z",
        session_id: "s",
        method: null,
        rpc_id: null,
        outcome: "ungoverned",
        ungoverned: { tool: "read", tools: [] },
      },
      { color: false },
    );
    expect(line).toContain("[(none)]");
    expect(line).toContain("(no method)");
  });
});
