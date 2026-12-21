# Architecture

## What the Guardian is made of

The Guardian is the core. It implements the ACS rules: the handshake, signature
checks, replay protection, session ordering, the hash chain, the nineteen hooks
and wrapped MCP. Everything ACS leaves open sits behind four
interfaces, which are also the extension points.

```mermaid
flowchart LR
    Codex["Codex"] -->|runs| CH["acs-codex-hook"]
    OpenCode["OpenCode"] -->|"plugin acs.ts runs"| OH["acs-opencode-hook"]
    CH --> HA["hostadapter.Client, sending through observedagent.Client"]
    OH --> HA
    HA -->|"POST /acs, signed request"| G["guardian.Guardian"]
    G -.->|"signed decision"| HA
    Hosts["Claude Code, Cursor or NAT"] -->|"hook or middleware"| PA["reference adapters in adapters/"]
    PA -->|"POST /acs, signed request"| G
    G -.->|"signed decision"| PA
    G --> S["Signer"]
    G --> SC["SessionContextStore"]
    G --> AL["AuditLog"]
    G --> PE["PolicyEngine"]
```

Solid arrows are calls. The dashed arrows are the signed decisions coming back. The Python reference adapters reach the same endpoint with no Go code of their own, as [Run with the reference adapters](adapters.md) describes.

### The four interfaces

| Interface | Declared in | What ACS leaves open | Implementation in this module |
| --- | --- | --- | --- |
| `PolicyEngine` | [`guardian/policy_engine.go`](../guardian/policy_engine.go) | The policy decision (§12.1). | `agtbridge.Engine`, deciding with AGT's runtime library |
| `Signer` | [`guardian/signer.go`](../guardian/signer.go) | Keys and signatures (§10). | `guardian.HMACSigner`, HMAC-SHA256 |
| `SessionContextStore` | [`guardian/session_context_store.go`](../guardian/session_context_store.go) | Where session state and its hash chain live (§8). | `guardian.MemorySessionContextStore`, bounded and in memory |
| `AuditLog` | [`guardian/audit_log.go`](../guardian/audit_log.go) | Where the audit records go. | `guardian.JSONLAuditLog`, JSONL files |

Your own implementation can replace any of them without changing the core. The Guardian
package does not depend on AGT: `agtbridge` is the engine the standalone command
plugs in. [Extend the Guardian](extending.md) lists what your own implementation of each interface must do.

### How AGT is used

The default Go Guardian build decides with AGT's runtime itself. AGT ships that
runtime as a Rust library with a C ABI and no Go binding, so the AGT evaluator
loads the library into the Guardian process and calls it through cgo. The
TypeScript reference reaches the same crate version through AGT's Node package.

`agtbridge.Engine` holds one projection and one evaluator. The projection is
what a host does around AGT: it keeps the session's labels, assembles the
snapshot, supplies the `egress` annotator and turns each verdict into an ACS
decision through `mapping.yaml`. The evaluator runs AGT's policy for that
snapshot. `policy.evaluator` selects it:

| Evaluator | Package | What decides | Build |
| --- | --- | --- | --- |
| `agt` | [`agtbridge/agteval`](../agtbridge/agteval/) | AGT's runtime library at the commit [`agt-native.lock`](../agt-native.lock) pins, the same commit `../agt/agt.lock` pins for the policy bundle. At that commit AGT runs each Rego decision in the `opa` program. | cgo and the `agteval` build tag. `make agt-native` builds the library and fetches OPA. Platform toolchains are listed in [Build and package](building.md). |

```mermaid
flowchart LR
    G[guardian.Guardian] --> E[agtbridge.Engine]
    E --> A[agteval.Evaluator]
    A -->|C ABI| L[AGT runtime library]
    L --> O[opa]
    L -->|annotator callback| X[agtbridge.AnnotateEgress]
```

A call into the library cannot be interrupted. When the decision timeout ends
first, the Guardian answers DENY and keeps the call's place among
`limits.max_engine_calls` until it returns. The one runtime handle serves every
call and is never freed. A program that imports `guardian` or `agtbridge` links
no native library unless it imports `agtbridge/agteval`.

### What the policy receives

AGT gives the policy `{intervention_point, policy_target, snapshot, annotations, tool}`.
The bridge builds `snapshot` (`agtbridge/snapshot.go`) for two steps:
`steps/toolCallRequest` at `pre_tool_call` and `steps/toolCallResult` at
`post_tool_call`. A member is present only when the request carries its source.

| Snapshot member | Source in the ACS request | Request | Result |
| --- | --- | --- | --- |
| `envelope.agent.id` | `params.metadata.agent_id` | yes | yes |
| `envelope.agent.name` | `params.metadata.agent_name` | yes | yes |
| `envelope.session.id` | `params.metadata.session_id` | yes | yes |
| `envelope.intervention_point` | the method | yes | yes |
| `envelope.timestamp` | `params.timestamp` | yes | yes |
| `envelope.tenant.id` | `params.tenant_id` | yes | yes |
| `envelope.budgets` | zero counters, as in the TypeScript Guardian | yes | yes |
| `tool_call.name` | `payload.tool.name`, after `policy.tool_aliases` | yes | yes |
| `tool_call.version`, `tool_call.provider` | `payload.tool.version`, `payload.tool.provider` | yes | yes |
| `tool_call.args.<name>` | `payload.arguments.<name>.value` | yes | no |
| `tool_call.args.acs_policy_target` | the argument that `mapping.yaml` names as the policy target; absent when `mapping.yaml` names no argument for the tool | yes | no |
| `tool_call.provenance.<name>` | `payload.arguments.<name>.provenance` | yes | no |
| `tool_call.id` | `params.request_id` | yes | no |
| `tool_call.raw_command` | `payload.raw_command`, or `""` | yes | no |
| `tool_call.operation`, `tool_call.capability`, `tool_call.intent` | `payload.operation`, `payload.capability`, `payload.intent` | yes | no |
| `tool_result.outputs[i].value`, `tool_result.outputs[i].provenance` | `payload.outputs[i].value`, `payload.outputs[i].provenance` | no | yes |
| `tool_result.exit_status`, `tool_result.duration_ms`, `tool_result.operation`, `tool_result.request_id_ref` | the same members of `payload` | no | yes |
| `input.ifc.source_labels` | the labels earlier verdicts returned, kept in the session's policy state | yes | yes |
| `actor` | `params.metadata.user_context` | yes | yes |
| `metadata` | `turn_id`, `parent_turn_id`, `session_state`, `environment`, `platform`, `platform_version` of `params.metadata` | yes | yes |
| `intent` | the session's Intent | yes | yes |

Not sent:

| ACS member | Reason |
| --- | --- |
| the session's `entries` and `chain_hash` | They grow with every step, and AGT refuses a snapshot over 1 MiB (`max_snapshot_bytes`). AGT carries only `result_labels` between steps; an engine that needs more history keeps it in `PolicyDecision.State`. |
| `jsonrpc`, `id`, `params.acs_version`, `params.nonce`, `params.signature` | The Guardian checks them before the policy runs. |

The names follow AGT's snapshot specification (`AGT-SNAPSHOT-1.0.md` §1,
`snapshot-contract.md`). Where AGT has no name, the member keeps its ACS name.
Every other step is recorded and allowed without AGT: the bridge assembles no
snapshot for it.

## How a request moves through the Guardian

Every participant and call on these diagrams is a type or method in this module.

### The store calls on these diagrams

| Call | Why |
| --- | --- |
| `Lock` | Only one step of a session runs at a time, across every Guardian sharing the store, until `release`. |
| `Load` | Reads the session while it is locked, so it cannot change underneath. |
| `Negotiate` | Saves a new session's handshake terms. |
| `Append` | Records the step in the chain before it is decided, and rejects a repeated request. |
| `SkillApproved` | Tells whether a skill with this digest was approved at registration. |
| `Conclude` | Keeps what the decision leaves for later steps. Skipped when there is nothing to keep. |

### The handshake

Every session starts with `handshake/hello`. The PolicyEngine is not asked.

```mermaid
sequenceDiagram
    participant OA as observedagent.Client
    participant G as guardian.Guardian
    participant AL as AuditLog
    participant S as Signer
    participant SC as SessionContextStore
    OA->>G: handshake/hello with a ClientHello
    G->>AL: Envelope(inbound)
    G->>S: Verify
    G->>SC: Lock
    G->>SC: Load
    alt no session yet
        Note over G: negotiates the terms from the ClientHello and its own offer
        G->>SC: Negotiate: save the ClientHello and the ServerHello
    else the session exists
        Note over G: the same ClientHello, key and agent get the saved ServerHello back, anything else is refused
    end
    G->>SC: release
    G->>S: Sign
    G->>AL: Envelope(outbound)
    G-->>OA: ServerHello
```

### One step, in order

Every step takes the same path, in four stages.

```mermaid
sequenceDiagram
    participant OA as observedagent.Client
    participant G as guardian.Guardian
    participant AL as AuditLog
    participant S as Signer
    participant SC as SessionContextStore
    participant PE as PolicyEngine
    rect rgba(128, 128, 128, 0.08)
    Note over OA,S: A. Receive and authenticate
    OA->>G: signed request
    G->>AL: Envelope(inbound)
    G->>S: Verify
    end
    rect rgba(128, 128, 128, 0.16)
    Note over G,SC: B. Take the session
    G->>SC: Lock
    G->>SC: Load
    end
    rect rgba(128, 128, 128, 0.08)
    Note over G,PE: C. Record and decide
    Note over G: ACS rules that deny without the policy, see below
    G->>SC: Append
    opt a toolCallResult names an unknown request_id_ref
        G->>AL: RequiredEvent
    end
    opt no ACS rule denied the step
        G->>PE: Decide
        PE-->>G: PolicyDecision
    end
    opt the Guardian substitutes a MODIFY (§6.5) or an ASK (§9.2)
        G->>AL: RequiredEvent
        Note over G: not written in time: DENY audit_unavailable
    end
    opt the decision leaves something to keep
        G->>SC: Conclude
    end
    G->>SC: release
    end
    rect rgba(128, 128, 128, 0.16)
    Note over OA,S: D. Answer
    G->>S: Sign
    G->>AL: Envelope(outbound)
    G-->>OA: signed decision
    end
```

### ACS rules that deny without the policy

```mermaid
flowchart LR
    A["before Append"] --> B{"Intent differs from<br/>the one set earlier?"}
    B -->|no| C{"chain_hash differs from<br/>the session head?"}
    C -->|no| D{"skillLoad without an<br/>approved skillRegister?"}
    D -->|no| M{"wrapped tools/call: a request under an open id,<br/>a response to no open call, or a request<br/>larger than the record's limit by itself?"}
    M -->|no| E["Append, then Decide"]
    B -->|yes| X["DENY intent_mismatch"]
    C -->|yes| Y["DENY chain_mismatch"]
    D -->|yes| Z["DENY skill_unverifiable"]
    M -->|yes| W["DENY mcp_call_pending,<br/>mcp_call_not_open or<br/>policy_state_too_large"]
    X & Y & Z & W --> F["Append, no Decide"]
```

Three more steps get their own handling: `steps/sessionEnd` closes the session, a
`steps/postCompact` summary has its lineage checked, and a `protocols/MCP/*` message is
checked by the MCP handler.

### The skill scenario

```mermaid
sequenceDiagram
    participant OA as observedagent.Client
    participant G as guardian.Guardian
    participant SC as SessionContextStore
    participant PE as PolicyEngine
    Note over OA,PE: Install the skill, once
    OA->>G: steps/skillRegister(skill_id, digest)
    G->>PE: Decide
    PE-->>G: ALLOW or DENY
    opt ALLOW
        G->>SC: Conclude: save the approval of skill_id and digest
    end
    G-->>OA: ALLOW or DENY
    Note over OA,PE: Load the skill, in this or any later session
    OA->>G: steps/skillLoad(skill_id, digest)
    G->>SC: SkillApproved(skill_id, digest)
    alt approved
        G->>PE: Decide
        PE-->>G: ALLOW or DENY
        G-->>OA: ALLOW or DENY
    else not approved
        G-->>OA: DENY skill_unverifiable
    end
```

### The ASK scenario

```mermaid
sequenceDiagram
    participant OA as observedagent.Client
    participant G as guardian.Guardian
    participant SC as SessionContextStore
    participant PE as PolicyEngine
    OA->>G: step A
    G->>PE: Decide
    PE-->>G: ASK
    G->>SC: Conclude: step A waits for an answer
    G-->>OA: ASK
    Note over PE: learns the approver's answer by its own means, or from step B
    OA->>G: step B, later
    G->>PE: Decide
    PE-->>G: decision with a Grant that answers step A
    G->>SC: Append(intent_extension), when the Grant covers the rest of the session
    G-->>OA: decision
```

ACS v0.1.0 defines no wire method for the approver's answer.

### The DEFER scenario

```mermaid
sequenceDiagram
    participant OA as observedagent.Client
    participant G as guardian.Guardian
    participant SC as SessionContextStore
    participant PE as PolicyEngine
    OA->>G: step A
    G->>PE: Decide
    PE-->>G: DEFER
    G->>SC: Conclude: count one more deferral in the session
    G-->>OA: DEFER
    Note over PE: resolves the deferred case by its own means
    Note over OA: waits, then sends the same action again
    OA->>G: step B, later
    G->>PE: Decide
    PE-->>G: final decision
    G-->>OA: final decision
```

ACS v0.1.0 defines no way to tell the Observed Agent that a DEFER is resolved, so the
Observed Agent sends the action again. An engine that has not resolved the case answers DEFER again. A
session gets at most `MaxDeferrals` DEFER answers, 3 by default; the next one is DENY
`deferral_bound_exceeded`.

### Calls by method

| Method | `AuditLog` | `Signer` | `SessionContextStore` | `PolicyEngine` |
| --- | --- | --- | --- | --- |
| `handshake/hello` | both envelopes | `Verify`, `Sign` | `Lock`, `Load`, `Negotiate`; `Reserve` for a repeated handshake | `Policy()` only, read once at `guardian.New` |
| a native hook, `protocols/MCP/*` | both envelopes, events; `RequiredEvent` for a substitution or an unresolved `request_id_ref` | `Verify`, `Sign` | `Lock`, `Load`, `Append`; `Reserve` after sessionEnd; `Conclude`, `SkillApproved` as the step needs | `Decide` |
| `system/ping` | both envelopes | `Verify` and `Sign` only when the ping is signed | none | none |

- Sessions run in parallel. No interface calls another, and none calls the Guardian.
- The store keeps the negotiated `ServerHello`.
  - Every replica uses it for the session's timeout, timestamp window, negotiated methods,
    version and approver types.
  - A replica with a different configuration applies it to new sessions only.
- Once a step is authenticated and names a negotiated method, every store, engine and
  internal failure is answered with a signed DENY.
  - An error would leave the Observed Agent to its failure posture, which proceeds by
    default.
  - The failure's detail goes to the `AuditLog` as a `failure` event; the wire carries a
    fixed message.
  - If the `Signer` itself cannot sign, the Guardian can only return an unsigned internal
    error.

## Read the code in this order

1. **Types and interfaces.** [`acs/`](../acs/) holds the ACS wire types: envelopes,
   the handshake, decisions, hook payloads and SessionContext objects. The four
   interface files are in [the table above](#the-four-interfaces).
2. **The built-in implementations.**
   [`guardian/hmac_signer.go`](../guardian/hmac_signer.go) signs the canonical form
   built in [`internal/jcs/`](../internal/jcs/) and
   [`internal/envelope/`](../internal/envelope/); [canonical form](canonical-form.md)
   explains the bytes.
   [`guardian/memory_session_context_store.go`](../guardian/memory_session_context_store.go)
   keeps sessions and the hash chain from [`internal/chain/`](../internal/chain/), and
   [`guardian/guardiantest/`](../guardian/guardiantest/) is the test suite any store
   must pass. [`guardian/jsonl_audit_log.go`](../guardian/jsonl_audit_log.go) writes
   audit records.
3. **The core.** `Guardian.answer` in [`guardian/guardian.go`](../guardian/guardian.go)
   validates, authenticates and routes each request. `handshake` and `step` in
   [`guardian/step.go`](../guardian/step.go) take it to a signed answer;
   [one step, in order](#one-step-in-order) draws the same path.
   [`guardian/mcp_calls.go`](../guardian/mcp_calls.go) keeps the record of a session's
   open wrapped MCP `tools/call`s and the rules by which a step opens and closes them.
   The helpers: [`internal/schema/`](../internal/schema/) validates against the
   specification's schemas, [`internal/handshake/`](../internal/handshake/) negotiates
   the session, [`internal/method/`](../internal/method/) routes the nineteen hooks,
   [`internal/disposition/`](../internal/disposition/) checks each decision and
   [`internal/mcp/`](../internal/mcp/) reads wrapped MCP messages.
   [`cmd/guardian/`](../cmd/guardian/) is the standalone program around the core.
4. **The AGT engine.** [`agtbridge/`](../agtbridge/) with its evaluator,
   [`agtbridge/agteval/`](../agtbridge/agteval/), described in
   [how AGT is used](#how-agt-is-used).
5. **The Observed Agent side.** [`internal/observedagent/`](../internal/observedagent/) is the
   bundled Observed Agent client: it signs requests and checks answers, and the
   tests drive the Guardian through it.
   [`internal/hostadapter/`](../internal/hostadapter/) builds a host integration on
   it, and [`examples/codex/`](../examples/codex/) and
   [`examples/opencode/`](../examples/opencode/) are the two host adapters.
   [`examples/custom-engine/`](../examples/custom-engine/) implements all four
   interfaces without AGT.
