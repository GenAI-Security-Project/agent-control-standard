# ACS v0.1.0 — Instrument Specification

**Version:** `0.1.0`

The Instrument pillar covers real-time interception, evaluation, and enforcement of agent behavior. It defines the wire format, the capability-negotiation handshake, the hook taxonomy, the disposition vocabulary, the SessionContext and Intent model, replay protection, and signature semantics. Trace (event emission) and Inspect (AgBOM) are co-equal v0.1.0 pillars covered in their own pages.

A deployment that implements **ACS-Core** (this section's mandatory baseline) is v0.1.0-conformant. Additional capabilities (Trace event emission, AgBOM serialization, field-level provenance, cryptographic signatures, strengthened audit chains) are organized as **conformance profiles** (see [Conformance](../conformance.md)).

!!! note "Decided, not yet in this text"
    This page is the normative text of specification v0.1.0. The project has settled two changes that this text does not carry yet:

    - The ServerHello is signed, as errors are in §17.1 ([D-039](../../decisions/index.md#d-039-sign-every-request-and-response)).
    - Shared-secret signing serves one trust domain, and public-key signing serves agents that cross trust domains ([D-047](../../decisions/index.md#d-047-use-symmetric-keys-inside-a-trust-domain-and-asymmetric-keys-across-trust-domains)).

    Notes headed "In release 0.1.6" say what the reference implementations do today. [What runs in release 0.1.6](./README.md#what-runs-in-release-016) lists them.

## 1. Design Principles

1. **Opinionated on contract, permissive on implementation.** The wire format and semantics are locked. Engines, crypto suites, OS, and transport are deployment-owned.
2. **The agent MUST NOT have knowledge of hooks.** Provenance fields, when emitted, MUST be populated outside the LLM's output path.
3. **Facts on the wire; classification in policy.** Provenance fields (`origin`, `source_id`, `derived_from`) are populated by deterministic framework code at channel boundaries, never by the LLM. v0.1 keeps trust *classification* off the mandatory wire surface: Guardians derive trust from `origin` + `source_id` against local policy. The wire format reserves an OPTIONAL `trust` enum for vendor implementations that elect to carry the classification in the envelope; when populated, the monotonicity rule applies (§7).
4. **Three pillars, tiered conformance.** Instrument, Trace, and Inspect are all defined in v0.1.0. None is deferred. ACS-Core is the mandatory baseline; Trace, Inspect, Provenance, Crypto, and Audit are normative profiles deployments advertise via handshake negotiation.

## 2. Architecture

Two parties on the wire:

- **Observed Agent**: the LLM-backed system being monitored. Implements ACS endpoints (or the stdio analog) and sends hook traffic to the Guardian.
- **Guardian Agent**: the policy enforcement point. Two internal layers:
    - **Deterministic layer** (Cedar/Rego): always runs first.
    - **Agent layer** (LLM): invoked only when the deterministic layer's chain config delegates (`*`, `on_ask`, or pattern-based).

The diagram below shows the two-layer decision path: the deterministic layer evaluates every hook first and may delegate to the LLM layer, which sees only the deterministic layer's intermediate output and no policy code.

```mermaid
flowchart LR
    OA["Observed Agent"] -->|"hook, JSON-RPC 2.0"| DET
    subgraph Guardian["Guardian Agent"]
        DET["Deterministic layer<br/>Cedar/Rego, evaluates first"]
        LLM["Agent layer (LLM)<br/>invoked only if delegated"]
        DET -.->|"intermediate output,<br/>no policy code"| LLM
        LLM -.->|"reasoned decision"| DET
    end
    DET -->|"allow / deny / modify / ask / defer"| OA
```

!!! note "Non-normative: policy engines"
    The diagram's Cedar/Rego label names the engines the interface allows. Rego is the reference language in specification v0.1.0, and a Cedar binding is planned for specification v0.2.0 (§12.1, [D-006](../../decisions/index.md#d-006-use-rego-as-the-reference-policy-language)). In release 0.1.6, every reference Guardian runs the deterministic layer only, and none ships an agent layer.

### 2.1 End-to-end flow

```
Observed Agent                                Guardian Agent
══════════════                                ══════════════
     │                                              │
     │ 1. Hook fires; framework builds JSON-RPC      │
     │ 2. Send (HTTP POST or stdio write)            │
     ├──────────────────────────────────────────────>│
     │                                              │ 3. Validate envelope, signature, replay
     │                                              │ 4. Load SessionContext, Intent
     │                                              │ 5. Deterministic layer evaluates
     │                                              │ 6. If delegated, agent layer reasons
     │                                              │ 7. Build decision envelope
     │ 8. Receive response                           │
     │<──────────────────────────────────────────────┤
     │ 9. Enforce decision (allow/deny/modify/ask/defer)
     │ 10. Audit entry written to SessionContext
```

!!! note "Non-normative: two steps the flow compresses"
    Before step 9, the Observed Agent verifies the response signature with the key of the request it sent and checks that the response answers that request. A reply that fails either check blocks the step whatever the posture says ([D-029](../../decisions/index.md#d-029-verify-a-response-against-the-request-it-answers)). The audit entry in step 10 belongs to the Guardian: SessionContext is Guardian state (§8), and the Guardian writes the ContextEntry when it evaluates the step. The Observed Agent records decision failures and refusals in its own audit log (§6.4).

A worked example appears in [ACS in Action](../../topics/ACS_in_action_example.md).

## 3. Wire Format

| Element | Choice |
|---|---|
| Envelope | JSON-RPC 2.0, with `acs_version` in `params` (requests) and `result` (responses) |
| Transports | HTTP(S) and stdio (Content-Length framing, UTF-8) |
| Method namespaces | `steps/*`, `protocols/A2A/*`, `protocols/MCP/*`, `agbom/*`, `system/*`, `handshake/*`, `trace/*` (reserved) |
| Wrapped methods | `protocols/MCP/*` is the canonical v0.1 namespace for MCP wrapping (e.g. `protocols/MCP/tools/call`). The `wrapped:` prefix is an alternative explicit-version form for deployments that pin a specific protocol version on the wire (e.g. `wrapped:mcp-2025-06-18/tools/call`). Both are valid; `protocols/*` is preferred. A2A wrapping deferred to v0.2. |
| Error code range | `-32000` to `-32099` reserved for ACS |
| Response shape | Discriminated union: `{ "type": "final", ... }` |
| Forward compat | Accept `X.Y.Z` matching major version; ignore unknown fields |

Streaming and notifications are not supported in v0.1.0. Batching is permitted as standard JSON-RPC 2.0 — Guardians SHOULD accept array-shaped requests and return an array of correlated responses, but ACS does not add atomicity, ordering, or cross-request dependency semantics in v0.1. Each request in a batch is evaluated independently, in declared order, with each carrying its own `request_id` and (if signed) its own signature. A Guardian that does not support batching MUST return `-32600 Invalid Request` for array-shaped inputs so the Observed Agent can fall back to sequential requests.

The full envelope schemas are [`request-envelope.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/request-envelope.json) and [`response-envelope.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/response-envelope.json).

## 4. Capability Negotiation Handshake

Required at session start, before any hook traffic. Wire method: `handshake/hello`. Schema: [`handshake.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/handshake.json) (`$defs/ClientHello` and `$defs/ServerHello`).

**Observed Agent → Guardian Agent (ClientHello):** `acs_versions_supported`, `methods_implemented`, `transports_supported`, `max_payload_size_bytes`, `provenance_producer`, `wrapped_protocols`, `profiles_supported` (conformance profiles the client implements; see [Conformance](../conformance.md)).

**Guardian Agent → Observed Agent (ServerHello):** `negotiated_version`, `methods_evaluated`, `selected_transport`, `signature_algorithms_supported`, `timeout_config` (default and per-method), `on_decision_failure` (a stricter failure posture the Guardian requires, §6.4), `skew_window_ms` (request-timestamp skew tolerance for replay protection, §10.3), `approver_types_supported`, `policy_requires_provenance`, `agbom_serializations_supported` (Inspect-pillar serialization formats the Guardian renders on request), `trace_emission` (whether the Guardian emits OTel and/or OCSF for the Trace pillar, plus optional OTLP collector endpoint), `profiles_accepted`.

A method absent from `methods_evaluated` is not evaluated: the Observed Agent MAY send it for audit only, and its effect stands (§6.4).

Version mismatch terminates with `UNSUPPORTED_VERSION` (`-32001`, §17.1). Unknown fields MUST be ignored. If the client declares `provenance_producer: "none"` and the Guardian's `policy_requires_provenance` is true, the Guardian MUST refuse the session at handshake time with `PROVENANCE_REQUIRED` (`-32002`, §17.1) rather than silently degrading enforcement.

The sequence below shows the handshake: the Observed Agent sends ClientHello, the Guardian answers with ServerHello, and hook traffic begins only after negotiation succeeds.

```mermaid
sequenceDiagram
    participant OA as Observed Agent
    participant GA as Guardian Agent
    OA->>GA: ClientHello (versions, methods, transports, profiles supported)
    GA->>OA: ServerHello (negotiated version, selected transport, profiles accepted)
    Note over OA,GA: Hook traffic begins only after negotiation succeeds
```

### 4.1 Handshake failure (normative)

The Guardian declares `on_decision_failure` in the ServerHello, so it cannot govern a handshake that never completes. When `handshake/hello` gets no usable answer within the deployment's own handshake timeout, since none is negotiated yet (a decision failure, §6.4), the Observed Agent applies its **startup posture**, set in its own deployment configuration: `refuse` does not start the session, and `proceed` starts it unguarded. The default is `refuse`, so a session that never reached a Guardian runs nothing ungoverned.

A Guardian that answers with a refusal (§6.4), such as `SESSION_REFUSED`, `UNSUPPORTED_VERSION` or `PROVENANCE_REQUIRED`, has decided, and the session does not start whatever the startup posture. A §17.1 recovery, such as retrying with a version from `data.supported_versions`, is a new handshake, and the session starts if it gets a valid ServerHello within that timeout. A failed or refused handshake MUST be recorded in the deployment's own audit log under either posture, and SHOULD be surfaced on Trace as an `acs.decision.failure` event with class `handshake_failure` and the posture applied, on the session span, when the deployment claims ACS-Trace. The Observed Agent SHOULD retry the handshake for subsequent sessions.

Whether a Guardian can attach mid-flight to a session that started unguarded is undefined in v0.1; renegotiation is deferred to v0.2 alongside `system/handshake_renegotiate` (§13).

## 5. Hook Taxonomy

Hook details, payloads, and per-hook examples are catalogued on the [Hooks](./hooks.md) page. The native `steps/*` set is:

| # | Method | Trigger |
|---|---|---|
| 1 | `sessionStart` | Session initiation, before any other `steps/*` hook for the `session_id` |
| 2 | `agentTrigger` | Agent activation |
| 3 | `turnStart` | Beginning of an agent turn |
| 4 | `userMessage` | User input received |
| 5 | `agentResponse` | Agent output before reaching the user |
| 6 | `knowledgeRetrieval` | RAG / knowledge lookup |
| 7 | `memoryContextRetrieval` | Memory read |
| 8 | `memoryStore` | Memory write |
| 9 | `toolCallRequest` | Before tool execution |
| 10 | `toolCallResult` | After tool execution, before agent ingestion |
| 11 | `preCompact` | Before context-window compaction; decision-eligible |
| 12 | `postCompact` | After compaction; carries the new summary's payload and provenance |
| 13 | `subagentStart` | A subagent is spawned (in-process delegation) |
| 14 | `subagentStop` | A subagent has terminated |
| 15 | `skillRegister` | Skill enters the available set, before it can load; decision-eligible |
| 16 | `skillLoad` | Registered skill activates into a session, before its actions run; decision-eligible |
| 17 | `skillUnload` | Skill leaves the active set |
| 18 | `turnEnd` | End of an agent turn |
| 19 | `sessionEnd` | Session termination, audit finalization |

Wrapped: `protocols/MCP/*` (specified in v0.1; see [Extending MCP](./extend_mcp.md)). The `protocols/A2A/*` namespace is reserved; wrapping specification deferred to v0.2.

Inspect-pillar methods (`agbom/*`): `agbom/snapshot` and `agbom/changed` (see [Inspect](../inspect/README.md)). System methods (`system/*`): `system/ping` (§13). These are not Instrument hooks (they're the wire surface for Inspect and transport-control) but they share the request-envelope shape, and `agbom/*` participates in the SessionContext audit chain.

## 6. Disposition Vocabulary

| Disposition | Meaning | Required fields |
|---|---|---|
| `ALLOW` | Proceed | none (`reasoning` RECOMMENDED when user-visible audit trails are expected) |
| `DENY` | Block | `reasoning` |
| `MODIFY` | Proceed with changes (covers redaction via `modifications.redactions`; composition rules in [§6.3](#63-modify-composition-normative); substituted with `DENY` for MODIFY-incapable clients, see [§6.5](#65-modify-incapable-clients-normative)) | `reasoning`, `modifications` |
| `ASK` | Pause and request approval (substituted with `DEFER` or `DENY` for approver-incapable clients; see [§9.2](#92-approver-incapable-clients-normative)) | `reasoning`, `ask_details` |
| `DEFER` | Verdict not yet reachable | `reasoning`, `defer_details` |

DEFER reasons: `insufficient_context`, `conflicting_policies`, `low_confidence`, `pending_dependency`. DEFER MUST include `resolution_method`, `resolution_timeout_ms`, and `timeout_decision` (default `deny`). Cascading deferrals MUST be bounded per session.

`timeout_decision` defaults to `deny`. An expired DEFER is a Guardian that flagged a concern and failed to resolve it, so it fails closed even in a deployment that opted into `proceed` for a Guardian that never answers.

The diagram below shows the five dispositions. ALLOW, DENY, and MODIFY resolve immediately. ASK and DEFER pause the step until it resolves.

```mermaid
flowchart TB
    G["Guardian decision"] --> ALLOW["ALLOW<br/>proceed"]:::allow
    G --> DENY["DENY<br/>blocked"]:::deny
    G --> MODIFY["MODIFY<br/>proceed, changed"]:::modify
    G --> ASK["ASK<br/>paused for approval"]:::pending
    G --> DEFER["DEFER<br/>paused, not yet resolved"]:::pending

    classDef allow fill:#1f8a4c,stroke:#0e5a30,color:#fff;
    classDef deny fill:#b3261e,stroke:#7a1a15,color:#fff;
    classDef modify fill:#1f6feb,stroke:#0b3d91,color:#fff;
    classDef pending fill:#e67e22,stroke:#a85a10,color:#fff;
```

### 6.1 Decision result fields

The decision envelope ([`response-envelope.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/response-envelope.json)) carries a fixed set of fields that compose to support audit, observability, and cross-paradigm enforcement:

| Field | Required | Purpose |
|---|---|---|
| `decision` | yes | The verdict, one of the five dispositions above. |
| `reasoning` | conditional | Single human-renderable explanation. Serves both end-user display and audit/agent-internal consumption; deployments wanting different text per audience SHOULD compose them client-side from `reasoning` + `policy_data` + `reason_codes`. |
| `policy_references` | no | Array of `{policy_id, policy_version, policy_name, rule_id}`, the rules that fired. `policy_version` is OPTIONAL and deployment-defined, but SHOULD be populated when replay or ledger-backed policy state matters. A single decision MAY cite multiple entries when several paradigms reject the same action; audit replay walks the list to reconstruct contributions. |
| `reason_codes` | no | Array of machine-readable categorization strings. Free vocabulary in v0.1. UIs and meta-policies SHOULD switch on these rather than parsing reasoning text or rule IDs. |
| `policy_data` | no | Free-form structured payload for paradigm- or policy-specific facts. When multiple paradigms fire, conventionally keyed by paradigm name (`{ "ibac": {...}, "fides": {...}, "aarm": {...} }`). |
| `cited_provenance_ids` | no | Array of `provenance_id`s whose facts drove this decision. Standard top-level surface for "which provenance objects mattered". |
| `modifications` / `ask_details` / `defer_details` | conditional | Disposition-specific payloads. |
| `metadata` | no | ACS-defined evaluator/observability metadata: `evaluator` (`deterministic`/`agent`/`composite`), `evaluator_version`, `evaluation_duration_ms`, `model_id` (required when `evaluator` is `agent` or `composite`), `confidence`. NOT for policy-emitted facts — those go in `policy_data`. |

### 6.2 Paradigm composition

These fields support the v0.1 paradigm targets (FIDES, CaMeL, AARM-style cumulative-context, IBAC) without per-paradigm wire extensions. A FIDES P-T denial cites the violating lineage in `cited_provenance_ids` and exposes the violating-argument path in `policy_data`. An IBAC intent-mismatch DEFER routes through `defer_details` while exposing the requested capability and closest `Intent.parsed` match in `policy_data`. An AARM cumulative-context denial cites `earliest_untrusted_step_id` in `cited_provenance_ids` and reproduces the relevant lookback state in `policy_data`. When a deployment composes paradigms (e.g., IBAC outer + FIDES inner across an A2A boundary) a single decision MAY cite all of them: `policy_references` with one entry per paradigm, `reason_codes` with one or more codes per paradigm, `policy_data` keyed by paradigm.

### 6.3 MODIFY composition (normative)

`modifications` carries one of two mutually exclusive shapes:

- **Wholesale replacement.** `modified_content` replaces the entire payload. It is exclusive: a MODIFY that carries `modified_content` MUST NOT also carry `redactions` or `parameter_overrides`, because path-addressed edits have nothing to address inside an opaque replacement string.
- **Structured edits.** `redactions` and `parameter_overrides` MAY appear together, but their targets MUST be disjoint: no `redactions` path may address the same field as a `parameter_overrides` key, nor an ancestor or descendant of it. Disjoint edits commute, so the effective payload is well-defined with no apply-order rule.

A Guardian MUST NOT emit a `modifications` object that violates either rule. An Observed Agent that receives one cannot determine the Guardian's intent and MUST fail closed, treating the decision as `DENY`, and MUST record an audit event so the enforcement gap is visible.

The disjoint-target rule is deliberately narrower than a precedence rule. A fixed apply-order would force every overlap to silently pick a winner, and either order has a failure mode: applying overrides last can re-expose a field a redaction just removed, and applying redactions last lets arbitrary replacement text overwrite a value an override deliberately sanitized. Requiring disjoint targets removes the conflict rather than resolving it by an order the Guardian cannot observe.

The provenance of a value introduced by `parameter_overrides` (its `origin`, and whether a Guardian may raise the trust of data it rewrites) is a separate question deferred to a later version alongside the audit-chain integrity work. v0.1 defines no Guardian-injected `origin`.

### 6.4 Honoring decisions (normative)

A hook is a control point only if the Observed Agent waits for the verdict and applies it. For every step it submits, the Observed Agent MUST wait for the Guardian's decision, up to the negotiated timeout (`timeout_config`, §4), and MUST apply it: `ALLOW` proceeds, `DENY` blocks the action, `MODIFY` proceeds with the modified payload (§6.3) — or, for a client that cannot apply it, falls back per [§6.5](#65-modify-incapable-clients-normative) — `ASK` pauses for approval, `DEFER` suspends pending resolution. A framework that emits hooks but proceeds without applying the verdict is not conformant; the one defined substitution is §6.5's MODIFY fallback, which blocks rather than proceeds unmodified at every hook except `postCompact`, where compaction has already happened, so the client keeps the original summary and records an audit event (§6.5).

A step ends in one of three ways:

- **A verified decision.** The Observed Agent honors it as above, whatever the failure posture.
- **A decision failure.** No usable answer arrives within the negotiated timeout: either the Guardian stays silent, the connection fails, the TLS handshake fails (including alerts, since they cannot be differentiated from outages), an HTTP `408` or `5xx` arrives with no JSON-RPC body, or the Guardian answers with a signed `-32603` `Internal error`. A decision failure follows the failure posture below.
- **A refusal or an integrity failure.** The Guardian answered, but not with a decision the agent may carry out. The Observed Agent MUST block the step whatever the posture, unless the step has nothing to block (below). These answers are:
    - any HTTP status other than `2xx`, `408` and `5xx`, whatever its body, such as a `3xx`, a `401` or a `429`;
    - a JSON-RPC error with no valid signature, except a `-32600` that answers an array-shaped request (below);
    - a signed error other than `-32603`, which covers every §17.1 code and any code added later;
    - a decision with no signature, except the answer to `system/ping` (§13), or a response whose signature fails verification or whose `key_id` does not resolve;
    - a response whose JSON-RPC `id` or `result.request_id` does not match the request;
    - a response that fails `response-envelope.json`, an `allow` included.

Under `408` or `5xx`, a body that parses as a JSON-RPC 2.0 response object is judged as it would be under `2xx`, and any other body counts as no JSON-RPC body. The Observed Agent MUST NOT follow a redirect. A `1xx` is interim, so the step waits for the final status. A signed `-32603` is a decision failure only when it passes every check in the refusal list.

A §17.1 recovery is a new request with a new `request_id`, judged on its own, and it runs within the time left of the step's negotiated timeout. A step that got a decision failure MAY be retried the same way. A `-32600` that answers an array-shaped request (§3) is a fallback, not a refusal, whether or not it is signed: the Observed Agent resends each step on its own, the same way. A recovery that gets a verified decision in that time settles the step. Otherwise a refused step stays blocked, and a failed step follows the posture.

**Failure posture.** The posture is `deny` (fail-closed) unless the Observed Agent's own deployment configuration opts into `proceed` (fail-open). The Guardian's `on_decision_failure` (§4) can only make it stricter: `deny` overrides the agent's opt-in, and `proceed` or an absent field leaves the agent's setting in force. A Guardian serves many agents and is the party a denial of service targets, so the agent's own deployment decides whether disrupting the Guardian may let actions through. The negotiated timeout bounds every failure mode, and an unambiguous failure, such as a refused connection, MAY resolve immediately rather than waiting out the clock.

**A late answer.** A decision that arrives after the negotiated timeout changes nothing: the step MUST settle when the timeout elapses, blocked if it was refused and under the posture otherwise, and the Observed Agent MUST keep that outcome and discard the late answer, for that request and for any other. Under `proceed`, the action runs even when a `DENY` arrives after the timeout but before the action has started, so no race between the answer and the action decides the outcome. The Guardian still records its late decision with the step's `request_id` ([Trace Events](../trace/events.md)), which joins it to the Observed Agent's decision-failure record. The negotiated timeout SHOULD be shorter than the host framework's own hook timeout, so that the Observed Agent, not the host, settles the step and writes that record.

**A broken hook.** The posture governs what the Observed Agent does when the Guardian gives no usable answer. A hook that fails before it can act (it cannot start, crashes, times out, or prints output the host cannot read) leaves the outcome to the host framework, and most hosts then let the action run, including when an agent broke the hook on purpose by editing the project. A deployment SHOULD configure every hook that gates an action so that the host blocks the action when the hook fails, where the host offers that setting: for example `"onFailure": "block"` in Claude Code and `"failClosed": true` in Cursor.

A blocked step leaves the session running, except at the session's start: a refused `handshake/hello` (§4.1) and a blocked `sessionStart` or `agbom/snapshot` end the session, as a `DENY` there does ([Hooks](hooks.md#sessionstart)).

Two kinds of step have nothing to block: a step at a hook that takes no `DENY`, which [Hooks](hooks.md) marks audit only or not decision-eligible, and a method outside the ServerHello's `methods_evaluated`, which the Observed Agent MAY send for audit only (§4). For these, the Observed Agent records any refusal or decision failure, and the step's effect stands. The fail-closed rules for a contradictory `modifications` object (§6.3) and for a MODIFY the client cannot apply (§6.5) are the refusal rule above applied to a decision the agent cannot carry out as sent, with §6.5's `postCompact` exception.

Every decision failure and every refusal MUST be recorded as an audit event, under either posture, with its failure class and its cause, such as the JSON-RPC error code, the HTTP status, the timeout that elapsed, or the check that failed. The Observed Agent MUST record them in the deployment's own audit log, including handshake failures (§4.1). When the deployment claims ACS-Trace, it SHOULD also emit an `acs.decision.failure` event ([Trace Events](../trace/events.md)). At `sessionEnd`, the Observed Agent SHOULD report how many it recorded in each failure class, in `summary.decision_failures`, and a reader treats a session that ends without that count as unmeasurable.

Under `deny` the record shows why the step was blocked, and under `proceed` it makes the bypass visible rather than silent. When the Observed Agent blocks a step that got no decision, it SHOULD tell the user and the agent that ACS blocked it and why, in text it composes from the class and cause rather than copying from the response. A deployment that opts into `proceed` trades enforcement for availability: an adversary who can disrupt the channel converts control into audit.

!!! note "In release 0.1.6"
    The reference implementations in release 0.1.6 predate parts of this section. Among the differences:

    - The adapters deny a step that gets no usable decision unless the adapter's own configuration opts into `proceed`: `ACS_DEFAULT_DENY=0` in the hook environment for Claude Code and Cursor, or `default_deny: false` in NAT's `workflow.yml`. A ServerHello that declares `deny` overrides that opt-in, so the Guardian can only tighten the posture.
    - The adapters treat four of the refusals above as decision failures, so these follow the posture: an HTTP status with no JSON-RPC body other than `2xx`, `400`, `408`, `413` and `5xx`, such as `302`, `401`, `403` or `429`; a signed error outside the six codes in `acs.core.GUARDIAN_REFUSAL_CODES`, such as `-32007`; a body that is not a JSON-RPC 2.0 answer; and a signed `allow` that fails `response-envelope.json`. Under the default `deny` these block too.
    - The adapters and the gateway judge an answer that carries a JSON-RPC body by that body under any HTTP status, so they carry out a signed decision that arrives under an HTTP `3xx` or `4xx`.
    - The Go host adapter behind the Codex and OpenCode example hooks takes the posture the ServerHello declares and has no setting of its own, so it follows a Guardian's `proceed` and also proceeds when the ServerHello leaves the field out. It treats any HTTP status other than `200` as a decision failure.
    - The gateway in enforce mode always denies, and no ServerHello can loosen it.
    - The example Guardian declares `on_decision_failure: deny` by default, and so does the Go Guardian's shipped `guardian.yaml`. The Go library declares `proceed` when its configuration leaves the field empty.
    - The TypeScript Guardian (AGT) declares `proceed`. Its shims block the step on an answer whose signature fails, and on an HTTP 4xx other than 408, a 429 included, whatever the posture. When no handshake completes, its shims proceed, since they have no startup posture of their own.
    - The TypeScript host adapter (AGT) carries out `timeout_disposition: allow` on an expired ASK, so a Guardian that sends it gets an allow where §9 requires `DENY`.
    - The TypeScript Guardian and its audit converter set `acs.failure.posture` from the declared posture, so a refusal the host blocked shows `fail_open` under `proceed`, and neither emits `unknown`.
    - The Go Guardian answers `SIGNATURE_INVALID` unsigned even when it holds the request's key, where §17.1 now requires a signature.

    They differ from this section in other places too. [PR #616](https://github.com/GenAI-Security-Project/agent-control-standard/pull/616) brings the adapters in line, and [issue #722](https://github.com/GenAI-Security-Project/agent-control-standard/issues/722) tracks the Go and TypeScript hosts.

    [What runs in release 0.1.6](./README.md#what-runs-in-release-016) links each implementation's README.

### 6.5 MODIFY-incapable clients (normative)

Some Observed Agents cannot apply a `MODIFY` disposition. This covers both framework constraints (shell-hook integrations whose hook API returns allow/deny only, IDE plugins without a mid-flight argument-mutation surface) and deployment preferences (organizations that disable MODIFY for auditability, so the executed action always equals the requested action). The Guardian determines client MODIFY-handling capability by deployment-defined means such as agent identity bound at handshake, policy keyed on `agent_id`, organizational configuration, or any other out-of-band signal the deployment trusts. ACS does not put this declaration on the wire in v0.1; it is part of the Guardian's policy bundle, mirroring the ASK precedent in [§9.2](#92-approver-incapable-clients-normative).

When the Guardian determines that the client cannot apply `MODIFY`, the Guardian MUST NOT return `MODIFY`. The Guardian MUST instead substitute `DENY` with `reason_codes: ["modify_unsupported"]` and `reasoning` that names the intended modification, and MUST record the substitution as an audit event so the enforcement gap is visible.

If a client receives a `MODIFY` it cannot apply — from a Guardian that misjudged capability, or a Guardian that did not consult the declaration — the client MUST treat the decision as `DENY` and MUST record an audit event with `reason_codes: ["modify_unsupported"]`. Proceeding with the original payload is non-conformant: a Guardian that intended to redact a secret out of a tool argument would otherwise get the unredacted secret shipped while the audit log recorded a modification that never happened.

This rule preserves the security guarantee (actions that would have been rewritten by the Guardian are not silently allowed with the unmodified payload) while letting clients whose framework cannot mutate requests, or deployments that choose strict allow/deny for auditability, participate in ACS sessions as fully conformant ACS-Core deployments.

**Exception — `postCompact`.** `postCompact` fires after compaction has occurred and `DENY` is not a legal disposition there ([Hooks › postCompact](hooks.md#postcompact)), so the substitution above has no legal answer at that hook. For a MODIFY-incapable client the Guardian MUST return `ALLOW` at `postCompact` and MUST record an audit event with `reason_codes: ["modify_unsupported"]` naming the rewrite it could not deliver, so the unmodified summary standing is visible rather than silent. A client that receives a `MODIFY` it cannot apply at `postCompact` keeps the original summary and MUST record the same audit event; substituting `DENY` there would record a denial that changed nothing.

## 7. Provenance

The Provenance concept and its fields are defined in [Concepts › Provenance](../../concepts/provenance.md) (normative). This section specifies the wire shape and the v0.1 trust-classification stance.

Provenance attaches to data-bearing fields (`Message.content`, `KnowledgeRetrievalResult`, `ToolCallResult.outputs`, `ToolArgumentValue`, A2A payload). Whether it is present is governed at the session level by the handshake's `provenance_producer` (§4), not chosen per field at emit time:

- Under **`deterministic`**, the producer MUST attach a Provenance object to **every** data-bearing field in every hook payload it emits. Partial population within a producing session is non-conformant: provenance is all-or-nothing per session. This is the conformance bar for the **ACS-Provenance** profile.
- Under **`none`**, the producer emits no Provenance objects. A Guardian whose policy requires provenance MUST refuse such a session at handshake time (§4) rather than accept provenance-free payloads.

The base hook payload schemas therefore mark `provenance` OPTIONAL so that ACS-Core (pure IBAC and other paradigms that need no information-flow tracking) validates. Deployments claiming ACS-Provenance validate payloads against the strict `*.acs-provenance.json` variant of each data-bearing hook, which restores `provenance` to the required set. When a Provenance object is emitted, all of its own required fields MUST be populated. Schema: [`provenance.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/provenance.json).

| Field | Required | Type | Notes |
|---|---|---|---|
| `provenance_id` | yes | string | Unique within session |
| `origin` | yes | enum | `user_input`, `system`, `tool_output`, `retrieved`, `agent_generated`, `a2a_inbound`, `external` |
| `source_id` | no | string | Identifier within origin |
| `derived_from` | no | string[] | Lineage: array of `provenance_id`s |

### 7.1 Optional `trust` enum

The wire format reserves an OPTIONAL `trust` enum (`trusted`, `untrusted`, `unknown`) so vendor Guardian implementations can carry channel classification in the envelope rather than derive it in policy. v0.1 does not require Guardians to populate it. The expected v0.1 default is for Guardians to derive trust from `origin` + `source_id` against local policy: it keeps the wire format minimal, avoids creating labeled-trusted regions that downstream code stops scrutinizing, and prevents optional-field defaults from ossifying into a de-facto security model. Reserving the field on the wire preserves the option to populate it in a future version (or in a vendor extension today) without a wire-format break.

When a deployment **does** populate `trust`:

- The framework, not the LLM, MUST attach the label, deterministically, based on which channel data crossed. `trust` is never a content judgment and never a producer claim.
- For data with `origin: agent_generated`, the framework MUST compute `trust` as the minimum trust of the entries in `derived_from` (monotonicity rule). No amount of LLM processing launders untrusted data into trusted data.
- Receivers (especially across A2A or multi-Guardian boundaries) MUST treat the field as a hint and re-derive trust against local policy keyed off `origin` + `source_id` rather than honor a remote-asserted label at face value.

### 7.2 Default channel-to-trust mapping

Used both by Guardians that derive trust in policy and by vendor implementations that populate `trust` on the wire. Deployments MAY override in policy but SHOULD record overrides in audit metadata.

| Origin | Default trust |
|---|---|
| `user_input` | `trusted` |
| `system` | `trusted` |
| `tool_output` | `untrusted` |
| `retrieved` | `untrusted` |
| `a2a_inbound` | `untrusted` |
| `external` | `untrusted` |
| `agent_generated` | minimum trust of `derived_from` lineage |

Provenance MUST be populated by deterministic code outside the LLM's output path. Implementations MUST NOT instruct the LLM to produce it. The agent declares `provenance_producer: "deterministic" | "none"` in the handshake; a `none` producer emits no Provenance objects, and Guardians whose policies require Provenance MUST refuse the session at handshake time rather than silently degrading enforcement. LLM-authored Provenance is not a conformant producer mode because it makes an untrusted runtime output responsible for its own lineage.

## 8. SessionContext and Intent

State the Guardian Agent maintains across a session. The Guardian commits the chain head (`chain_hash`) on the wire in its response for every step where it writes a ContextEntry (§8.6), so the chain is externally observable rather than purely Guardian-internal. The Observed Agent MAY also send `session_id` and a `chain_hash` for cross-checking.

The chain root is established by the first ContextEntry the Guardian writes for a `session_id`, with `previous_hash: null`. This entry is normally produced by `sessionStart`; deployments that do not emit `sessionStart` MAY allow the Guardian to implicitly initialize the chain at the first content-bearing hook, but this is discouraged because it leaves no place to attach session-level identity, policy, or Intent before content enters.

**SessionContext:** `session_id`, `chain_hash` (rolling SHA-256), `entries` (append-only `ContextEntry`), `provenance_summary`, `intent` (optional).

The SessionContext container is intentionally not schematized in v0.1. The wire-visible commitment (`chain_hash`) and the structurally-interesting children (`ContextEntry`, `ProvenanceSummary`, `Intent`) are each defined as portable schemas with normative computation rules; the container that holds them is server-side state and remains implementation-defined. Cross-Guardian interoperability is achieved through the standardized wire artifacts, not through a standardized container format.

### 8.1 ContextEntry

Schema: [`context-entry.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/context-entry.json). Append-only entry in the audit chain.

- **Required:** `entry_id`, `step_id`, `step_type`, `entry_hash`.
- **SHOULD:** `request_hash` (lowercase-hex SHA-256 of the JCS-canonicalized request envelope params; without this the chain commits only to step metadata, not to request content, so deployments claiming the **ACS-Audit** profile MUST populate `request_hash`), `timestamp`, `provenance_summary`, `previous_hash` (required for every entry except the first).

Storage representation is implementation-defined; this spec constrains the canonical form used for hashing, not how Guardians store entries internally.

### 8.2 Chain hashing (normative)

`entry_hash = lowercase-hex(SHA-256(content_bytes || prev_hash_bytes))` where:

1. `content_bytes` is the UTF-8 encoding of the RFC 8785 (JCS) canonicalization of the ContextEntry object with `entry_hash` and `previous_hash` fields REMOVED;
2. `prev_hash_bytes` is the raw 32-byte decoding of `previous_hash`, or the empty byte string if `previous_hash` is null/absent (first entry in the session);
3. `||` denotes byte concatenation.

Conformant Guardians MUST compute `entry_hash` this way; otherwise chains computed by different implementations will not match and cross-Guardian audit comparison breaks. Alternative canonicalization schemes are not permitted in v0.1.

### 8.3 ProvenanceSummary

Schema: [`provenance-summary.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/provenance-summary.json). Optional. Condensed view of provenance facts at the entry level (what entered at this step) and at the session level (cumulative across the session). All fields are OPTIONAL — Guardians populate only what their policies consume. Available v0.1 fields: `origins_seen`, `entry_count`, `entry_count_by_origin`, `earliest_step_id_by_origin`, `max_lineage_depth`. v0.1 carries origin-derived aggregates only; trust-derived aggregates are computed Guardian-internally because v0.1 keeps trust classification in policy. The session-level summary is the monotonic aggregation of entry-level summaries.

### 8.4 Intent

Intent is OPTIONAL and is defined in [Concepts › Intent](../../concepts/intent.md) (normative). Wire fields: `raw`, `parsed` (capability list), `parser_provenance` (REQUIRED if `parsed` present; `origin` MUST be `user_input`), `scope_mode`.

**Intent immutability enforcement (normative).** The invariant is defined in [Concepts › Intent](../../concepts/intent.md): once established (via `sessionStart` or the first `agentTrigger` for the session), `Intent.parsed` is fixed and may grow only through an approver's `intent_extension` via the ASK flow (§9.1). The framework MUST enforce it: any attempt to modify `Intent.parsed` by the runtime LLM, by tool outputs, or by data crossing an `untrusted` channel MUST be ignored or rejected, and SHOULD be recorded as an audit event. This rule is load-bearing for IBAC's central security claim: the capability set is fixed before untrusted data enters and can grow only through explicit, audited approver action.

### 8.5 Size-based archival (optional)

Guardian Agents MAY archive entries when SessionContext exceeds a configurable byte threshold (suggested 64 KB). Archival MUST preserve `chain_hash`, `provenance_summary`, and `intent`. A mismatched `chain_hash` SHOULD trigger an audit event.

### 8.6 Chain head publication (normative)

The audit chain is only tamper-evident to an outside party if its head is committed where that party can see it. A Guardian that keeps `chain_hash` private can drop an entry (for example a DENY), recompute the chain forward, and present a clean history later, with no on-wire signal of the rewrite.

For every step where the Guardian writes a ContextEntry (the content-bearing steps), the Guardian MUST include the resulting `chain_hash` in its response, and that `chain_hash` MUST be covered by the response signature (§10). Publishing the head as each decision is made lets an observer that records traffic detect any later rewrite, because the true sequence was already witnessed.

`CHAIN_MISMATCH` is the named integrity condition, exposed two ways for two detectors. A Guardian that receives an Observed Agent's `chain_hash` (cross-check) that disagrees with its own computed head MAY DENY with `reason_codes: ["chain_mismatch"]`, or return the `CHAIN_MISMATCH` error (`-32007`, §17.1) when it cannot proceed at all. An Observed Agent or external auditor that finds a published `chain_hash` inconsistent with the recomputed chain SHOULD treat it as an integrity event, not a transient error.

A `subagentStop` payload MAY omit `final_chain_hash`: a framework that maintains no session-chain omits the field rather than fabricate a value, since fabrication corrupts the artifact the field exists to produce. A Guardian MUST treat the omission as "chain not maintained by this framework," not as an integrity failure; integrity claims about that subagent's chain are simply unavailable.

Tamper-evidence here is bounded by the signature in use. Under the HMAC baseline the published, signed head gives integrity against a network tamperer and lets a key-holder verify the chain, but it binds neither party. The Guardian and the Observed Agent derive the same per-session key (§10), so the Guardian can re-sign a rewritten head, and the Observed Agent can produce a validly signed response the Guardian never sent, an `allow` or a `chain_hash` included. A valid HMAC shows that a holder of the session key produced the message, not which holder, so under HMAC a Guardian decision is not attributable to the Guardian against the Observed Agent. Non-repudiation, proving to a third party that a specific Guardian issued a specific head or decision, requires the asymmetric ACS-Crypto profile. The baseline detects accidental divergence and cross-Guardian disagreement; defeating a determined, compromised Guardian is a profile-level guarantee, not a Core one.

## 9. Approver Model

ASK approvers MAY be human, agent, or service. `ask_details.approver = { type, id, endpoint }`. The Approver receives an ACS-shaped request and returns an ACS-shaped decision. Approver authentication is REQUIRED. Guardian MUST verify approver identity against policy.

Single-hop only in v0.1. Approvers MUST NOT return ASK. Quorum and recursive ASK deferred to v0.2.

An ASK whose `timeout_seconds` elapse with no approval resolves as `DENY`: the Observed Agent never proceeds on an ASK on its own. A Guardian that cannot be reached while an ASK is pending leaves the step blocked whatever the failure posture (§6.4), because the Guardian has already answered. Its `timeout_seconds` still apply: when they elapse, the Observed Agent resolves the step as `DENY` and records it as an audit event with its cause, as §6.4 requires for a decision failure.

### 9.1 Intent extension via ASK (normative)

When a Guardian raises ASK because a request is outside `Intent.parsed`, the approver's grant MAY include an `intent_extension` field (see [`ask-details.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/ask-details.json)) containing capabilities to add to `Intent.parsed`. The extension's `scope` selects between `this_request` (capabilities apply only to the in-flight request) and `session` (capabilities are appended to `Intent.parsed` for the remainder of the session).

On `scope: session`, the Guardian MUST:

1. Append the capabilities to `Intent.parsed`.
2. Write a ContextEntry with `step_type: "intent_extension"` recording the approver identity, the granted capabilities, and the originating ASK's `step_id`.
3. Carry the extension's `provenance` forward distinct from the original `parser_provenance` so audits can distinguish parser-derived capabilities from approver-extended ones.

Intent extensions are subject to the session's `scope_mode`: a Guardian operating under `scope_mode: strict` MUST NOT honor extensions that would add capabilities the deployment policy forbids in strict mode. This mechanism is the only conformant path to mutate `Intent.parsed` after Intent is committed.

### 9.2 Approver-incapable clients (normative)

Some Observed Agents (IDE plugins, headless automation, runtimes whose enforcement model is allow/deny only) have no way to route an `ASK` disposition. The Guardian determines client ASK-handling capability by deployment-defined means such as agent identity bound at handshake, policy keyed on `agent_id`, organizational configuration, or any other out-of-band signal the deployment trusts. ACS does not put this declaration on the wire in v0.1; it is part of the Guardian's policy bundle.

When the Guardian determines that the client cannot resolve `ASK`, the Guardian MUST NOT return `ASK`. The Guardian MUST instead substitute one of:

1. `DEFER` with `timeout_decision: "deny"`: when the underlying issue might resolve through retry, an out-of-band escalation, or a later state change. The deferred verdict still counts toward cascading-deferral limits (§6).
2. `DENY` with `reason_codes: ["approver_unavailable"]` and `reasoning` that names the missing capability: when no recovery path exists.

In either case, the Guardian MUST record the substitution as an audit event so the enforcement gap is visible. Without a recorded substitution the substitution rate is only reachable by grepping log prose, which defeats the one metric that catches a client misdeclaring its capability.

The choice is policy-driven: deployments SHOULD prefer `DEFER` when the request is potentially recoverable through a different surface, and `DENY` when the action is unconditionally outside the client's reachable authority.

This rule preserves the security guarantee (actions that would have been `ASK`'d in an approver-capable deployment are not silently allowed) while letting clients without approver UX participate in ACS sessions as fully conformant ACS-Core deployments.

## 10. Cryptographic Signatures

A signature over the §10 canonical input is REQUIRED in ACS-Core. The signature envelope is `{ algorithm, value, key_id }`, the algorithm drawn from the registry below and the per-direction supported set declared in the handshake. `HMAC-SHA256` is the baseline that satisfies the requirement; ACS-Core does not require asymmetric or post-quantum signatures, which are the ACS-Crypto profile (§10.1). The per-session HMAC key is `HKDF`-derived from deployment-provided input keying material (a pre-shared secret, or a transport channel binding such as a TLS exporter) together with the `session_id`. ACS v0.1 defines no in-band key-exchange: a deployment with neither a shared secret nor a secure transport cannot use the HMAC baseline and satisfies the requirement with an ACS-Crypto algorithm whose key distribution it manages out of band.

**HMAC key derivation.** For `HMAC-SHA256`, the per-session key is HKDF ([RFC 5869](https://www.rfc-editor.org/rfc/rfc5869)) with SHA-256, no salt (RFC 5869's default, a string of 32 zero bytes, which gives the same key as an empty salt), `info` set to the UTF-8 bytes of `metadata.session_id`, and a 32-byte output, applied to the secret that `key_id` names. Both parties MUST derive the key with exactly these parameters, so independent implementations holding the same secret derive the same key. `info` is the `session_id` string exactly as the request carries it, not parsed or normalized first: an uppercase or `urn:uuid:` spelling of the same UUID derives a different key. A response carries no `session_id`, so it is signed and verified with the key of the request it answers. The secret MUST be at least 32 bytes from a cryptographically secure random source. HKDF does no key stretching, so a passphrase used as the secret can be recovered offline from one captured signature. This derivation is defined for a pre-shared secret. v0.1 defines no exporter label or context for a channel-binding input, so that input is not yet interoperable between implementations. For example, the 32-byte secret `000102…1e1f` (the bytes 0 through 31) and the `session_id` `6b1f2c9e-4d7a-4e3b-8a51-9c0d2e7f1a36` give the key `80f0dc8c611279bfc2af2d5f374c5cb685888192ce1af5c3e0673d8fa748e8a4`.

**`key_id` for HMAC.** For `HMAC-SHA256`, `key_id` is an opaque label, chosen by the deployment, that names one configured secret. This specification reserves no values, and an implementation takes the label from its configuration. It does not hardcode one. A verifier MUST reject an unknown `key_id` (`SIGNATURE_INVALID`, §17.1) and MUST NOT fall back to another secret. `key_id` MUST NOT be derived from the secret. A Guardian that signs its response with `HMAC-SHA256` uses the secret, and the `key_id`, that the request named. The `SIGNATURE_INVALID` error for an unknown `key_id` is unsigned, because no configured secret matches it. A deployment rotating its secret configures the new secret under a new label, such as `"2026-10"`, so a verifier can hold both secrets while the rotation is in progress. That is what the §17.1 recovery for `SIGNATURE_INVALID`, re-resolving `key_id`, relies on. For the asymmetric algorithms of ACS-Crypto, `key_id` identifies the public key or hybrid key descriptor (§10.2).

**Signed input.** The signed input for every algorithm is the RFC 8785 (JCS) canonicalization of the request or response envelope with the `signature` field removed, encoded as UTF-8. This binds the signature to the whole envelope, including `method`, `metadata.session_id`, `request_id`, and `timestamp`, so a captured signature cannot be lifted into a different envelope (for example, re-wrapping a signed `toolCallResult` under a different `session_id`). A verifier MUST recompute this canonical form and MUST reject a signature that does not cover it (`SIGNATURE_INVALID`, §17.1). The input is fixed by this rule, not declared per message: a discoverable `signed_fields` would let a producer advertise partial coverage that omits `session_id`, reopening the gap this closes. Alternative canonicalization is not permitted in v0.1, matching the chain-hash rule in §8.

### 10.1 Algorithm registry

The registry is crypto-agile: the `{ algorithm, value, key_id }` envelope supports any registered algorithm, and the handshake declares which algorithms each side supports. v0.1 prioritizes adoption breadth over cryptographic maximalism: signatures are already field-optional, and a spec that ships without PQC mandates protects more deployments than a spec that mandates PQC and doesn't ship. PQC algorithms from NIST FIPS 203–205 (2024) are registered and available; a future version is expected to promote PQC to RECOMMENDED once ecosystem support matures.

!!! note "Non-normative: signatures are required in ACS-Core"
    "Field-optional" describes the schemas. The envelope schemas don't list `signature` as required, and §10 adds the requirement for ACS-Core. The leads also decided that every request and every response is signed, errors and the ServerHello included ([D-039](../../decisions/index.md#d-039-sign-every-request-and-response)), except an error the Guardian has no key to sign with (§17.1).

| Algorithm | Class | v0.1.0 status |
|---|---|---|
| `HMAC-SHA256` | Symmetric MAC | RECOMMENDED. Shared-secret integrity; simplest deployment path. Sufficient for same-host and trusted-network topologies where the threat is accidental tampering or replay. Both parties hold the key, so it attributes a message to neither (§8.6). |
| `ECDSA-P256` | Classical asymmetric | OPTIONAL. Strongest current ecosystem support across Java, Node, .NET, HSMs, and major cloud KMS providers. |
| `RSA-PSS-SHA256` | Classical asymmetric | OPTIONAL. Legacy interop; deployments with existing RSA PKI. |
| `ML-DSA-65` | PQC, lattice (FIPS 204) | OPTIONAL. ~128-bit post-quantum security; ~3.3 KB signatures. Recommended for deployments shipping PQC libraries today. |
| `ML-DSA-44` | PQC, lattice | OPTIONAL. Low-bandwidth profile. |
| `ML-DSA-87` | PQC, lattice | OPTIONAL. High-security profile. |
| `SLH-DSA-128s` | PQC, hash (FIPS 205) | OPTIONAL. Algorithmic diversity vs. ML-DSA's lattice assumption. Caution: ~7.8 KB signatures, signing takes hundreds of milliseconds, unsuitable for hot-path Guardian responses without careful latency budgeting. |
| `SLH-DSA-128f` | PQC, hash | OPTIONAL. Faster signing; larger signatures. |
| `ML-DSA-65+ECDSA-P256` | Hybrid | OPTIONAL. Transitional composite for PQC forward-resistance with classical co-signature. |
| `ML-DSA-65+RSA-PSS-SHA256` | Hybrid | OPTIONAL. Transitional composite. |

!!! note "In release 0.1.6: experimental ML-DSA-65 decision signing"
    Release 0.1.6 ships ML-DSA-65 decision signing as an experiment, off by default. HMAC-SHA256 stays the default. With `ACS_RESPONSE_SIGNING=ML-DSA-65`, the example Guardian signs each decision, publishes its public key document at `GET /keys`, and binds each signed answer to the request it answers by hash. The adapters and the gateway verify those answers, and [acs-verify](https://github.com/GenAI-Security-Project/agent-control-standard/blob/main/adapters/docs/acs-verify.md) checks a recorded transcript offline.

    The key document, the request hash field and the handshake fields are lab conventions, not part of this specification, and the release makes no ACS-Crypto claim. [Signing in the adapters](https://github.com/GenAI-Security-Project/agent-control-standard/blob/main/adapters/docs/signing.md) explains the setup and its limits, and the [signature benchmark](../../topics/signature-benchmark.md) measures the cost.

**PQC migration intent.** The long-term direction is PQC-primary. A future ACS version is expected to promote `ML-DSA-65` to RECOMMENDED and eventually deprecate classical-only algorithms, but the timeline depends on ecosystem readiness: library maturity across Java/Node/.NET, HSM/KMS support breadth, and operational experience at scale. The crypto-agile envelope ensures that migration requires no wire-format changes; only the handshake-negotiated algorithm set shifts.

### 10.2 Hybrid signature value encoding

For any algorithm of the form `<PQC>+<CLASSICAL>`, the `value` field carries the concatenation `len(pqc_sig) || pqc_sig || len(classical_sig) || classical_sig`, where each `len` is a 4-byte big-endian unsigned integer and the whole blob is base64-encoded for wire transit. Verifiers MUST verify both component signatures over the canonical input defined in §10; failure of either component is a signature failure (`SIGNATURE_INVALID`, §17.1). The same `key_id` resolves to a hybrid key descriptor that pins both component public keys.

### 10.3 Replay protection

`request_id` (UUID), `timestamp` (ISO 8601), and optional `nonce` (16–64 bytes). Guardians MUST reject requests whose `timestamp` is more than the negotiated skew window (`skew_window_ms` in ServerHello, §4; RECOMMENDED default 300000) in the past or future, returning `TIMESTAMP_OUT_OF_WINDOW` (`-32006`, §17.1), MUST reject duplicate `request_id` values within the session with `REPLAY_DETECTED` (`-32005`, §17.1), and SHOULD reject duplicate `nonce` values within a sliding window the deployment configures (also `REPLAY_DETECTED`). The Observed Agent uses `skew_window_ms` for clock-drift diagnostics.

## 11. Platform / OS Independence

ACS MUST be deployable across IDE, SaaS, on-prem on Linux/Windows/macOS/mobile/browser. Normative:

- Resource identifiers MUST use URI form (`file:///C:/...`, `posix:///etc/...`, `https://...`).
- Capability vocabulary uses abstract names (`filesystem.delete`, `network.egress`, `process.execute`).
- Identity descriptors carry a `type` discriminator (`posix_uid`, `windows_sid`, `oauth_subject`, `cert_subject`, …). Schema owned by the Identity workstream.
- Authentication mechanism declared in handshake; spec mandates none.

## 12. Policy Engine and Agent Layers

### 12.1 Policy engine interface

Spec defines the **interface** to the deterministic-layer engine, not the engine.

**Input:** request envelope + SessionContext + Intent + provenance. **Output:** decision envelope, plus optional `delegate_to: "agent"`.

| Engine | Status |
|---|---|
| OPA / Rego | v0.1 starting reference |
| Cedar | v0.2 fast-follow |

!!! note "In release 0.1.6"
    The TypeScript and Go Guardians evaluate AGT Rego policies through the AGT runtime. The example Guardian has an opt-in OPA backend, `ACS_POLICY_BACKEND=opa`, that denies on every OPA failure. The backend's binding is a lab convention, not part of this specification.

Custom engines plug in by respecting the interface. ACS layers conventions on top: modification format, reasoning format, no external HTTP calls in canonical policies, bundle layout, baseline policy bundle.

### 12.2 Agent layer

Invoked by the deterministic layer's chain config. Receives the same input plus the deterministic layer's intermediate output. Returns a decision envelope.

- Prompt MUST treat untrusted data as data, not instructions. Untrusted fields MUST be wrapped/quoted.
- MUST NOT have access to deterministic-layer policy code.
- Decisions MUST be logged with reasoning, model identifier, confidence (when available).
- Timeouts follow the handshake's `timeout_config`.

OPTIONAL for v0.1.0. Deterministic-only deployments are fully conformant.

## 13. Liveness / System Methods

`system/ping` SHOULD be implemented for connection-health checks, transport debugging, and timeout tuning; a deployment MAY omit it only with a declared alternative liveness mechanism ([Conformance › ACS-Core](../conformance.md#acs-core-mandatory-baseline)). It carries no enforcement semantics and is not part of the audit chain.

**Method:** `system/ping`. Schema: [`hooks/system-ping.json`](https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/hooks/system-ping.json).

**Request payload.** Standard ACS envelope with `method: "system/ping"` and `payload: { "echo": "<optional string>" }`.

**Response.** Standard ACS decision envelope with `decision: "allow"` and a `payload` object carrying `{ "status": "ok", "echo": "<request.echo>", "server_timestamp": "<iso-8601>" }`.

**Normative rules:**

- Guardians MUST always return `decision: "allow"` for `system/ping` regardless of policy, signature, or session state. The method does not represent a controllable agent action.
- `system/ping` MUST NOT be written into SessionContext as a ContextEntry; it does not participate in the chain hash.
- `system/ping` MUST NOT require a signature even if the session otherwise requires signatures, so that liveness probing remains possible during signature-rotation or key-resolution failures.
- The signature exemption means a successful ping does not prove the enforcement path is healthy: a Guardian can answer pings while rejecting every signed hook, for example during a key-resolution outage (`SIGNATURE_INVALID`, §17.1). Deployments SHOULD monitor hook-path decision failures and refusals (§6.4) directly rather than infer enforcement health from ping alone.
- Connection failure or response timeout for `system/ping` is a transport-level signal that the Observed Agent MAY use to renegotiate transport, re-handshake, or fail over; it MUST NOT be interpreted as an enforcement event.
- `system/ping` is the only method in the `system/*` namespace defined in v0.1.0. The namespace is reserved for future low-level transport/control methods (e.g. `system/handshake_renegotiate` in v0.2).

## 14. Multi-Tenancy

`tenant_id` reserved as an optional envelope field. No isolation rules in v0.1. Per-tenant policy scoping, SessionContext isolation, audit boundaries, and cross-tenant A2A rules deferred to v0.2.

## 15. Out of Scope (Deferred)

| Feature | Deferred to | Reason |
|---|---|---|
| Streaming + wrapped streaming methods | v0.2 | SSE, interruption, chunk-level policy is too much surface |
| Batching atomicity, ordering, cross-request dependencies | v0.2 | Standard JSON-RPC 2.0 batching is permitted in v0.1; ACS-specific atomicity / ordering / dependency rules wait for the streaming spec |
| Sensitivity / four-level timeout model | v0.2 | Categorization-from-facts is non-trivial; v0.1 uses a single handshake-negotiated default timeout |
| Recursive ASK + quorum | v0.2 | Bounded delegation and tie-breaking need careful spec |
| Multi-tenant isolation rules | v0.2 | Touches policy, SessionContext, audit, A2A |
| `protocols/A2A/*` wrapping specification | v0.2 | A2A hook wrapping is reserved (namespace exists); detailed method mapping waits |
| AgBOM federation across A2A peers | v0.2 | Single-agent AgBOM is in v0.1; federated views need an A2A-side discovery method first |
| gRPC, unix_socket transports | v0.2+ | HTTP + stdio cover IDE/SaaS/on-prem in v0.1 |
| PQC as RECOMMENDED default | Future | Promote `ML-DSA-65` once ecosystem readiness justifies it |
| Classical-only signature deprecation | Future | Deprecate classical algorithms once PQC-only is universal |

## 16. Roadmap

| Version | Theme | Highlights |
|---|---|---|
| **v0.1.0** | Baseline + profiles | ACS-Core (mandatory), ACS-Trace, ACS-Inspect/Inspect-Dynamic, ACS-Provenance, ACS-Crypto, ACS-Audit profiles |
| **v0.2.0** | Async + composition | Streaming, wrapped streaming, batching atomicity / ordering / dependency semantics, recursive ASK, quorum, multi-tenant isolation, policy-author attestation profile, Cedar binding, connection reuse, sensitivity-tier timeout model, AgBOM federation across A2A peers |
| **v0.3.0+** | Reach + transport | gRPC and unix_socket transports, A2A/MCP `deny`/`modify` extensions, classical-only signature deprecation, full deployment-mode taxonomy |

## 17. Error Handling

ACS uses standard [JSON-RPC 2.0 error codes](https://www.jsonrpc.org/specification#error_object). The `-32000` to `-32099` range is reserved for ACS-specific errors, enumerated in §17.1.

| Code | Meaning | Typical use |
|---|---|---|
| `-32700` | Parse error | Invalid JSON payload |
| `-32600` | Invalid Request | Not a valid JSON-RPC Request, or array-shaped input to a Guardian that does not support batching |
| `-32601` | Method not found | The requested ACS method does not exist |
| `-32602` | Invalid params | `params` are invalid (wrong type, missing required field) |
| `-32603` | Internal error | Unexpected server error. A signed `-32603` is the one error that follows the failure posture (§6.4). |
| `-32000` to `-32099` | ACS-specific | See the registry in §17.1 |

### 17.1 ACS error code registry

Every mandated refusal MUST map to a fixed code. The error object MUST carry JSON-RPC's `code` and `message`, and the Guardian MUST sign it in `error.signature` (§10) whenever it has a key to sign with. It has none for a `key_id` it cannot resolve, for a request it cannot parse or that carries no `session_id` when its keys are per session, or when its own signer fails, and then it sends the error unsigned. `data`, when present, is an object: it carries the per-code fields the table names and MAY carry a machine-readable `reason`. Every error in this registry is a refusal, so the Observed Agent blocks the step whatever the failure posture, unless the step has nothing to block (§6.4), and each recovery below is a new request judged on its own.

| Code | Name | Raised when | Observed Agent recovery |
|---|---|---|---|
| `-32000` | `SESSION_REFUSED` | Guardian policy refuses the session and no more specific code applies (for example an `agent_id` the policy does not permit). | Do not retry without a policy or configuration change; read `data.reason`. |
| `-32001` | `UNSUPPORTED_VERSION` | No common `acs_version` at handshake (§4). | Retry the handshake with a version from `data.supported_versions`. |
| `-32002` | `PROVENANCE_REQUIRED` | Policy requires provenance but the client declared `provenance_producer: "none"` (§4, §7). | Re-handshake as a `deterministic` producer, or connect to a Guardian that does not require provenance. |
| `-32003` | `CAPABILITY_NOT_NEGOTIATED` | A method or profile was exercised that the handshake did not negotiate for this session (§4). | Re-handshake to negotiate the method or profile named in `data.method`. |
| `-32004` | `SIGNATURE_INVALID` | A required signature is missing, malformed, or fails verification (§10). | Re-sign it as a new request; if it persists, re-resolve `key_id`. |
| `-32005` | `REPLAY_DETECTED` | Duplicate `request_id` or `nonce` within the session (§10.3). | Regenerate `request_id` (and `nonce`) and retry. |
| `-32006` | `TIMESTAMP_OUT_OF_WINDOW` | `timestamp` falls outside the negotiated skew window (§10.3); `data.skew_window_ms` carries the window. | Correct clock drift and retry within the window. |
| `-32007` | `CHAIN_MISMATCH` | The client's `chain_hash` does not match the Guardian's computed head (§8.6). | Re-fetch session state; a persistent mismatch is an integrity event, not a transient error. |

`system/ping` MUST NOT return an ACS-specific error, so liveness probing survives signature-rotation and key-resolution failures (§13).

### 17.2 Registered reason codes

`reason_codes` stays free vocabulary (§6). Where this specification names the reason code a `DENY` carries, the code is registered here, so a conformance vector can assert it and an SDK can branch on it without reading prose. A Guardian returning one of these denials MUST include the registered code in `reason_codes`, spelled as registered, and MAY add codes of its own beside it. The third column says whether the section requires the denial or only permits it; registering a code does not make an optional denial required.

| Code | Named in | Denial | Raised when |
|---|---|---|---|
| `modify_unsupported` | §6.5 | required | A `MODIFY` was substituted with `DENY` because the client cannot apply it, or a client treated an unappliable `MODIFY` as `DENY`. |
| `approver_unavailable` | §9.2 | required when no recovery path exists | An `ASK` was substituted with `DENY` because the client cannot route it and no recovery path exists. |
| `chain_mismatch` | §8.6 | optional (`MAY`) | The client's `chain_hash` disagrees with the Guardian's computed head and the Guardian chooses to return a decision rather than the `CHAIN_MISMATCH` error (§17.1). |

A refusal whose code the specification does not name, such as a policy finding that evidence is stale or names the wrong principal, carries whatever reason code the deployment chooses. A code joins this table when a revision names the code for the refusal it describes.
