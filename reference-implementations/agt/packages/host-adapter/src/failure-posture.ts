/**
 * applyFailurePosture handles the delivery half of ACS's two-failure-domain
 * split: evaluation failures fail closed on their own; this handles a
 * failure of the wire itself, by applying the negotiated posture.
 *
 * This function is only ever reached when NO usable decision arrived: the
 * Guardian stayed silent past the negotiated timeout, the transport died, or
 * an error response carried no decision. §6.4 says all three resolve the
 * same way -- apply the deployment's declared posture -- and that every step
 * which proceeds without a decision MUST be audited.
 *
 * With ONE exception, which is not §6.4's case at all, and which is why this
 * module now reads the failure before it reads the posture: a JSON-RPC error
 * whose code means the Guardian was alive and REFUSED this envelope. §6.4 is
 * about a decision that failed to arrive; a refusal is a decision withheld,
 * by the very component this host defers to. So a refusal resolves to `deny`
 * regardless of posture, and is still audited. Without that, a live Guardian
 * answering `-32020 evaluation failed` and a dead socket were the same kind,
 * and under the shipped default posture (`proceed`) both became `allow` --
 * a governance tool proceeding on the Guardian's own "no". Every JSON-RPC
 * error means that except a signed `-32603` (D-040); see
 * classifyDeliveryFailure.
 *
 * An HTTP 4xx other than 408 takes the same route (#32, and D-046 for 429). It may come
 * from whatever authenticates in front of the Guardian rather than from the
 * Guardian itself, which is why the reasoning below names the endpoint, not
 * the Guardian, for that case.
 *
 * It is NOT reached when a decision arrived. A `deny` that arrives is
 * honoured regardless of posture, and that is enforced by the caller never
 * calling this on a decision.
 *
 * §6.4 makes the audit entry a MUST for a step that proceeds without a
 * decision, and the audit sink is documented total -- it must never throw,
 * delay a decision, or change one, even when it cannot write. Those two
 * properties can disagree: when the write genuinely fails, the entry MUST
 * exist but the sink cannot make it exist. This function resolves that by
 * downgrading a `proceed` it could not audit to `deny`, with its own reason
 * code -- an unauditable bypass is not a bypass the spec permits. The sink's
 * own contract is untouched: it still never throws, never delays a decision,
 * and never changes one; the change is entirely in what this caller does
 * with a write it was told did not happen.
 *
 * Nothing here knows the policy runtime behind the wire. A delivery failure
 * is a property of the wire, and a refusal is a property of the Guardian's
 * willingness to answer this envelope -- neither is a property of whatever
 * evaluates policy on the other side of it, and nothing here names one.
 */
import type { AuditEvent, AuditSink } from "./audit-sink.ts";
import type {
  DeliveryFailureKind,
  FailureStage,
  IntegrityFailureKind,
  RefusalFailureKind,
  SessionFailureKind,
  StepFailureKind,
} from "./failure-kinds.ts";
import type { AcsDecision } from "./decision-message.ts";
import {
  GuardianHttpRefusalError,
  GuardianInternalError,
  GuardianResponseMismatchError,
  GuardianResultCorrelationError,
  GuardianSignatureError,
  GuardianTimeoutError,
  printable,
} from "./guardian-client.ts";
import { HelloRefusedError, SessionConfigNotStoredError, type ResolvedSessionConfig } from "./handshake.ts";

// The failure taxonomies this module classifies into live in
// `./failure-kinds.ts`, shared with the audit sink that stores them, and are
// re-exported here so every importer of this module can find them without a
// second import.
export type {
  DeliveryFailureKind,
  FailureStage,
  HostFailureKind,
  IntegrityFailureKind,
  RefusalFailureKind,
  SessionFailureKind,
  StepFailureKind,
} from "./failure-kinds.ts";

/** This host adapter's own default posture. The specification's default is `deny`, and issue #722 tracks the change here. */
export const DEFAULT_POSTURE = "proceed" as const;

/** Used when no handshake completed, so no timeout was negotiated either.
 * Matches the Guardian's declared default so the two agree by value. */
export const DEFAULT_TIMEOUT_MS = 5000;

/** A JSON-RPC error object, as it arrives in a response that carried no decision. */
type ErrorLike = { code?: unknown; message?: unknown };

/**
 * Connection-level `.code` values fetch can throw with, confirmed against
 * THIS runtime (Bun) rather than assumed from the WHATWG fetch spec. Bun's
 * fetch throws a plain `Error` (name "Error", not "TypeError") carrying one
 * of these on `.code` for a failure below the HTTP layer: refused, closed,
 * never opened, or a DNS lookup or TLS handshake that failed. Confirmed two
 * ways: reading Bun's own src/http/error.rs (the `Error` enum's `.name()` is
 * what becomes `.code`), and, for `ConnectionRefused` specifically,
 * provoking it directly (`fetch` against a reliably-refused port, port 1)
 * and inspecting the thrown value.
 *
 * Deliberately NOT exhaustive: Bun's TLS certificate-validation failures
 * fan out into a further ~70 more specific X.509 codes (a nested
 * `CertError` enum -- `CERT_HAS_EXPIRED`, `UNABLE_TO_GET_ISSUER_CERT`, and
 * so on) not enumerated here, because which of those actually surface as a
 * flat `.code` string (versus some other shape) is not confirmed --
 * enumerating them anyway would be exactly the kind of guess this list is
 * built to avoid. `ERR_TLS_CERT_ALTNAME_INVALID` is the one TLS-related code
 * confirmed as its own top-level enum member, so it is the one line "the TLS
 * equivalent" below commits to.
 */
const TRANSPORT_ERROR_CODES = new Set([
  "ConnectionRefused",
  "ConnectionClosed",
  "FailedToOpenSocket",
  "DNSResolveFailed",
  "DNSResolutionFailed",
  "ERR_TLS_CERT_ALTNAME_INVALID",
]);

/**
 * Names what came back INSTEAD of a decision, for the audit entry. Total: an
 * unrecognised shape is "unknown", never a throw -- this runs while the host
 * is already handling a failure.
 *
 * Half of the `classify<Role>Failure` pair, with `classifySessionFailure`.
 * "Delivery" names the STAGE this classifier serves -- a request went out and
 * no decision came back -- and for three of its four kinds it is also the
 * diagnosis. `refused` is the one answer that is not a property of the wire
 * at all, and it lives here rather than in a sibling classifier on purpose:
 * this is the single function every no-decision outcome passes through, so
 * asking "was this a refusal?" cannot be the question a caller forgets.
 * Splitting it out would make the fail-open reachable again by omission.
 * `classifyStepFailure` below is the genuinely wider role, and it stays
 * private because nothing outside this module chooses a stage.
 *
 * The Guardian's own code travels into `message`, and that is the only place
 * it travels: `AuditEntry.failure.message` is durable and the Inspector
 * already renders it, so a reviewer reading the log sees which refusal it
 * was. A second structured copy of the same integer would have to be mirrored
 * in the Inspector's independently-declared AuditEntry for no reader.
 */
export function classifyDeliveryFailure(
  failure: unknown,
): { kind: DeliveryFailureKind | RefusalFailureKind | IntegrityFailureKind; message: string } {
  try {
    if (isIntegrityFailure(failure)) {
      return { kind: "signature_invalid", message: failure.message };
    }
    if (failure instanceof GuardianTimeoutError) {
      return { kind: "timeout", message: failure.message };
    }
    if (failure instanceof GuardianInternalError) {
      return { kind: "error_without_decision", message: failure.message };
    }
    // An HTTP 4xx other than 408: the deployment answered and refused
    // the request, for example the adapter's credential (401, 403). Checked
    // before the generic Error branch, which would file it as `unknown` and
    // leave it to the posture (#32).
    if (failure instanceof GuardianHttpRefusalError) {
      return { kind: "refused", message: failure.message };
    }
    if (failure instanceof Error) {
      // Two independent routes to "transport", because no single one is
      // reliable across runtimes: fetch does not always throw a TypeError
      // for this on the runtime this project actually runs on:
      //   1. The WHATWG fetch spec's own route: a TypeError for a network
      //      error. Other runtimes take this one, and a future Bun might.
      //   2. This runtime's actual route: a plain Error whose `.code`
      //      names a connection-level failure. Read defensively --
      //      `.code` is not a property of the `Error` type.
      const code = (failure as { code?: unknown }).code;
      const isTransport =
        failure instanceof TypeError || (typeof code === "string" && TRANSPORT_ERROR_CODES.has(code));
      return { kind: isTransport ? "transport" : "unknown", message: failure.message };
    }
    // What is left is the JSON-RPC `error` member of a response: something
    // answered, so the wire worked, and D-040 makes every such error a
    // refusal -- any unsigned one, and any signed one but -32603, which
    // arrives above as GuardianInternalError. No code is read to decide
    // that, so a code added later, an intermediary's -32601, or an error
    // with no code at all cannot fail open under `proceed`. A non-conformant
    // peer can put anything here, hence the defensive reads.
    const { code, message } = (typeof failure === "object" && failure !== null ? failure : {}) as ErrorLike;
    return {
      kind: "refused",
      message: `guardian refused the envelope with error ${printable(code)}: ${printable(message)}`,
    };
  } catch {
    return { kind: "unknown", message: "<unprintable failure>" };
  }
}

/** A reply that cannot be trusted: a signature that fails verification, or an
 * answer to a different request. See IntegrityFailureKind. */
function isIntegrityFailure(failure: unknown): failure is Error {
  return (
    failure instanceof GuardianSignatureError ||
    failure instanceof GuardianResponseMismatchError ||
    failure instanceof GuardianResultCorrelationError
  );
}

/**
 * Names which of the two session-establishment failures happened. Total, for
 * the same reason classifyDeliveryFailure is: this runs while the host is
 * already handling a failure.
 *
 * The two are distinct kinds, not one constant separated by free text, so a
 * Guardian-down session's audit entries make the occurrence that actually
 * costs something easy to find rather than burying it in a note.
 */
export function classifySessionFailure(failure: unknown): { kind: SessionFailureKind; message: string } {
  return {
    kind: failure instanceof SessionConfigNotStoredError ? failure.kind : "handshake_failed",
    message: messageOf(failure),
  };
}

export type ApplyFailurePostureInput = {
  /** Whatever the delivery attempt threw, or the JSON-RPC error it returned. */
  failure: unknown;
  /**
   * This session's config and whatever went wrong establishing it, exactly as
   * `resolveSessionConfig` answers -- the message, not its halves.
   *
   * The two are read for two unrelated purposes, and that is exactly why
   * they travel together:
   *
   *   - `config` decides the posture (its `on_decision_failure`, or the ACS
   *     default when nothing was negotiated) and, on the audit entry,
   *     `posture_source`.
   *   - `failure` never becomes this step's failure. It is recorded beside it as
   *     `session_failure`, because a session config that cannot be persisted
   *     means every hook re-negotiates and the declared posture never applies --
   *     which is how a deployment that asked to fail closed quietly fails open
   *     (see AuditEntry.session_failure).
   */
  session: ResolvedSessionConfig;
  sessionId: string;
  /** The ACS method, or null when no request was built and so none is
   * knowable. Never a host's own event name -- see AuditEntry.method. */
  method: string | null;
  rpcId: string | number | null;
  /** The envelope's `params.request_id`, or null when no request was built. */
  requestId?: string | null;
  /** Required, not optional: §6.4 makes auditing non-skippable. */
  audit: AuditSink;
  /**
   * Where in the exchange this failure happened -- see FailureStage. Both
   * the classified kind and the reasoning follow from it, so that neither
   * blames a Guardian that was never contacted ("request") nor tells an
   * incident reviewer no decision arrived when one did ("render"). Defaults
   * to "delivery", which is every ordinary call site and §6.4's own case.
   */
  stage?: FailureStage;
  /**
   * Present when this host cannot carry out a `deny` for this step: it cannot
   * replace the output, and its stop delivers it anyway. A `blocked` outcome
   * is then recorded as `unenforced`, naming `tool`, and the reasoning says
   * the agent received the output. See GovernStepInput.resultGateStopWithholds.
   */
  unenforceable?: { tool: string | null };
  /**
   * The host's own names for this call: the tool, and the id the hookmap's
   * `call_id` path reads. Written on the entry this call audits, whatever
   * its outcome. See AuditEntry.call_id.
   */
  hostCall?: { tool: string | null; invocationId: string | null };
};

/**
 * The ACS decision this function answers an absent one with -- the same
 * `AcsDecision` message every other path hands the host (decision-message.ts),
 * refined by what is additionally known about one that came from here.
 *
 * Named for the decision, not the posture: a posture is `proceed|deny` and
 * this payload is `allow|deny`, so naming the type after the posture would
 * make every reader translate one vocabulary into the other. The refinement
 * is the two facts a caller relies on:
 *
 *   - `decision` is `allow` or `deny` and never anything else, which is what
 *     lets a caller's fallback render of it be unfailing (a hookmap that
 *     loadHookmap accepted declares a renderable entry for both).
 *   - `reasoning` and `reason_codes` are always present -- a step that ran
 *     without a policy decision behind it must always say so, in prose a human
 *     reads and in a code a machine reads.
 */
export type FailureResolvedAcsDecision = AcsDecision & {
  decision: "allow" | "deny";
  reasoning: string;
  reason_codes: string[];
};

export function applyFailurePosture({
  failure,
  session,
  sessionId,
  method,
  rpcId,
  requestId = null,
  audit,
  stage = "delivery",
  unenforceable,
  hostCall,
}: ApplyFailurePostureInput): FailureResolvedAcsDecision {
  const { config: sessionConfig, failure: sessionFailure } = session;
  const posture = sessionConfig?.on_decision_failure ?? DEFAULT_POSTURE;
  // Classified BEFORE the resolution is read, because for one kind it decides
  // the resolution. Everything else is the wire's business and the posture's;
  // a refusal is the Guardian's, and a governance tool does not proceed on it
  // -- see classifyDeliveryFailure and REFUSAL_RESOLUTION.
  const classified = classifyStepFailure(stage, failure);
  const refused = classified.kind === "refused";
  const unsignable = classified.kind === "unsignable";
  // A reply that failed verification blocks whatever the posture (issue
  // #308). So does any failure in a session whose ServerHello could not be
  // verified: no posture arrived that this host can trust, and falling back
  // to the default `proceed` would let a stripped signature on the hello
  // downgrade a declared `deny`.
  const integrity = classified.kind === "signature_invalid";
  // A keyed host whose hello the Guardian refused is in the same place: the
  // refusal is the only thing it heard, so nothing here proceeds on it.
  const untrustedSession =
    sessionConfig === undefined && (isIntegrityFailure(sessionFailure) || sessionFailure instanceof HelloRefusedError);
  // One resolution, read once, in the three vocabularies it is expressed in --
  // see RESOLUTION_BY_POSTURE.
  const resolution =
    refused || unsignable || integrity || untrustedSession ? REFUSAL_RESOLUTION : RESOLUTION_BY_POSTURE[posture];
  const { decision } = resolution;
  const outcome = unenforceable !== undefined && resolution.outcome === "blocked" ? "unenforced" : resolution.outcome;

  // Computed before the audit write, and written into it: "the guardian was
  // down for this whole session" (default) and "this deployment chose to
  // fail open" (negotiated) are different incidents, and the durable record
  // -- not just the ephemeral `reasoning` string below -- has to be able to
  // tell them apart.
  const postureSource: "negotiated" | "default" = sessionConfig === undefined ? "default" : "negotiated";

  // §6.4's MUST. Wrapped because the decision must survive a sink that
  // breaks its own totality contract -- the posture is the load-bearing
  // half, the record is the accountability half, and losing the record must
  // not lose the posture.
  let audited = false;
  try {
    const entry = {
      session_id: sessionId,
      method,
      rpc_id: rpcId,
      request_id: requestId,
      posture,
      posture_source: postureSource,
      failure: classified,
      ...(sessionFailure === undefined ? {} : { session_failure: classifySessionFailure(sessionFailure) }),
    };
    const named = hostCall === undefined ? {} : { tool: hostCall.tool, call_id: hostCall.invocationId };
    audited =
      audit.write(
        outcome === "unenforced"
          ? { ...entry, outcome, ...named, tool: unenforceable?.tool ?? null }
          : { ...entry, outcome, ...named },
      ) === true;
  } catch {
    // The sink is documented total; if it throws anyway, there is nowhere
    // left to report it that would not have the same problem. It counts as
    // unaudited, which is the only thing the decision below needs from it.
  }

  // Honest about where the posture came from: a negotiated deployment
  // choice reads very differently from a session that never got that far.
  const postureOrigin =
    postureSource === "default"
      ? `no session was ever negotiated, so the ACS default posture (${DEFAULT_POSTURE}) applies`
      : "the session's negotiated posture applies";

  // Never names a Guardian for a request that never reached one: a
  // `host_configuration` failure is this host's own, and an audit trail
  // that blames the policy runtime for it sends an incident review to the
  // wrong process. `render` is the same misattribution read the other way
  // round -- a decision genuinely did arrive, so saying none did would send
  // that reviewer to the wrong process too, just a different wrong one.
  //
  // The "delivery" wording below is quoted verbatim in four
  // captures in the v3 runbook of the standalone repository
  // (github.com/afogel/ACS_reference_implementation, docs/demos/v3-runbook.md), reproduced
  // against a live Guardian.
  // It is not to be reworded without re-capturing them.
  const refuser = failure instanceof GuardianHttpRefusalError ? "the guardian's endpoint" : "the guardian";
  const cause = refused
    ? `${refuser} refused the envelope for ${method ?? "this step"} rather than deciding it ` +
      `(${classified.kind}: ${classified.message})`
    : stage === "request"
      ? `this host could not build a request for this step, so no decision was ever sought ` +
        `(${classified.kind}: ${classified.message})`
      : stage === "render"
        ? `a decision arrived from the guardian for ${method ?? "this step"} and was honoured, but this host ` +
          `could not express it (${classified.kind}: ${classified.message})`
        : `no decision arrived from the guardian for ${method ?? "this step"} (${classified.kind}: ${classified.message})`;

  const sessionNote =
    sessionFailure === undefined
      ? ""
      : ` this session's negotiated configuration could not be established or stored ` +
        `(${messageOf(sessionFailure)}), so any posture this deployment declared was unavailable to this step;`;

  // Returns before both of the two exits below, because both of them speak
  // about `on_decision_failure` -- what this deployment declared should happen
  // when a decision does not arrive -- and a refusal is a decision withheld,
  // not one lost. Saying "on_decision_failure=proceed, so this step was
  // blocked" would read as a posture contradicting itself; saying it was
  // blocked for want of an audit entry would name the wrong reason entirely.
  // It is still audited -- the write above already happened -- and an
  // unauditable refusal needs no downgrade for the same reason an unauditable
  // deny does not: the step is blocked either way, and the failed write is
  // reported by the sink's own error path.
  if (unsignable) {
    return {
      decision,
      reasoning:
        `this host could not sign the request for ${method ?? "this step"}, so it was never sent ` +
        `(${classified.kind}: ${classified.message});${sessionNote} an ACS-Core Guardian must reject an unsigned ` +
        `request, so on_decision_failure=${posture} does not apply and this step was blocked.`,
      reason_codes: [REASON_CODE_BY_STAGE.sign],
    };
  }

  if (integrity) {
    return {
      decision,
      reasoning:
        `the guardian's reply for ${method ?? "this step"} could not be verified (${classified.kind}: ` +
        `${classified.message});${sessionNote} a reply that fails verification may have been tampered with, so ` +
        `on_decision_failure=${posture} does not apply and this step was blocked.`,
      reason_codes: [INTEGRITY_REASON_CODE],
    };
  }

  if (untrustedSession) {
    return {
      decision,
      reasoning:
        `${cause};${sessionNote} the session's ServerHello could not be verified, so no posture this host can ` +
        "trust was negotiated, and the ACS default does not apply: this step was blocked.",
      reason_codes: [INTEGRITY_REASON_CODE],
    };
  }

  if (refused) {
    return {
      decision,
      reasoning:
        `${cause};${sessionNote} ${refuser} was reachable and answered, so this is not a delivery failure ` +
        `and on_decision_failure=${posture} does not apply -- a step the guardian would not decide is not a ` +
        "step this host may proceed with, so it was blocked.",
      reason_codes: [REFUSAL_REASON_CODE],
    };
  }

  // The audit requirement outranks the posture here, and this is the one
  // place the two can disagree. §6.4 makes the audit entry a MUST for a
  // step that proceeds without a decision, so a proceed that could not be
  // recorded is not a proceed this deployment is entitled to take: an
  // unauditable bypass is exactly the silent bypass this project exists to
  // make impossible. The sink stays total (it never threw and never will);
  // what changes is what the caller does with a failed write. A `deny`
  // needs no such downgrade: the step is blocked either way, and the failed
  // write is already reported by the sink's own error path. The exception is
  // a step this host cannot block (`unenforceable`), where no downgrade
  // changes what the agent receives, so the reasoning says it.
  const deliveredNote =
    unenforceable !== undefined
      ? " This host cannot withhold this step's output, so the agent receives it anyway, and " +
        (audited ? "the audit entry records it as unenforced." : "no audit entry was written.")
      : "";
  if (posture === "proceed" && !audited) {
    return {
      decision: "deny",
      reasoning:
        `${cause};${sessionNote} ${postureOrigin} -- on_decision_failure=proceed, but the audit entry §6.4 ` +
        "requires for a step that proceeds without a decision could not be recorded, " +
        (unenforceable !== undefined
          ? `and this step could not be blocked instead.${deliveredNote}`
          : "so this step was blocked instead: a bypass that cannot be recorded is not one this deployment can take."),
      reason_codes: ["decision_failure", "audit_unavailable"],
    };
  }

  return {
    decision,
    reasoning:
      `${cause};${sessionNote} ${postureOrigin} -- on_decision_failure=${posture}, ` +
      (outcome === "unenforced"
        ? `so the posture denied this step, but this host could not block it.${deliveredNote}`
        : `so this step was ${outcome}.`),
    reason_codes: [REASON_CODE_BY_STAGE[stage]],
  };
}

/**
 * The one place a posture becomes the other two vocabularies this resolution is
 * expressed in: the ACS decision the host is handed, and the outcome the audit
 * entry records.
 *
 * One declaration, read once, so the posture, the decision, and the outcome
 * agree by construction rather than by three separate encodings staying in
 * step by proximity alone.
 *
 * The three vocabularies are deliberately NOT collapsed into one; the note on
 * the posture arm's own `outcome` (audit-sink.ts) is where that was weighed
 * and why the audit rail keeps its own. Both of this table's value types are
 * read off that arm's declarations, so the table and the artifact cannot
 * drift apart.
 *
 * The ARM, not `AuditEvent` whole: that type gained a second member for a
 * step no posture was consulted for, and reading `AuditEvent["outcome"]`
 * here would let this table's values widen to include `"ungoverned"` -- a
 * word no posture can ever resolve to, admitted into the one table whose job
 * is that the posture, the decision and the outcome agree by construction.
 *
 * Consulted for every failure except a refusal, which REFUSAL_RESOLUTION
 * answers instead -- there is no posture row for it, because the deployment
 * never got to declare one.
 */
type PostureResolvedAuditEvent = Extract<AuditEvent, { outcome: "proceeded" | "blocked" }>;

const RESOLUTION_BY_POSTURE: Record<
  PostureResolvedAuditEvent["posture"],
  { decision: "allow" | "deny"; outcome: PostureResolvedAuditEvent["outcome"] }
> = {
  proceed: { decision: "allow", outcome: "proceeded" },
  deny: { decision: "deny", outcome: "blocked" },
};

/**
 * A refusal's resolution: the one that is not read out of a posture.
 *
 * `blocked` rather than a fourth outcome word, because `AuditEntry.outcome`
 * reports what became of the step and the step was blocked -- inventing
 * `refused` there would give the Inspector a badge stem to learn for a fact
 * the entry already carries twice over, in `failure.kind` and in the code
 * inside `failure.message`. A refusal-driven block stays distinguishable from
 * a posture-driven one in the log without that: `failure.kind` names it
 * outright, and `posture: "proceed"` beside `outcome: "blocked"` is a pair no
 * posture-driven entry can produce (the unauditable-proceed downgrade denies
 * only when the write failed, which is precisely when no entry exists).
 *
 * Shaped like a RESOLUTION_BY_POSTURE row, and read off the same
 * `PostureResolvedAuditEvent` arm, so the two cannot drift into disagreeing
 * about what a `blocked` step is. The ARM and not `AuditEvent` whole, for the
 * reason RESOLUTION_BY_POSTURE gives: the union's other member carries
 * `"ungoverned"`, and a refusal is a step this deployment governed and
 * blocked -- the one thing it is certainly not is ungoverned.
 */
const REFUSAL_RESOLUTION: { decision: "allow" | "deny"; outcome: PostureResolvedAuditEvent["outcome"] } = {
  decision: "deny",
  outcome: "blocked",
};

/** One reason code per stage, so the machine-readable half of the decision
 * carries the same distinction the prose does. */
const REASON_CODE_BY_STAGE: Record<FailureStage, string> = {
  delivery: "decision_failure",
  request: "host_configuration",
  sign: "request_unsignable",
  render: "decision_unrenderable",
};

/** A refusal's own code, not a stage's: it can only happen at the delivery
 * stage, and `decision_failure` there would tell a machine reader that no
 * decision arrived when the Guardian's refusal is exactly what did. */
const REFUSAL_REASON_CODE = "guardian_refused";

/** A reply that failed verification, and the session whose ServerHello did:
 * the class issue #308 names for it. */
const INTEGRITY_REASON_CODE = "signature_invalid";

/**
 * The classified `{kind, message}` for one step, at the stage that failed --
 * the whole role, of which delivery is one third. Only "delivery" consults the
 * failure value itself: the other two stages KNOW what happened -- the
 * failure object is the detail, not the diagnosis -- and running them
 * through classifyDeliveryFailure is what produced "unknown" for two
 * precisely-known, entirely host-side causes.
 *
 * `classifyStepFailure`, not `classifyByStage`: same `classify<Role>Failure`
 * shape as the two exported classifiers, and it names what it returns rather
 * than how it dispatches.
 */
function classifyStepFailure(stage: FailureStage, failure: unknown): { kind: StepFailureKind; message: string } {
  switch (stage) {
    case "request":
      return { kind: "host_configuration", message: messageOf(failure) };
    case "sign":
      return { kind: "unsignable", message: messageOf(failure) };
    case "render":
      return { kind: "decision_unrenderable", message: messageOf(failure) };
    default:
      return classifyDeliveryFailure(failure);
  }
}

/** The message of whatever was thrown, without assuming it was an Error. */
function messageOf(failure: unknown): string {
  try {
    return failure instanceof Error ? failure.message : String(failure);
  } catch {
    return "<unprintable failure>";
  }
}
