/**
 * The Guardian client: the adapter's wire seam. `createGuardianClient` binds
 * one ACS endpoint and returns the role a caller collaborates with.
 *
 * Two methods, because two callers want opposite things from a failure:
 *
 *   - `requestDecision` never throws. Every way of not getting a decision --
 *     a dead transport, an uncorrelated response, a JSON-RPC error, a result
 *     naming no decision -- becomes the same answer SHAPE, so a caller cannot
 *     forget to handle one. Getting that wrong is a fail-open, because every
 *     branch that mishandles a decision ends with the tool call proceeding
 *     ungoverned. One shape, not one meaning: the `failure` it carries is
 *     handed on unflattened, because whether it names a refusal or an
 *     accident is what decides the step (see failure-posture.ts). This module
 *     makes no such judgement, and takes care not to destroy the evidence for
 *     one.
 *   - `post` is the wire primitive underneath it, for the one caller whose
 *     result is not a decision: the handshake, whose result is a ServerHello
 *     (handshake.ts). It throws on every delivery failure, which is what that
 *     caller wants -- a handshake failure is not a step's failure and travels
 *     separately.
 *
 * What a host DOES with `decisionArrived: false` -- negotiating and applying a
 * fail-open or fail-closed posture -- is not decided here.
 *
 * Correlation happens at two layers, because the two say different things.
 * buildEnvelope sets the envelope's top-level `id` equal to
 * `params.request_id`. `fetch` already pairs one HTTP request with one
 * response, so the transport-id check below is a defensive assertion against
 * a Guardian that echoes back the wrong id, not a lookup table for concurrent
 * requests. The ACS layer is a separate claim: `result.request_id` names the
 * step the decision is ABOUT, and matching transport ids say nothing about
 * it -- a buggy or compromised Guardian can answer with the right `id` and
 * another step's decision. Both are
 * checked, and both are checked in `post`, so no caller can hold a response
 * that was never correlated.
 *
 * A response the Guardian could not address at all -- `id: null` carrying an
 * `error` -- is exempt from the transport-id assertion: there is no id there
 * to be wrong, and the assertion was suppressing the refusal code that
 * response exists to deliver.
 *
 * This module knows JSON-RPC, HTTP and ACS's decision vocabulary, nothing else
 * -- no policy-runtime vocabulary and no host vocabulary. It has no runtime
 * dependency on the Guardian or policy-bridge packages: it talks to the
 * Guardian only over the wire, at whatever `url` the caller gives.
 */
import type { AcsRequestEnvelope } from "./build-envelope.ts";
import type { AcsDecision } from "./decision-message.ts";
import { verifyResponseSignature, type HmacKey } from "./sign-envelope.ts";

/**
 * The minimal JSON-RPC 2.0 request shape this client sends -- the transport
 * shape, used by `post` alone, not the shim-facing vocabulary.
 *
 * Loose on `params` on purpose: `post` carries whatever a caller hands it, and
 * its one non-decision caller is the handshake, whose ClientHello params are
 * not an ACS request at all.
 */
export type JsonRpcRequest = {
  jsonrpc: "2.0";
  method: string;
  id: string | number;
  params: Record<string, unknown>;
};

export type JsonRpcSuccessResponse = {
  jsonrpc: "2.0";
  id: string | number | null;
  result: Record<string, unknown>;
  error?: undefined;
};

export type JsonRpcErrorResponse = {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: undefined;
  error: {
    code: number;
    message: string;
    data?: unknown;
    signature?: { algorithm: string; value: string; key_id: string };
  };
};

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

/** Thrown when the Guardian's response id doesn't match the request's --
 * i.e. the response cannot be trusted to belong to this request. */
export class GuardianResponseMismatchError extends Error {
  constructor(requestId: string | number, responseId: string | number | null) {
    super(
      `GuardianClient.post: response id ${printable(responseId)} does not correlate with request id ${printable(requestId)}`,
    );
    this.name = "GuardianResponseMismatchError";
  }
}

/** Thrown when the Guardian's response correlates at the transport layer but
 * its ACS result names a different request -- i.e. a real decision, about
 * some other step. A sibling of GuardianResponseMismatchError rather than the
 * same error: the transport id matching and the ACS request_id matching are
 * different claims, and a reader of the message needs to know which one the
 * Guardian broke. */
export class GuardianResultCorrelationError extends Error {
  constructor(requestId: unknown, resultRequestId: unknown) {
    super(
      `GuardianClient.post: result.request_id ${printable(resultRequestId)} does not correlate with the request's request_id ${printable(requestId)}`,
    );
    this.name = "GuardianResultCorrelationError";
  }
}

/** Thrown when a configured signed session receives a result whose Guardian
 * signature is missing or invalid. */
export class GuardianSignatureError extends Error {
  constructor(reason: string) {
    super(`GuardianClient.post: Guardian response signature is invalid: ${reason}`);
    this.name = "GuardianSignatureError";
  }
}

/**
 * Text for a value a peer sent, for a message. Never throws: `String()` calls
 * a `toString` the peer chose, and `{"toString": 0}` is valid JSON, so a
 * refusal whose message threw while being printed would stop being a refusal.
 */
export function printable(value: unknown): string {
  if (typeof value === "string") return value;
  // JSON.stringify throws on a value nested deeper than the engine's stack,
  // and a peer controls that depth.
  try {
    return String(JSON.stringify(value));
  } catch {
    return "<unprintable value>";
  }
}

/** Thrown for a signed `-32603`: the Guardian answered, verifiably, that it
 * failed internally. The only JSON-RPC error that follows the failure posture
 * rather than blocking the step (D-040). */
export class GuardianInternalError extends Error {
  constructor(message: string) {
    super(`guardian returned error -32603: ${message}`);
    this.name = "GuardianInternalError";
  }
}

/**
 * Thrown when the negotiated timeout elapses with no response (§6.4).
 *
 * Names a missing response, not a missing decision. This is `post`'s error
 * -- the wire primitive -- and `post` also carries `handshake/hello`, whose
 * result is a ServerHello and which never asked for a decision at all. A
 * message like "no decision within ...ms" would be wrong there, and that
 * string is not ephemeral: it becomes `AuditEntry.failure.message` through
 * `classifyDeliveryFailure`, so a handshake that timed out would file a
 * durable record blaming a missing decision on a round trip that never
 * sought one. Where a decision genuinely was sought, `applyFailurePosture`
 * already writes "no decision arrived from the guardian for <method>"
 * around this, so nothing is lost by this layer reporting only what it
 * knows: nothing came back.
 */
export class GuardianTimeoutError extends Error {
  readonly timeoutMs: number;
  constructor(timeoutMs: number) {
    super(`guardianClient.post: no response within ${timeoutMs}ms`);
    this.name = "GuardianTimeoutError";
    this.timeoutMs = timeoutMs;
  }
}

/**
 * Thrown when the endpoint answers with an HTTP 4xx other than 408.
 *
 * Something on the deployment's side answered and refused this request: the
 * Guardian, or whatever authenticates in front of it rejecting the adapter's
 * credential (401, 403). That is a refusal, not a decision that failed to
 * arrive, so failure-posture.ts classifies it as `refused` and the step is
 * blocked whatever the posture. A 429 is a refusal too (D-046). 408 stays
 * with the posture, as does every 5xx: those say "not now", which a timeout
 * or an outage also says (#32).
 *
 * Read before the body, because the body of a refusal from an intermediary
 * is rarely JSON-RPC. Parsing it first turned a 401 into a SyntaxError,
 * classified `unknown`, and under `proceed` the step ran.
 */
export class GuardianHttpRefusalError extends Error {
  readonly status: number;
  constructor(status: number, statusText: string) {
    super(`guardianClient.post: endpoint refused the request with HTTP ${status}${statusText ? ` ${statusText}` : ""}`);
    this.name = "GuardianHttpRefusalError";
    this.status = status;
  }
}

/** An HTTP status that means the request was refused rather than not served:
 * any 4xx except 408 (Request Timeout). A 429 (Too Many Requests) is a refusal
 * too, the same as the other 4xx: the leads ruled that in D-046. */
function isRefusalStatus(status: number): boolean {
  return status >= 400 && status < 500 && status !== 408;
}

export type PostOptions = {
  /** The negotiated `timeout_config` value for this method. Omitted means no
   * timeout, the same way the handshake calls it -- the handshake has no
   * negotiated timeout yet, by definition. */
  timeoutMs?: number;
};

/**
 * What came back when a decision was asked for. Exactly one of the two cases,
 * discriminated by the only question that matters at this seam: did a decision
 * arrive?
 *
 *   - `decisionArrived: true` -- one did. What the Guardian sent, unvalidated.
 *   - `decisionArrived: false` -- none did, and `failure` is whatever stands
 *     in its place: the throw from the wire, the JSON-RPC `error` object the
 *     Guardian answered with, or (for a response carrying neither) an Error
 *     saying so.
 *
 * A union rather than a bag with optional fields, so a caller that reads
 * `decision` without checking does not compile.
 */
export type DecisionOrFailure =
  | { readonly decisionArrived: true; readonly decision: AcsDecision }
  | { readonly decisionArrived: false; readonly failure: unknown };

/**
 * The Guardian, as the adapter's callers depend on it: a role bound to one ACS
 * endpoint, not a URL passed around and a namespace of free functions.
 */
export type GuardianClient = {
  /**
   * Asks for the decision on `envelope` and answers with a message. Never
   * throws -- see DecisionOrFailure.
   *
   * Takes the ACS request message and answers with an ACS decision: both ends of
   * this method are ACS's vocabulary, and JSON-RPC is the transport it happens to
   * travel over (see JsonRpcRequest).
   */
  requestDecision(envelope: AcsRequestEnvelope, options?: PostOptions): Promise<DecisionOrFailure>;
  /**
   * The wire primitive: POSTs `envelope` as JSON, parses the JSON-RPC
   * response, and returns it once it is confirmed to answer this request --
   * at the transport layer by `id`, and, when the result carries one, at the
   * ACS layer by `request_id`. Throws for every delivery failure, and
   * throws GuardianHttpRefusalError for an HTTP 4xx other than 408
   * (#32).
   *
   * One exception to the id check, and it is a correctness fix rather than a
   * relaxation: a response carrying `id: null` AND an `error` is returned
   * as-is. That is the shape a Guardian answers with when it could not read
   * an id out of the request at all, so its id can never correlate, and
   * throwing on it destroyed the only thing in the response worth having --
   * the code saying why the envelope was refused. See the check itself for
   * what stays a throw.
   *
   * For a method whose result is not a decision -- today only
   * `handshake/hello`, whose result is a ServerHello. A caller after a
   * decision uses `requestDecision` instead, and no caller in this package
   * inspects a response for one.
   */
  post(envelope: JsonRpcRequest, options?: PostOptions): Promise<JsonRpcResponse>;
};

/** Binds a Guardian's ACS endpoint and returns the client role for it.
 * Supplying `hmacKey` makes every non-ping result or error require a valid
 * per-session HMAC under that key. The protocol's liveness ping is exempt in
 * both directions. */
export type GuardianClientOptions = { hmacKey?: HmacKey };

export function createGuardianClient(url: string, clientOptions: GuardianClientOptions = {}): GuardianClient {
  async function post(envelope: JsonRpcRequest, options: PostOptions = {}): Promise<JsonRpcResponse> {
    const { timeoutMs } = options;
    let response: JsonRpcResponse;
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(envelope),
        // §6.4: the negotiated timeout bounds every failure mode. An
        // unambiguous failure (a refused connection) still rejects
        // immediately -- fetch does not wait out the clock for those.
        signal: timeoutMs === undefined ? undefined : AbortSignal.timeout(timeoutMs),
      });
      if (isRefusalStatus(res.status)) {
        // The body is not read, so release it rather than leave the
        // connection holding it.
        await res.body?.cancel().catch(() => {});
        throw new GuardianHttpRefusalError(res.status, res.statusText);
      }
      // Inside the same try as the fetch, deliberately. The abort signal
      // bounds the body too, and a Guardian whose headers beat the timeout
      // while its body does not is still "no usable decision within the
      // negotiated timeout" (§6.4). With this read outside, that case
      // surfaced as a bare DOMException and was classified
      // `error_without_decision` -- a wrong classification for a plain
      // timeout, in the one field the audit log has for naming what went
      // wrong.
      response = (await res.json()) as JsonRpcResponse;
    } catch (error) {
      if (timeoutMs !== undefined && error instanceof Error && error.name === "TimeoutError") {
        throw new GuardianTimeoutError(timeoutMs);
      }
      throw error;
    }

    // `system/ping` is the protocol's signature-exempt liveness channel.
    // Exempt only a request whose own method is ping; deciding from the
    // response shape would let a substituted ping bypass verification.
    let signedError = false;
    if (clientOptions.hmacKey && envelope.method !== "system/ping") {
      const metadata = envelope.params.metadata as Record<string, unknown> | undefined;
      const sessionId = metadata?.session_id;
      if (typeof sessionId !== "string") {
        throw new GuardianSignatureError("request metadata carries no string session_id");
      }
      // The reply is peer input, so checking its signature can throw (a
      // result nested too deep to canonicalise, a body of JSON null). A throw
      // here used to be filed as a transport failure, so the posture answered
      // and, under proceed, the step ran. A reply that cannot be verified is a
      // bad signature.
      let verified: ReturnType<typeof verifyResponseSignature>;
      try {
        verified = verifyResponseSignature(
          response as unknown as Record<string, unknown>,
          clientOptions.hmacKey,
          sessionId,
        );
      } catch (error) {
        throw new GuardianSignatureError(`response signature could not be checked: ${printable((error as Error)?.message)}`);
      }
      // An unsigned error is still believed, whatever its code (D-040). The
      // Guardian cannot sign some refusals at all -- an oversize body, a parse
      // error, a request whose own signature failed -- because they come
      // before any session key. Throwing here made them unclassifiable, so
      // the posture answered and under `proceed` the step ran. Trusting one
      // costs nothing: an error can only fail the step closed. Never with a
      // `result` beside it, because requestDecision honours a result first
      // and that would let an unsigned decision through.
      const error = response.error as { code?: unknown; message?: unknown } | null | undefined;
      const unsignedError = response.result === undefined && error != null;
      if (!verified.valid && !unsignedError) {
        throw new GuardianSignatureError(verified.reason);
      }
      signedError = verified.valid && response.result === undefined && error != null;
    }

    // An error the Guardian could not address, let through to the caller
    // rather than thrown away by the correlation check below. A JSON-RPC
    // response MUST carry `id: null` when the request's id could not be
    // determined, and for a parse error it never can be -- so the one
    // response that names why the Guardian would not read this envelope is
    // also the one response whose id can never match. Failing correlation on
    // it replaced the refusal code with a mismatch error, which classifies as
    // a plain delivery failure: a `-32700` could not reach the classifier at
    // all, and under a `proceed` posture the step ran.
    //
    // Narrow deliberately, to an `id: null` that also carries an `error`. A
    // null id on a RESULT is a genuine correlation failure -- a Guardian
    // answering a decision it cannot say whose it is -- and that still throws
    // below, which is the whole reason the check exists.
    if (response.id === null && response.error !== undefined) {
      return response;
    }

    if (response.id !== envelope.id) {
      throw new GuardianResponseMismatchError(envelope.id, response.id);
    }

    // The one error that follows the posture: the Guardian vouching, under
    // the session key, that it failed internally on THIS request. An unsigned
    // -32603 is anyone's to send, so it stays a refusal like every other
    // error. So does a signed one with a null id, above, and one that names
    // another request has just thrown: either could be an old answer replayed
    // at a step an attacker wants to fail open.
    if (signedError && response.error?.code === -32603) {
      throw new GuardianInternalError(printable(response.error.message));
    }

    // The ACS-layer claim, checked only when a result makes it: a ServerHello
    // and a JSON-RPC error carry no request_id, and neither is broken here.
    // `undefined !== envelope.params.request_id` would fire on a handshake,
    // so the guard is on the result's field, not on the envelope's.
    const resultRequestId = (response.result as { request_id?: unknown } | undefined)?.request_id;
    if (resultRequestId !== undefined && resultRequestId !== envelope.params.request_id) {
      throw new GuardianResultCorrelationError(envelope.params.request_id, resultRequestId);
    }

    return response;
  }

  return {
    post,

    async requestDecision(envelope: AcsRequestEnvelope, options: PostOptions = {}): Promise<DecisionOrFailure> {
      let response: JsonRpcResponse;
      try {
        response = await post(envelope, options);
      } catch (failure) {
        // A timeout, a dead transport, an HTTP refusal, an uncorrelated
        // response, a body that is not JSON.
        // None of them carry a decision, so all of them are the same answer --
        // and turning the throw into that answer here is what stops a caller's
        // catch block from having to work out which stage of its own sequence
        // threw.
        return { decisionArrived: false, failure };
      }

      // An arriving decision is checked for FIRST. A JSON-RPC response
      // carrying both `error` and `result` is malformed per JSON-RPC, but if
      // the `result` names a decision then a decision did arrive, and an
      // arriving `deny` must be honoured -- answering it with a failure
      // instead would let a delivery-failure rule overrule a policy decision.
      const arrived = response.result as AcsDecision | undefined;
      if (typeof arrived?.decision === "string") {
        return { decisionArrived: true, decision: arrived };
      }

      // Anything with no decision in it is a failure of this exchange, and the
      // `error` is used as the failure when there is one -- unwrapped, the
      // JSON-RPC error object itself, because its `code` is what tells the
      // host whether the Guardian refused this envelope (fail closed) or
      // merely failed to deliver a decision (apply the posture). Wrapping it
      // in an Error here would flatten that distinction into a string.
      return {
        decisionArrived: false,
        failure: response.error ?? new Error("guardian's response carried neither a decision nor an error"),
      };
    },
  };
}
