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
 * it -- a Guardian, or anything else that reaches an unauthenticated socket,
 * can answer with the right `id` and another step's decision. Both are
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
import {
  GuardianDecisionResponseError,
  GuardianResponseValidationError,
  validateGuardianDecisionResult,
  validateGuardianResponse,
} from "./validate-response.ts";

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
  error: { code: number; message: string; data?: unknown };
};

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

/** Thrown when the Guardian's response id doesn't match the request's --
 * i.e. the response cannot be trusted to belong to this request. */
export class GuardianResponseMismatchError extends Error {
  constructor(requestId: string | number, responseId: string | number | null) {
    super(
      `GuardianClient.post: response id ${JSON.stringify(responseId)} does not correlate with request id ${JSON.stringify(requestId)}`,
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
      `GuardianClient.post: result.request_id ${JSON.stringify(resultRequestId)} does not correlate with the request's request_id ${JSON.stringify(requestId)}`,
    );
    this.name = "GuardianResultCorrelationError";
  }
}

/** An HTTP 408/5xx response without a usable JSON-RPC body that §6.4 resolves by posture. */
export class GuardianHttpDecisionFailureError extends Error {
  readonly status: number;
  constructor(status: number) {
    super(`GuardianClient.post: HTTP ${status} carried no JSON-RPC response`);
    this.name = "GuardianHttpDecisionFailureError";
    this.status = status;
  }
}

/** An HTTP status that D-056 defines as a refusal regardless of its body. */
export class GuardianHttpRefusalError extends Error {
  readonly status: number;
  constructor(status: number) {
    super(`GuardianClient.post: Guardian refused the request with HTTP ${status}`);
    this.name = "GuardianHttpRefusalError";
    this.status = status;
  }
}

function isJsonRpcResponseObject(value: unknown): value is JsonRpcResponse {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const response = value as Record<string, unknown>;
  const owns = (key: string) => Object.prototype.hasOwnProperty.call(response, key);
  // D-056's 408/5xx exception is deliberately narrower than "looks like
  // JSON-RPC": it requires one response object, the 2.0 marker, an owned id,
  // and exactly one owned result/error member. Correlation and the canonical
  // response schema still decide whether that candidate is trustworthy.
  return response.jsonrpc === "2.0" && owns("id") && owns("result") !== owns("error");
}

function nonJsonRpcHttpFailure(status: number): Error {
  if (status === 408 || (status >= 500 && status <= 599)) {
    return new GuardianHttpDecisionFailureError(status);
  }
  if (status < 200 || status > 299) {
    return new GuardianHttpRefusalError(status);
  }
  return new GuardianResponseValidationError("/", `HTTP ${status} body is not a JSON-RPC response`);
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
 *   - `decisionArrived: true` -- one did, after the response envelope and its
 *     method-specific AcsResult passed the canonical schema.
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
   * ACS layer by `request_id`. Throws for every delivery failure.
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

/** Binds a Guardian's ACS endpoint and returns the client role for it. */
export function createGuardianClient(url: string): GuardianClient {
  async function post(envelope: JsonRpcRequest, options: PostOptions = {}): Promise<JsonRpcResponse> {
    const { timeoutMs } = options;
    let res: Response;
    try {
      res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(envelope),
        // D-056 makes every 3xx a refusal. Following it would let the
        // redirect target replace that final status and body before this
        // client could enforce the refusal.
        redirect: "manual",
        // §6.4: the negotiated timeout bounds every failure mode. An
        // unambiguous failure (a refused connection) still rejects
        // immediately -- fetch does not wait out the clock for those.
        signal: timeoutMs === undefined ? undefined : AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      if (timeoutMs !== undefined && error instanceof Error && error.name === "TimeoutError") {
        throw new GuardianTimeoutError(timeoutMs);
      }
      throw error;
    }

    const httpStatus = res.status;
    const judgesBody = (httpStatus >= 200 && httpStatus <= 299) || httpStatus === 408 ||
      (httpStatus >= 500 && httpStatus <= 599);
    // Status wins for every other non-2xx. Do this before touching the body:
    // an unreadable or attacker-controlled refusal body cannot change the
    // outcome, and a redirect target is never contacted.
    if (!judgesBody) {
      throw new GuardianHttpRefusalError(httpStatus);
    }

    let response: unknown;
    try {
      // The abort signal also bounds body consumption. A Guardian whose
      // headers beat the timeout while its body does not is still a timeout,
      // not a malformed response.
      response = await res.json();
    } catch (error) {
      if (timeoutMs !== undefined && error instanceof Error && error.name === "TimeoutError") {
        throw new GuardianTimeoutError(timeoutMs);
      }
      // For 408/5xx, an absent, malformed, truncated, or unreadable body is
      // the posture-controlled decision failure D-056 describes. Under 2xx
      // the same condition is an invalid response and fails closed.
      throw nonJsonRpcHttpFailure(httpStatus);
    }

    if (httpStatus === 408 || (httpStatus >= 500 && httpStatus <= 599)) {
      if (!isJsonRpcResponseObject(response)) {
        throw new GuardianHttpDecisionFailureError(httpStatus);
      }
    } else if (typeof response !== "object" || response === null || Array.isArray(response)) {
      throw new GuardianResponseValidationError("/", `HTTP ${httpStatus} body is not a JSON-RPC response object`);
    }

    // A candidate response is not trusted yet. The correlation checks below
    // and the caller's response-envelope validation decide whether it is
    // valid. The assertion only lets those existing checks inspect the wire
    // value.
    const claimedResponse = response as JsonRpcResponse;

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
    if (claimedResponse.id === null && claimedResponse.error !== undefined) {
      return claimedResponse;
    }

    if (claimedResponse.id !== envelope.id) {
      throw new GuardianResponseMismatchError(envelope.id, claimedResponse.id);
    }

    // The ACS-layer claim, checked only when a result makes it: a ServerHello
    // and a JSON-RPC error carry no request_id, and neither is broken here.
    // `undefined !== envelope.params.request_id` would fire on a handshake,
    // so the guard is on the result's field, not on the envelope's.
    const resultRequestId = (claimedResponse.result as { request_id?: unknown } | undefined)?.request_id;
    if (resultRequestId !== undefined && resultRequestId !== envelope.params.request_id) {
      throw new GuardianResultCorrelationError(envelope.params.request_id, resultRequestId);
    }

    return claimedResponse;
  }

  return {
    post,

    async requestDecision(envelope: AcsRequestEnvelope, options: PostOptions = {}): Promise<DecisionOrFailure> {
      let response: JsonRpcResponse;
      try {
        response = await post(envelope, options);
        // `post` also serves handshake/hello, whose result is not a decision.
        // Validate here, at the one boundary that turns a Guardian result into
        // an AcsDecision, so every decision disposition and its conditional
        // fields come from response-envelope.json rather than a hand-written
        // subset. A schema failure travels as a no-decision failure and is
        // classified fail closed by applyFailurePosture.
        validateGuardianResponse(response);
        if (response.result !== undefined) {
          validateGuardianDecisionResult(response.result);
        }
      } catch (failure) {
        // A timeout, a dead transport, an uncorrelated response, a body that is
        // not JSON.
        // None of them carry a decision, so all of them are the same answer --
        // and turning the throw into that answer here is what stops a caller's
        // catch block from having to work out which stage of its own sequence
        // threw.
        return { decisionArrived: false, failure };
      }

      // Schema validation above guarantees that exactly one of `result` and
      // `error` is present, and that every decision result carries the fields
      // its disposition requires. This check narrows the validated response;
      // it no longer decides validity by itself.
      const arrived = response.result as AcsDecision | undefined;
      if (arrived?.type === "final" && typeof arrived.decision === "string") {
        return { decisionArrived: true, decision: arrived };
      }

      // Defensive fallback: method-aware validation above already requires a
      // defined result to satisfy the complete AcsResult schema.
      if (response.result !== undefined) {
        return {
          decisionArrived: false,
          failure: new GuardianDecisionResponseError("/", "result carried no string decision"),
        };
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
