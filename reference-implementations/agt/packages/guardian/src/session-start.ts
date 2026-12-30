/**
 * What `steps/sessionStart` establishes for a session, and the two rules the
 * standard gives the Guardian about it (#167).
 *
 * `hooks/session-start.json` lets the hook carry `user_identity`,
 * `policy_mode`, and an `intent`, and says what the Guardian owes each:
 *
 *   - "When present, the Guardian MUST treat this as the canonical session
 *     Intent: any later agentTrigger that attempts to establish a different
 *     Intent MUST be rejected." A later sessionStart in the same session is
 *     held to the same rule here: the hook "fires once at session initiation",
 *     so a second one carrying another Intent is an attempt to replace the
 *     baseline, not a fresh session.
 *   - `policy_mode`: "If Intent is also established here (or later via
 *     agentTrigger), Intent.scope_mode MUST equal this value."
 *
 * Both are checked before any policy, as the Go Guardian checks its Intent
 * rule (`reference-implementations/agt-go/guardian/step.go`, `intent`), and a
 * rejected step is denied with `intent_mismatch`, the reason code that
 * Guardian uses. What a session establishes is first-write-wins, field by
 * field: a sessionStart that repeats the established values, or leaves a field
 * out, conflicts with nothing.
 *
 * Identity *binding* -- checking that `user_identity` belongs to the
 * authenticated caller -- is #166 and is not done here. This module only keeps
 * the identity the session declared, so later hooks for the same `session_id`
 * can read it.
 */
import { jcsCanonicalise } from "./verify-signature.ts";

/** The three `scope_mode` / `policy_mode` values `hooks/session-start.json` enumerates. */
export type ScopeMode = "strict" | "moderate" | "permissive";

/**
 * What a session's `steps/sessionStart` established. Every member is
 * optional because every payload member is: the simplest valid sessionStart is
 * an empty payload that only marks the session boundary.
 *
 * `intent` is kept whole, as the canonical Intent the schema calls it, rather
 * than reduced to its `raw` text: `parsed` and `scope_mode` are what a later
 * policy is held to, and keeping only the text would lose both.
 */
export type EstablishedSession = {
  readonly user_identity?: Readonly<Record<string, unknown>>;
  readonly policy_mode?: ScopeMode;
  readonly intent?: Readonly<Record<string, unknown>>;
};

/** Why a sessionStart was rejected: the reason code and the human-readable reasoning. */
export type SessionStartRejection = { reasonCode: "intent_mismatch"; message: string };

/**
 * The sessionStart members this module reads, off a payload that has already
 * passed `hooks/session-start.json` -- so each member, when present, has the
 * schema's type and nothing here re-validates it.
 */
export function sessionStartFields(payload: Record<string, unknown>): EstablishedSession {
  const { user_identity, policy_mode, intent } = payload as {
    user_identity?: Record<string, unknown>;
    policy_mode?: ScopeMode;
    intent?: Record<string, unknown>;
  };
  return {
    ...(user_identity === undefined ? {} : { user_identity }),
    ...(policy_mode === undefined ? {} : { policy_mode }),
    ...(intent === undefined ? {} : { intent }),
  };
}

/**
 * The rejection a sessionStart earns against what its session already
 * established, or `undefined` when it conflicts with nothing.
 *
 * Checked in this order, and the first failure is the one reported:
 *
 *   1. The carried Intent differs from the established one.
 *   2. The carried `policy_mode` differs from the established one. A session's
 *      declared scope cannot be relaxed by sending a second sessionStart.
 *   3. The Intent's `scope_mode` differs from the session's `policy_mode`,
 *      whichever of them this step carries and whichever the session already
 *      holds.
 */
export function checkSessionStart(
  carried: EstablishedSession,
  established: EstablishedSession | undefined,
): SessionStartRejection | undefined {
  if (carried.intent !== undefined && established?.intent !== undefined && !sameIntent(carried.intent, established.intent)) {
    return {
      reasonCode: "intent_mismatch",
      message:
        "steps/sessionStart carries an Intent that differs from the session's established Intent; " +
        "the canonical session Intent cannot be replaced (hooks/session-start.json)",
    };
  }
  if (carried.policy_mode !== undefined && established?.policy_mode !== undefined && carried.policy_mode !== established.policy_mode) {
    return {
      reasonCode: "intent_mismatch",
      message:
        `steps/sessionStart declares policy_mode "${carried.policy_mode}" but the session already declared ` +
        `"${established.policy_mode}"`,
    };
  }
  const policyMode = established?.policy_mode ?? carried.policy_mode;
  const intent = established?.intent ?? carried.intent;
  const scopeMode = intent?.scope_mode;
  if (policyMode !== undefined && typeof scopeMode === "string" && scopeMode !== policyMode) {
    return {
      reasonCode: "intent_mismatch",
      message:
        `Intent.scope_mode "${scopeMode}" does not equal the session's policy_mode "${policyMode}"; ` +
        "hooks/session-start.json requires them to be equal",
    };
  }
  return undefined;
}

/**
 * Two Intents are the same when they canonicalise the same, with `parsed`
 * compared as a set: the order a parser lists capabilities in says nothing
 * about the Intent, and the Go Guardian's `sameIntent` compares it the same
 * way.
 */
export function sameIntent(a: Readonly<Record<string, unknown>>, b: Readonly<Record<string, unknown>>): boolean {
  return jcsCanonicalise(normalizeIntent(a)) === jcsCanonicalise(normalizeIntent(b));
}

function normalizeIntent(intent: Readonly<Record<string, unknown>>): Record<string, unknown> {
  const { parsed, ...rest } = intent;
  if (!Array.isArray(parsed)) return { ...rest, ...(parsed === undefined ? {} : { parsed }) };
  const unique = [...new Set(parsed.map(item => jcsCanonicalise(item)))].sort();
  return { ...rest, parsed: unique };
}
