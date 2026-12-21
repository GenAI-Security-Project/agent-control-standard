"""A refusal blocks whatever the posture, a decision failure follows it, and only the agent can loosen it (#32).

The default posture is deny. The Guardian's on_decision_failure can make it stricter and never
looser, and every error but a signed -32603 is a refusal. Each test below fails if one of those
rules disappears from the text or the schemas that state it.
"""

import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parent.parent
SPEC = ROOT / "specification" / "v0.1.0"
SPECIFICATION = ROOT / "docs" / "spec" / "instrument" / "specification.md"


def _section(heading: str, next_heading: str) -> str:
    text = SPECIFICATION.read_text(encoding="utf-8")
    return text.split(heading, 1)[1].split(next_heading, 1)[0]


def _schema(name: str) -> dict:
    return json.loads((SPEC / name).read_text(encoding="utf-8"))


def _response_envelope_validator() -> Draft202012Validator:
    resources = []
    for path in sorted(SPEC.rglob("*.json")):
        doc = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and "$id" in doc:
            resources.append((doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012)))
    return Draft202012Validator(_schema("response-envelope.json"), registry=Registry().with_resources(resources))


def test_a_decision_failure_follows_the_posture_and_a_refusal_never_does():
    honoring = _section("### 6.4 Honoring decisions (normative)", "### 6.5")
    assert "A decision failure follows the failure posture below." in honoring
    assert "signed `-32603` `Internal error`" in honoring
    assert "any HTTP status other than `2xx`, `408` and `5xx`, whatever its body, such as a `3xx`, a `401` or a `429`" in honoring
    assert "Under `408` or `5xx`, a body that parses as a JSON-RPC 2.0 response object is judged as it would be under `2xx`, and any other body counts as no JSON-RPC body" in honoring
    assert "a decision with no signature" in honoring, "an unsigned result must refuse like an unsigned error"
    assert "A signed `-32603` is a decision failure only when it passes every check in the refusal list" in honoring
    assert "A step that got a decision failure MAY be retried the same way" in honoring
    assert "is a fallback, not a refusal, whether or not it is signed: the Observed Agent resends each step on its own" in honoring, "the batching fallback must not block, signed or unsigned"
    assert "The Observed Agent MUST NOT follow a redirect." in honoring
    assert "which covers every §17.1 code and any code added later" in honoring
    assert "fails `response-envelope.json`, an `allow` included" in honoring
    assert "The Observed Agent MUST block the step whatever the posture, unless the step has nothing to block (below)." in honoring
    assert "it runs within the time left of the step's negotiated timeout" in honoring, "a recovery has no time bound"
    assert "Otherwise a refused step stays blocked" in honoring, "a recovery that times out could release a refused step"


def test_only_the_agents_own_configuration_opts_into_proceed():
    honoring = _section("### 6.4 Honoring decisions (normative)", "### 6.5")
    assert "`deny` (fail-closed) unless the Observed Agent's own deployment configuration opts into `proceed`" in honoring
    assert "can only make it stricter" in honoring

    posture = _schema("handshake.json")["$defs"]["ServerHello"]["properties"]["on_decision_failure"]
    assert "default" not in posture, "an absent on_decision_failure leaves the agent's own posture in force"
    assert "stricter, never looser" in posture["description"]


def test_a_handshake_with_no_usable_answer_refuses_the_session_by_default():
    startup = _section("### 4.1 Handshake failure (normative)", "## 5.")
    assert "The default is `refuse`" in startup
    assert "within the deployment's own handshake timeout, since none is negotiated yet" in startup, "the handshake needs a timeout of its own"
    assert "is a new handshake, and the session starts if it gets a valid ServerHello within that timeout" in startup
    assert "recorded in the deployment's own audit log under either posture" in startup


def test_no_page_still_says_the_default_is_proceed():
    stale = re.compile(r"default(?:s|ing)? (?:to |is )?`proceed`|`proceed` by default|'proceed' \(default\)|\"default\": \"proceed\""
                       r"|defaults \([^)]*: proceed|time(?:s|d)? out to `?allow|`proceed`, the specification's default|not yet in the spec text|still names `proceed`|fail-open with audit|proceeds by default|does not reflect that decision yet|which the specification text does not reflect yet"
                       r"|still defaults? to `?proceed|default is still `?proceed|deny becomes the\s+default")
    # The decision log keeps superseded entries such as D-009 as they were, and the TypeScript AGT
    # docs still describe its own proceed default, which issue #722 tracks.
    kept = (ROOT / "docs" / "decisions" / "index.md", ROOT / "reference-implementations" / "agt")
    pages = [*(page for page in ROOT.rglob("*.md")
               if not any(part.startswith(".") or part in ("node_modules", "site") for part in page.relative_to(ROOT).parts)
               and not any(page == path or path in page.parents for path in kept)),
             *SPEC.rglob("*.json")]
    found = [f"{page.relative_to(ROOT)}: {match.group(0)}"
             for page in pages for match in stale.finditer(page.read_text(encoding="utf-8"))]
    assert not found, "\n".join(found)


def test_no_pending_note_names_a_decision_the_text_carries():
    carried = ("D-036", "D-040", "D-043", "D-045", "D-046", "D-057", "D-058", "D-059", "D-060", "D-061")
    found = []
    for page in (ROOT / "docs").rglob("*.md"):
        lines = page.read_text(encoding="utf-8").splitlines()
        for i, line in enumerate(lines):
            if line.startswith('!!! note "Decided, not yet in this text"'):
                body = []
                for following in lines[i + 1:]:
                    if following and not following.startswith("    "):
                        break
                    body.append(following)
                found += [f"{page.relative_to(ROOT)}: {d}" for d in carried if d in "\n".join(body)]
    assert not found, "\n".join(found)


def test_a_step_with_nothing_to_block_is_recorded_and_its_effect_stands():
    honoring = _section("### 6.4 Honoring decisions (normative)", "### 6.5")
    assert "Two kinds of step have nothing to block" in honoring
    assert "the Observed Agent records any refusal or decision failure, and the step's effect stands" in honoring
    assert "a blocked `sessionStart` or `agbom/snapshot` end the session, as a `DENY` there does" in honoring


def test_an_error_goes_unsigned_only_when_the_guardian_has_no_key():
    errors = _section("## 17. Error Handling", "## 18.")
    assert "MUST sign it in `error.signature` (§10) whenever it has a key to sign with" in errors
    signature = _schema("response-envelope.json")["$defs"]["JsonRpcError"]["properties"]["signature"]["description"]
    assert "Absent only when the Guardian has no key to sign with" in signature
    assert "treats every unsigned error as a refusal" in signature


def test_an_ask_never_times_out_into_an_allow():
    assert _schema("ask-details.json")["properties"]["timeout_disposition"]["enum"] == ["deny"]
    approver = _section("## 9. Approver Model", "## 10.")
    assert "resolves as `DENY`: the Observed Agent never proceeds on an ASK on its own" in approver
    assert "leaves the step blocked whatever the failure posture" in approver, "an outage must not release a pending ASK"
    assert "Its `timeout_seconds` still apply: when they elapse, the Observed Agent resolves the step as `DENY`" in approver


def test_every_registry_error_is_a_refusal_and_only_a_signed_internal_error_follows_the_posture():
    errors = _section("## 17. Error Handling", "## 18.")
    assert "Every error in this registry is a refusal" in errors
    assert "A signed `-32603` is the one error that follows the failure posture" in errors
    assert "`reason_code:" not in errors, "a chain mismatch deny uses the reason_codes array"


def test_an_error_carries_its_signature_and_the_fields_its_recovery_reads():
    error = _schema("response-envelope.json")["$defs"]["JsonRpcError"]["properties"]
    assert error["signature"]["$ref"] == "request-envelope.json#/$defs/Signature"

    validator = _response_envelope_validator()
    signed = {"jsonrpc": "2.0", "id": "rpc-1", "error": {
        "code": -32001, "message": "UNSUPPORTED_VERSION",
        "data": {"reason": "no common version", "supported_versions": ["0.2.0"]},
        "signature": {"algorithm": "HMAC-SHA256", "value": "AAAA", "key_id": "k1"}}}
    assert validator.is_valid(signed)

    not_an_object = {**signed, "error": {**signed["error"], "data": "no common version"}}
    assert not validator.is_valid(not_an_object), "the recovery column reads data as an object"

    bad_versions = {**signed, "error": {**signed["error"], "data": {"supported_versions": ["latest"]}}}
    assert not validator.is_valid(bad_versions)


def test_trace_records_the_posture_the_agent_applied():
    mapping = json.loads((SPEC / "trace" / "otel-mapping.json").read_text(encoding="utf-8"))
    values = mapping["properties"]["decision_failure_event"]["properties"]["attribute_values"]["description"]
    assert "the posture the Observed Agent applied" in values
    assert "At a step with something to block, a refusal is always fail_closed" in values
    assert "A refusal or decision failure at a step with nothing to block (Specification §6.4)" in values
    assert "is fail_open, because the step's effect stands" in values, "the step ran, so a search for fail_open events must find it"
    assert "fail_open for on_decision_failure proceed" not in values, "the Guardian's proceed no longer sets the posture"
    record = "MUST record every decision failure and every refusal, under either posture"
    assert record in mapping["properties"]["decision_failure_event"]["description"]
    assert record in (ROOT / "docs" / "spec" / "trace" / "events.md").read_text(encoding="utf-8")


def test_a_guardian_reports_only_the_posture_it_can_know():
    mapping = json.loads((SPEC / "trace" / "otel-mapping.json").read_text(encoding="utf-8"))
    failure = mapping["properties"]["decision_failure_event"]["properties"]["attribute_values"]
    assert "unknown" in failure["default"]["acs.failure.posture"]
    assert "on an event it emits for any other step it sets fail_closed in that case or when the error it returned is a refusal, and unknown otherwise" in failure["description"]
    assert "A refused handshake is fail_closed." in failure["description"], "a refused handshake never ran, so it cannot be fail_open"

    late = json.loads((SPEC / "trace" / "ocsf-mapping.json").read_text(encoding="utf-8"))["properties"]["decision_class"]["properties"]["late_decision"]
    assert late["properties"]["finding_types"]["default"] == ["late_decision_fail_closed", "late_decision_posture_unknown", "late_decision_fail_open"]
    assert "late_decision_fail_open at a step with nothing to block (Specification §6.4)" in late["description"], "that step ran, so its late decision is never fail_closed"
    assert "true for any verdict other than allow under late_decision_fail_open or late_decision_posture_unknown" in late["description"]


def test_a_blocked_step_says_why_it_was_blocked():
    honoring = _section("### 6.4 Honoring decisions (normative)", "### 6.5")
    assert "with its failure class and its cause, such as the JSON-RPC error code, the HTTP status, the timeout that elapsed, or the check that failed" in honoring
    session_end = json.loads((SPEC / "hooks" / "session-end.json").read_text(encoding="utf-8"))
    assert "Decision failures and refusals the Observed Agent recorded" in json.dumps(session_end), "the sessionEnd count must include refusals"
    assert "SHOULD tell the user and the agent that ACS blocked it and why" in honoring
    assert "rather than copying from the response" in honoring


def test_a_decision_that_arrives_after_the_timeout_changes_nothing():
    honoring = _section("### 6.4 Honoring decisions (normative)", "### 6.5")
    assert "A decision that arrives after the negotiated timeout changes nothing" in honoring
    assert "MUST keep that outcome and discard the late answer, for that request and for any other" in honoring
    assert "settle when the timeout elapses, blocked if it was refused and under the posture otherwise" in honoring
    assert "Under `proceed`, the action runs even when a `DENY` arrives after the timeout but before the action has started" in honoring
    assert "SHOULD be shorter than the host framework's own hook timeout" in honoring
    conformance = (ROOT / "docs" / "spec" / "conformance.md").read_text(encoding="utf-8")
    assert "a decision that arrives after the timeout leaves that outcome as it is" in conformance
    faq = (ROOT / "docs" / "topics" / "faq.md").read_text(encoding="utf-8")
    assert "keep that outcome when a decision arrives after the timeout" in faq


def test_a_gating_hook_blocks_when_it_breaks():
    honoring = _section("### 6.4 Honoring decisions (normative)", "### 6.5")
    assert "A deployment SHOULD configure every hook that gates an action so that the host blocks the action when the hook fails" in honoring
    assert '`"onFailure": "block"` in Claude Code and `"failClosed": true` in Cursor' in honoring
