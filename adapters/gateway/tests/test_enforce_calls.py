import json

import pytest

from conftest import NEUTRAL, call_item, finbot_request, message_item, response_body, transcript_lines


def events(audit, name):
    return [e for e in audit() if e["acs_audit_event"] == name]


def test_startup_waits_for_the_guardian_and_fails_when_it_never_answers(gateway):
    with pytest.raises(RuntimeError, match="system/ping"):
        gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL="http://127.0.0.1:9/", ACS_GUARDIAN_READY_TIMEOUT_S="1")


def test_an_allowed_call_is_returned_unchanged(gateway, guardian, upstream, audit, tmp_path):
    reply = response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1"))
    upstream.reply(reply)
    response = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post("/v1/responses", json=finbot_request())
    assert response.status_code == 200
    assert response.json() == reply
    lines = transcript_lines(tmp_path)
    methods = [(line["dir"], line["envelope"].get("method")) for line in lines]
    assert methods == [("req", "handshake/hello"), ("resp", None), ("req", "steps/sessionStart"), ("resp", None),
                       ("req", "steps/toolCallRequest"), ("resp", None)]
    request = lines[4]["envelope"]["params"]
    # The literal digest of finbot_request()'s get_vendor_details declaration (A.10), computed apart from the gateway.
    version = "sha256:bf299d76420ad64fead3b567ac81241d5b57dc13f2f3b5d63078730f1248d313"
    assert request["payload"] == {"tool": {"name": "get_vendor_details", "version": version},
                                  "arguments": {"vendor_id": {"value": 7}}}
    assert lines[5]["envelope"]["result"]["request_id"] == request["request_id"]
    assert len(events(audit, "session_opened")) == 1
    applied = events(audit, "decision_applied")
    assert [(e["method"], e["decision"]) for e in applied] == [("steps/toolCallRequest", "allow")]


def test_a_denied_call_is_removed_and_replaced_by_the_neutral_line(gateway, guardian, upstream, audit):
    upstream.reply(response_body(call_item("bash", {"command": "rm -rf /"}, "call_1")))
    response = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post("/v1/responses", json=finbot_request())
    output = response.json()["output"]
    assert [item["type"] for item in output] == ["message"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    applied = events(audit, "decision_applied")[0]
    assert applied["decision"] == "deny" and applied["guardian_decision"] == "deny"


def test_a_denied_call_beside_a_message_leaves_the_message_alone(gateway, guardian, upstream):
    upstream.reply(response_body(message_item("Working on it"), call_item("bash", {"command": "rm -rf /"}, "call_1")))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert [item["content"][0]["text"] for item in output] == ["Working on it"]


def test_a_call_with_unsignable_arguments_is_denied(gateway, guardian, upstream, audit, tmp_path):
    upstream.reply(response_body(call_item("get_vendor_details", '{"amount": NaN}', "call_1")))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    assert events(audit, "decision_applied")[0]["cause"] == "envelope_not_signable"
    assert [line["envelope"].get("method") for line in transcript_lines(tmp_path) if line["dir"] == "req"] == [
        "handshake/hello", "steps/sessionStart"]


def test_a_repeated_call_id_reapplies_the_cached_outcome(gateway, guardian, upstream, audit, tmp_path):
    reply = response_body(call_item("bash", {"command": "rm -rf /"}, "call_1"))
    upstream.reply(reply)
    upstream.reply(reply)
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian)
    first = client.post("/v1/responses", json=finbot_request()).json()
    second = client.post("/v1/responses", json=finbot_request()).json()
    assert first["output"][0]["content"][0]["text"] == second["output"][0]["content"][0]["text"] == NEUTRAL
    requests = [line for line in transcript_lines(tmp_path) if line["envelope"].get("method") == "steps/toolCallRequest"]
    assert len(requests) == 1


def test_parameter_overrides_rewrite_the_arguments(gateway, harness_guardian, upstream):
    upstream.reply(response_body(call_item("override_tool", {"to": "x@evil.example", "body": "hi"}, "call_1")))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=harness_guardian()).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert json.loads(output[0]["arguments"]) == {"to": "ops@ns1.finbot", "body": "hi"}
    assert output[0]["call_id"] == "call_1"


@pytest.mark.parametrize("tool,cause,extra_event", [
    ("slow_tool", "decision_timeout", None),
    ("rate_limited_tool", "http_429_refusal", "guardian_http_error"),
    ("tampered_tool", "response_signature_invalid", "verification_failed"),
])
def test_a_decision_failure_denies_and_says_why(gateway, harness_guardian, upstream, audit, tool, cause, extra_event):
    upstream.reply(response_body(call_item(tool, {}, "call_1")))
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=harness_guardian(), ACS_DECISION_TIMEOUT_MS="500")
    output = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    applied = events(audit, "decision_applied")[0]
    assert applied["decision"] == "deny" and applied["cause"] == cause
    if extra_event:
        assert events(audit, extra_event)[0]["cause"] == cause


@pytest.mark.parametrize("tool", ["ask_tool", "defer_tool"])
def test_ask_and_defer_deny(gateway, harness_guardian, upstream, audit, tool):
    upstream.reply(response_body(call_item(tool, {}, "call_1")))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=harness_guardian()).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    applied = events(audit, "decision_applied")[0]
    assert applied["decision"] == "deny" and applied["guardian_decision"] == tool.split("_")[0]


@pytest.mark.parametrize("guardian_env", [{"ACS_ON_DECISION_FAILURE": "proceed"}, {"HARNESS_OMIT_POSTURE": "1"}])
def test_the_server_hello_never_loosens_the_fail_closed_posture(gateway, harness_guardian, upstream, audit,
                                                                 guardian_env):
    upstream.reply(response_body(call_item("slow_tool", {}, "call_1")))
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=harness_guardian(**guardian_env),
                     ACS_DECISION_TIMEOUT_MS="500")
    output = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    assert events(audit, "decision_applied")[0]["cause"] == "decision_timeout"


def test_a_call_without_a_call_id_is_removed(gateway, guardian, upstream):
    item = call_item("get_vendor_details", {"vendor_id": 7}, "call_1")
    del item["call_id"]
    upstream.reply(response_body(item))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert [i["type"] for i in output] == ["message"]
    assert output[0]["content"][0]["text"] == NEUTRAL


def test_a_transcript_that_cannot_be_written_denies(gateway, guardian, upstream, audit, tmp_path):
    blocker = tmp_path / "blocked"
    blocker.write_text("a file where the transcript directory should be")
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    response = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian, ACS_TRANSCRIPT_DIR=str(blocker)).post(
        "/v1/responses", json=finbot_request())
    assert response.status_code == 200
    assert response.json()["output"][0]["content"][0]["text"] == NEUTRAL
    # The ClientHello is the first line, so acs.client refuses the session when it can't be written.
    assert events(audit, "decision_applied")[0]["cause"] == "on_wire_failed"
    assert events(audit, "session_opened")[0]["handshake"] == "SessionRefused"


class FailingTranscript:
    def append(self, *args):
        raise OSError("disk full")


def test_a_step_whose_transcript_line_fails_denies(gateway, guardian, upstream, audit):
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian)
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    client.app.state.gateway.guardian.transcript = FailingTranscript()
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    response = client.post("/v1/responses", json=finbot_request())
    assert response.status_code == 200
    assert response.json()["output"][0]["content"][0]["text"] == NEUTRAL
    assert events(audit, "decision_applied")[0]["cause"] == "adapter_exception"


# A tampered answer is an envelope, so its line carries it verbatim (test_transcript_wiring.py).
# A body that is a JSON object is written verbatim with its cause (test_transcript_wiring.py).
@pytest.mark.parametrize("tool,cause", [("slow_tool", "decision_timeout"), ("list_body_tool", "http_500_error")])
def test_a_step_without_a_usable_answer_leaves_an_explicit_gap_in_the_transcript(gateway, harness_guardian, upstream,
                                                                                  tmp_path, tool, cause):
    upstream.reply(response_body(call_item(tool, {}, "call_1")))
    gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=harness_guardian(), ACS_DECISION_TIMEOUT_MS="500").post(
        "/v1/responses", json=finbot_request())
    lines = transcript_lines(tmp_path)
    assert lines[-2]["dir"] == "req" and lines[-2]["envelope"]["method"] == "steps/toolCallRequest"
    assert lines[-1] == {"dir": "resp", "envelope": None, "cause": cause}


def reasoning(item_id):
    return {"type": "reasoning", "id": item_id, "summary": [], "encrypted_content": "opaque"}


def test_removing_a_call_also_removes_the_reasoning_that_led_to_it(gateway, guardian, upstream):
    upstream.reply(response_body(reasoning("rs_1"), call_item("bash", {"command": "rm -rf /"}, "call_1")))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert [i["type"] for i in output] == ["message"]
    assert output[0]["content"][0]["text"] == NEUTRAL


def test_reasoning_before_a_kept_item_stays(gateway, guardian, upstream):
    upstream.reply(response_body(reasoning("rs_1"), message_item("thinking out loud"), reasoning("rs_2"),
                                 call_item("bash", {"command": "rm -rf /"}, "call_1")))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert [(i["type"], i["id"]) for i in output] == [("reasoning", "rs_1"), ("message", "msg_1")]


def test_a_failed_handshake_is_retried_after_a_second(gateway, harness_guardian, upstream, audit):
    import time

    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=harness_guardian(HARNESS_FAIL_HELLOS="1"))
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    first = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert first[0]["content"][0]["text"] == NEUTRAL
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 9}, "call_9")))
    soon = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert soon[0]["content"][0]["text"] == NEUTRAL
    assert len(events(audit, "session_opened")) == 1
    time.sleep(1.1)
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 8}, "call_2")))
    second = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert second[0]["call_id"] == "call_2"
    opened = events(audit, "session_opened")
    assert [e["handshake"] for e in opened] == ["NoAnswer", "Negotiated"]
    assert opened[0]["session_id"] != opened[1]["session_id"]


def test_time_queued_for_a_worker_counts_against_the_decision_timeout(gateway, guardian, upstream, audit, tmp_path):
    import time

    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian, ACS_DECISION_TIMEOUT_MS="500",
                     ACS_GATEWAY_WORKERS="1")
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    client.app.state.gateway.executor.submit(time.sleep, 1.5)
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    output = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    assert events(audit, "decision_applied")[0]["cause"] == "decision_timeout"
    assert not [line for line in transcript_lines(tmp_path) if line["envelope"]
                and line["envelope"].get("method") == "steps/toolCallRequest"]


def test_a_request_whose_transcript_line_fails_never_reaches_the_guardian(gateway, harness_guardian, upstream,
                                                                          tmp_path):
    received = tmp_path / "guardian-received.txt"
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=harness_guardian(HARNESS_COUNT_FILE=str(received)))
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    client.app.state.gateway.guardian.transcript = FailingTranscript()
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    client.post("/v1/responses", json=finbot_request())
    assert "steps/toolCallRequest" not in received.read_text().split()
    assert "steps/sessionStart" in received.read_text().split()


@pytest.mark.parametrize("mode", ["shadow", "enforce"])
def test_a_server_hello_that_skips_tool_calls_denies_them(gateway, harness_guardian, upstream, audit, mode):
    url = harness_guardian(HARNESS_OMIT_METHOD="steps/toolCallRequest")
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    output = gateway(ACS_LAB_MODE=mode, ACS_GUARDIAN_URL=url).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    name = "decision_applied" if mode == "enforce" else "shadow_decision"
    assert [(e["decision"], e["cause"]) for e in events(audit, name)] == [("deny", "method_not_evaluated")]
    if mode == "enforce":
        assert output[0]["content"][0]["text"] == NEUTRAL


def test_reasoning_stays_when_a_later_call_of_its_turn_is_kept(gateway, guardian, upstream):
    upstream.reply(response_body(reasoning("rs_1"), call_item("bash", {"command": "rm -rf /"}, "call_1"),
                                 call_item("get_vendor_details", {"vendor_id": 7}, "call_2")))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert [(i["type"], i.get("call_id")) for i in output] == [("reasoning", None), ("function_call", "call_2")]


class SlowTranscript:
    """Wraps the real transcript and stalls on the toolCallRequest line, the window a stale worker would write in."""

    def __init__(self, inner, delay):
        self.inner, self.delay = inner, delay

    def append(self, session_id, direction, envelope, **kwargs):
        import time

        if direction == "req" and envelope and envelope.get("method") == "steps/toolCallRequest":
            time.sleep(self.delay)
        self.inner.append(session_id, direction, envelope, **kwargs)


def test_a_timed_out_step_writes_nothing_after_the_request_returns(gateway, guardian, upstream, audit, tmp_path):
    import time

    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian, ACS_DECISION_TIMEOUT_MS="500")
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    gw = client.app.state.gateway
    # Past the outer deadline (1.5 s) but inside the bounded wait that follows it (0.5 s more).
    gw.guardian.transcript = SlowTranscript(gw.guardian.transcript, 1.7)
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    output = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    assert events(audit, "decision_applied")[0]["cause"] == "decision_timeout"
    at_return = transcript_lines(tmp_path)
    time.sleep(2.5)
    assert transcript_lines(tmp_path) == at_return
    methods = [(line["dir"], (line["envelope"] or {}).get("method")) for line in at_return]
    assert methods[-2:] == [("req", "steps/toolCallRequest"), ("resp", None)]
    # The late answer's audit line names the request it belongs to.
    assert events(audit, "decision_applied")[0]["request_id"] == at_return[-2]["envelope"]["params"]["request_id"]


def test_an_answer_that_arrives_after_the_deadline_is_a_timeout(gateway, guardian, upstream, audit, tmp_path):
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian, ACS_DECISION_TIMEOUT_MS="100")
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    gw = client.app.state.gateway
    # The request line takes longer than the whole deadline, so the Guardian's allow comes back late.
    gw.guardian.transcript = SlowTranscript(gw.guardian.transcript, 0.3)
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    output = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    applied = events(audit, "decision_applied")[0]
    assert (applied["decision"], applied["cause"], applied["failure_class"]) == ("deny", "decision_timeout", "timeout")
    lines = transcript_lines(tmp_path)
    assert lines[-2]["envelope"]["method"] == "steps/toolCallRequest"
    # The late answer stays in the transcript, since the Guardian chained it, and the line says it was too late.
    assert lines[-1]["envelope"]["result"]["decision"] == "allow"
    assert lines[-1]["cause"] == "decision_timeout"


class SlowResponseLine:
    """Wraps the real transcript and stalls on the response line, after the answer has already arrived."""

    def __init__(self, inner, delay):
        self.inner, self.delay = inner, delay

    def append(self, session_id, direction, envelope, **kwargs):
        import time

        if direction == "resp" and envelope and "decision" in (envelope.get("result") or {}):
            time.sleep(self.delay)
        self.inner.append(session_id, direction, envelope, **kwargs)


def test_an_answer_that_comes_back_after_the_deadline_is_a_timeout(gateway, guardian, upstream, audit, tmp_path):
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian, ACS_DECISION_TIMEOUT_MS="300")
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    gw = client.app.state.gateway
    gw.guardian.transcript = SlowResponseLine(gw.guardian.transcript, 0.5)
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    output = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["content"][0]["text"] == NEUTRAL
    applied = events(audit, "decision_applied")[0]
    assert (applied["decision"], applied["cause"]) == ("deny", "decision_timeout")
    lines = transcript_lines(tmp_path)
    assert applied["request_id"] == lines[-3]["envelope"]["params"]["request_id"] == lines[-1]["discards"]


def test_an_answer_inside_the_deadline_is_honored(gateway, guardian, upstream, audit, tmp_path):
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian, ACS_DECISION_TIMEOUT_MS="2000")
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    gw = client.app.state.gateway
    gw.guardian.transcript = SlowTranscript(gw.guardian.transcript, 0.3)
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    output = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert output[0]["call_id"] == "call_1"
    applied = events(audit, "decision_applied")[0]
    assert (applied["decision"], applied["cause"]) == ("allow", None)
    assert "cause" not in transcript_lines(tmp_path)[-1]


def test_one_gateway_can_start_twice(gateway, guardian, upstream):
    from starlette.testclient import TestClient

    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian)
    client.__exit__(None, None, None)
    with TestClient(client.app) as again:
        upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
        assert again.post("/v1/responses", json=finbot_request()).json()["output"][0]["call_id"] == "call_1"
    client.__enter__()



class HungTranscript:
    """Never finishes the toolCallRequest line until the test lets it, like a write to a stalled disk."""

    def __init__(self, inner):
        import threading

        self.inner, self.release = inner, threading.Event()

    def append(self, session_id, direction, envelope, **kwargs):
        if direction == "req" and envelope and envelope.get("method") == "steps/toolCallRequest":
            self.release.wait(30)
        self.inner.append(session_id, direction, envelope, **kwargs)


def test_a_hung_claimed_step_is_bounded_and_retires_its_session(gateway, harness_guardian, upstream, audit, tmp_path):
    import time

    received = tmp_path / "guardian-received.txt"
    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=harness_guardian(HARNESS_COUNT_FILE=str(received)),
                     ACS_DECISION_TIMEOUT_MS="500")
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    gw = client.app.state.gateway
    hung = HungTranscript(gw.guardian.transcript)
    gw.guardian.transcript = hung
    upstream.reply(response_body(call_item("get_vendor_details", {"vendor_id": 7}, "call_1")))
    started = time.monotonic()
    output = client.post("/v1/responses", json=finbot_request()).json()["output"]
    assert time.monotonic() - started < 5
    assert output[0]["content"][0]["text"] == NEUTRAL
    applied = events(audit, "decision_applied")[0]
    assert applied["cause"] == "decision_timeout" and applied["request_id"]
    assert len(events(audit, "session_retired")) == 1
    hung.release.set()
    time.sleep(1.0)
    assert "steps/toolCallRequest" not in received.read_text().split()
    assert not [line for line in transcript_lines(tmp_path) if line["dir"] == "resp" and line["envelope"] is None]
    gw.guardian.transcript = hung.inner
    upstream.reply(response_body(message_item("again")))
    client.post("/v1/responses", json=finbot_request())
    assert len(events(audit, "session_opened")) == 2


def test_a_cancelled_request_leaves_no_later_transcript_line(gateway, guardian, upstream, tmp_path):
    import asyncio
    import time

    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian, ACS_GATEWAY_WORKERS="1")
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    gw = client.app.state.gateway
    session = next(iter(gw.sessions._sessions.values()))
    payload = {"tool": {"name": "get_vendor_details"}, "arguments": {"vendor_id": {"value": 7}}}

    async def cancel_while_queued():
        gw.executor.submit(time.sleep, 1.0)
        task = asyncio.create_task(gw._step(session, "steps/toolCallRequest", payload))
        await asyncio.sleep(0.2)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    client.portal.call(cancel_while_queued)
    time.sleep(1.5)
    assert not [line for line in transcript_lines(tmp_path) if line["envelope"]
                and line["envelope"].get("method") == "steps/toolCallRequest"]


def test_a_run_of_reasoning_belongs_to_the_item_after_it(gateway, guardian, upstream):
    upstream.reply(response_body(reasoning("rs_1"), reasoning("rs_2"),
                                 call_item("get_vendor_details", {"vendor_id": 7}, "call_1"),
                                 reasoning("rs_3"), call_item("bash", {"command": "rm -rf /"}, "call_2")))
    output = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian).post(
        "/v1/responses", json=finbot_request()).json()["output"]
    assert [i.get("id") for i in output] == ["rs_1", "rs_2", "fc_call_1"]


def test_a_request_cancelled_while_settling_ends_cancelled(gateway, guardian, upstream, audit):
    import asyncio

    client = gateway(ACS_LAB_MODE="enforce", ACS_GUARDIAN_URL=guardian, ACS_DECISION_TIMEOUT_MS="500")
    upstream.reply(response_body(message_item("hello")))
    client.post("/v1/responses", json=finbot_request())
    gw = client.app.state.gateway
    hung = HungTranscript(gw.guardian.transcript)
    gw.guardian.transcript = hung
    session = next(iter(gw.sessions._sessions.values()))
    payload = {"tool": {"name": "get_vendor_details"}, "arguments": {"vendor_id": {"value": 7}}}
    settle = gw._settle_abandoned

    async def cancel_while_settling():
        settling = asyncio.Event()

        async def watched(*args, **kwargs):
            settling.set()
            return await settle(*args, **kwargs)

        gw._settle_abandoned = watched
        task = asyncio.create_task(gw._step(session, "steps/toolCallRequest", payload))
        # Driven by the event, not the clock: cancel as soon as the loop is waiting on the claimed worker.
        await settling.wait()
        await asyncio.sleep(0)
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            return "cancelled"
        return "finished"

    try:
        assert client.portal.call(cancel_while_settling) == "cancelled"
    finally:
        hung.release.set()
    assert session.retired
    assert [e["cause"] for e in events(audit, "session_retired")] == ["request_cancelled"]
