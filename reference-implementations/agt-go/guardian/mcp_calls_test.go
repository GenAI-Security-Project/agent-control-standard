package guardian_test

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/acs"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/guardian"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/disposition"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/method"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/observedagent"
)

const (
	wrappedCall   = "protocols/MCP/tools/call"
	cancelledCall = "protocols/MCP/notifications/cancelled"
)

// mcpSession returns a client whose session is negotiated for every native
// hook and wrapped MCP.
func mcpSession(h *harness) *observedagent.Client { return mcpSessionAt(h, mcpAt("2026-07-28")) }

// mcpAt declares MCP at version.
func mcpAt(version string) acs.WrappedProtocol {
	return acs.WrappedProtocol{Protocol: "MCP", Version: version}
}

// mcpSessionAt negotiates the session with these wrapped protocols, in order;
// each MCP one with a version is also negotiated for the explicit-version
// cancel.
func mcpSessionAt(h *harness, declared ...acs.WrappedProtocol) *observedagent.Client {
	h.t.Helper()
	c := h.client(observedagent.NewUUID())
	methods := append(method.Hooks(), wrappedCall, cancelledCall)
	for _, w := range declared {
		if w.Protocol == "MCP" && w.Version != "" {
			methods = append(methods, "wrapped:mcp-"+w.Version+"/notifications/cancelled")
		}
	}
	hello := observedagent.DefaultHello(methods...)
	hello.WrappedProtocols = declared
	if o, err := c.Handshake(context.Background(), hello); err != nil || o.Hello == nil {
		h.t.Fatalf("handshake: %v %s", err, o.Raw)
	}
	return c
}

func mcpRequest(id any, tool string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": map[string]any{"path": "a"}}}
}

func mcpCancel(id any) map[string]any {
	params := map[string]any{}
	if id != nil {
		params["requestId"] = id
	}
	return map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": params}
}

func mcpResponse(id any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "data"}}}}
}

// openCalls is the session's record of open MCP calls, as the engine sees it
// on the next step.
func openCalls(h *harness, c *observedagent.Client) map[string]string {
	h.t.Helper()
	h.engine.set(nil)
	h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
	return h.engine.last().Session.MCPCalls
}

var (
	ask      = acs.Decision{Disposition: acs.Ask, Reasoning: "approve", AskDetails: &acs.AskDetails{Approver: acs.Approver{Type: acs.ApproverHuman, ID: "r"}, Question: "q", TimeoutSeconds: 30}}
	deferral = acs.Decision{Disposition: acs.Defer, Reasoning: "wait", DeferDetails: &acs.DeferDetails{Reason: acs.DeferPendingDependency, ResolutionMethod: acs.ResolveTimeout, ResolutionTimeoutMS: 1000, TimeoutDecision: acs.Deny}}
)

// The Guardian records a wrapped tools/call from its final decision. A
// request it lets through stays open until its response. A response closes its
// call unless the decision on it is ASK or DEFER. TestPolicyStateFollowsTheAnswer
// covers the engine's state.
func TestMCPCallsFollowTheFinalAnswer(t *testing.T) {
	override := acs.Decision{Disposition: acs.Modify, Reasoning: "rewrite", Modifications: &acs.Modifications{ParameterOverrides: map[string]json.RawMessage{"path": json.RawMessage(`"b"`)}}}
	redact := acs.Decision{Disposition: acs.Modify, Reasoning: "redact", Modifications: &acs.Modifications{Redactions: []acs.Redaction{{Path: "/result/content/0/text"}}}}
	redactAt := func(path string) acs.Decision {
		return acs.Decision{Disposition: acs.Modify, Reasoning: "redact", Modifications: &acs.Modifications{Redactions: []acs.Redaction{{Path: path}}}}
	}
	replacement := `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Write"}}`
	replace := acs.Decision{Disposition: acs.Modify, Reasoning: "replace", Modifications: &acs.Modifications{ModifiedContent: &replacement}}
	sameCall := `{"jsonrpc":"2.0","id":3.0,"method":"tools/call","params":{"name":"Read","arguments":{"path":"b"}}}`
	replaceArguments := acs.Decision{Disposition: acs.Modify, Reasoning: "replace", Modifications: &acs.Modifications{ModifiedContent: &sameCall}}
	noID := json.RawMessage(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Read","arguments":{}}}`)
	cannotModify := guardian.ClientCapability{CannotApplyModify: true}
	open := map[string]string{"3": "Read"}
	for name, tt := range map[string]struct {
		// opened: call 3 is open before the step.
		opened  bool
		payload any
		answer  acs.Decision
		client  guardian.ClientCapability
		// fails: the engine returns an error instead of answer.
		fails bool
		// stale: the step carries a chain_hash that is not the session's head.
		stale bool
		// want is the final disposition and reason; calls the record after.
		want   acs.Disposition
		reason string
		calls  map[string]string
	}{
		"request_allowed":            {payload: mcpRequest(3, "Read"), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Allow, calls: open},
		"request_modified":           {payload: mcpRequest(3, "Read"), answer: override, want: acs.Modify, calls: open},
		"request_engine_denies":      {payload: mcpRequest(3, "Read"), answer: deny("no"), want: acs.Deny, calls: nil},
		"request_guardian_denies":    {payload: mcpRequest(3, "Read"), answer: override, client: cannotModify, want: acs.Deny, reason: disposition.ReasonModifyUnsupported, calls: nil},
		"request_asked":              {payload: mcpRequest(3, "Read"), answer: ask, client: guardian.ClientCapability{CannotResolveAsk: true, AskSubstitute: acs.Defer}, want: acs.Defer, reason: disposition.ReasonApproverUnavailable, calls: nil},
		"request_ask_denied":         {payload: mcpRequest(3, "Read"), answer: ask, client: guardian.ClientCapability{CannotResolveAsk: true, AskSubstitute: acs.Deny}, want: acs.Deny, reason: disposition.ReasonApproverUnavailable, calls: nil},
		"request_deferred":           {payload: mcpRequest(3, "Read"), answer: deferral, want: acs.Defer, calls: nil},
		"request_tool_not_a_string":  {payload: json.RawMessage(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":7}}`), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_tool_null":          {payload: json.RawMessage(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":null}}`), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_tool_missing":       {payload: json.RawMessage(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"arguments":{}}}`), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_arguments_a_list":   {payload: json.RawMessage(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Read","arguments":[]}}`), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_id_beyond_2_53":     {payload: json.RawMessage(`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"Read"}}`), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"response_id_beyond_2_53":    {payload: json.RawMessage(`{"jsonrpc":"2.0","id":9007199254740993,"result":{"content":[]}}`), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_id_a_fraction":      {payload: json.RawMessage(`{"jsonrpc":"2.0","id":1.5,"method":"tools/call","params":{"name":"Read"}}`), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_engine_fails":       {payload: mcpRequest(3, "Read"), fails: true, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_tool_redacted":      {payload: mcpRequest(3, "Read"), answer: redactAt("/params/name"), want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_id_redacted":        {payload: mcpRequest(3, "Read"), answer: redactAt("/id"), want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_method_redacted":    {payload: mcpRequest(3, "Read"), answer: redactAt("/method"), want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_params_redacted":    {payload: mcpRequest(3, "Read"), answer: redactAt("/params"), want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_replaced":           {payload: mcpRequest(3, "Read"), answer: replace, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_arguments_replaced": {payload: mcpRequest(3, "Read"), answer: replaceArguments, want: acs.Modify, calls: open},
		"request_without_id":         {payload: noID, answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"request_stale_chain":        {payload: mcpRequest(3, "Read"), answer: acs.Decision{Disposition: acs.Allow}, stale: true, want: acs.Deny, reason: disposition.ReasonChainMismatch, calls: nil},
		"request_under_open_id":      {opened: true, payload: mcpRequest(3, "Write"), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonMCPCallPending, calls: open},
		"request_under_other_id":     {opened: true, payload: mcpRequest(4, "Write"), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Allow, calls: map[string]string{"3": "Read", "4": "Write"}},
		"response_allowed":           {opened: true, payload: mcpResponse(3), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Allow, calls: nil},
		"response_redacted":          {opened: true, payload: mcpResponse(3), answer: redact, want: acs.Modify, calls: nil},
		"response_engine_denies":     {opened: true, payload: mcpResponse(3), answer: deny("no"), want: acs.Deny, calls: nil},
		"response_guardian_denies":   {opened: true, payload: mcpResponse(3), answer: redact, client: cannotModify, want: acs.Deny, reason: disposition.ReasonModifyUnsupported, calls: nil},
		"response_engine_fails":      {opened: true, payload: mcpResponse(3), fails: true, want: acs.Deny, reason: disposition.ReasonEvaluationFailed, calls: nil},
		"response_stale_chain":       {opened: true, payload: mcpResponse(3), answer: acs.Decision{Disposition: acs.Allow}, stale: true, want: acs.Deny, reason: disposition.ReasonChainMismatch, calls: nil},
		"response_asked":             {opened: true, payload: mcpResponse(3), answer: ask, want: acs.Ask, calls: open},
		"response_deferred":          {opened: true, payload: mcpResponse(3), answer: deferral, want: acs.Defer, calls: open},
		"response_ask_made_deny":     {opened: true, payload: mcpResponse(3), answer: ask, client: guardian.ClientCapability{CannotResolveAsk: true, AskSubstitute: acs.Deny}, want: acs.Deny, reason: disposition.ReasonApproverUnavailable, calls: nil},
		"response_ask_made_defer":    {opened: true, payload: mcpResponse(3), answer: ask, client: guardian.ClientCapability{CannotResolveAsk: true, AskSubstitute: acs.Defer}, want: acs.Defer, reason: disposition.ReasonApproverUnavailable, calls: open},
		"response_to_no_call":        {payload: mcpResponse(3), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Deny, reason: disposition.ReasonMCPCallNotOpen, calls: nil},
		"response_equivalent_id":     {opened: true, payload: json.RawMessage(`{"jsonrpc":"2.0","id":3.0,"result":{"content":[]}}`), answer: acs.Decision{Disposition: acs.Allow}, want: acs.Allow, calls: nil},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			c := mcpSession(h)
			if tt.opened {
				h.engine.set(nil)
				if r := h.decision(c, wrappedCall, mcpRequest(3, "Read")); r.Disposition != acs.Allow {
					t.Fatalf("opening call 3 got %+v", r)
				}
			}
			calls := h.engine.callCount()
			h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
				if tt.fails {
					return guardian.PolicyDecision{}, errors.New("engine down")
				}
				return guardian.PolicyDecision{Decision: tt.answer, Client: tt.client}, nil
			})
			var r *acs.Result
			if tt.stale {
				o := h.send(c, observedagent.Request{Method: wrappedCall, Payload: tt.payload, ChainHash: hash64})
				if o.Result == nil {
					t.Fatalf("no decision: %s", o.Raw)
				}
				r = o.Result
			} else {
				r = h.decision(c, wrappedCall, tt.payload)
			}
			if r.Disposition != tt.want || (tt.reason != "" && !slices.Contains(r.ReasonCodes, tt.reason)) {
				t.Fatalf("got %s %v, want %s %s", r.Disposition, r.ReasonCodes, tt.want, tt.reason)
			}
			if (tt.reason == disposition.ReasonMCPCallPending || tt.reason == disposition.ReasonMCPCallNotOpen) && h.engine.callCount() != calls {
				t.Fatal("the engine decided a message the Guardian refuses before it")
			}
			if got := openCalls(h, c); !maps.Equal(got, tt.calls) {
				t.Fatalf("open calls %v, want %v", got, tt.calls)
			}
		})
	}
}

// An ASK or a DEFER on a response leaves its call open, so the engine decides
// a response that the Observed Agent sends again.
func TestMCPResponseSentAgain(t *testing.T) {
	allow := acs.Decision{Disposition: acs.Allow}
	for name, tt := range map[string]struct {
		config func(*guardian.Config)
		// answers are the engine's answers to the response, sent once each.
		answers []acs.Decision
		// want is the final answer to each; reason, when set, is in the last one's reason codes.
		want   []acs.Disposition
		reason string
	}{
		"ask_then_allow":   {answers: []acs.Decision{ask, allow}, want: []acs.Disposition{acs.Ask, acs.Allow}},
		"defer_then_allow": {answers: []acs.Decision{deferral, allow}, want: []acs.Disposition{acs.Defer, acs.Allow}},
		"defer_past_the_bound": {
			config:  func(c *guardian.Config) { c.MaxDeferrals = 1 },
			answers: []acs.Decision{deferral, deferral},
			want:    []acs.Disposition{acs.Defer, acs.Deny}, reason: disposition.ReasonDeferralBoundExceeded,
		},
	} {
		t.Run(name, func(t *testing.T) {
			var opts []option
			if tt.config != nil {
				opts = append(opts, tt.config)
			}
			h := newHarness(t, opts...)
			c := mcpSession(h)
			h.engine.set(nil)
			h.decision(c, wrappedCall, mcpRequest(3, "Read"))
			for i, answer := range tt.answers {
				h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
					return guardian.PolicyDecision{Decision: answer}, nil
				})
				calls := h.engine.callCount()
				r := h.decision(c, wrappedCall, mcpResponse(3))
				last := i == len(tt.answers)-1
				if r.Disposition != tt.want[i] || slices.Contains(r.ReasonCodes, disposition.ReasonMCPCallNotOpen) || (last && tt.reason != "" && !slices.Contains(r.ReasonCodes, tt.reason)) {
					t.Fatalf("response %d got %s %v, want %s", i+1, r.Disposition, r.ReasonCodes, tt.want[i])
				}
				if h.engine.callCount() != calls+1 {
					t.Fatalf("the engine did not decide response %d", i+1)
				}
				open := r.Disposition == acs.Ask || r.Disposition == acs.Defer
				want := map[string]string(nil)
				if open {
					want = map[string]string{"3": "Read"}
				}
				if got := openCalls(h, c); !maps.Equal(got, want) {
					t.Fatalf("after response %d (%s) the open calls are %v, want %v", i+1, r.Disposition, got, want)
				}
				h.engine.set(nil)
				if open {
					// The id stays taken while the call is open.
					if r := h.decision(c, wrappedCall, mcpRequest(3, "Write")); !slices.Contains(r.ReasonCodes, disposition.ReasonMCPCallPending) {
						t.Fatalf("a request under the id of an open call got %s %v", r.Disposition, r.ReasonCodes)
					}
				}
			}
		})
	}
}

// A stale record broke two cases: the Guardian denies a request, or a
// response, in the engine's place. MCP lets a client reuse an id once its
// request has an answer. In both cases the engine decides the request that
// reuses the id.
func TestMCPIDReusableAfterAGuardianDenial(t *testing.T) {
	redact := acs.Decision{Disposition: acs.Modify, Reasoning: "redact", Modifications: &acs.Modifications{Redactions: []acs.Redaction{{Path: "/result/content/0/text"}}}}
	override := acs.Decision{Disposition: acs.Modify, Reasoning: "rewrite", Modifications: &acs.Modifications{ParameterOverrides: map[string]json.RawMessage{"path": json.RawMessage(`"b"`)}}}
	for name, steps := range map[string][]map[string]any{
		"request_denied":  {mcpRequest(3, "Read")},
		"response_denied": {mcpRequest(3, "Read"), mcpResponse(3)},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			c := mcpSession(h)
			for i, payload := range steps {
				answer := acs.Decision{Disposition: acs.Allow}
				if i == len(steps)-1 {
					answer = override
					if _, response := payload["result"]; response {
						answer = redact
					}
				}
				h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
					return guardian.PolicyDecision{Decision: answer, Client: guardian.ClientCapability{CannotApplyModify: true}}, nil
				})
				h.decision(c, wrappedCall, payload)
			}
			h.engine.set(nil)
			if r := h.decision(c, wrappedCall, mcpRequest(3, "Write")); r.Disposition != acs.Allow {
				t.Fatalf("a request reusing MCP id 3 got %s %v", r.Disposition, r.ReasonCodes)
			}
		})
	}
}

// MaxPolicyStateBytes bounds the open MCP calls. A call that does not fit
// closes the oldest ones, and the response of a closed call is refused as
// that of any call that is not open. A call larger than the bound alone is
// denied before the engine is asked.
func TestMCPCallsAreBounded(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) { c.MaxPolicyStateBytes = 12 })
	c := mcpSession(h)
	h.engine.set(nil)
	for _, id := range []int{1, 2, 3} {
		if r := h.decision(c, wrappedCall, mcpRequest(id, "Read")); r.Disposition != acs.Allow {
			t.Fatalf("call %d got %+v", id, r)
		}
	}
	if got := openCalls(h, c); !maps.Equal(got, map[string]string{"2": "Read", "3": "Read"}) {
		t.Fatalf("open calls %v, want 2 and 3: call 1 was the oldest", got)
	}
	calls := h.engine.callCount()
	if r := h.decision(c, wrappedCall, mcpResponse(1)); r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonMCPCallNotOpen) {
		t.Fatalf("the response of the closed call got %s %v", r.Disposition, r.ReasonCodes)
	}
	if r := h.decision(c, wrappedCall, mcpRequest(4, "WriteManyFiles")); r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonPolicyStateTooLarge) {
		t.Fatalf("a call larger than the bound got %s %v", r.Disposition, r.ReasonCodes)
	}
	if h.engine.callCount() != calls {
		t.Fatal("the engine decided a message the Guardian refuses before it")
	}
	if got := openCalls(h, c); !maps.Equal(got, map[string]string{"2": "Read", "3": "Read"}) {
		t.Fatalf("open calls %v, want 2 and 3", got)
	}
	if !slices.ContainsFunc(h.audit.events, func(e guardian.AuditEvent) bool {
		return e.Kind == guardian.EventMCPCallsEvicted && strings.HasSuffix(e.Message, "the 1 oldest closed: 1")
	}) {
		t.Fatal("the closed call is not in the audit log")
	}
	if r := h.decision(c, wrappedCall, mcpResponse(2)); r.Disposition != acs.Allow {
		t.Fatalf("the response of call 2 got %s %v", r.Disposition, r.ReasonCodes)
	}
	evictions := 0
	for _, kind := range h.audit.eventKinds() {
		if kind == guardian.EventMCPCallsEvicted {
			evictions++
		}
	}
	if evictions != 1 {
		t.Fatalf("%d mcp_calls_evicted events, want 1: a response that closes its call is no eviction", evictions)
	}
}

// The audit log names a closed call only after the store has recorded the
// closing. When the store refuses, the call is still open.
func TestMCPEvictionIsLoggedOnlyWhenRecorded(t *testing.T) {
	memory, err := guardian.NewMemorySessionContextStore(guardian.MemoryStoreLimits{MaxSessions: 8, MaxEntries: 64, MaxReservations: 128, MaxSkillApprovals: 8, Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	store := &failingStore{MemorySessionContextStore: memory}
	h := newHarness(t, func(c *guardian.Config) { c.Store, c.MaxPolicyStateBytes = store, 12 })
	c := mcpSession(h)
	h.engine.set(nil)
	h.decision(c, wrappedCall, mcpRequest(1, "Read"))
	h.decision(c, wrappedCall, mcpRequest(2, "Read"))
	store.failing = "conclude"
	if r := h.decision(c, wrappedCall, mcpRequest(3, "Read")); r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonStoreUnavailable) {
		t.Fatalf("got %s %v, want DENY store_unavailable", r.Disposition, r.ReasonCodes)
	}
	store.failing = ""
	if got := openCalls(h, c); !maps.Equal(got, map[string]string{"1": "Read", "2": "Read"}) {
		t.Fatalf("open calls %v, want 1 and 2", got)
	}
	if slices.Contains(h.audit.eventKinds(), guardian.EventMCPCallsEvicted) {
		t.Fatal("the audit log names a closing the store refused")
	}
}

// The oldest call is the one opened first, whatever order the others closed
// in: after call 2 of 5, 2 and 9 ends, a full record closes 5, not 9.
func TestMCPCallsCloseInOpeningOrder(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) { c.MaxPolicyStateBytes = 15 })
	c := mcpSession(h)
	h.engine.set(nil)
	for _, id := range []int{5, 2, 9} {
		h.decision(c, wrappedCall, mcpRequest(id, "Read"))
	}
	h.decision(c, wrappedCall, mcpResponse(2))
	h.decision(c, wrappedCall, mcpRequest(7, "Read"))
	h.decision(c, wrappedCall, mcpRequest(8, "Read"))
	if got := openCalls(h, c); !maps.Equal(got, map[string]string{"9": "Read", "7": "Read", "8": "Read"}) {
		t.Fatalf("open calls %v, want 9, 7 and 8: call 5 was the oldest", got)
	}
}

// A notifications/cancelled that the Guardian lets through closes the call it
// names, since a cancelled request gets no response. The id is compared as
// MCP ids are everywhere: by its canonical JSON value. Two calls are open
// before each cancel, so a cancel that closes the wrong one shows.
func TestMCPCancelClosesItsCall(t *testing.T) {
	both := map[string]string{"3": "Read", "4": "Read"}
	onlyFour := map[string]string{"4": "Read"}
	cancel := func(requestID string) json.RawMessage {
		return json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":` + requestID + `}}`)
	}
	cancelFour := string(cancel("4"))
	redirect := acs.Decision{Disposition: acs.Modify, Reasoning: "x", Modifications: &acs.Modifications{ModifiedContent: &cancelFour}}
	for name, tt := range map[string]struct {
		// versions are the wrapped protocols of the handshake, in order;
		// none means MCP 2026-07-28.
		versions []acs.WrappedProtocol
		method   string
		payload  any
		answer   acs.Decision
		calls    map[string]string
	}{
		"same_id":                  {payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: onlyFour},
		"equivalent_id":            {payload: cancel("3.0"), answer: acs.Decision{Disposition: acs.Allow}, calls: onlyFour},
		"unknown_id":               {payload: cancel("5"), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"string_id":                {payload: cancel(`"3"`), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"no_id":                    {payload: mcpCancel(nil), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"bad_id_type":              {payload: cancel(`{"a":1}`), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"with_an_id":               {payload: json.RawMessage(`{"jsonrpc":"2.0","id":9,"method":"notifications/cancelled","params":{"requestId":3}}`), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"denied":                   {payload: cancel("3"), answer: deny("no"), calls: both},
		"asked":                    {payload: cancel("3"), answer: ask, calls: both},
		"deferred":                 {payload: cancel("3"), answer: deferral, calls: both},
		"modified":                 {payload: cancel("3"), answer: redirect, calls: both},
		"two_versions":             {versions: []acs.WrappedProtocol{mcpAt("2026-07-28"), mcpAt("2025-11-25")}, payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"two_versions_other_order": {versions: []acs.WrappedProtocol{mcpAt("2025-11-25"), mcpAt("2026-07-28")}, payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"version_not_a_date":       {versions: []acs.WrappedProtocol{mcpAt("draft")}, payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"explicit_version":         {versions: []acs.WrappedProtocol{mcpAt("2025-11-25"), mcpAt("2026-07-28")}, method: "wrapped:mcp-2026-07-28/notifications/cancelled", payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: onlyFour},
		"reason_a_number":          {payload: json.RawMessage(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":3,"reason":1}}`), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"older_version":            {versions: []acs.WrappedProtocol{mcpAt("2025-11-25")}, payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"impossible_date":          {versions: []acs.WrappedProtocol{mcpAt("2026-99-99")}, payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"blank_version_first":      {versions: []acs.WrappedProtocol{mcpAt(""), mcpAt("2026-07-28")}, payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"blank_version_last":       {versions: []acs.WrappedProtocol{mcpAt("2026-07-28"), mcpAt("")}, payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: both},
		"another_protocol_too":     {versions: []acs.WrappedProtocol{{Protocol: "A2A", Version: "1.0"}, mcpAt("2026-07-28")}, payload: cancel("3"), answer: acs.Decision{Disposition: acs.Allow}, calls: onlyFour},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if tt.versions == nil {
				tt.versions = []acs.WrappedProtocol{mcpAt("2026-07-28")}
			}
			c := mcpSessionAt(h, tt.versions...)
			h.engine.set(nil)
			h.decision(c, wrappedCall, mcpRequest(3, "Read"))
			h.decision(c, wrappedCall, mcpRequest(4, "Read"))
			h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
				return guardian.PolicyDecision{Decision: tt.answer}, nil
			})
			if r := h.decision(c, cmp.Or(tt.method, cancelledCall), tt.payload); r.Disposition != tt.answer.Disposition {
				t.Fatalf("the cancel got %s %v, want %s", r.Disposition, r.ReasonCodes, tt.answer.Disposition)
			}
			if got := openCalls(h, c); !maps.Equal(got, tt.calls) {
				t.Fatalf("open calls %v, want %v", got, tt.calls)
			}
			if _, stillOpen := tt.calls["3"]; stillOpen {
				return
			}
			h.engine.set(nil)
			if r := h.decision(c, wrappedCall, mcpResponse(3)); !slices.Contains(r.ReasonCodes, disposition.ReasonMCPCallNotOpen) {
				t.Fatalf("a response after the cancel got %s %v, want mcp_call_not_open", r.Disposition, r.ReasonCodes)
			}
			if r := h.decision(c, wrappedCall, mcpRequest(3, "Read")); r.Disposition != acs.Allow {
				t.Fatalf("a request that reuses the cancelled id got %s %v", r.Disposition, r.ReasonCodes)
			}
		})
	}
}

// The signed DENY of an unreadable wrapped tools/call names what the reader
// refused, so a client can tell its own message from a Guardian fault.
func TestMCPUnreadableCallNamesItsCause(t *testing.T) {
	h := newHarness(t)
	c := mcpSession(h)
	h.engine.set(nil)
	r := h.decision(c, wrappedCall, json.RawMessage(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":7}}`))
	if r.Disposition != acs.Deny || !strings.Contains(r.Reasoning, "no tool name that is a string") {
		t.Fatalf("got %s %q, want a DENY that names the missing tool name", r.Disposition, r.Reasoning)
	}
}

// Issue #701 item 6, end to end: an engine MODIFY without modifications on a
// wrapped tools/call is DENY evaluation_failed, with no panic and no open call.
// Today disposition.Check refuses it before changesMCPCall runs.
func TestMCPModifyWithoutModificationsIsDenied(t *testing.T) {
	h := newHarness(t)
	c := mcpSession(h)
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Modify, Reasoning: "rewrite"}}, nil
	})
	r := h.decision(c, wrappedCall, mcpRequest(3, "Read"))
	if r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonEvaluationFailed) {
		t.Fatalf("got %s %v, want DENY evaluation_failed", r.Disposition, r.ReasonCodes)
	}
	if slices.ContainsFunc(h.audit.events, func(e guardian.AuditEvent) bool {
		return e.Kind == guardian.EventFailure && strings.Contains(e.Message, "panic")
	}) {
		t.Fatal("the Guardian recovered a panic instead of reading the decision")
	}
	if got := openCalls(h, c); len(got) != 0 {
		t.Fatalf("open calls %v, want none", got)
	}
}
