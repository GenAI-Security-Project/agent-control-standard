package guardian_test

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/acs"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/guardian"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/disposition"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/method"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/observedagent"
)

// failingStore wraps the memory store and fails the operation named in
// failing with a message a deployment would not want on the wire.
type failingStore struct {
	*guardian.MemorySessionContextStore
	failing      string
	appendCalls  int
	failAppendAt int
}

type archivedStore struct {
	guardian.SessionContextStore
	archive bool
}

func (s *archivedStore) Load(ctx context.Context, sessionID string) (guardian.Session, bool, error) {
	session, ok, err := s.SessionContextStore.Load(ctx, sessionID)
	if s.archive {
		session.Entries = nil
	}
	return session, ok, err
}

type panickingStore struct {
	guardian.SessionContextStore
	panicOnLoad     bool
	panicOnConclude bool
}

type panickingAuditLog struct{}

func (panickingAuditLog) Envelope(context.Context, guardian.EnvelopeRecord) { panic("envelope") }
func (panickingAuditLog) Event(context.Context, guardian.AuditEvent)        { panic("event") }
func (panickingAuditLog) RequiredEvent(context.Context, guardian.AuditEvent) error {
	panic("required event")
}

func (s *panickingStore) Load(ctx context.Context, sessionID string) (guardian.Session, bool, error) {
	if s.panicOnLoad {
		panic("load failed")
	}
	return s.SessionContextStore.Load(ctx, sessionID)
}

func (s *panickingStore) Conclude(ctx context.Context, sessionID string, conclusion guardian.Conclusion) error {
	if s.panicOnConclude {
		panic("conclude failed")
	}
	return s.SessionContextStore.Conclude(ctx, sessionID, conclusion)
}

var errSecretStore = errors.New("pq: connection to 10.0.0.7:5432 refused for user acs_admin")

func (s *failingStore) fail(op string) error {
	if s.failing == op {
		return errSecretStore
	}
	return nil
}

func (s *failingStore) Lock(ctx context.Context, id string) (context.Context, func(), error) {
	if err := s.fail("lock"); err != nil {
		return nil, nil, err
	}
	return s.MemorySessionContextStore.Lock(ctx, id)
}

func (s *failingStore) Load(ctx context.Context, id string) (guardian.Session, bool, error) {
	if err := s.fail("load"); err != nil {
		return guardian.Session{}, false, err
	}
	return s.MemorySessionContextStore.Load(ctx, id)
}

func (s *failingStore) Append(ctx context.Context, id string, a guardian.Append) error {
	s.appendCalls++
	if s.failAppendAt == s.appendCalls {
		return errSecretStore
	}
	if err := s.fail("append"); err != nil {
		return err
	}
	return s.MemorySessionContextStore.Append(ctx, id, a)
}

func TestIntentExtensionStoreFailurePublishesLastCommittedHead(t *testing.T) {
	memory, err := guardian.NewMemorySessionContextStore(guardian.MemoryStoreLimits{MaxSessions: 8, MaxEntries: 64, MaxReservations: 128, MaxSkillApprovals: 8, Retention: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	store := &failingStore{MemorySessionContextStore: memory}
	h := newHarness(t, func(c *guardian.Config) { c.Store = store })
	c := h.session()
	approver := acs.Approver{Type: acs.ApproverHuman, ID: "reviewer"}
	h.engine.answer(acs.Decision{Disposition: acs.Ask, Reasoning: "approval required", AskDetails: &acs.AskDetails{Approver: approver, Question: "allow curl?", TimeoutSeconds: 60}})
	asked := h.decision(c, acs.StepToolCallRequest, toolCall("curl x"))

	source := "reviewer"
	grant := guardian.IntentGrant{
		Approver: approver,
		Extension: acs.IntentExtension{Capabilities: []acs.Capability{{Tool: "curl"}}, Scope: acs.ScopeSession,
			Provenance: &acs.Provenance{ProvenanceID: "grant-1", Origin: "user_input", SourceID: &source}},
		AskStepID: asked.RequestID,
	}
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, Grant: &grant}, nil
	})
	store.failAppendAt = store.appendCalls + 2
	r := h.decision(c, acs.StepToolCallRequest, toolCall("curl x"))
	if r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonStoreUnavailable) || r.ChainHash == "" {
		t.Fatalf("an intent-extension append failure got %+v", r)
	}
	sess, _, err := store.Load(context.Background(), c.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	last := sess.Entries[len(sess.Entries)-1]
	if r.ChainHash != last.EntryHash {
		t.Fatalf("published head %q, want committed entry hash %q", r.ChainHash, last.EntryHash)
	}
}

func TestAuthenticatedStepProviderPanicIsSignedDeny(t *testing.T) {
	var store *panickingStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &panickingStore{SessionContextStore: c.Store}
		c.Store = store
	})
	c := h.session()
	store.panicOnLoad = true
	o := h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls")})
	if o.Result == nil || o.Result.Disposition != acs.Deny || !o.Verified {
		t.Fatalf("provider panic got %s", o.Raw)
	}
	if !slices.Contains(o.Result.ReasonCodes, disposition.ReasonEvaluationFailed) {
		t.Fatalf("provider panic reason codes %v", o.Result.ReasonCodes)
	}
}

func TestProviderPanicAfterAppendPublishesCommittedHead(t *testing.T) {
	var store *panickingStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &panickingStore{SessionContextStore: c.Store}
		c.Store = store
	})
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{
			Decision: acs.Decision{Disposition: acs.Allow},
			State:    json.RawMessage(`{"reviewed":true}`),
		}, nil
	})
	store.panicOnConclude = true
	o := h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls")})
	if o.Result == nil || o.Result.Disposition != acs.Deny || !o.Verified || o.Result.ChainHash == "" {
		t.Fatalf("provider panic after append got %s", o.Raw)
	}
	if !slices.Contains(o.Result.ReasonCodes, disposition.ReasonEvaluationFailed) {
		t.Fatalf("provider panic reason codes %v", o.Result.ReasonCodes)
	}
	session, ok, err := store.Load(context.Background(), c.SessionID)
	if err != nil || !ok || len(session.Entries) == 0 {
		t.Fatalf("load committed session: ok=%v err=%v", ok, err)
	}
	if want := session.Entries[len(session.Entries)-1].EntryHash; o.Result.ChainHash != want {
		t.Fatalf("published head %q, want committed entry hash %q", o.Result.ChainHash, want)
	}
}

func TestProviderPanicAfterGrantPublishesCommittedHead(t *testing.T) {
	var store *panickingStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &panickingStore{SessionContextStore: c.Store}
		c.Store = store
	})
	c := h.session()
	approver := acs.Approver{Type: acs.ApproverHuman, ID: "reviewer"}
	h.engine.answer(acs.Decision{Disposition: acs.Ask, Reasoning: "approval required", AskDetails: &acs.AskDetails{
		Approver: approver, Question: "allow curl?", TimeoutSeconds: 60,
	}})
	asked := h.decision(c, acs.StepToolCallRequest, toolCall("curl x"))
	source := "reviewer"
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{
			Decision: acs.Decision{Disposition: acs.Allow},
			State:    json.RawMessage(`{"reviewed":true}`),
			Grant: &guardian.IntentGrant{
				Approver: approver,
				Extension: acs.IntentExtension{Capabilities: []acs.Capability{{Tool: "curl"}}, Scope: acs.ScopeSession,
					Provenance: &acs.Provenance{ProvenanceID: "grant-1", Origin: "user_input", SourceID: &source}},
				AskStepID: asked.RequestID,
			},
		}, nil
	})
	store.panicOnConclude = true
	o := h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("curl x")})
	if o.Result == nil || o.Result.Disposition != acs.Deny || !o.Verified {
		t.Fatalf("provider panic after grant got %s", o.Raw)
	}
	session, ok, err := store.Load(context.Background(), c.SessionID)
	if err != nil || !ok || len(session.Entries) == 0 {
		t.Fatalf("load committed session: ok=%v err=%v", ok, err)
	}
	if want := session.Entries[len(session.Entries)-1].EntryHash; o.Result.ChainHash != want {
		t.Fatalf("published head %q, want committed intent-extension hash %q", o.Result.ChainHash, want)
	}
}

func TestAuditLogPanicDoesNotChangeDecision(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) { c.AuditLog = panickingAuditLog{} })
	r := h.decision(h.session(), acs.StepToolCallRequest, toolCall("ls"))
	if r.Disposition != acs.Allow {
		t.Fatalf("audit panic changed the decision: %+v", r)
	}
}

func (s *failingStore) Conclude(ctx context.Context, id string, c guardian.Conclusion) error {
	if err := s.fail("conclude"); err != nil {
		return err
	}
	return s.MemorySessionContextStore.Conclude(ctx, id, c)
}

// An authenticated step whose store fails is answered with a signed DENY,
// never an error the Observed Agent's default posture would proceed on, and
// the store's own message stays in the audit log.
func TestStoreFailureIsSignedDenial(t *testing.T) {
	for _, op := range []string{"lock", "load", "append", "conclude"} {
		t.Run(op, func(t *testing.T) {
			memory, err := guardian.NewMemorySessionContextStore(guardian.MemoryStoreLimits{MaxSessions: 8, MaxEntries: 64, MaxReservations: 128, MaxSkillApprovals: 8, Retention: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			store := &failingStore{MemorySessionContextStore: memory}
			h := newHarness(t, func(c *guardian.Config) { c.Store = store })
			c := h.session()
			h.engine.answer(acs.Decision{Disposition: acs.Defer, Reasoning: "wait", DeferDetails: &acs.DeferDetails{Reason: acs.DeferPendingDependency, ResolutionMethod: acs.ResolveHumanApproval, ResolutionTimeoutMS: 1}})
			store.failing = op
			o := h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls")})
			if o.Result == nil || !o.Verified || o.Result.Disposition != acs.Deny || !slices.Contains(o.Result.ReasonCodes, disposition.ReasonStoreUnavailable) {
				t.Fatalf("a store failure at %s got %s", op, o.Raw)
			}
			if op == "conclude" && o.Result.ChainHash == "" {
				t.Fatalf("a conclude failure after the ContextEntry was appended omitted its published chain head: %s", o.Raw)
			}
			if strings.Contains(string(o.Raw), "10.0.0.7") {
				t.Fatalf("the store's error reached the wire: %s", o.Raw)
			}
			if !slices.ContainsFunc(h.audit.events, func(e guardian.AuditEvent) bool {
				return e.Kind == guardian.EventFailure && strings.Contains(e.Message, "10.0.0.7")
			}) {
				t.Fatal("the store's error is not in the audit log")
			}
		})
	}
}

// A signer that returns a signature response-envelope.json refuses is not
// sent: the Guardian checks the bytes it is about to send.
func TestMalformedSignatureIsNotSent(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	h.g = mustGuardian(t, guardian.Config{Engine: h.engine, Signer: badSigner{h.signer}, Store: h.store, AuditLog: h.audit})
	c.Transport = func(ctx context.Context, body []byte) ([]byte, error) { return h.g.Handle(ctx, body), nil }
	o := h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls")})
	if o.Result != nil || o.Error == nil || o.Error.Code != acs.InternalError {
		t.Fatalf("a malformed signature got %s", o.Raw)
	}
}

type badSigner struct{ *guardian.HMACSigner }

func (s badSigner) Sign(ctx context.Context, sessionID, keyID string, input []byte) (acs.Signature, error) {
	sig, err := s.HMACSigner.Sign(ctx, sessionID, keyID, input)
	sig.Algorithm = ""
	return sig, err
}

type panickingSignSigner struct {
	*guardian.HMACSigner
}

func (panickingSignSigner) Sign(context.Context, string, string, []byte) (acs.Signature, error) {
	panic("sign")
}

type blockingSignSigner struct {
	*guardian.HMACSigner
	block   atomic.Bool
	started chan struct{}
}

func (s *blockingSignSigner) Sign(ctx context.Context, sessionID, keyID string, input []byte) (acs.Signature, error) {
	if !s.block.Load() {
		return s.HMACSigner.Sign(ctx, sessionID, keyID, input)
	}
	close(s.started)
	<-ctx.Done()
	return acs.Signature{}, ctx.Err()
}

func TestSignerPanicReturnsUnsignedInternalError(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	h.g = mustGuardian(t, guardian.Config{
		Engine: h.engine, Signer: panickingSignSigner{HMACSigner: h.signer}, Store: h.store, AuditLog: h.audit,
	})
	c.Transport = func(ctx context.Context, body []byte) ([]byte, error) { return h.g.Handle(ctx, body), nil }
	o := h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls")})
	if o.Result != nil || o.Error == nil || o.Error.Code != acs.InternalError || o.Verified {
		t.Fatalf("a signer panic got %s", o.Raw)
	}
}

func TestShutdownCancelsResponseSigning(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	signer := &blockingSignSigner{HMACSigner: h.signer, started: make(chan struct{})}
	h.g = mustGuardian(t, guardian.Config{
		Engine: h.engine, Signer: signer, Store: h.store, AuditLog: h.audit,
	})
	c.Transport = func(ctx context.Context, body []byte) ([]byte, error) { return h.g.Handle(ctx, body), nil }
	signer.block.Store(true)

	answered := make(chan error, 1)
	go func() {
		_, err := c.Send(context.Background(), observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls")})
		answered <- err
	}()
	<-signer.started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := h.g.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	select {
	case <-answered:
	case <-time.After(time.Second):
		t.Fatal("response signing remained blocked after shutdown cancellation")
	}
}

func mustGuardian(t *testing.T, cfg guardian.Config) *guardian.Guardian {
	t.Helper()
	g, err := guardian.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

// An engine that ignores cancellation cannot hold a step past Shutdown's
// grace: the step is answered DENY, and Shutdown returns at the grace.
func TestShutdownBoundsAnEngineThatIgnoresCancellation(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	started, never := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { close(never) })
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		close(started)
		<-never
		return guardian.PolicyDecision{}, nil
	})
	answered := make(chan *acs.Result, 1)
	go func() { answered <- h.decision(c, acs.StepToolCallRequest, toolCall("ls")) }()
	<-started
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	begun := time.Now()
	if err := h.g.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	if waited := time.Since(begun); waited > time.Second {
		t.Fatalf("Shutdown returned after %s", waited)
	}
	select {
	case r := <-answered:
		if r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonShuttingDown) {
			t.Fatalf("the in-flight step got %+v", r)
		}
	case <-time.After(time.Second):
		t.Fatal("the in-flight step was not answered")
	}
}

// A turn_id supplied by the framework reaches every corresponding entry.
func TestTurnIDReachesTheChain(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	h.send(c, observedagent.Request{Method: acs.StepTurnStart, Payload: hookPayloads[acs.StepTurnStart], TurnID: "t1"})
	h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls"), TurnID: "t1"})
	h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls")})
	sess, _, _ := h.store.Load(context.Background(), c.SessionID)
	var turns []string
	for _, e := range sess.Entries {
		turns = append(turns, e.TurnID)
	}
	if !slices.Equal(turns, []string{"t1", "t1", ""}) {
		t.Fatalf("entries carry turns %v", turns)
	}
}

// A postCompact summary's lineage is held to the compacted entries. The
// hook permits no DENY, so the mismatch is recorded on an ALLOW.
func TestPostCompactLineage(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	first := h.decision(c, acs.StepToolCallRequest, withProvenance(toolCall("cat a"), "p1"))
	second := h.decision(c, acs.StepToolCallRequest, withProvenance(toolCall("cat b"), "p2"))
	head := second.ChainHash
	compact := func(before, origin string, derived ...string) map[string]any {
		return map[string]any{
			"summary":                 map[string]any{"value": "sum", "provenance": map[string]any{"provenance_id": "s", "origin": origin, "derived_from": derived}},
			"entries_compacted":       []any{first.RequestID, second.RequestID},
			"pre_compact_chain_hash":  before,
			"post_compact_chain_hash": hash64,
		}
	}
	r := h.decision(c, acs.StepPostCompact, compact(head, "agent_generated", "p2", "p1"))
	if r.Disposition != acs.Allow || slices.Contains(r.ReasonCodes, disposition.ReasonLineageMismatch) {
		t.Fatalf("a faithful summary got %+v", r)
	}
	head = r.ChainHash
	for name, payload := range map[string]func() map[string]any{
		"missing_lineage": func() map[string]any { return compact(head, "agent_generated", "p1") },
		"forged_origin":   func() map[string]any { return compact(head, "user_input", "p1", "p2") },
		"stale_pre_hash":  func() map[string]any { return compact(first.ChainHash, "agent_generated", "p1", "p2") },
	} {
		r := h.decision(c, acs.StepPostCompact, payload())
		if r.Disposition != acs.Allow || !slices.Contains(r.ReasonCodes, disposition.ReasonLineageMismatch) {
			t.Fatalf("%s got %+v", name, r)
		}
		head = r.ChainHash
	}
	if count(h.audit.eventKinds(), guardian.EventLineageMismatch) != 3 {
		t.Fatalf("audit events %v", h.audit.eventKinds())
	}
}

func TestPostCompactLineageSurvivesEntryArchival(t *testing.T) {
	var store *archivedStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &archivedStore{SessionContextStore: c.Store}
		c.Store = store
	})
	c := h.session()
	first := h.decision(c, acs.StepToolCallRequest, withProvenance(toolCall("cat a"), "p1"))
	second := h.decision(c, acs.StepToolCallRequest, withProvenance(toolCall("cat b"), "p2"))
	store.archive = true
	r := h.decision(c, acs.StepPostCompact, map[string]any{
		"summary":                 map[string]any{"value": "sum", "provenance": map[string]any{"provenance_id": "s", "origin": "agent_generated", "derived_from": []any{"p1", "p2"}}},
		"entries_compacted":       []any{first.RequestID, second.RequestID},
		"pre_compact_chain_hash":  second.ChainHash,
		"post_compact_chain_hash": hash64,
	})
	if r.Disposition != acs.Allow || slices.Contains(r.ReasonCodes, disposition.ReasonLineageMismatch) {
		t.Fatalf("a faithful summary over archived entries got %+v", r)
	}
}

func withProvenance(p acs.ToolCallRequestPayload, id string) acs.ToolCallRequestPayload {
	arg := p.Arguments["command"]
	arg.Provenance = &acs.Provenance{ProvenanceID: id, Origin: "user_input"}
	p.Arguments["command"] = arg
	return p
}

// What an engine keeps for a session comes back on the session's later
// steps, and not on another session's.
func TestPolicyStateFollowsTheSession(t *testing.T) {
	h := newHarness(t)
	a, b := h.session(), h.session()
	h.engine.set(func(_ context.Context, in guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, State: json.RawMessage(`{"seen":"` + in.Request.Params.RequestID + `"}`)}, nil
	})
	first := h.decision(a, acs.StepToolCallRequest, toolCall("ls"))
	h.engine.set(nil)
	h.decision(a, acs.StepToolCallRequest, toolCall("ls"))
	if got := string(h.engine.last().Session.PolicyState); got != `{"seen":"`+first.RequestID+`"}` {
		t.Fatalf("the next step saw policy state %s", got)
	}
	h.decision(b, acs.StepToolCallRequest, toolCall("ls"))
	if got := h.engine.last().Session.PolicyState; got != nil {
		t.Fatalf("another session saw policy state %s", got)
	}
}

// An engine's state describes the decision the engine made. When the
// Guardian answers with another disposition, the session keeps the state it
// had. An engine's own DENY keeps its new state.
func TestPolicyStateFollowsTheAnswer(t *testing.T) {
	modify := acs.Decision{Disposition: acs.Modify, Reasoning: "rewrite", Modifications: &acs.Modifications{Redactions: []acs.Redaction{{Path: "/command"}}}}
	ask := acs.Decision{Disposition: acs.Ask, Reasoning: "approve", AskDetails: &acs.AskDetails{Approver: acs.Approver{Type: acs.ApproverHuman, ID: "r"}, Question: "q", TimeoutSeconds: 30}}
	deferral := acs.Decision{Disposition: acs.Defer, Reasoning: "wait", DeferDetails: &acs.DeferDetails{Reason: acs.DeferPendingDependency, ResolutionMethod: acs.ResolveTimeout, ResolutionTimeoutMS: 1000, TimeoutDecision: acs.Deny}}
	for name, tt := range map[string]struct {
		config func(*guardian.Config)
		method string
		pd     acs.Decision
		client guardian.ClientCapability
		reason string
		// answer is the final disposition; empty means DENY.
		answer acs.Disposition
		want   string
	}{
		"compact_modify_unsupported": {method: acs.StepPostCompact, pd: modify, client: guardian.ClientCapability{CannotApplyModify: true}, reason: disposition.ReasonModifyUnsupported, answer: acs.Allow, want: `{"step":"kept"}`},
		"modify_unsupported":         {method: acs.StepToolCallRequest, pd: modify, client: guardian.ClientCapability{CannotApplyModify: true}, reason: disposition.ReasonModifyUnsupported, want: `{"step":"kept"}`},
		"ask_deferred":               {method: acs.StepToolCallRequest, pd: ask, client: guardian.ClientCapability{CannotResolveAsk: true, AskSubstitute: acs.Defer}, reason: disposition.ReasonApproverUnavailable, answer: acs.Defer, want: `{"step":"kept"}`},
		"ask_substituted":            {method: acs.StepToolCallRequest, pd: ask, client: guardian.ClientCapability{CannotResolveAsk: true, AskSubstitute: acs.Deny}, reason: disposition.ReasonApproverUnavailable, want: `{"step":"kept"}`},
		"deferral_bound":             {config: func(c *guardian.Config) { c.MaxDeferrals = 1 }, method: acs.StepToolCallRequest, pd: deferral, reason: disposition.ReasonDeferralBoundExceeded, want: `{"step":"kept"}`},
		"not_permitted":              {method: acs.StepPreCompact, pd: ask, reason: disposition.ReasonDispositionNotPermitted, want: `{"step":"kept"}`},
		"audit_unavailable":          {config: func(c *guardian.Config) { c.AuditLog = &auditRecorder{requiredFails: true} }, method: acs.StepToolCallRequest, pd: modify, client: guardian.ClientCapability{CannotApplyModify: true}, reason: disposition.ReasonAuditUnavailable, want: `{"step":"kept"}`},
		"engine_denies":              {method: acs.StepToolCallRequest, pd: acs.Decision{Disposition: acs.Deny, Reasoning: "no"}, want: `{"step":"denied"}`},
	} {
		t.Run(name, func(t *testing.T) {
			var configs []option
			if tt.config != nil {
				configs = append(configs, tt.config)
			}
			h := newHarness(t, configs...)
			c := h.session()
			first := acs.Decision{Disposition: acs.Allow}
			if tt.pd.Disposition == acs.Defer {
				first = tt.pd
			}
			h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
				return guardian.PolicyDecision{Decision: first, State: json.RawMessage(`{"step":"kept"}`)}, nil
			})
			h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
			h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
				return guardian.PolicyDecision{Decision: tt.pd, Client: tt.client, State: json.RawMessage(`{"step":"denied"}`)}, nil
			})
			payload := any(toolCall("ls"))
			if tt.method != acs.StepToolCallRequest {
				payload = hookPayloads[tt.method]
			}
			r := h.decision(c, tt.method, payload)
			answer := cmp.Or(tt.answer, acs.Deny)
			if r.Disposition != answer || (tt.reason != "" && !slices.Contains(r.ReasonCodes, tt.reason)) {
				t.Fatalf("got %+v, want %s %s", r, answer, tt.reason)
			}
			h.engine.set(nil)
			h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
			if got := string(h.engine.last().Session.PolicyState); got != tt.want {
				t.Fatalf("the next step saw policy state %s, want %s", got, tt.want)
			}
		})
	}
}

// End to end, a decision altered on the way fails verification, and the
// Observed Agent denies it even under the proceed posture (#32).
func TestTamperedDecisionIsDenied(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) { c.OnDecisionFailure = acs.FailureProceed })
	c := h.client(observedagent.NewUUID())
	o, err := c.Handshake(context.Background(), observedagent.DefaultHello(method.Hooks()...))
	if err != nil || o.Hello == nil {
		t.Fatalf("handshake: %v", err)
	}
	posture := o.Hello.OnDecisionFailure
	h.engine.answer(deny("rule"))
	sent := h.send(c, observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCall("ls")})
	tampered, err := c.Read(context.Background(), []byte(strings.Replace(string(sent.Raw), `"decision":"deny"`, `"decision":"allow"`, 1)))
	if err != nil {
		t.Fatal(err)
	}
	if d, verified := observedagent.Honour(tampered, nil, posture); d.Disposition != acs.Deny || verified {
		t.Fatalf("a tampered decision was applied as %s", d.Disposition)
	}
	if d, _ := observedagent.Honour(sent, nil, posture); d.Disposition != acs.Deny || d.Reasoning != "denied: rule" {
		t.Fatalf("the genuine decision was applied as %+v", d)
	}
}

// TestEngineCallsAreBounded: a call that outlives its decision timeout is
// answered DENY and keeps its engine slot until it returns, so an engine
// that cannot be interrupted, such as a call into a native library, holds
// it; with every slot held a step is DENY engine_saturated, and once the
// call returns the next step is decided.
func TestEngineCallsAreBounded(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) { c.MaxEngineCalls = 1; c.DecisionTimeout = 20 * time.Millisecond })
	c := h.session()
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		<-release
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}}, nil
	})
	if r := h.decision(c, acs.StepToolCallRequest, toolCall("ls")); r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonEvaluationFailed) {
		t.Fatalf("the first step got %+v", r)
	}
	calls := h.engine.callCount()
	if r := h.decision(c, acs.StepToolCallRequest, toolCall("ls")); r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonEngineSaturated) {
		t.Fatalf("a step with no place got %+v", r)
	}
	if h.engine.callCount() != calls {
		t.Fatal("the engine was called with no place free")
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		r := h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
		if r.Disposition == acs.Allow {
			break
		}
		if !slices.Contains(r.ReasonCodes, disposition.ReasonEngineSaturated) || time.Now().After(deadline) {
			t.Fatalf("a step after the abandoned call returned got %+v", r)
		}
	}
}

// TestDenialArrivesBeforeTheDeclaredTimeout: an engine that never answers
// still gets the agent a signed DENY before the declared timeout_config.
func TestDenialArrivesBeforeTheDeclaredTimeout(t *testing.T) {
	const declared = 300 * time.Millisecond
	h := newHarness(t, func(c *guardian.Config) { c.DecisionTimeout = declared; c.AnswerMargin = 100 * time.Millisecond })
	c := h.session()
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		<-release
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}}, nil
	})
	r, elapsed := h.timedDecision(c, acs.StepToolCallRequest, toolCall("ls"))
	if elapsed >= declared {
		t.Fatalf("the answer took %s, the declared timeout is %s", elapsed, declared)
	}
	if r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonEvaluationFailed) {
		t.Fatalf("got %+v", r)
	}
}

// slowStore wraps the memory store; while slow is set, Load waits up to a
// second for its context, as a store that cannot be reached does, and while
// slowAppend or slowConclude is set, Append or Conclude does, and a stalled
// Conclude closes concluding when it is set. While loseLockAfter is set, the
// store loses the session's lock that long after granting it. Conclude
// panics when concludePanics is set and returns concludeErr when it is set.
type slowStore struct {
	*guardian.MemorySessionContextStore
	slow, slowAppend, slowConclude atomic.Bool
	loseLockAfter                  atomic.Int64
	concluding                     chan struct{}
	concludeErr                    error
	concludePanics                 bool
	// holdAppend, when set, holds every Append, whatever its context, until
	// it is closed; appending is closed when the first Append starts.
	holdAppend, appending chan struct{}
	appendOnce            sync.Once
}

func (s *slowStore) Lock(ctx context.Context, sessionID string) (context.Context, func(), error) {
	lockCtx, release, err := s.MemorySessionContextStore.Lock(ctx, sessionID)
	after := time.Duration(s.loseLockAfter.Load())
	if err != nil || after == 0 {
		return lockCtx, release, err
	}
	lockCtx, lose := context.WithCancelCause(lockCtx)
	time.AfterFunc(after, func() { lose(guardian.ErrSessionLockLost) })
	return lockCtx, func() { lose(nil); release() }, nil
}

func (s *slowStore) Conclude(ctx context.Context, sessionID string, c guardian.Conclusion) error {
	if s.concludePanics {
		panic("the store failed")
	}
	if s.concludeErr != nil {
		return s.concludeErr
	}
	if s.slowConclude.Load() && s.concluding != nil {
		close(s.concluding)
	}
	if err := s.stall(ctx, &s.slowConclude); err != nil {
		return err
	}
	return s.MemorySessionContextStore.Conclude(ctx, sessionID, c)
}

func (s *slowStore) Append(ctx context.Context, sessionID string, a guardian.Append) error {
	if s.holdAppend != nil {
		s.appendOnce.Do(func() { close(s.appending) })
		<-s.holdAppend
	}
	if err := s.stall(ctx, &s.slowAppend); err != nil {
		return err
	}
	return s.MemorySessionContextStore.Append(ctx, sessionID, a)
}

func (s *slowStore) Load(ctx context.Context, sessionID string) (guardian.Session, bool, error) {
	if err := s.stall(ctx, &s.slow); err != nil {
		return guardian.Session{}, false, err
	}
	return s.MemorySessionContextStore.Load(ctx, sessionID)
}

// stall waits up to a second for ctx while on is set, and fails either way.
// For a timed request, it adds to the request's overrun the time the call
// ran past the later of ctx's deadline and the moment the call began. A call
// that begins after its deadline has passed returns at once, so time the
// Guardian spent before the call is never counted as the call's.
func (s *slowStore) stall(ctx context.Context, on *atomic.Bool) error {
	if !on.Load() {
		return nil
	}
	overrun, timed := ctx.Value(overrunKey{}).(*atomic.Int64)
	if deadline, ok := ctx.Deadline(); ok && timed {
		if called := time.Now(); called.After(deadline) {
			deadline = called
		}
		defer func() {
			if late := time.Since(deadline); late > 0 {
				overrun.Add(int64(late))
			}
		}()
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(time.Second):
		return errors.New("the store did not answer")
	}
}

// TestSlowStoreAnswersBeforeTheDeclaredTimeout: the deadline covers the
// whole step, not only the engine call, so a store that stops answering
// still gets the agent a signed DENY before the declared timeout_config.
func TestSlowStoreAnswersBeforeTheDeclaredTimeout(t *testing.T) {
	const declared = 300 * time.Millisecond
	var store *slowStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &slowStore{MemorySessionContextStore: c.Store.(*guardian.MemorySessionContextStore)}
		c.Store, c.DecisionTimeout, c.AnswerMargin = store, declared, 100*time.Millisecond
	})
	c := h.session()
	store.slow.Store(true)
	r, elapsed := h.timedDecision(c, acs.StepToolCallRequest, toolCall("ls"))
	if elapsed >= declared {
		t.Fatalf("the answer took %s, the declared timeout is %s", elapsed, declared)
	}
	if r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonStoreUnavailable) {
		t.Fatalf("got %+v", r)
	}
}

// TestRecoveredSessionAnswersInItsOwnTime: a session negotiated under a
// shorter decision timeout than the Guardian now serving it gets its answer
// within its own timeout when the store stalls on its step. The serving
// Guardian's margin, scaled to the session, leaves it 100ms to answer. The
// bound is the negotiated timeout itself, counted from the request's arrival
// at the Guardian, which is the promise the session holds the Guardian to.
func TestRecoveredSessionAnswersInItsOwnTime(t *testing.T) {
	const negotiated = 200 * time.Millisecond
	first := newHarness(t, func(c *guardian.Config) { c.DecisionTimeout = negotiated })
	c := first.session()
	store := &slowStore{MemorySessionContextStore: first.store}
	second := newHarness(t, func(c *guardian.Config) {
		c.Store, c.DecisionTimeout, c.AnswerMargin = store, 2*time.Second, time.Second
	})
	c.Transport = second.post
	store.slowAppend.Store(true)
	if _, elapsed := second.timedDecision(c, acs.StepToolCallRequest, toolCall("ls")); elapsed >= negotiated {
		t.Fatalf("the answer took %s, the session negotiated %s", elapsed, negotiated)
	}
}

// TestLockWaitAnswersBeforeTheDeclaredTimeout: a step that waits for its
// session's lock past this Guardian's deadline is answered DENY in time.
func TestLockWaitAnswersBeforeTheDeclaredTimeout(t *testing.T) {
	const declared = 600 * time.Millisecond
	var store *slowStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &slowStore{MemorySessionContextStore: c.Store.(*guardian.MemorySessionContextStore)}
		c.Store, c.DecisionTimeout, c.AnswerMargin = store, declared, 200*time.Millisecond
	})
	c := h.session()
	store.holdAppend, store.appending = make(chan struct{}), make(chan struct{})
	held := make(chan *acs.Result, 1)
	go func() { held <- h.decision(c, acs.StepToolCallRequest, toolCall("ls")) }()
	<-store.appending
	r, elapsed := h.timedDecision(c, acs.StepToolCallRequest, toolCall("ls"))
	if elapsed >= declared {
		t.Fatalf("the answer took %s, the declared timeout is %s", elapsed, declared)
	}
	if r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonStoreUnavailable) {
		t.Fatalf("got %+v", r)
	}
	close(store.holdAppend)
	<-held
}

// TestRecoveredSessionKeepsItsLongerTimeout: a session negotiated under a
// longer decision timeout than the Guardian now serving it keeps its own
// time for the decision.
func TestRecoveredSessionKeepsItsLongerTimeout(t *testing.T) {
	first := newHarness(t, func(c *guardian.Config) { c.DecisionTimeout = time.Second })
	c := first.session()
	second := newHarness(t, func(c *guardian.Config) { c.Store, c.DecisionTimeout = first.store, 200*time.Millisecond })
	c.Transport = second.post
	second.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		time.Sleep(350 * time.Millisecond)
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}}, nil
	})
	if r := second.decision(c, acs.StepToolCallRequest, toolCall("ls")); r.Disposition != acs.Allow {
		t.Fatalf("a decision within the session's 1s got %+v", r)
	}
}

// TestSlowRecordingAnswersInTime: a decision that ends just before its
// deadline and a store that stalls while recording it still get the agent an
// answer half the answer margin before the declared timeout_config, which
// signing and sending keep.
func TestSlowRecordingAnswersInTime(t *testing.T) {
	const declared, margin = 2 * time.Second, time.Second
	var store *slowStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &slowStore{MemorySessionContextStore: c.Store.(*guardian.MemorySessionContextStore)}
		c.Store, c.DecisionTimeout, c.AnswerMargin = store, declared, margin
	})
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		time.Sleep(declared - margin - 200*time.Millisecond)
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, State: json.RawMessage(`{}`)}, nil
	})
	store.slowConclude.Store(true)
	r, elapsed := h.timedDecision(c, acs.StepToolCallRequest, toolCall("ls"))
	if bound := declared - margin/4; elapsed >= bound {
		t.Fatalf("the answer took %s, past %s", elapsed, bound)
	}
	if !slices.Contains(r.ReasonCodes, disposition.ReasonStoreUnavailable) {
		t.Fatalf("got %+v; a decision past its deadline never reaches recording", r)
	}
}

// lateRecording is a harness whose decisions end 200ms before their 1s
// deadline and whose store stalls recording them, until the recording
// deadline at 1.5s unless something stops it sooner.
func lateRecording(t *testing.T) (*harness, *slowStore, *observedagent.Client) {
	var store *slowStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &slowStore{MemorySessionContextStore: c.Store.(*guardian.MemorySessionContextStore), concluding: make(chan struct{})}
		c.Store, c.DecisionTimeout, c.AnswerMargin = store, 2*time.Second, time.Second
	})
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		time.Sleep(800 * time.Millisecond)
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, State: json.RawMessage(`{}`)}, nil
	})
	store.slowConclude.Store(true)
	return h, store, c
}

// TestLostLockStopsRecording: recording a decision runs past the decision's
// deadline, but not past the store's loss of the session's lock, even when
// the lock is lost after that deadline.
func TestLostLockStopsRecording(t *testing.T) {
	h, store, c := lateRecording(t)
	store.loseLockAfter.Store(int64(1100 * time.Millisecond))
	start := time.Now()
	r := h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
	if elapsed := time.Since(start); elapsed >= 1350*time.Millisecond {
		t.Fatalf("the answer took %s; the lock was lost at 1.1s", elapsed)
	}
	if r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonStoreUnavailable) {
		t.Fatalf("got %+v; a decision past its deadline never reaches recording", r)
	}
}

// TestShutdownStopsRecording: recording a decision runs past the decision's
// deadline, but not past Shutdown's cancellation after that deadline.
func TestShutdownStopsRecording(t *testing.T) {
	h, store, c := lateRecording(t)
	start := time.Now()
	answered := make(chan *acs.Result, 1)
	go func() { answered <- h.decision(c, acs.StepToolCallRequest, toolCall("ls")) }()
	select {
	case <-store.concluding:
	case r := <-answered:
		t.Fatalf("the step was answered before recording began, so the decision missed its deadline: %+v", r)
	}
	time.Sleep(time.Until(start.Add(1100 * time.Millisecond)))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := h.g.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Shutdown: %v", err)
	}
	r := <-answered
	if elapsed := time.Since(start); elapsed >= 1350*time.Millisecond {
		t.Fatalf("the answer took %s; Shutdown cancelled the step at 1.1s", elapsed)
	}
	if r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonShuttingDown) {
		t.Fatalf("the recording step got %+v", r)
	}
}

// TestCallerDeadlineStopsRecording: recording a decision runs past the
// decision's deadline, but not past the deadline of the context the caller
// passes to Handle.
func TestCallerDeadlineStopsRecording(t *testing.T) {
	var store *slowStore
	h := newHarness(t, func(c *guardian.Config) {
		store = &slowStore{MemorySessionContextStore: c.Store.(*guardian.MemorySessionContextStore)}
		c.Store = store
	})
	c := h.session()
	c.Transport = func(ctx context.Context, body []byte) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		return h.g.Handle(ctx, body), nil
	}
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, State: json.RawMessage(`{}`)}, nil
	})
	store.slowConclude.Store(true)
	start := time.Now()
	r := h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
	if elapsed := time.Since(start); elapsed >= 500*time.Millisecond {
		t.Fatalf("the answer took %s after the caller's deadline", elapsed)
	}
	if r.Disposition != acs.Deny {
		t.Fatalf("got %+v", r)
	}
}

// TestStoreFailureKeepsTheSubstitutionCode: a store that fails to record a
// substituted deferral answers DENY with the substitution's reason code and
// reasoning still in it (§9.2).
func TestStoreFailureKeepsTheSubstitutionCode(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) {
		c.Store = &slowStore{MemorySessionContextStore: c.Store.(*guardian.MemorySessionContextStore), concludeErr: errors.New("disk failed")}
	})
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return askDeferred(), nil
	})
	r := h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
	if r.Disposition != acs.Deny || !slices.Equal(r.ReasonCodes, []string{disposition.ReasonApproverUnavailable, disposition.ReasonStoreUnavailable}) || !strings.Contains(r.Reasoning, "cannot route an approval") {
		t.Fatalf("got %+v; §9.2 keeps the code and the reasoning that names the substitution", r)
	}
}

// TestStorePanicKeepsTheSubstitutionCode: a store that panics while it
// records a substituted deferral is answered with the substitution's reason
// code and reasoning still in the answer (§9.2).
func TestStorePanicKeepsTheSubstitutionCode(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) {
		c.Store = &slowStore{MemorySessionContextStore: c.Store.(*guardian.MemorySessionContextStore), concludePanics: true}
	})
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return askDeferred(), nil
	})
	r := h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
	if r.Disposition != acs.Deny || !slices.Equal(r.ReasonCodes, []string{disposition.ReasonApproverUnavailable, disposition.ReasonEvaluationFailed}) || !strings.Contains(r.Reasoning, "cannot route an approval") {
		t.Fatalf("got %+v", r)
	}
}

// askDeferred is an ASK the client cannot route, which §9.2 answers as DEFER.
func askDeferred() guardian.PolicyDecision {
	ask := acs.Decision{Disposition: acs.Ask, Reasoning: "approve", AskDetails: &acs.AskDetails{Approver: acs.Approver{Type: acs.ApproverHuman, ID: "r"}, Question: "q", TimeoutSeconds: 30}}
	return guardian.PolicyDecision{Decision: ask, Client: guardian.ClientCapability{CannotResolveAsk: true, AskSubstitute: acs.Defer}}
}

// TestStoreFailureKeepsAuditUnavailable: a store failure after a required
// audit event failed keeps the substitution code and audit_unavailable. A
// wrapped MCP response still concludes after a substituted DENY, because it
// closes its call.
func TestStoreFailureKeepsAuditUnavailable(t *testing.T) {
	store, audit := &slowStore{}, &auditRecorder{}
	h := newHarness(t, func(c *guardian.Config) {
		store.MemorySessionContextStore = c.Store.(*guardian.MemorySessionContextStore)
		c.Store, c.AuditLog = store, audit
	})
	c := mcpSession(h)
	h.engine.set(nil)
	if r := h.decision(c, wrappedCall, mcpRequest(3, "Read")); r.Disposition != acs.Allow {
		t.Fatalf("opening call 3 got %+v", r)
	}
	store.concludeErr = errors.New("disk failed")
	audit.mu.Lock()
	audit.requiredFails = true
	audit.mu.Unlock()
	redact := acs.Decision{Disposition: acs.Modify, Reasoning: "redact", Modifications: &acs.Modifications{Redactions: []acs.Redaction{{Path: "/result/content/0/text"}}}}
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: redact, Client: guardian.ClientCapability{CannotApplyModify: true}}, nil
	})
	r := h.decision(c, wrappedCall, mcpResponse(3))
	want := []string{disposition.ReasonModifyUnsupported, disposition.ReasonAuditUnavailable, disposition.ReasonStoreUnavailable}
	if r.Disposition != acs.Deny || !slices.Equal(r.ReasonCodes, want) {
		t.Fatalf("got %s %v, want DENY %v", r.Disposition, r.ReasonCodes, want)
	}
}

// A grant the Guardian refuses discards the engine's decision, so its state
// is not kept, also at postCompact, where the refusal stands as ALLOW (§6.5).
func TestRefusedGrantKeepsTheStateItHad(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, State: json.RawMessage(`{"step":"kept"}`)}, nil
	})
	h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, State: json.RawMessage(`{"step":"granted"}`),
			Grant: &guardian.IntentGrant{AskStepID: "never-asked"}}, nil
	})
	r := h.decision(c, acs.StepPostCompact, hookPayloads[acs.StepPostCompact])
	if !slices.Contains(r.ReasonCodes, disposition.ReasonGrantInvalid) {
		t.Fatalf("got %+v, want grant_invalid", r)
	}
	h.engine.set(nil)
	h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
	if got := string(h.engine.last().Session.PolicyState); got != `{"step":"kept"}` {
		t.Fatalf("the next step saw policy state %s, want the state before the refused grant", got)
	}
}

// postCompact permits no DENY, so its unapplied MODIFY is ALLOW (§6.5). The
// engine's state assumed the rewrite, so the Guardian writes nothing, and a
// failing store and a failing audit log leave the answer ALLOW.
func TestUnappliedCompactRewriteWritesNothing(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) {
		c.Store = &slowStore{MemorySessionContextStore: c.Store.(*guardian.MemorySessionContextStore), concludeErr: errors.New("disk failed")}
		c.AuditLog = &auditRecorder{requiredFails: true}
	})
	c := h.session()
	modify := acs.Decision{Disposition: acs.Modify, Reasoning: "rewrite", Modifications: &acs.Modifications{Redactions: []acs.Redaction{{Path: "/command"}}}}
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: modify, Client: guardian.ClientCapability{CannotApplyModify: true}, State: json.RawMessage(`{}`)}, nil
	})
	r := h.decision(c, acs.StepPostCompact, hookPayloads[acs.StepPostCompact])
	want := []string{disposition.ReasonModifyUnsupported, disposition.ReasonAuditUnavailable}
	if r.Disposition != acs.Allow || !slices.Equal(r.ReasonCodes, want) || !strings.Contains(r.Reasoning, "redact /command") {
		t.Fatalf("got %+v, want ALLOW with reason codes %v", r, want)
	}
}

// An engine state past the bound is not kept, and the step is denied.
func TestPolicyStateIsBounded(t *testing.T) {
	h := newHarness(t, func(c *guardian.Config) { c.MaxPolicyStateBytes = 16 })
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, State: json.RawMessage(`{"padding":"0123456789"}`)}, nil
	})
	if r := h.decision(c, acs.StepToolCallRequest, toolCall("ls")); r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonPolicyStateTooLarge) {
		t.Fatalf("an oversize state got %+v", r)
	}
	if sess, _, _ := h.store.Load(context.Background(), c.SessionID); sess.PolicyState != nil {
		t.Fatalf("the oversize state was kept: %s", sess.PolicyState)
	}
}

func TestPolicyStateMustBeJSON(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}, State: json.RawMessage(`not-json`)}, nil
	})
	if r := h.decision(c, acs.StepToolCallRequest, toolCall("ls")); r.Disposition != acs.Deny || !slices.Contains(r.ReasonCodes, disposition.ReasonEvaluationFailed) {
		t.Fatalf("invalid state got %+v", r)
	}
	if sess, _, _ := h.store.Load(context.Background(), c.SessionID); sess.PolicyState != nil {
		t.Fatalf("invalid state was kept: %s", sess.PolicyState)
	}
}

func TestInvalidPolicyDecisionLeavesNoDecisionState(t *testing.T) {
	h := newHarness(t)
	c := h.session()
	h.engine.set(func(context.Context, guardian.PolicyInput) (guardian.PolicyDecision, error) {
		return guardian.PolicyDecision{
			Decision: acs.Decision{
				Disposition: acs.Ask,
				Reasoning:   "approval required",
				AskDetails: &acs.AskDetails{
					Approver:       acs.Approver{Type: acs.ApproverHuman, ID: "reviewer"},
					Question:       "allow?",
					TimeoutSeconds: 0,
				},
			},
			State: json.RawMessage(`{"must_not_persist":true}`),
		}, nil
	})
	result := h.decision(c, acs.StepToolCallRequest, toolCall("ls"))
	if result.Disposition != acs.Deny || !slices.Contains(result.ReasonCodes, disposition.ReasonEvaluationFailed) {
		t.Fatalf("invalid policy decision got %+v", result)
	}
	sess, _, err := h.store.Load(context.Background(), c.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if len(sess.AskSteps) != 0 || sess.Deferrals != 0 || sess.PolicyState != nil {
		t.Fatalf("invalid policy decision changed decision state: asks=%v deferrals=%d state=%s", sess.AskSteps, sess.Deferrals, sess.PolicyState)
	}
}
