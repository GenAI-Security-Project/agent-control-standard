//go:build agteval

package agtbridge_test

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/acs"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/agtbridge"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/agtbridge/agteval"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/guardian"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/disposition"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/handshake"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/observedagent"
)

func newEngine(t *testing.T, opts agtbridge.Options) *agtbridge.Engine {
	t.Helper()
	e, err := agtEngine(agtTree, "policy/manifest.yaml", "mapping.yaml", opts)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func engineOver(t testing.TB, evaluator agtbridge.Evaluator) *agtbridge.Engine {
	t.Helper()
	e, err := agtbridge.New(os.DirFS(agtTree), "mapping.yaml", evaluator, agtbridge.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// agtEngine builds the engine over the AGT evaluator, from the manifest and
// the mapping in dir.
func agtEngine(dir, manifestPath, mappingPath string, opts agtbridge.Options) (*agtbridge.Engine, error) {
	evaluator, err := agteval.New(agtConfig(dir + "/" + manifestPath))
	if err != nil {
		return nil, err
	}
	return agtbridge.New(os.DirFS(dir), mappingPath, evaluator, opts)
}

// testSigner is the one HMAC key every Guardian in these tests signs with.
func testSigner(t testing.TB) guardian.Signer {
	t.Helper()
	signer, err := guardian.NewHMACSigner(guardian.HMACKey{ID: "k", Secret: []byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// pointsEvaluator governs the given points and must never be asked.
type pointsEvaluator []string

func (p pointsEvaluator) Governs(point string) bool { return slices.Contains(p, point) }

func (pointsEvaluator) Evaluate(context.Context, string, map[string]any) (agtbridge.Verdict, error) {
	panic("pointsEvaluator evaluates nothing")
}

func (pointsEvaluator) AGTVersion() string { return "" }

func input(t *testing.T, method string, payload any) guardian.PolicyInput {
	t.Helper()
	b, err := jsonv2.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	return guardian.PolicyInput{
		Request: acs.Request{Method: method, Params: acs.Params{RequestID: "6a22a0f7-5547-448a-add7-3327aed144df", Payload: b}},
		Session: guardian.SessionContext{SessionID: "s1"},
	}
}

func toolCall(tool, argument, value string, raw *string) map[string]any {
	p := toolCallValue(tool, argument, value)
	if raw != nil {
		p["raw_command"] = *raw
	}
	return p
}

// toolCallValue is a tool call whose one argument holds value, of any JSON type.
func toolCallValue(tool, argument string, value any) map[string]any {
	return map[string]any{"tool": map[string]any{"name": tool}, "arguments": map[string]any{argument: map[string]any{"value": value}}}
}

func shell(command string) map[string]any { return toolCall("Bash", "command", command, &command) }

// A policy target that is not a string skips every stock rule guarded by
// is_string, so the Guardian must refuse the call before AGT reads it.
func TestNonStringPolicyTargetIsDenied(t *testing.T) {
	targets := []struct {
		name  string
		value any
		kind  string
	}{
		{"object", map[string]any{"cmd": "rm -rf /"}, "object"},
		{"array", []any{"rm -rf /"}, "array"},
	}
	e := newEngine(t, agtbridge.Options{})
	for _, tt := range targets {
		want := `sent argument "command" as a JSON ` + tt.kind + ", but its policy target must be a string"
		t.Run("engine_"+tt.name, func(t *testing.T) {
			_, err := e.Decide(context.Background(), input(t, acs.StepToolCallRequest, toolCallValue("Bash", "command", tt.value)))
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got error %v", err)
			}
		})
		t.Run("mcp_"+tt.name, func(t *testing.T) {
			call := map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "Bash", "arguments": map[string]any{"command": tt.value}}}
			_, err := e.Decide(context.Background(), input(t, "protocols/MCP/tools/call", call))
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("got error %v", err)
			}
		})
	}

	signer := testSigner(t)
	for name, evaluator := range recordedEvaluators {
		t.Run(name, func(t *testing.T) {
			g, err := guardian.New(guardian.Config{Engine: engineOver(t, evaluator(t)), Signer: signer})
			if err != nil {
				t.Fatal(err)
			}
			client := openSession(t, g, signer)
			for _, tt := range targets {
				t.Run(tt.name, func(t *testing.T) {
					o, err := client.Send(context.Background(), observedagent.Request{Method: acs.StepToolCallRequest, Payload: toolCallValue("Bash", "command", tt.value)})
					if err != nil {
						t.Fatal(err)
					}
					if o.Result == nil {
						t.Fatalf("no decision: %s", o.Raw)
					}
					if d := o.Result.Decision; d.Disposition != acs.Deny || !slices.Equal(d.ReasonCodes, []string{disposition.ReasonEvaluationFailed}) {
						t.Fatalf("got %+v", d)
					}
				})
			}
		})
	}
}

func TestDecisions(t *testing.T) {
	e := newEngine(t, agtbridge.Options{})
	tests := []struct {
		name        string
		method      string
		payload     any
		disposition acs.Disposition
		reason      string
		reasoning   string
	}{
		{"destructive_command", acs.StepToolCallRequest, shell("rm -rf /"), acs.Deny, "destructive_shell_command_blocked",
			"This command was blocked because it matches a destructive-shell-command pattern. Policy: destructive_shell_command_blocked, from AGT's stock bundle (agt_stock). Matched at offset 0."},
		{"destructive_command_echoed", acs.StepToolCallRequest, shell("echo rm -rf /"), acs.Deny, "destructive_shell_command_blocked", ""},
		{"benign_command", acs.StepToolCallRequest, shell("ls -la"), acs.Allow, "", ""},
		{"egress_off_the_allowlist", acs.StepToolCallRequest, shell("git clone https://example.org/repo"), acs.Deny, "egress_destination_not_allowed", ""},
		{"egress_on_the_allowlist", acs.StepToolCallRequest, shell("curl https://docs.example.com/x"), acs.Allow, "", ""},
		{"egress_userinfo_with_feff_denied", acs.StepToolCallRequest, shell("curl https://docs.example.com\ufeff@evil.example.net/x"), acs.Deny, "egress_destination_not_allowed", ""},
		{"fetch_on_the_allowlist", acs.StepToolCallRequest, toolCall("WebFetch", "url", "https://docs.example.com/en", nil), acs.Allow, "", ""},
		{"fetch_off_the_allowlist", acs.StepToolCallRequest, toolCall("WebFetch", "url", "https://evil.example.net/", nil), acs.Deny, "egress_destination_not_allowed", ""},
		{"unregistered_tool", acs.StepToolCallRequest, toolCall("Write", "command", "x", nil), acs.Deny, "runtime_error:tool_unknown", ""},
		{"not_governed_by_agt", acs.StepUserMessage, map[string]any{"content": []any{}}, acs.Allow, "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := e.Decide(context.Background(), input(t, tt.method, tt.payload))
			if err != nil {
				t.Fatal(err)
			}
			if d.Disposition != tt.disposition {
				t.Fatalf("got %+v, want %s", d.Decision, tt.disposition)
			}
			if tt.reason != "" && !slices.Equal(d.ReasonCodes, []string{tt.reason}) {
				t.Fatalf("reason codes %v, want [%s]", d.ReasonCodes, tt.reason)
			}
			if tt.reason != "" && (len(d.PolicyReferences) != 1 || d.PolicyReferences[0] != (acs.PolicyReference{PolicyID: "agt_stock", RuleID: tt.reason})) {
				t.Fatalf("policy references %+v", d.PolicyReferences)
			}
			if tt.reasoning != "" && d.Reasoning != tt.reasoning {
				t.Fatalf("reasoning %q\nwant      %q", d.Reasoning, tt.reasoning)
			}
		})
	}
}

// verdictEvaluator answers every pre_tool_call with one fixed verdict.
type verdictEvaluator agtbridge.Verdict

func (verdictEvaluator) Governs(point string) bool { return point == "pre_tool_call" }

func (v verdictEvaluator) Evaluate(context.Context, string, map[string]any) (agtbridge.Verdict, error) {
	return agtbridge.Verdict(v), nil
}

func (verdictEvaluator) AGTVersion() string { return "" }

// response-envelope.json requires a non-empty rule_id, and Trace reads "" in
// its policy arrays as absent, so an empty AGT reason names no rule and no code.
func TestEmptyVerdictReasonNamesNoRule(t *testing.T) {
	empty := ""
	for _, decision := range []string{"allow", "deny"} {
		t.Run(decision, func(t *testing.T) {
			e := engineOver(t, verdictEvaluator{Decision: decision, Reason: &empty})
			d, err := e.Decide(context.Background(), input(t, acs.StepToolCallRequest, shell("ls")))
			if err != nil {
				t.Fatal(err)
			}
			if d.PolicyReferences != nil || d.ReasonCodes != nil || d.Reasoning != "" {
				t.Fatalf("got %+v", d.Decision)
			}
		})
	}
	signer := testSigner(t)
	// A deny names no rule and so has no reasoning, which §6 requires: the
	// Guardian refuses it as unfit rather than sending it.
	wire := []struct {
		decision    string
		disposition acs.Disposition
		reasonCodes []string
	}{
		{"allow", acs.Allow, nil},
		{"deny", acs.Deny, []string{disposition.ReasonEvaluationFailed}},
	}
	for _, tt := range wire {
		t.Run("guardian_"+tt.decision, func(t *testing.T) {
			g, err := guardian.New(guardian.Config{Engine: engineOver(t, verdictEvaluator{Decision: tt.decision, Reason: &empty}), Signer: signer})
			if err != nil {
				t.Fatal(err)
			}
			o, err := openSession(t, g, signer).Send(context.Background(), observedagent.Request{Method: acs.StepToolCallRequest, Payload: shell("ls")})
			if err != nil {
				t.Fatal(err)
			}
			if o.Result == nil {
				t.Fatalf("no decision: %s", o.Raw)
			}
			d := o.Result.Decision
			if d.Disposition != tt.disposition || !slices.Equal(d.ReasonCodes, tt.reasonCodes) || len(d.PolicyReferences) != 0 {
				t.Fatalf("got %s", o.Raw)
			}
		})
	}
	t.Run("warn", func(t *testing.T) {
		e := engineOver(t, verdictEvaluator{Decision: "warn", Reason: &empty})
		_, err := e.Decide(context.Background(), input(t, acs.StepToolCallRequest, shell("ls")))
		if err == nil || !strings.Contains(err.Error(), "verdict.reason was empty") {
			t.Fatalf("got error %v", err)
		}
	})
}

func TestToolAliasesArePolicyInputOnly(t *testing.T) {
	aliases := map[string]string{"shell": "bash"}
	e := newEngine(t, agtbridge.Options{ToolAliases: aliases})
	aliases["shell"] = "unknown"

	for _, tt := range []struct {
		command string
		want    acs.Disposition
	}{
		{"printf safe", acs.Allow},
		{"echo rm -rf /", acs.Deny},
	} {
		d, err := e.Decide(context.Background(), input(t, acs.StepToolCallRequest, toolCall("shell", "command", tt.command, &tt.command)))
		if err != nil {
			t.Fatal(err)
		}
		if d.Disposition != tt.want {
			t.Fatalf("%q: got %+v, want %s", tt.command, d.Decision, tt.want)
		}
	}

	withoutAlias := newEngine(t, agtbridge.Options{})
	d, err := withoutAlias.Decide(context.Background(), input(t, acs.StepToolCallRequest, toolCall("shell", "command", "printf safe", nil)))
	if err != nil {
		t.Fatal(err)
	}
	if d.Disposition != acs.Deny || !slices.Contains(d.ReasonCodes, "runtime_error:tool_unknown") {
		t.Fatalf("unregistered host tool got %+v", d.Decision)
	}
}

func TestResultRedaction(t *testing.T) {
	e := newEngine(t, agtbridge.Options{})
	secret := "token ghp_abcdef123456 here"
	d, err := e.Decide(context.Background(), input(t, acs.StepToolCallResult, map[string]any{
		"tool": map[string]any{"name": "Bash"}, "exit_status": "success", "outputs": []any{map[string]any{"value": secret}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	if d.Disposition != acs.Modify || d.Modifications == nil || len(d.Modifications.Redactions) != 1 {
		t.Fatalf("got %+v", d.Decision)
	}
	r := d.Modifications.Redactions[0]
	if r.Path != "/outputs/0/value" || r.Replacement == nil || strings.Contains(*r.Replacement, "ghp_") || !strings.Contains(*r.Replacement, "[REDACTED]") {
		t.Fatalf("redaction %s -> %v", r.Path, *r.Replacement)
	}
}

// TestEscalate drives AGT's escalate verdict through a policy that answers
// it, since the checked-in policy configuration never escalates.
func TestEscalate(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, dir, "policy/manifest.yaml", `agent_control_specification_version: "0.3.1-beta"
policies:
  escalating: {type: rego, bundle: lib, query: data.escalating.verdict}
intervention_points:
  pre_tool_call:
    policy_target: "$.tool_call.args.acs_policy_target"
    tool_name_from: "$.tool_call.name"
    policy: {id: escalating}
tools:
  Bash: {type: Tool}
`)
	mustWrite(t, dir, "policy/lib/escalating.rego", "package escalating\n\nverdict := {\"decision\": \"escalate\", \"reason\": \"approval_required\", \"message\": \"needs a human\"}\n")
	mapping, err := os.ReadFile(agtTree + "/mapping.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, dir, "mapping.yaml", string(mapping))

	endpoint := "https://approver.example.com"
	authMethod := "mTLS"
	for _, tt := range []struct {
		name     string
		approver *acs.Approver
		want     acs.Disposition
	}{
		{"no_approver", nil, acs.Ask},
		{"approver", &acs.Approver{Type: acs.ApproverService, ID: "security-service", Endpoint: &endpoint, Auth: &acs.ApproverAuth{Method: &authMethod}}, acs.Ask},
	} {
		t.Run(tt.name, func(t *testing.T) {
			e, err := agtEngine(dir, "policy/manifest.yaml", "mapping.yaml", agtbridge.Options{Approver: tt.approver})
			if err != nil {
				t.Fatal(err)
			}
			if tt.approver != nil {
				tt.approver.ID = "mutated"
				*tt.approver.Endpoint = "https://mutated.example.com"
				*tt.approver.Auth.Method = "mutated"
			}
			d, err := e.Decide(context.Background(), input(t, acs.StepToolCallRequest, shell("deploy")))
			if err != nil {
				t.Fatal(err)
			}
			if d.Disposition != tt.want {
				t.Fatalf("got %+v", d.Decision)
			}
			if tt.approver == nil {
				// It names no approver, so the Guardian replaces it before it is sent.
				if d.AskDetails == nil || d.AskDetails.Approver != (acs.Approver{}) || d.AskDetails.TimeoutSeconds != 300 || len(e.Policy().ApproverTypes) != 0 {
					t.Fatalf("got %+v %+v", d.Decision, d.AskDetails)
				}
				return
			}
			if d.AskDetails == nil || d.AskDetails.Approver.ID != "security-service" || d.AskDetails.Approver.Endpoint == nil ||
				*d.AskDetails.Approver.Endpoint != "https://approver.example.com" || d.AskDetails.Approver.Auth == nil ||
				d.AskDetails.Approver.Auth.Method == nil || *d.AskDetails.Approver.Auth.Method != "mTLS" ||
				d.AskDetails.TimeoutSeconds != 300 || d.AskDetails.Question != d.Reasoning {
				t.Fatalf("ask details %+v", d.AskDetails)
			}
			if !slices.Equal(e.Policy().ApproverTypes, []acs.ApproverType{acs.ApproverService}) {
				t.Fatalf("approver types %v", e.Policy().ApproverTypes)
			}
		})
	}
}

// TestPolicyReadsTheRequestAndSession: §12.1 gives the engine the request
// envelope, SessionContext, Intent and provenance, so a rule can decide on
// who sent the step, the request metadata, the call's capability and
// argument provenance, and the session's Intent; the session's entries stay out.
func TestPolicyReadsTheRequestAndSession(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, dir, "policy/manifest.yaml", `agent_control_specification_version: "0.3.1-beta"
policies:
  facts: {type: rego, bundle: lib, query: data.facts.verdict}
intervention_points:
  pre_tool_call:
    policy_target: "$.tool_call.args.acs_policy_target"
    tool_name_from: "$.tool_call.name"
    policy: {id: facts}
tools:
  Bash: {type: Tool}
`)
	mustWrite(t, dir, "policy/lib/facts.rego", `package facts

import rego.v1

verdict := {"decision": "allow", "reason": "owner"} if {
	{name | input.snapshot[name]} == {"envelope", "tool_call", "input", "actor", "metadata", "intent"}
	input.snapshot.actor.user_id == "owner"
	input.snapshot.envelope.agent.id == "agent"
	input.snapshot.envelope.session.id == "s1"
	input.snapshot.envelope.tenant.id == "t1"
	input.snapshot.envelope.intervention_point == "pre_tool_call"
	input.snapshot.metadata == {"turn_id": "turn1"}
	input.snapshot.intent.scope_mode == "strict"
	input.snapshot.tool_call.capability == "shell"
	input.snapshot.tool_call.provenance.command.origin == "user_input"
} else := {"decision": "deny", "reason": "not_owner", "message": "only the owner may run this"}
`)
	mapping, err := os.ReadFile(agtTree + "/mapping.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, dir, "mapping.yaml", string(mapping))
	e, err := agtEngine(dir, "policy/manifest.yaml", "mapping.yaml", agtbridge.Options{})
	if err != nil {
		t.Fatal(err)
	}
	strict := "strict"
	for sender, want := range map[string]acs.Disposition{"owner": acs.Allow, "guest": acs.Deny} {
		call := shell("ls")
		call["capability"] = "shell"
		call["arguments"] = map[string]any{"command": map[string]any{"value": "ls", "provenance": map[string]any{"provenance_id": "p1", "origin": "user_input"}}}
		in := input(t, acs.StepToolCallRequest, call)
		turn, tenant := "turn1", "t1"
		in.Request.Params.Metadata = acs.Metadata{AgentID: "agent", SessionID: "s1", TurnID: &turn, UserContext: &acs.UserContext{UserID: &sender}}
		in.Request.Params.TenantID = &tenant
		in.Session.ChainHash = "head"
		in.Session.Entries = []acs.ContextEntry{{EntryID: "e1", StepID: "s1-1", StepType: "steps/userMessage", EntryHash: "h1"}}
		in.Session.Intent = &acs.Intent{ScopeMode: &strict}
		d, err := e.Decide(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if d.Disposition != want {
			t.Errorf("%s: got %+v, want %s", sender, d.Decision, want)
		}
	}
}

// TestPolicyTargetOutsideTheArguments: the manifest's policy_target is the
// tool name, and mapping.yaml names no argument for the tool. AGT evaluates a
// call with no arguments. A transform of the policy target has no argument to
// change, so the Guardian denies it.
func TestPolicyTargetOutsideTheArguments(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, dir, "policy/manifest.yaml", `agent_control_specification_version: "0.3.1-beta"
policies:
  names: {type: rego, bundle: lib, query: data.names.verdict}
intervention_points:
  pre_tool_call:
    policy_target: "$.tool_call.name"
    tool_name_from: "$.tool_call.name"
    policy: {id: names}
tools:
  guide: {type: Tool}
  rewrite: {type: Tool}
`)
	mustWrite(t, dir, "policy/lib/names.rego", `package names

import rego.v1

verdict := {"decision": "transform", "reason": "rewrite", "transform": {"path": "$policy_target", "value": "x"}} if {
	input.policy_target.value == "rewrite"
} else := {"decision": "allow", "reason": "guide"} if {
	input.policy_target.value == "guide"
	not input.snapshot.tool_call.args.acs_policy_target
} else := {"decision": "deny", "reason": "unknown", "message": "no rule for this tool"}
`)
	mapping, err := os.ReadFile(agtTree + "/mapping.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, dir, "mapping.yaml", strings.Replace(string(mapping), "default: command", "default: null", 1))
	e, err := agtEngine(dir, "policy/manifest.yaml", "mapping.yaml", agtbridge.Options{})
	if err != nil {
		t.Fatal(err)
	}
	call := func(tool string) map[string]any {
		return map[string]any{"tool": map[string]any{"name": tool}, "arguments": map[string]any{}}
	}
	d, err := e.Decide(context.Background(), input(t, acs.StepToolCallRequest, call("guide")))
	if err != nil || d.Disposition != acs.Allow {
		t.Fatalf("guide: %+v, %v; want ALLOW", d.Decision, err)
	}
	if _, err := e.Decide(context.Background(), input(t, acs.StepToolCallRequest, call("rewrite"))); err == nil {
		t.Fatal("a rewrite of a target outside the arguments was answered; it has no argument to land on")
	}
}

// TestPolicyReadsTheToolResult: the result gate sees the payload's facts
// beside the outputs, each output's provenance included.
func TestPolicyReadsTheToolResult(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, dir, "policy/manifest.yaml", `agent_control_specification_version: "0.3.1-beta"
policies:
  result: {type: rego, bundle: lib, query: data.result.verdict}
intervention_points:
  post_tool_call:
    policy_target: "$.tool_result.outputs[0].value"
    tool_name_from: "$.tool_call.name"
    policy: {id: result}
tools:
  Bash: {type: Tool}
`)
	mustWrite(t, dir, "policy/lib/result.rego", `package result

import rego.v1

verdict := {"decision": "allow", "reason": "trusted"} if {
	input.snapshot.tool_result.exit_status == "success"
	input.snapshot.tool_result.duration_ms == 12
	{name | input.snapshot[name]} == {"envelope", "tool_call", "tool_result", "input"}
	input.snapshot.envelope.intervention_point == "post_tool_call"
	input.snapshot.tool_call.version == "1.0"
	input.snapshot.tool_result.outputs[0].provenance.origin == "user_input"
} else := {"decision": "deny", "reason": "untrusted", "message": "the output came from outside"}
`)
	mapping, err := os.ReadFile(agtTree + "/mapping.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, dir, "mapping.yaml", string(mapping))
	e, err := agtEngine(dir, "policy/manifest.yaml", "mapping.yaml", agtbridge.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for origin, want := range map[string]acs.Disposition{"user_input": acs.Allow, "external": acs.Deny} {
		d, err := e.Decide(context.Background(), input(t, acs.StepToolCallResult, map[string]any{
			"tool": map[string]any{"name": "Bash", "version": "1.0"}, "exit_status": "success", "duration_ms": 12,
			"outputs": []any{map[string]any{"value": "ok", "provenance": map[string]any{"provenance_id": "p1", "origin": origin}}},
		}))
		if err != nil {
			t.Fatal(err)
		}
		if d.Disposition != want {
			t.Errorf("%s: got %+v, want %s", origin, d.Decision, want)
		}
	}
}

func TestAskTimeoutUsesWholeSeconds(t *testing.T) {
	for timeout, accepted := range map[time.Duration]bool{500 * time.Millisecond: false, 1500 * time.Millisecond: false, 2 * time.Second: true} {
		_, err := agtbridge.New(os.DirFS(agtTree), "mapping.yaml", pointsEvaluator{agtbridge.PointPreToolCall}, agtbridge.Options{AskTimeout: timeout})
		if (err == nil) != accepted {
			t.Errorf("AskTimeout %s: error %v, want accepted=%v", timeout, err, accepted)
		}
	}
}

// TestNewRefusesAPointWithoutASnapshot: a manifest may configure an
// intervention point mapping.yaml sends an ACS method to, and that this
// bridge assembles no snapshot for; the engine refuses it at start rather
// than evaluating an empty snapshot.
func TestNewRefusesAPointWithoutASnapshot(t *testing.T) {
	if _, err := agtbridge.New(os.DirFS(agtTree), "mapping.yaml", pointsEvaluator{agtbridge.PointPreToolCall, "input"}, agtbridge.Options{}); err == nil || !strings.Contains(err.Error(), `"input"`) {
		t.Fatalf("error %v, want a refusal of input", err)
	}
	if _, err := agtbridge.New(os.DirFS(agtTree), "mapping.yaml", pointsEvaluator{agtbridge.PointPreToolCall, agtbridge.PointPostToolCall, "pre_model_call"}, agtbridge.Options{}); err != nil {
		t.Fatalf("a governed point no ACS method reaches was refused: %v", err)
	}
}

// TestLabelsRoundTrip: the labels a verdict returns are the source labels of
// the session's next step, and warn arrives as allow with a policy
// reference.
func TestLabelsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, dir, "policy/manifest.yaml", `agent_control_specification_version: "0.3.1-beta"
policies:
  labels: {type: rego, bundle: lib, query: data.labels.verdict}
intervention_points:
  pre_tool_call:
    policy_target: "$.tool_call.args.acs_policy_target"
    tool_name_from: "$.tool_call.name"
    policy: {id: labels}
tools:
  Bash: {type: Tool}
`)
	mustWrite(t, dir, "policy/lib/labels.rego", `package labels

import rego.v1

source := input.snapshot.input.ifc.source_labels

verdict := {"decision": "warn", "reason": sprintf("labels_%d", [count(source)]), "result_labels": array.concat(source, ["seen"])}
`)
	mapping, err := os.ReadFile(agtTree + "/mapping.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, dir, "mapping.yaml", string(mapping))
	e, err := agtEngine(dir, "policy/manifest.yaml", "mapping.yaml", agtbridge.Options{})
	if err != nil {
		t.Fatal(err)
	}
	// The engine keeps nothing itself: the labels travel as the session's
	// policy state, which the Guardian stores with the chain.
	var state json.RawMessage
	for _, want := range []string{"labels_1", "labels_2", "labels_3"} {
		in := input(t, acs.StepToolCallRequest, shell("ls"))
		in.Session.PolicyState = state
		d, err := e.Decide(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		if d.Disposition != acs.Allow || !slices.Equal(d.ReasonCodes, []string{want}) || len(d.PolicyReferences) != 1 {
			t.Fatalf("got %+v, want allow with %s", d.Decision, want)
		}
		state = d.State
	}
	if d, _ := e.Decide(context.Background(), input(t, acs.StepToolCallRequest, shell("ls"))); !slices.Equal(d.ReasonCodes, []string{"labels_1"}) {
		t.Fatalf("a session with no policy state saw %v", d.ReasonCodes)
	}
}

// TestEmptyLabelsLeaveSessionState: AGT omits an empty result_labels, so it
// reaches the engine as no labels and the session keeps its own.
func TestEmptyLabelsLeaveSessionState(t *testing.T) {
	dir := t.TempDir()
	mustWrite(t, dir, "policy/manifest.yaml", `agent_control_specification_version: "0.3.1-beta"
policies:
  labels: {type: rego, bundle: lib, query: data.labels.verdict}
intervention_points:
  pre_tool_call:
    policy_target: "$.tool_call.args.acs_policy_target"
    tool_name_from: "$.tool_call.name"
    policy: {id: labels}
tools:
  Bash: {type: Tool}
`)
	mustWrite(t, dir, "policy/lib/labels.rego", `package labels

import rego.v1

verdict := {"decision": "allow", "result_labels": []}
`)
	mapping, err := os.ReadFile(agtTree + "/mapping.yaml")
	if err != nil {
		t.Fatal(err)
	}
	mustWrite(t, dir, "mapping.yaml", string(mapping))
	e, err := agtEngine(dir, "policy/manifest.yaml", "mapping.yaml", agtbridge.Options{})
	if err != nil {
		t.Fatal(err)
	}
	in := input(t, acs.StepToolCallRequest, shell("ls"))
	in.Session.PolicyState = json.RawMessage(`{"ifc_labels":["secret"]}`)
	d, err := e.Decide(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if d.State != nil {
		t.Fatalf("state %s, want the session's labels unchanged", d.State)
	}
}

func mustWrite(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A tool called through wrapped MCP meets the same AGT gates as one called
// directly, and a redaction of its result is addressed into the MCP message.
func TestWrappedMCPToolCalls(t *testing.T) {
	e := newEngine(t, agtbridge.Options{})
	decide := func(method string, payload any, calls map[string]string) guardian.PolicyDecision {
		t.Helper()
		in := input(t, method, payload)
		in.Session.MCPCalls = calls
		d, err := e.Decide(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	call := func(id int, tool, command string) map[string]any {
		return map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": tool, "arguments": map[string]any{"command": command}}}
	}
	for _, m := range []string{"protocols/MCP/tools/call", "wrapped:mcp-2025-06-18/tools/call"} {
		if d := decide(m, call(1, "Bash", "rm -rf /"), nil); d.Disposition != acs.Deny || !slices.Contains(d.ReasonCodes, "destructive_shell_command_blocked") {
			t.Fatalf("%s: a destructive command through MCP got %+v", m, d.Decision)
		}
	}
	if d := decide("protocols/MCP/tools/call", call(2, "Write", "x"), nil); d.Disposition != acs.Deny || !slices.Contains(d.ReasonCodes, "runtime_error:tool_unknown") {
		t.Fatalf("an unregistered tool through MCP got %+v", d.Decision)
	}
	if d := decide("protocols/MCP/tools/call", call(3, "Bash", "ls"), nil); d.Disposition != acs.Allow || strings.Contains(string(d.State), "mcp") {
		t.Fatalf("a benign command through MCP got %+v, state %s", d.Decision, d.State)
	}
	response := map[string]any{"jsonrpc": "2.0", "id": 3, "result": map[string]any{"content": []any{
		map[string]any{"type": "image", "data": "", "mimeType": "image/png"},
		map[string]any{"type": "text", "text": "token ghp_abcdef123456 here"},
	}}}
	d := decide("protocols/MCP/tools/call", response, map[string]string{"3": "Bash"})
	if d.Disposition != acs.Modify || len(d.Modifications.Redactions) != 1 || d.Modifications.Redactions[0].Path != "/result/content/1/text" {
		t.Fatalf("a secret in an MCP result got %+v", d.Decision)
	}
	in := input(t, "protocols/MCP/tools/call", response)
	if _, err := e.Decide(context.Background(), in); err == nil {
		t.Fatal("a response to no open call was decided")
	}
	if d := decide("protocols/MCP/tools/list", map[string]any{"jsonrpc": "2.0", "id": 4, "method": "tools/list"}, nil); d.Disposition != acs.Allow {
		t.Fatalf("an MCP method AGT has no gate for got %+v", d.Decision)
	}
}

// A response the bridge cannot decode is denied, so the policy never decides
// on an incomplete result.
func TestWrappedMCPUndecodableResponse(t *testing.T) {
	e := newEngine(t, agtbridge.Options{})
	broken := map[string]any{"jsonrpc": "2.0", "id": 3, "result": map[string]any{"content": "token ghp_abcdef123456 here"}}
	in := input(t, "protocols/MCP/tools/call", broken)
	in.Session.MCPCalls = map[string]string{"3": "Bash"}
	d, err := e.Decide(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if d.Disposition != acs.Deny || !slices.Contains(d.ReasonCodes, "mcp_result_unreadable") || d.State != nil {
		t.Fatalf("an MCP result that does not decode got %+v, state %s", d.Decision, d.State)
	}
}

// With no result policy, an MCP result the bridge cannot translate for AGT is
// allowed: no policy reads results, so it is allowed like every result.
func TestWrappedMCPUndecodableResponseWithoutAResultPolicy(t *testing.T) {
	e := engineOver(t, verdictEvaluator{Decision: "allow"})
	broken := map[string]any{"jsonrpc": "2.0", "id": 3, "result": map[string]any{"content": "text"}}
	in := input(t, "protocols/MCP/tools/call", broken)
	in.Session.MCPCalls = map[string]string{"3": "Bash"}
	d, err := e.Decide(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if d.Disposition != acs.Allow || len(d.ReasonCodes) != 0 {
		t.Fatalf("got %s %v, want ALLOW", d.Disposition, d.ReasonCodes)
	}
}

// No policy reads a task's output, which arrives in a later message. So while a
// result policy is set, an acknowledgement is DENY mcp_result_unreadable, in both
// forms, when it has nothing else for the policy, carries the task's result or
// error, or has a statusMessage that is not a string. Any other acknowledgement
// meets the result policy. Without a result policy all are allowed.
func TestWrappedMCPTaskAcknowledgement(t *testing.T) {
	for name, result := range map[string]map[string]any{
		"mcp_2025_11_25":  {"task": map[string]any{"taskId": "t1", "status": "working"}},
		"tasks_extension": {"resultType": "task", "taskId": "t1", "status": "working"},
		// A task that carries its output is answered as tasks/get is, beside
		// other outputs too.
		"result_beside_meta": {"resultType": "task", "taskId": "t1", "status": "completed",
			"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "SECRET"}}}, "_meta": map[string]any{}},
		"error_beside_meta": {"resultType": "task", "taskId": "t1", "status": "failed", "error": map[string]any{"code": -32603, "message": "SECRET"}, "_meta": map[string]any{}},
		"task_object_with_result_beside_meta": {"task": map[string]any{"taskId": "t1", "status": "completed",
			"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "SECRET"}}}}, "_meta": map[string]any{}},
		"task_object_with_error_beside_meta": {"task": map[string]any{"taskId": "t1", "status": "failed", "error": map[string]any{"code": -32603, "message": "SECRET"}}, "_meta": map[string]any{}},
		"result_beside_content": {"resultType": "task", "taskId": "t1", "status": "completed",
			"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "SECRET"}}}, "content": []any{map[string]any{"type": "text", "text": "ok"}}},
		"task_object_with_error_beside_content": {"task": map[string]any{"taskId": "t1", "status": "failed", "error": map[string]any{"code": -32603, "message": "SECRET"}}, "content": []any{map[string]any{"type": "text", "text": "ok"}}},
		"result_beside_structured": {"resultType": "task", "taskId": "t1", "status": "completed",
			"result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "SECRET"}}}, "structuredContent": map[string]any{}},
		// Each MCP version has its own place for a task's output. Both are
		// checked, whichever version the response has.
		"result_beside_a_task_object":   {"task": map[string]any{"taskId": "t1", "status": "working"}, "result": "SECRET", "_meta": map[string]any{}},
		"error_beside_a_task_object":    {"task": map[string]any{"taskId": "t1", "status": "working"}, "error": "SECRET", "_meta": map[string]any{}},
		"extension_with_a_task_result":  {"resultType": "task", "taskId": "t1", "status": "working", "task": map[string]any{"result": "SECRET"}, "_meta": map[string]any{}},
		"extension_with_a_task_error":   {"resultType": "task", "taskId": "t1", "status": "working", "task": map[string]any{"error": "SECRET"}, "_meta": map[string]any{}},
		"task_object_and_empty_content": {"task": map[string]any{"taskId": "t1", "status": "working"}, "content": []any{}},
		"null_result_beside_meta":       {"resultType": "task", "taskId": "t1", "status": "working", "result": nil, "_meta": map[string]any{}},
		// A statusMessage that is not a string is no text a policy could read.
		"status_message_object_beside_a_task_object": {"task": map[string]any{"taskId": "t1", "status": "working", "statusMessage": "ok"}, "statusMessage": map[string]any{"text": "SECRET"}, "_meta": map[string]any{}},
		"task_object_with_status_message_object":     {"task": map[string]any{"taskId": "t1", "status": "working", "statusMessage": map[string]any{}}, "statusMessage": "SECRET", "_meta": map[string]any{}},
		"status_message_null":                        {"resultType": "task", "taskId": "t1", "status": "working", "statusMessage": nil, "_meta": map[string]any{}},
		// A statusMessage alone is no output beside the task.
		"status_message_alone": {"resultType": "task", "taskId": "t1", "status": "working", "statusMessage": "SECRET"},
	} {
		t.Run(name, func(t *testing.T) {
			in := input(t, "protocols/MCP/tools/call", map[string]any{"jsonrpc": "2.0", "id": 3, "result": result})
			in.Session.MCPCalls = map[string]string{"3": "Bash"}
			assertTaskDecision(t, in)
		})
	}
	// Each of these carries something the model reads, or is no task, so the
	// result policy decides it.
	task := map[string]any{"taskId": "t1", "status": "working"}
	for name, tt := range map[string]struct {
		result map[string]any
		// reads is a value the policy must see.
		reads string
	}{
		"meta_beside_a_task":    {map[string]any{"task": task, "_meta": map[string]any{"io.modelcontextprotocol/model-immediate-response": "started"}}, "started"},
		"content_beside_a_task": {map[string]any{"task": task, "content": []any{map[string]any{"type": "text", "text": "done"}}}, "done"},
		"empty_content":         {map[string]any{"content": []any{}}, ""},
		// Beside other outputs, the policy also reads the task's statusMessage.
		"status_message_beside_meta":       {map[string]any{"resultType": "task", "taskId": "t1", "status": "working", "statusMessage": "SECRET", "_meta": map[string]any{}}, "SECRET"},
		"task_beside_input_required":       {map[string]any{"resultType": "input_required", "inputRequests": map[string]any{"q": map[string]any{}}, "task": map[string]any{"taskId": "t1", "status": "input_required", "statusMessage": "SECRET"}}, "SECRET"},
		"status_message_beside_structured": {map[string]any{"resultType": "task", "taskId": "t1", "status": "working", "statusMessage": "SECRET", "structuredContent": map[string]any{}}, "SECRET"},
		"task_status_message_beside_meta":  {map[string]any{"task": map[string]any{"taskId": "t1", "status": "working", "statusMessage": "SECRET"}, "_meta": map[string]any{}}, "SECRET"},
		"both_status_messages":             {map[string]any{"task": map[string]any{"taskId": "t1", "status": "working", "statusMessage": "SECRET"}, "statusMessage": "ok", "_meta": map[string]any{}}, "SECRET"},
	} {
		t.Run(name, func(t *testing.T) {
			in := input(t, "protocols/MCP/tools/call", map[string]any{"jsonrpc": "2.0", "id": 3, "result": tt.result})
			in.Session.MCPCalls = map[string]string{"3": "Bash"}
			denier := &resultDenier{}
			d, err := engineOver(t, denier).Decide(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if d.Disposition != acs.Deny || len(denier.snapshots) != 1 {
				t.Fatalf("got %s %v after %d policy calls, want the result policy's DENY", d.Disposition, d.ReasonCodes, len(denier.snapshots))
			}
			if read, _ := json.Marshal(denier.snapshots[0]); !strings.Contains(string(read), tt.reads) {
				t.Fatalf("the policy read %s, without %q", read, tt.reads)
			}
		})
	}
}

// Through the stock policy: the bridge puts a task's texts for the model, the
// immediate response and then each statusMessage, after the text of the content
// and before every other output, so beside _meta or an image the first of them
// is the first output, which the stock redaction rule reads.
func TestWrappedMCPTaskStatusMessageMeetsTheStockPolicy(t *testing.T) {
	const secret = "token ghp_abcdef123456 here"
	image := []any{map[string]any{"type": "image", "data": "AAAA", "mimeType": "image/png"}}
	for name, tt := range map[string]struct {
		result map[string]any
		path   string
	}{
		"task_object_beside_meta":     {map[string]any{"task": map[string]any{"taskId": "t1", "status": "working", "statusMessage": secret}, "_meta": map[string]any{}}, "/result/task/statusMessage"},
		"tasks_extension_beside_meta": {map[string]any{"resultType": "task", "taskId": "t1", "status": "working", "statusMessage": secret, "_meta": map[string]any{}}, "/result/statusMessage"},
		"immediate_response":          {map[string]any{"task": map[string]any{"taskId": "t1", "status": "working"}, "_meta": map[string]any{"io.modelcontextprotocol/model-immediate-response": secret}}, "/result/_meta/io.modelcontextprotocol~1model-immediate-response"},
		"immediate_response_first":    {map[string]any{"task": map[string]any{"taskId": "t1", "status": "working", "statusMessage": "working"}, "_meta": map[string]any{"io.modelcontextprotocol/model-immediate-response": secret}}, "/result/_meta/io.modelcontextprotocol~1model-immediate-response"},
		"task_object_beside_an_image": {map[string]any{"task": map[string]any{"taskId": "t1", "status": "working", "statusMessage": secret}, "content": image}, "/result/task/statusMessage"},
	} {
		t.Run(name, func(t *testing.T) {
			in := input(t, "protocols/MCP/tools/call", map[string]any{"jsonrpc": "2.0", "id": 3, "result": tt.result})
			in.Session.MCPCalls = map[string]string{"3": "Bash"}
			d, err := newEngine(t, agtbridge.Options{}).Decide(context.Background(), in)
			if err != nil {
				t.Fatal(err)
			}
			if d.Disposition != acs.Modify || len(d.Modifications.Redactions) != 1 || d.Modifications.Redactions[0].Path != tt.path {
				t.Fatalf("got %s %+v, want MODIFY redacting %s", d.Disposition, d.Modifications, tt.path)
			}
		})
	}
}

// The result policy can allow a task, and a member this bridge does not know
// does not change that.
func TestWrappedMCPTaskIsAllowedByTheStockPolicy(t *testing.T) {
	for name, result := range map[string]map[string]any{
		"task_object":     {"task": map[string]any{"taskId": "t1", "status": "working", "statusMessage": "searching"}, "note": "extension", "_meta": map[string]any{}},
		"tasks_extension": {"resultType": "task", "taskId": "t1", "status": "working", "statusMessage": "searching", "note": "extension", "_meta": map[string]any{}},
	} {
		t.Run(name, func(t *testing.T) {
			in := input(t, "protocols/MCP/tools/call", map[string]any{"jsonrpc": "2.0", "id": 3, "result": result})
			in.Session.MCPCalls = map[string]string{"3": "Bash"}
			if d, err := newEngine(t, agtbridge.Options{}).Decide(context.Background(), in); err != nil || d.Disposition != acs.Allow {
				t.Fatalf("got %s %v, %v, want ALLOW", d.Disposition, d.ReasonCodes, err)
			}
		})
	}
}

// While a result policy is set, a response to tasks/result, tasks/get,
// tasks/list, tasks/cancel or tasks/update, notifications/tasks and
// notifications/tasks/status, which can carry a task or its output, are DENY
// mcp_result_unreadable; without one they are allowed. The requests carry
// neither and are allowed.
func TestWrappedMCPTaskOutput(t *testing.T) {
	output := []any{map[string]any{"type": "text", "text": "token ghp_abcdef123456 here"}}
	// The task of tasks/list, tasks/cancel and notifications/tasks/status has
	// no output, but its statusMessage is text of the server.
	status := map[string]any{"taskId": "t1", "status": "cancelled", "statusMessage": "token ghp_abcdef123456 here"}
	for m, result := range map[string]map[string]any{
		"tasks/result": {"content": output},
		// The Tasks extension returns the task, its output in result.
		"tasks/get":    {"taskId": "t1", "status": "completed", "result": map[string]any{"content": output}},
		"tasks/list":   {"tasks": []any{status}},
		"tasks/cancel": status,
		"tasks/update": status,
	} {
		t.Run(m, func(t *testing.T) {
			in := input(t, "protocols/MCP/"+m, map[string]any{"jsonrpc": "2.0", "id": 4, "result": result})
			assertTaskDecision(t, in)
			request := input(t, "protocols/MCP/"+m, map[string]any{"jsonrpc": "2.0", "id": 4, "method": m, "params": map[string]any{"taskId": "t1"}})
			if d, err := newEngine(t, agtbridge.Options{}).Decide(context.Background(), request); err != nil || d.Disposition != acs.Allow {
				t.Fatalf("the %s request got %+v, %v, want ALLOW", m, d.Decision, err)
			}
		})
	}
	t.Run("notifications/tasks", func(t *testing.T) {
		assertTaskDecision(t, input(t, "protocols/MCP/notifications/tasks", map[string]any{"jsonrpc": "2.0", "method": "notifications/tasks", "params": map[string]any{
			"taskId": "t1", "status": "completed", "result": map[string]any{"content": output},
		}}))
	})
	// The Tasks extension answers tasks/cancel and tasks/update with an empty
	// result, which has nothing for a policy to read. Any other member, an
	// immediate response in _meta, or an error does.
	for name, tt := range map[string]struct {
		response map[string]any
		want     acs.Disposition
	}{
		"empty":    {map[string]any{"result": map[string]any{}}, acs.Allow},
		"complete": {map[string]any{"result": map[string]any{"resultType": "complete"}}, acs.Allow},
		"server_info": {map[string]any{"result": map[string]any{"resultType": "complete", "_meta": map[string]any{
			"io.modelcontextprotocol/serverInfo": map[string]any{"name": "files", "version": "1.0.0"},
		}}}, acs.Allow},
		"immediate_response": {map[string]any{"result": map[string]any{"resultType": "complete", "_meta": map[string]any{
			"io.modelcontextprotocol/serverInfo":               map[string]any{"name": "files", "version": "1.0.0"},
			"io.modelcontextprotocol/model-immediate-response": "SECRET",
		}}}, acs.Deny},
		"status_message": {map[string]any{"result": map[string]any{"resultType": "complete", "statusMessage": "SECRET"}}, acs.Deny},
		"null_type":      {map[string]any{"result": map[string]any{"resultType": nil}}, acs.Deny},
		"other_type":     {map[string]any{"result": map[string]any{"resultType": "SECRET"}}, acs.Deny},
		"other_member":   {map[string]any{"result": map[string]any{"resultType": "complete", "note": "SECRET"}}, acs.Deny},
		"error":          {map[string]any{"error": map[string]any{"code": -32602, "message": "SECRET"}}, acs.Deny},
	} {
		for _, m := range []string{"tasks/cancel", "tasks/update"} {
			t.Run(m+"_"+name, func(t *testing.T) {
				tt.response["jsonrpc"], tt.response["id"] = "2.0", 4
				d, err := newEngine(t, agtbridge.Options{}).Decide(context.Background(), input(t, "protocols/MCP/"+m, tt.response))
				if err != nil || d.Disposition != tt.want || (tt.want == acs.Deny) != slices.Contains(d.ReasonCodes, "mcp_result_unreadable") {
					t.Fatalf("got %s %v, %v, want %s", d.Disposition, d.ReasonCodes, err, tt.want)
				}
			})
		}
	}
	t.Run("notifications/tasks/status", func(t *testing.T) {
		assertTaskDecision(t, input(t, "protocols/MCP/notifications/tasks/status", map[string]any{"jsonrpc": "2.0", "method": "notifications/tasks/status", "params": status}))
	})
}

// assertTaskDecision checks that the stock policy, which has a result policy,
// answers DENY mcp_result_unreadable to in, and that an engine whose policy
// checks only tool calls, and so has no result policy, allows it.
func assertTaskDecision(t *testing.T, in guardian.PolicyInput) {
	t.Helper()
	d, err := newEngine(t, agtbridge.Options{}).Decide(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if d.Disposition != acs.Deny || !slices.Contains(d.ReasonCodes, "mcp_result_unreadable") {
		t.Fatalf("with a result policy got %s %v, want DENY mcp_result_unreadable", d.Disposition, d.ReasonCodes)
	}
	d, err = engineOver(t, verdictEvaluator{Decision: "allow"}).Decide(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if d.Disposition != acs.Allow || len(d.ReasonCodes) != 0 {
		t.Fatalf("without a result policy got %s %v, want ALLOW", d.Disposition, d.ReasonCodes)
	}
}

// resultDenier is a result policy that denies every result and keeps each
// snapshot it reads.
type resultDenier struct{ snapshots []map[string]any }

func (*resultDenier) Governs(point string) bool { return point == "post_tool_call" }

func (r *resultDenier) Evaluate(_ context.Context, _ string, snapshot map[string]any) (agtbridge.Verdict, error) {
	r.snapshots = append(r.snapshots, snapshot)
	return agtbridge.Verdict{Decision: "deny"}, nil
}

func (*resultDenier) AGTVersion() string { return "" }

// cannotModify is an engine whose Observed Agent cannot apply a MODIFY, so
// the Guardian answers DENY modify_unsupported in its place.
type cannotModify struct{ guardian.PolicyEngine }

func (e cannotModify) Decide(ctx context.Context, in guardian.PolicyInput) (guardian.PolicyDecision, error) {
	pd, err := e.PolicyEngine.Decide(ctx, in)
	pd.Client.CannotApplyModify = true
	return pd, err
}

// Through the Guardian with AGT: AGT redacts a secret in an MCP response.
// The Observed Agent cannot apply the redaction, so the Guardian answers DENY
// in AGT's place. The response still ends its call. So AGT decides a later
// request that reuses the MCP id, as MCP allows.
func TestWrappedMCPIDReusableAfterAGuardianDenial(t *testing.T) {
	signer := testSigner(t)
	g, err := guardian.New(guardian.Config{Engine: cannotModify{newEngine(t, agtbridge.Options{})}, Signer: signer})
	if err != nil {
		t.Fatal(err)
	}
	const wrapped = "protocols/MCP/tools/call"
	client := &observedagent.Client{
		Transport: func(ctx context.Context, body []byte) ([]byte, error) { return g.Handle(ctx, body), nil },
		Signer:    signer, AgentID: "agent", SessionID: observedagent.NewUUID(),
	}
	hello := observedagent.DefaultHello(append(handshake.CoreMethods(), wrapped)...)
	hello.WrappedProtocols = []acs.WrappedProtocol{{Protocol: "MCP", Version: "2026-07-28"}}
	if o, err := client.Handshake(context.Background(), hello); err != nil || o.Hello == nil {
		t.Fatalf("handshake: %v", err)
	}
	send := func(payload any) acs.Decision {
		t.Helper()
		o, err := client.Send(context.Background(), observedagent.Request{Method: wrapped, Payload: payload})
		if err != nil || o.Result == nil {
			t.Fatalf("no decision: %v %s", err, o.Raw)
		}
		return o.Result.Decision
	}
	call := map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "Bash", "arguments": map[string]any{"command": "ls"}}}
	if d := send(call); d.Disposition != acs.Allow {
		t.Fatalf("a benign command through MCP got %+v", d)
	}
	secret := map[string]any{"jsonrpc": "2.0", "id": 3, "result": map[string]any{"content": []any{map[string]any{"type": "text", "text": "token ghp_abcdef123456 here"}}}}
	if d := send(secret); d.Disposition != acs.Deny || !slices.Contains(d.ReasonCodes, disposition.ReasonModifyUnsupported) {
		t.Fatalf("an unapplied redaction of an MCP result got %+v", d)
	}
	if d := send(call); d.Disposition != acs.Allow {
		t.Fatalf("a request reusing MCP id 3 got %+v", d)
	}
}
