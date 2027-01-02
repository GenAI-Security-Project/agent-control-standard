// Package agtbridge is a guardian.PolicyEngine over Microsoft's Agent
// Governance Toolkit (AGT), the engine of the TypeScript reference
// implementation beside this module.
//
// The package holds one projection and evaluates through one
// evaluator. The projection is what the TypeScript Guardian does around
// AGT: it keeps the session's policy state, assembles AGT's snapshot at the
// pre_tool_call and post_tool_call intervention points, dispatches the
// egress annotator the reference's manifest declares, turns each verdict
// into an ACS decision through the reference's mapping.yaml, and handles
// Ask, tool aliases and wrapped MCP calls. The evaluator executes AGT's
// policy for a snapshot: the AGT evaluator (package agteval) calls AGT's own
// runtime library.
//
// agtbridge and its evaluator are the only packages that know AGT exists.
package agtbridge

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/acs"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/guardian"
)

// reasonMCPResultUnreadable is the reason code of a wrapped MCP message denied
// because the result policy cannot check it.
const reasonMCPResultUnreadable = "mcp_result_unreadable"

// DefaultAskTimeout is the ask_details.timeout_seconds of an Ask when
// Options.AskTimeout is zero.
const DefaultAskTimeout = 5 * time.Minute

// Options are what a deployment chooses beyond the manifest and the mapping.
type Options struct {
	// Approver is who resolves AGT's escalate verdict, sent as an ACS Ask.
	// AGT's manifest names no approver for ACS; without one the Guardian
	// answers the Ask with its §9.2 substitute, or DENY approver_unavailable.
	Approver *acs.Approver
	// AskTimeout is an Ask's timeout; zero means DefaultAskTimeout.
	AskTimeout time.Duration
	// ToolAliases maps host tool names to manifest tool names before policy
	// evaluation. The ACS request and audit chain retain the host's name.
	ToolAliases map[string]string
}

// Engine is AGT behind guardian.PolicyEngine.
type Engine struct {
	evaluator Evaluator
	mapping   *mapping
	opts      Options
}

var _ guardian.PolicyEngine = (*Engine)(nil)

// New builds the engine over an evaluator and the mapping at mappingPath in
// fsys. It refuses a mapping that sends an ACS method to an intervention
// point the evaluator governs and this bridge assembles no snapshot for.
func New(fsys fs.FS, mappingPath string, evaluator Evaluator, opts Options) (*Engine, error) {
	switch {
	case opts.AskTimeout != 0 && opts.AskTimeout < time.Second:
		return nil, errors.New("agtbridge: AskTimeout is at least one second, the smallest timeout_seconds ask-details.json admits")
	case opts.AskTimeout%time.Second != 0:
		return nil, errors.New("agtbridge: AskTimeout must be a whole number of seconds")
	case opts.Approver != nil && (opts.Approver.Type == "" || opts.Approver.ID == ""):
		return nil, errors.New("agtbridge: an Approver needs a type and an id")
	}
	for source, target := range opts.ToolAliases {
		if strings.TrimSpace(source) == "" || strings.TrimSpace(target) == "" {
			return nil, errors.New("agtbridge: ToolAliases must not contain empty names")
		}
	}
	if opts.AskTimeout == 0 {
		opts.AskTimeout = DefaultAskTimeout
	}
	if opts.Approver != nil {
		approver := *opts.Approver
		if approver.Endpoint != nil {
			endpoint := *approver.Endpoint
			approver.Endpoint = &endpoint
		}
		if approver.Auth != nil {
			auth := *approver.Auth
			if auth.Method != nil {
				method := *auth.Method
				auth.Method = &method
			}
			approver.Auth = &auth
		}
		opts.Approver = &approver
	}
	opts.ToolAliases = cloneMap(opts.ToolAliases)
	src, err := fs.ReadFile(fsys, mappingPath)
	if err != nil {
		return nil, fmt.Errorf("agtbridge: %w", err)
	}
	mp, err := parseMapping(src)
	if err != nil {
		return nil, fmt.Errorf("agtbridge: %w", err)
	}
	for _, point := range slices.Sorted(maps.Keys(mp.InterventionPoints)) {
		row := mp.InterventionPoints[point]
		if row.ACSMethod != nil && evaluator.Governs(point) && point != PointPreToolCall && point != PointPostToolCall {
			return nil, fmt.Errorf("agtbridge: mapping.yaml sends %s to intervention point %q, which the manifest configures and whose snapshot this bridge does not assemble", *row.ACSMethod, point)
		}
	}
	return &Engine{evaluator: evaluator, mapping: mp, opts: opts}, nil
}

// Policy implements guardian.PolicyEngine.
func (e *Engine) Policy() guardian.PolicyDescription {
	var d guardian.PolicyDescription
	if e.opts.Approver != nil {
		d.ApproverTypes = []acs.ApproverType{e.opts.Approver.Type}
	}
	return d
}

// unreadable answers an MCP message the result policy cannot check: DENY
// while a result policy is set, and ALLOW otherwise, because then no policy
// reads any result.
func (e *Engine) unreadable(why string) guardian.PolicyDecision {
	if point, ok := e.mapping.point(acs.StepToolCallResult); !ok || !e.evaluator.Governs(point) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}}
	}
	return guardian.PolicyDecision{Decision: acs.Decision{
		Disposition: acs.Deny,
		Reasoning:   "The result policy cannot check this MCP message: " + why + ".",
		ReasonCodes: []string{reasonMCPResultUnreadable},
	}}
}

// Decide implements guardian.PolicyEngine. A step whose method maps to no
// intervention point the manifest configures is not governed by AGT, and is
// allowed.
func (e *Engine) Decide(ctx context.Context, in guardian.PolicyInput) (guardian.PolicyDecision, error) {
	state, err := readState(in.Session.PolicyState)
	if err != nil {
		return guardian.PolicyDecision{}, err
	}
	p, err := project(in.Request, in.Session.MCPCalls)
	if errors.Is(err, errMCPResultUnreadable) {
		return e.unreadable(err.Error()), nil
	}
	if err != nil {
		return guardian.PolicyDecision{}, err
	}
	if p.task && len(p.outputs) == 0 || p.taskMessage {
		// No policy point reads a bare acknowledgement of a task, or a task and
		// its output in a message of their own.
		return e.unreadable("no policy point reads this message about a task"), nil
	}
	req := p.req
	point, ok := e.mapping.point(req.Method)
	if !ok || !e.evaluator.Governs(point) {
		return guardian.PolicyDecision{Decision: acs.Decision{Disposition: acs.Allow}}, nil
	}
	var head struct {
		Tool acs.Tool `json:"tool"`
	}
	if err := jsonv2.Unmarshal(req.Params.Payload, &head); err != nil {
		return guardian.PolicyDecision{}, err
	}
	policyToolName := head.Tool.Name
	if alias := e.opts.ToolAliases[policyToolName]; alias != "" {
		policyToolName = alias
	}
	argument := e.mapping.policyTargetArgument(point, policyToolName)
	var snapshot map[string]any
	switch point {
	case PointPreToolCall:
		snapshot, err = preToolCallSnapshot(req, state.IFCLabels, argument, policyToolName)
	case PointPostToolCall:
		snapshot, err = postToolCallSnapshot(req, state.IFCLabels, policyToolName)
	}
	if err != nil {
		return guardian.PolicyDecision{}, err
	}
	maps.Copy(snapshot, ambientMembers(in))
	v, err := e.evaluator.Evaluate(ctx, point, snapshot)
	if err != nil {
		return guardian.PolicyDecision{}, err
	}
	d, err := e.mapping.decision(v, point, argument)
	if err != nil {
		return guardian.PolicyDecision{}, err
	}
	if err := p.readdress(d.Modifications); err != nil {
		return guardian.PolicyDecision{}, err
	}
	pd := guardian.PolicyDecision{Decision: d}
	// AGT omits an empty result_labels, so labels arrive only to replace the
	// session's; absent, they leave it unchanged, as the TypeScript
	// Guardian's persistIfcLabels does.
	if len(v.ResultLabels) > 0 {
		state.IFCLabels = v.ResultLabels
		if pd.State, err = jsonv2.Marshal(state); err != nil {
			return guardian.PolicyDecision{}, err
		}
	}
	if d.Disposition == acs.Ask {
		pd.Decision = e.ask(d)
	}
	return pd, nil
}

func cloneMap(source map[string]string) map[string]string {
	if source == nil {
		return nil
	}
	copy := make(map[string]string, len(source))
	for key, value := range source {
		copy[key] = value
	}
	return copy
}

// policyState is what the engine keeps with a session: the
// information-flow labels AGT's last verdict returned as result_labels,
// which the next step supplies back as source labels, since AGT's core
// stores nothing. The tool of a wrapped MCP response comes from the
// Guardian's SessionContext.MCPCalls.
type policyState struct {
	IFCLabels []string `json:"ifc_labels"`
}

// initialLabels are the labels a session starts with, the TypeScript
// reference's (packages/guardian/src/session-context.ts).
var initialLabels = []string{"public"}

func readState(raw []byte) (policyState, error) {
	if raw == nil {
		return policyState{IFCLabels: slices.Clone(initialLabels)}, nil
	}
	var s policyState
	if err := jsonv2.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("the session's policy state cannot be read: %w", err)
	}
	return s, nil
}

// ask completes an Ask with its details. Without an approver the details name
// none, and the Guardian replaces the Ask before it is sent.
func (e *Engine) ask(d acs.Decision) acs.Decision {
	d.AskDetails = &acs.AskDetails{
		Question:       d.Reasoning,
		TimeoutSeconds: int64(e.opts.AskTimeout / time.Second),
	}
	if e.opts.Approver != nil {
		d.AskDetails.Approver = *e.opts.Approver
	}
	return d
}
