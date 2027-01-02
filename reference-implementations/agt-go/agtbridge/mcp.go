package agtbridge

import (
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/acs"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/mcp"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/method"
)

// The exit_status values (tool-call-result.json) a projected MCP result
// takes.
const (
	exitSuccess = "success"
	exitFailure = "failure"
)

// projection is a wrapped MCP tools/call seen as the native tool step it
// is, so AGT's tool gates govern a tool called through MCP exactly as one
// called directly: the request as steps/toolCallRequest, with the MCP
// tool's name and arguments, and the response as steps/toolCallResult, with
// text outputs first for AGT compatibility and the other outputs toolResult
// reads after them.
type projection struct {
	req acs.Request
	// arguments are a request's argument names, which a parameter override
	// must name.
	arguments []string
	// outputs are, for a response, the JSON pointer into the MCP message of
	// each projected output, by output index, which a redaction is moved to.
	outputs []string
	// task is set for a response that acknowledges a task: the task's own
	// result or error arrives later, in another message.
	task bool
	// taskMessage is set for a message that can carry a task or its output
	// outside a tools/call: a response to tasks/result, tasks/get, tasks/list
	// or, unless its result is empty, tasks/cancel and tasks/update,
	// notifications/tasks and notifications/tasks/status.
	taskMessage bool
	wrapped     bool
}

// errMCPResultUnreadable is a wrapped MCP response the bridge cannot translate
// for the result policy.
var errMCPResultUnreadable = errors.New("unreadable response")

// project returns the projection of req, which is req itself for anything
// but a wrapped MCP tools/call. calls is the Guardian's record of the
// session's open calls (SessionContext.MCPCalls); a response to none of them
// is an error.
func project(req acs.Request, calls map[string]string) (projection, error) {
	protocol, _, m, ok := method.SplitWrapped(req.Method)
	if !ok || !strings.EqualFold(protocol, mcp.Protocol) {
		return projection{req: req}, nil
	}
	switch m {
	case mcp.ToolsCall:
	case mcp.NotificationsTasks, mcp.NotificationsTasksStatus:
		return projection{req: req, taskMessage: true}, nil
	case mcp.TasksResult, mcp.TasksGet, mcp.TasksList, mcp.TasksCancel, mcp.TasksUpdate:
		msg, err := mcp.Read(m, req.Params.Payload)
		if err != nil {
			return projection{}, err
		}
		// The MCP Tasks extension acknowledges tasks/cancel and tasks/update
		// with an empty result.
		acknowledged := (m == mcp.TasksCancel || m == mcp.TasksUpdate) && emptyResult(msg.Result)
		return projection{req: req, taskMessage: msg.IsResponse() && !acknowledged}, nil
	default:
		return projection{req: req}, nil
	}
	msg, err := mcp.Read(m, req.Params.Payload)
	if err != nil {
		return projection{}, err
	}
	p := projection{wrapped: true}
	var payload any
	if msg.IsResponse() {
		id, err := mcp.CorrelationID(msg.ID)
		if err != nil {
			return projection{}, err
		}
		tool, ok := calls[id]
		if !ok {
			// The Guardian refuses such a response before the engine
			// (mcp_call_not_open); reaching here is a defect of the caller.
			return projection{}, fmt.Errorf("the MCP response answers id %s, and no tools/call with that id was let through in this session", id)
		}
		result, outputs, task, err := toolResult(msg, tool)
		if err != nil {
			return projection{}, err
		}
		p.outputs, p.task = outputs, task
		req.Method, payload = acs.StepToolCallResult, result
	} else {
		call, err := toolRequest(msg)
		if err != nil {
			return projection{}, err
		}
		for name := range call.Arguments {
			p.arguments = append(p.arguments, name)
		}
		req.Method, payload = acs.StepToolCallRequest, call
	}
	req.Params.Payload, err = jsonv2.Marshal(payload)
	p.req = req
	return p, err
}

// readdress fits a modification to the MCP message the Observed Agent
// holds: a response's redaction of a projected output moves to that
// output's place, and a request's parameter overrides name members of
// params.arguments, which a wrapped tools/call's arguments are. Anything
// else cannot be applied to the message, and is refused.
func (p projection) readdress(mods *acs.Modifications) error {
	if mods == nil || !p.wrapped {
		return nil
	}
	if mods.ModifiedContent != nil {
		return errors.New("a wrapped MCP message cannot be replaced whole")
	}
	if p.outputs == nil {
		if len(mods.Redactions) > 0 {
			return errors.New("a wrapped MCP request can only be modified by parameter overrides")
		}
		for name := range mods.ParameterOverrides {
			if !slices.Contains(p.arguments, name) {
				return fmt.Errorf("the override of %q names no argument of the wrapped MCP call", name)
			}
		}
		return nil
	}
	if len(mods.ParameterOverrides) > 0 {
		return errors.New("a wrapped MCP response can only be redacted")
	}
	for i, r := range mods.Redactions {
		rest, ok := strings.CutPrefix(r.Path, "/outputs/")
		index, leaf, found := strings.Cut(rest, "/")
		n, err := strconv.Atoi(index)
		if !ok || !found || leaf != "value" || err != nil || n < 0 || n >= len(p.outputs) {
			return fmt.Errorf("the redaction of %s addresses nothing in the wrapped MCP response", r.Path)
		}
		mods.Redactions[i].Path = p.outputs[n]
	}
	return nil
}

func toolRequest(msg mcp.Message) (acs.ToolCallRequestPayload, error) {
	var params struct {
		Name      string                     `json:"name"`
		Arguments map[string]json.RawMessage `json:"arguments"`
	}
	if err := jsonv2.Unmarshal(msg.Params, &params); err != nil {
		return acs.ToolCallRequestPayload{}, err
	}
	p := acs.ToolCallRequestPayload{Tool: acs.Tool{Name: params.Name}, Arguments: map[string]acs.ToolArgument{}}
	for name, value := range params.Arguments {
		p.Arguments[name] = acs.ToolArgument{Value: value}
	}
	return p, nil
}

// toolResult carries every MCP content item, the input requests, the
// structured result, the metadata, the error's message and data, and for a
// task beside any of these its texts for the model, each once, as outputs. It
// returns each output's pointer into the message. Text stays a string, so the
// stock AGT egress policies see the shape of a native text result. Other
// content keeps its JSON shape. The request state stays out: it is opaque to
// everyone but the MCP server. The projection fails on a result that does not
// decode, on a result that checkResult refuses, on a task that carries its
// output, as no policy point reads a task's output, and on a task whose
// statusMessage is not a string. It reports whether the result acknowledges a
// task.
func toolResult(msg mcp.Message, tool string) (acs.ToolCallResultPayload, []string, bool, error) {
	p := acs.ToolCallResultPayload{Tool: acs.Tool{Name: tool}, ExitStatus: exitSuccess, Outputs: []acs.ToolOutput{}}
	var result struct {
		ResultType        json.RawMessage   `json:"resultType"`
		Content           []json.RawMessage `json:"content"`
		Task              json.RawMessage   `json:"task"`
		InputRequests     json.RawMessage   `json:"inputRequests"`
		RequestState      json.RawMessage   `json:"requestState"`
		StructuredContent json.RawMessage   `json:"structuredContent"`
		Metadata          json.RawMessage   `json:"_meta"`
		IsError           bool              `json:"isError"`
		// The MCP Tasks extension of 2026-07-28 puts a task's members in the
		// result itself: /result/result, /result/error, /result/statusMessage.
		taskMembers
	}
	// MCP 2025-11-25 puts them in the task object: /result/task/result,
	// /result/task/error, /result/task/statusMessage. Both places are checked
	// for either version, so a server cannot hide a task's output in the other.
	var taskObject taskMembers
	var task bool
	if len(msg.Result) > 0 {
		if err := jsonv2.Unmarshal(msg.Result, &result); err != nil {
			return acs.ToolCallResultPayload{}, nil, false, fmt.Errorf("%w: result: %w", errMCPResultUnreadable, err)
		}
		hasTask := len(result.Task) > 0 && result.Task[0] == '{'
		if hasTask {
			if err := jsonv2.Unmarshal(result.Task, &taskObject); err != nil {
				return acs.ToolCallResultPayload{}, nil, false, fmt.Errorf("%w: task: %w", errMCPResultUnreadable, err)
			}
		}
		var err error
		if task, err = checkResult(result.ResultType, result.Content != nil, hasTask, result.InputRequests, result.RequestState); err != nil {
			return acs.ToolCallResultPayload{}, nil, false, fmt.Errorf("%w: result: %w", errMCPResultUnreadable, err)
		}
		// A task's output belongs in a later message, which no policy point
		// reads. Another output beside it must not let it pass here.
		if task && (result.hasOutput() || taskObject.hasOutput()) {
			return acs.ToolCallResultPayload{}, nil, false, fmt.Errorf("%w: no policy point reads the output of a task", errMCPResultUnreadable)
		}
		if task && !(result.statusReadable() && taskObject.statusReadable()) {
			return acs.ToolCallResultPayload{}, nil, false, fmt.Errorf("%w: a task's statusMessage is not a string", errMCPResultUnreadable)
		}
	}
	if result.IsError || len(msg.Error) > 0 {
		p.ExitStatus = exitFailure
	}
	var paths []string
	var textOutputs, otherOutputs []projectedContent
	for i, content := range result.Content {
		var textContent struct {
			Type string  `json:"type"`
			Text *string `json:"text"`
		}
		if jsonv2.Unmarshal(content, &textContent) == nil && textContent.Type == "text" && textContent.Text != nil {
			text, _ := jsonv2.Marshal(*textContent.Text)
			textOutputs = append(textOutputs, projectedContent{value: text, path: fmt.Sprintf("/result/content/%d/text", i)})
			continue
		}
		otherOutputs = append(otherOutputs, projectedContent{value: slices.Clone(content), path: fmt.Sprintf("/result/content/%d", i)})
	}
	for _, output := range append(textOutputs, otherOutputs...) {
		p.Outputs = append(p.Outputs, acs.ToolOutput{Value: output.value})
		paths = append(paths, output.path)
	}
	if len(result.InputRequests) > 0 {
		p.Outputs = append(p.Outputs, acs.ToolOutput{Value: slices.Clone(result.InputRequests)})
		paths = append(paths, "/result/inputRequests")
	}
	if len(result.StructuredContent) > 0 {
		p.Outputs = append(p.Outputs, acs.ToolOutput{Value: slices.Clone(result.StructuredContent)})
		paths = append(paths, "/result/structuredContent")
	}
	var immediate json.RawMessage
	if task {
		immediate, result.Metadata = splitImmediateResponse(result.Metadata)
	}
	if len(result.Metadata) > 0 {
		p.Outputs = append(p.Outputs, acs.ToolOutput{Value: slices.Clone(result.Metadata)})
		paths = append(paths, "/result/_meta")
	}
	// A bare acknowledgement keeps no outputs, so the bridge answers it as
	// unreadable. Beside other outputs the policy also gets the immediate
	// response and each statusMessage, after the text of the content and
	// before every other output. The policy does not get the task's other
	// members or a member this bridge does not know: no rule knows what they
	// mean, and the agent is expected not to show them to the model. They are
	// neither refused nor removed, as MCP lets an extension use them.
	if task && len(paths) > 0 {
		at := len(textOutputs)
		for _, text := range []projectedContent{
			{immediate, "/result/_meta/io.modelcontextprotocol~1model-immediate-response"},
			{taskObject.StatusMessage, "/result/task/statusMessage"},
			{result.StatusMessage, "/result/statusMessage"},
		} {
			if len(text.value) > 0 {
				p.Outputs = slices.Insert(p.Outputs, at, acs.ToolOutput{Value: text.value})
				paths = slices.Insert(paths, at, text.path)
				at++
			}
		}
	}
	if len(msg.Error) > 0 {
		var e struct {
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		}
		// mcp.Read has checked that the error is an object with a string message.
		_ = jsonv2.Unmarshal(msg.Error, &e)
		text, _ := jsonv2.Marshal(e.Message)
		p.Outputs = append(p.Outputs, acs.ToolOutput{Value: text})
		paths = append(paths, "/error/message")
		if len(e.Data) > 0 {
			p.Outputs = append(p.Outputs, acs.ToolOutput{Value: slices.Clone(e.Data)})
			paths = append(paths, "/error/data")
		}
	}
	return p, append([]string{}, paths...), task, nil
}

// splitImmediateResponse returns the string in _meta that MCP 2025-11-25 lets a
// server give the model while a task runs, and _meta without it. With no such
// string it returns nil and _meta as it is.
func splitImmediateResponse(metadata json.RawMessage) (response, rest json.RawMessage) {
	const member = "io.modelcontextprotocol/model-immediate-response"
	var members map[string]json.RawMessage
	if jsonv2.Unmarshal(metadata, &members) != nil {
		return nil, metadata
	}
	response = members[member]
	if len(response) == 0 || response[0] != '"' {
		return nil, metadata
	}
	delete(members, member)
	rest, _ = jsonv2.Marshal(members, jsonv2.Deterministic(true))
	return response, rest
}

// projectedContent is one output and its pointer into the MCP message.
type projectedContent struct {
	value json.RawMessage
	path  string
}

// taskMembers are the members of a task that hold its output and the text the
// server writes about it.
type taskMembers struct {
	Result        json.RawMessage `json:"result"`
	Error         json.RawMessage `json:"error"`
	StatusMessage json.RawMessage `json:"statusMessage"`
}

// hasOutput reports whether the task carries its output.
func (t taskMembers) hasOutput() bool { return len(t.Result) > 0 || len(t.Error) > 0 }

// statusReadable reports whether the statusMessage is absent or a string.
func (t taskMembers) statusReadable() bool {
	return len(t.StatusMessage) == 0 || t.StatusMessage[0] == '"'
}

// emptyResult reports whether an MCP result has no member but the resultType
// "complete" and _meta, in which MCP 2026-07-28 asks a server to name itself in
// every result. A _meta with an immediate response, which is text for the
// model, is not empty.
func emptyResult(result json.RawMessage) bool {
	var members map[string]json.RawMessage
	if jsonv2.Unmarshal(result, &members) != nil {
		return false
	}
	kind := "complete"
	if resultType, ok := members["resultType"]; ok && jsonv2.Unmarshal(resultType, &kind) != nil {
		return false
	}
	if immediate, _ := splitImmediateResponse(members["_meta"]); immediate != nil {
		return false
	}
	delete(members, "resultType")
	delete(members, "_meta")
	return len(members) == 0 && kind == "complete"
}

// checkResult applies MCP 2026-07-28 to a result's type, and reports whether
// the result acknowledges a task: a task object in the result, or the
// resultType "task". An absent resultType means "complete", which needs a
// content list or, for a task of MCP 2025-11-25, a task object. The
// resultType "task" is a task of the MCP Tasks extension of 2026-07-28. Any
// other value than "complete", "input_required" or "task" is invalid, an
// empty string or null included. An input_required result has an
// inputRequests object, a requestState string, or both.
func checkResult(resultType json.RawMessage, hasContent, hasTask bool, inputRequests, requestState json.RawMessage) (bool, error) {
	kind := "complete"
	if len(resultType) > 0 && (resultType[0] != '"' || jsonv2.Unmarshal(resultType, &kind) != nil) {
		return false, errors.New("the resultType is not a string")
	}
	switch kind {
	case "complete":
		if hasTask {
			return true, nil
		}
		if !hasContent {
			return false, errors.New("content is not a list")
		}
	case "input_required":
		if len(inputRequests) > 0 && inputRequests[0] != '{' {
			return false, errors.New("inputRequests is not an object")
		}
		if len(requestState) > 0 && requestState[0] != '"' {
			return false, errors.New("requestState is not a string")
		}
		if len(inputRequests) == 0 && len(requestState) == 0 {
			return false, errors.New("an input_required result has neither inputRequests nor requestState")
		}
	case "task":
		return true, nil
	default:
		return false, errors.New("the resultType is not one this bridge reads")
	}
	return hasTask, nil
}
