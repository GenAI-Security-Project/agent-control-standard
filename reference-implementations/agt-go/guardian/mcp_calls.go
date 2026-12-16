package guardian

import (
	jsonv2 "encoding/json/v2"
	"errors"
	"maps"
	"strings"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/acs"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/mcp"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/method"
)

// MCPCall is one open wrapped MCP tools/call: its canonical MCP id and its
// tool.
type MCPCall struct {
	ID   string `json:"id"`
	Tool string `json:"tool"`
}

// MCPCalls is the record of a session's open wrapped MCP tools/calls, by
// canonical MCP id, in the order the calls opened. The zero value is an empty
// record. No method but UnmarshalJSON changes the record it is called on, so
// a copy is independent of the original. A store applies a Conclusion with
// Apply and saves the record as the JSON list MarshalJSON writes.
type MCPCalls struct {
	calls orderedMap[string, string]
}

// size is what one call counts against MaxPolicyStateBytes: the length of its
// id and of its tool name, not the memory the call takes.
func (c MCPCall) size() int { return len(c.ID) + len(c.Tool) }

// isOpen reports whether the call with this id is open.
func (c MCPCalls) isOpen(id string) bool {
	_, open := c.calls.get(id)
	return open
}

// asMap returns the open calls as the map the policy engine reads. The map is
// new on every call, so the engine cannot change the record.
func (c MCPCalls) asMap() map[string]string { return maps.Collect(c.calls.all()) }

// size is what the record counts against MaxPolicyStateBytes: the size of
// every open call.
func (c MCPCalls) size() int {
	n := 0
	for id, tool := range c.calls.all() {
		n += MCPCall{ID: id, Tool: tool}.size()
	}
	return n
}

// oldestToClose returns the ids of the oldest open calls that must close so
// that call fits in maxBytes beside the calls that stay.
func (c MCPCalls) oldestToClose(call MCPCall, maxBytes int) []string {
	size := c.size() + call.size()
	var ids []string
	for id, tool := range c.calls.all() {
		if size <= maxBytes {
			break
		}
		ids = append(ids, id)
		size -= MCPCall{ID: id, Tool: tool}.size()
	}
	return ids
}

// Apply returns the record that con leaves: the calls con closes are
// removed, and then the call it opens is added as the newest. An id that is
// not open is ignored.
func (c MCPCalls) Apply(con Conclusion) MCPCalls {
	if len(con.CloseMCPCalls) == 0 && con.OpenMCPCall == nil {
		return c
	}
	next := MCPCalls{calls: c.calls.clone()}
	next.calls.delete(con.CloseMCPCalls...)
	if call := con.OpenMCPCall; call != nil {
		next.calls.set(call.ID, call.Tool)
	}
	return next
}

// storedMCPCall is an entry of the JSON list, read with pointers so that a
// missing member is told apart from an empty one.
type storedMCPCall struct {
	ID   *string `json:"id"`
	Tool *string `json:"tool"`
}

// MarshalJSON writes the record as a list of MCPCall, oldest first.
func (c MCPCalls) MarshalJSON() ([]byte, error) {
	list := []MCPCall{}
	for id, tool := range c.calls.all() {
		list = append(list, MCPCall{ID: id, Tool: tool})
	}
	return jsonv2.Marshal(list)
}

// UnmarshalJSON reads the list MarshalJSON writes. It refuses a list that is
// null, an entry without an id or a tool, and an id that appears twice, and
// then leaves c as it was.
func (c *MCPCalls) UnmarshalJSON(data []byte) error {
	var list []storedMCPCall
	if err := jsonv2.Unmarshal(data, &list); err != nil || list == nil {
		return errors.New("the open MCP calls are not a list of id and tool")
	}
	var read MCPCalls
	for _, call := range list {
		if call.ID == nil || call.Tool == nil {
			return errors.New("an open MCP call has no id or no tool")
		}
		if _, open := read.calls.get(*call.ID); open {
			return errors.New("the open MCP calls name an id twice")
		}
		read.calls.set(*call.ID, *call.Tool)
	}
	*c = read
	return nil
}

// wrappedCancelledID is the canonical id of the call a wrapped
// notifications/cancelled names, and is empty for any other step. It is set
// only when the MCP version, named in the method or else the one the client
// declared, is one where only the client's requests are cancelled
// (mcp.CancelNamesOnlyClientRequests); in an earlier version the id can name a
// request of the MCP server. A cancellation that cannot be read is ignored, as
// MCP says.
func wrappedCancelledID(req acs.Request, sess Session) string {
	version, m, ok := method.WrappedMethod(req.Method, mcp.Protocol)
	if !ok || m != mcp.NotificationsCancelled {
		return ""
	}
	if version == "" {
		version = declaredMCPVersion(sess)
	}
	if !mcp.CancelNamesOnlyClientRequests(version) {
		return ""
	}
	id, _ := mcp.ReadCancelledID(req.Params.Payload)
	return id
}

// declaredMCPVersion is the one MCP version the client declared, and is empty
// when it declared none or several, since then the version of a message is not
// known.
func declaredMCPVersion(sess Session) string {
	var version string
	declared := false
	for _, w := range sess.Handshake.Client.WrappedProtocols {
		if !strings.EqualFold(w.Protocol, mcp.Protocol) {
			continue
		}
		if declared && w.Version != version {
			return ""
		}
		version, declared = w.Version, true
	}
	return version
}
