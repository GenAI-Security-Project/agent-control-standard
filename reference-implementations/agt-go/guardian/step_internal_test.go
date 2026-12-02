package guardian

import (
	"testing"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/mcp"
)

// A MODIFY without modifications changes nothing in the call it is applied
// to, and reading it must not dereference nil.
func TestChangesMCPCallReadsNoModifications(t *testing.T) {
	if changesMCPCall(nil, mcp.ToolCall{ID: "3", Tool: "Read"}) {
		t.Fatal("no modifications changed the call")
	}
}
