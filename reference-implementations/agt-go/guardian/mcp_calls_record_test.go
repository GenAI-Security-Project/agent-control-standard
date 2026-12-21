package guardian_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/guardian"
)

// listOf reads a record the way a store does: through its JSON list.
func listOf(t *testing.T, c guardian.MCPCalls) []guardian.MCPCall {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var list []guardian.MCPCall
	if err := json.Unmarshal(raw, &list); err != nil {
		t.Fatal(err)
	}
	return list
}

func callIDs(t *testing.T, c guardian.MCPCalls) []string {
	var ids []string
	for _, call := range listOf(t, c) {
		ids = append(ids, call.ID)
	}
	return ids
}

func toolOf(t *testing.T, c guardian.MCPCalls, id string) (string, bool) {
	for _, call := range listOf(t, c) {
		if call.ID == id {
			return call.Tool, true
		}
	}
	return "", false
}

// opens is a conclusion that opens one call.
func opens(id, tool string) guardian.Conclusion {
	return guardian.Conclusion{OpenMCPCall: &guardian.MCPCall{ID: id, Tool: tool}}
}

// A conclusion closes its calls before it opens one, so an id it closes and
// opens again is the newest.
func TestMCPCallsCloseBeforeTheyOpen(t *testing.T) {
	c := guardian.MCPCalls{}.Apply(opens("1", "Read")).Apply(opens("2", "Read"))
	c = c.Apply(guardian.Conclusion{CloseMCPCalls: []string{"1"}, OpenMCPCall: &guardian.MCPCall{ID: "1", Tool: "Write"}})
	if got := callIDs(t, c); !slices.Equal(got, []string{"2", "1"}) {
		t.Fatalf("order %v", got)
	}
	if tool, _ := toolOf(t, c, "1"); tool != "Write" {
		t.Fatalf("tool %q", tool)
	}
}

// Apply never changes the record it is called on, so a plain copy is safe.
func TestMCPCallsApplyLeavesTheOriginal(t *testing.T) {
	original := guardian.MCPCalls{}.Apply(opens("1", "Read"))
	copied := original
	copied = copied.Apply(guardian.Conclusion{CloseMCPCalls: []string{"1"}, OpenMCPCall: &guardian.MCPCall{ID: "2", Tool: "Read"}})
	if got := callIDs(t, original); !slices.Equal(got, []string{"1"}) {
		t.Fatalf("the original changed: %v", got)
	}
	if _, ok := toolOf(t, original, "2"); ok {
		t.Fatal("the original finds a call opened on its copy")
	}
	if tool, _ := toolOf(t, original, "1"); tool != "Read" {
		t.Fatalf("the original's call 1 holds %q", tool)
	}
	if got := callIDs(t, copied); !slices.Equal(got, []string{"2"}) {
		t.Fatalf("the copy holds %v", got)
	}
}

func TestMCPCallsJSONIsAListOldestFirst(t *testing.T) {
	c := guardian.MCPCalls{}.Apply(opens(`"a"`, "Write")).Apply(opens("3", "Read"))
	raw, err := json.Marshal(c)
	if err != nil || string(raw) != `[{"id":"\"a\"","tool":"Write"},{"id":"3","tool":"Read"}]` {
		t.Fatalf("marshal: %s %v", raw, err)
	}
	var back guardian.MCPCalls
	if err := json.Unmarshal(raw, &back); err != nil || !slices.Equal(callIDs(t, back), []string{`"a"`, "3"}) {
		t.Fatalf("round trip: %v %v", callIDs(t, back), err)
	}
	empty, _ := json.Marshal(guardian.MCPCalls{})
	if string(empty) != "[]" {
		t.Fatalf("an empty record is %s, want []", empty)
	}
	for name, bad := range map[string]string{
		"map":        `{"1":"Read"}`,
		"null":       `null`,
		"no_tool":    `[{"id":"1"}]`,
		"no_id":      `[{"tool":"Read"}]`,
		"null_entry": `[null]`,
		"id_twice":   `[{"id":"1","tool":"a"},{"id":"1","tool":"b"}]`,
	} {
		if err := json.Unmarshal([]byte(bad), &back); err == nil {
			t.Fatalf("%s was read as a list of calls", name)
		}
		if got := callIDs(t, back); !slices.Equal(got, []string{`"a"`, "3"}) {
			t.Fatalf("a refused %s changed the record: %v", name, got)
		}
	}
}
