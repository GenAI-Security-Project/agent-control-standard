package mcp

import (
	"encoding/json"
	"encoding/json/jsontext"
	"strings"
	"testing"
)

func TestSupports(t *testing.T) {
	for m, want := range map[string]bool{
		"initialize":                           true,
		"tools/call":                           true,
		"notifications/resources/list_changed": true,
		"server/discover":                      true,
		"":                                     false,
		"tools/":                               false,
		"/tools":                               false,
		"tools//call":                          false,
		"tools/call?x":                         false,
	} {
		if got := (Handler{}).Supports(m); got != want {
			t.Errorf("Supports(%q) = %v, want %v", m, got, want)
		}
	}
}

// The examples are extend_mcp.md's own: a tools/call request and its
// response, both wrapped under protocols/MCP/tools/call.
func TestCheck(t *testing.T) {
	tests := []struct {
		name    string
		method  string
		payload string
		ok      bool
	}{
		{"request", "tools/call", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_weather","arguments":{"city":"Barcelona"}}}`, true},
		{"notification", "notifications/initialized", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, true},
		{"result", "tools/call", `{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"sunny"}]}}`, true},
		{"error", "tools/call", `{"jsonrpc":"2.0","id":"a","error":{"code":-32602,"message":"unknown tool"}}`, true},
		{"other_method", "tools/call", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, false},
		{"version", "tools/call", `{"jsonrpc":"1.0","id":1,"method":"tools/call"}`, false},
		{"params_array", "tools/call", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":[1]}`, false},
		{"id_object", "tools/call", `{"jsonrpc":"2.0","id":{},"method":"tools/call"}`, false},
		{"request_with_result", "tools/call", `{"jsonrpc":"2.0","id":1,"method":"tools/call","result":{}}`, false},
		{"response_without_id", "tools/call", `{"jsonrpc":"2.0","result":{}}`, false},
		{"result_and_error", "tools/call", `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"m"}}`, false},
		{"neither", "tools/call", `{"jsonrpc":"2.0","id":1}`, false},
		{"result_not_object", "tools/call", `{"jsonrpc":"2.0","id":1,"result":"x"}`, false},
		{"error_without_code", "tools/call", `{"jsonrpc":"2.0","id":1,"error":{"message":"m"}}`, false},
		{"not_json_rpc", "tools/call", `{"text":"hi"}`, false},
		{"duplicate_member", "tools/call", `{"jsonrpc":"2.0","jsonrpc":"2.0","method":"tools/call"}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Handler{}.Check(tt.method, json.RawMessage(tt.payload))
			if (err == nil) != tt.ok {
				t.Fatalf("Check = %v, want ok=%v", err, tt.ok)
			}
		})
	}
}

func TestReadToolCall(t *testing.T) {
	for name, tt := range map[string]struct {
		payload string
		want    ToolCall
	}{
		"request":        {`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Read","arguments":{}}}`, ToolCall{ID: "3", Tool: "Read"}},
		"null_arguments": {`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"Read","arguments":null}}`, ToolCall{ID: "3", Tool: "Read"}},
		"response":       {`{"jsonrpc":"2.0","id":3,"result":{"content":[]}}`, ToolCall{ID: "3", Response: true}},
		"equivalent_id":  {`{"jsonrpc":"2.0","id":3.0,"result":{"content":[]}}`, ToolCall{ID: "3", Response: true}},
		"escaped_string": {`{"jsonrpc":"2.0","id":"a","result":{"content":[]}}`, ToolCall{ID: `"a"`, Response: true}},
		"error_response": {`{"jsonrpc":"2.0","id":"a","error":{"code":-1,"message":"no"}}`, ToolCall{ID: `"a"`, Response: true}},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ReadToolCall(json.RawMessage(tt.payload))
			if err != nil || got != tt.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
	for name, params := range map[string]string{
		"number": `,"params":{"name":7}`, "null": `,"params":{"name":null}`, "missing": `,"params":{"arguments":{}}`, "no_params": ``,
		"arguments_a_list": `,"params":{"name":"Read","arguments":[]}`, "arguments_a_string": `,"params":{"name":"Read","arguments":"x"}`,
	} {
		if _, err := ReadToolCall(json.RawMessage(`{"jsonrpc":"2.0","id":3,"method":"tools/call"` + params + `}`)); err == nil {
			t.Fatalf("a tools/call with %s was read", name)
		}
	}
	if _, err := ReadToolCall(json.RawMessage(`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"Read"}}`)); err == nil {
		t.Fatal("a tools/call request without an id was read")
	}
	// The message is well-formed JSON-RPC, so the Guardian decides the call and denies it.
	if err := (Handler{}).Check("tools/call", json.RawMessage(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":7}}`)); err != nil {
		t.Fatalf("the handler refused a well-formed tools/call whose tool name is not a string: %v", err)
	}
}

func TestReadCancelledID(t *testing.T) {
	for name, tt := range map[string]struct {
		payload string
		want    string
		fails   bool
	}{
		"number":          {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`, want: "7"},
		"equivalent":      {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7.0}}`, want: "7"},
		"string":          {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"a","reason":"x"}}`, want: `"a"`},
		"empty_string":    {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":""}}`, want: `""`},
		"no_params":       {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled"}`},
		"no_request_id":   {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{}}`},
		"reason_a_number": {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"reason":1}}`, fails: true},
		"object_id":       {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":{}}}`, fails: true},
		"null_id":         {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":null}}`, fails: true},
		"params_a_list":   {payload: `{"jsonrpc":"2.0","method":"notifications/cancelled","params":[1]}`, fails: true},
		"has_an_id":       {payload: `{"jsonrpc":"2.0","id":1,"method":"notifications/cancelled","params":{"requestId":7}}`, fails: true},
		"a_response":      {payload: `{"jsonrpc":"2.0","id":1,"result":{},"params":{"requestId":7}}`, fails: true},
		"another_method":  {payload: `{"jsonrpc":"2.0","method":"tools/list","params":{"requestId":7}}`, fails: true},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ReadCancelledID(json.RawMessage(tt.payload))
			if (err != nil) != tt.fails || got != tt.want {
				t.Fatalf("got %q, %v; want %q, fails %v", got, err, tt.want, tt.fails)
			}
		})
	}
}

// A number id longer than 64 characters, or with an exponent beyond 64, is
// refused before it is read as an exact rational, which costs milliseconds
// for an exponent such as -999999.
func TestCorrelationIDBoundsTheWorkOfANumber(t *testing.T) {
	for _, id := range []string{`1e-999999`, `1e+65`, `1E99999`, `1` + strings.Repeat("0", 64)} {
		if _, err := CorrelationID(jsontext.Value(id)); err == nil || !strings.Contains(err.Error(), "at most 64") {
			t.Fatalf("%s: %v, want the length and exponent bound", id, err)
		}
	}
	if _, err := CorrelationID(jsontext.Value(`100e-2`)); err != nil {
		t.Fatalf("100e-2 is the integer 1: %v", err)
	}
}

// RFC 8785 writes a number as an IEEE 754 double, so two ids that differ
// beyond a double's precision would canonicalize to one. An id that is a
// number must therefore be a safe integer: an integer below 2^53 in
// magnitude, which a double holds exactly.
func TestCorrelationIDRequiresSafeIntegers(t *testing.T) {
	for id, ok := range map[string]bool{
		`9007199254740991`:    true,
		`-9007199254740991`:   true,
		`3.0`:                 true,
		`1e2`:                 true,
		`"9007199254740993"`:  true,
		`1.5`:                 false,
		`1.00000000000000001`: false,
		`9007199254740992`:    false,
		`9007199254740993`:    false,
		`-9007199254740993`:   false,
		`1e300`:               false,
		`1e999999999`:         false,
	} {
		_, err := CorrelationID(jsontext.Value(id))
		if (err == nil) != ok {
			t.Errorf("CorrelationID(%s) = %v, want ok=%v", id, err, ok)
		}
	}
}
