// Command record sends the parity corpus to a running TypeScript reference
// Guardian and writes its answers. Run it through scripts/record-ts-cases.sh,
// which starts that Guardian from the tree named by -ts-tree.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"

	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/acs"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/guardian"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/observedagent"
	"github.com/GenAI-Security-Project/agent-control-standard/reference-implementations/agt-go/internal/tscases"
)

func main() {
	url := flag.String("url", "http://127.0.0.1:8787/acs", "the TypeScript Guardian's endpoint")
	out := flag.String("out", "agtbridge/testdata/ts-cases.json", "where to write the recording")
	tree := flag.String("ts-tree", "../agt", "the TypeScript tree the running Guardian was started from")
	flag.Parse()
	if err := run(*url, *out, *tree); err != nil {
		fmt.Fprintln(os.Stderr, "record:", err)
		os.Exit(1)
	}
}

func run(url, out, tree string) error {
	if err := tscases.Uncommitted(tree); err != nil {
		return err
	}
	trees, err := tscases.DecidingTrees(tree)
	if err != nil {
		return err
	}
	secret, err := guardian.DecodeHMACSecret([]byte(os.Getenv("ACS_HMAC_SECRET")))
	if err != nil {
		return fmt.Errorf("ACS_HMAC_SECRET: %w", err)
	}
	signer, err := guardian.NewHMACSigner(guardian.HMACKey{ID: os.Getenv("ACS_HMAC_KEY_ID"), Secret: secret})
	if err != nil {
		return err
	}
	transport := func(_ context.Context, body []byte) ([]byte, error) {
		resp, err := http.Post(url, "application/json", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		return io.ReadAll(resp.Body)
	}
	ctx := context.Background()
	rec := tscases.Recording{TSTrees: trees, Cases: tscases.Corpus()}
	for ci := range rec.Cases {
		// The TypeScript Guardian answers a step only in a session that has
		// said hello, and only when the step is signed, so each case signs as
		// an Observed Agent does. Send verifies each answer's signature too.
		client := &observedagent.Client{Transport: transport, Signer: signer, AgentID: "parity", SessionID: observedagent.NewUUID()}
		hello := observedagent.DefaultHello(acs.StepToolCallRequest, acs.StepToolCallResult)
		if o, err := client.Handshake(ctx, hello); err != nil || o.Hello == nil {
			return fmt.Errorf("%s: handshake: %v: %s", rec.Cases[ci].Name, err, o.Raw)
		}
		for si := range rec.Cases[ci].Steps {
			step := &rec.Cases[ci].Steps[si]
			o, err := client.Send(ctx, observedagent.Request{Method: step.Method, Payload: step.Payload})
			if err != nil {
				return fmt.Errorf("%s step %d: %w: %s", rec.Cases[ci].Name, si, err, o.Raw)
			}
			if o.Result != nil {
				step.Result = &o.Result.Decision
			}
			step.Error = o.Error
		}
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(out, append(b, '\n'), 0o644)
}
