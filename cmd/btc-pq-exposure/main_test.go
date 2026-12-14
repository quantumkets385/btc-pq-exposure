package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCLISelfTestAndJSON(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"-self-test"}, &out, &errBuf); code != 0 {
		t.Fatalf("self-test exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "self-test passed") {
		t.Fatalf("unexpected stdout: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code := run([]string{"-addr", "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0", "-json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("json addr exit=%d stderr=%s", code, errBuf.String())
	}
	var parsed cliOutput
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if !parsed.Exposed || parsed.ScriptType != "p2tr" || len(parsed.PubKeys) != 1 {
		t.Fatalf("unexpected cli json output: %+v", parsed)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"-addr", "not-an-address"}, &out, &errBuf); code != 1 {
		t.Fatalf("expected exit 1 on bad address, got %d", code)
	}
}
