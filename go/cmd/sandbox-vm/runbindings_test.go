package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/samaritanark/agent-sandboxes/go/internal/cli"
)

// TestWriteRunBindingsStop: a launch run would stop prints the stop, with run's status and
// message, and exits 0 so the host reads it.
func TestWriteRunBindingsStop(t *testing.T) {
	var out bytes.Buffer
	if rc := writeRunBindings(&out, []string{"--bogus"}, cli.Env{Home: t.TempDir()}); rc != 0 {
		t.Fatalf("rc %d", rc)
	}
	var got struct{ Stop cli.PrepassStop }
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v: %q", err, out.String())
	}
	if got.Stop.Status != 1 || !strings.Contains(got.Stop.Message, "Unknown option: --bogus") {
		t.Errorf("%+v", got.Stop)
	}
}
