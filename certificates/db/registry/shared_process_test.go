// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package registry

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type registryProcess struct {
	command *exec.Cmd
	input   io.WriteCloser
	events  <-chan string
	exit    <-chan error
}

// Real independent processes own separate NoSQL connections and local private
// key files. Pipes are test scheduling barriers, never product coordination.
func startRegistryProcess(t *testing.T, testName, engine, role string, config any) *registryProcess {
	t.Helper()
	path := filepath.Join(t.TempDir(), "operator.json")
	raw, err := json.Marshal(config)
	must(t, err)
	must(t, os.WriteFile(path, raw, 0600))
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	executable, err := os.Executable()
	must(t, err)
	cmd := exec.CommandContext(ctx, executable, "-test.run=^"+testName+"$", "-test.timeout=40s")
	cmd.Env = append(os.Environ(), "BIGFOOT_REGISTRY_CHILD="+role, "BIGFOOT_REGISTRY_ENGINE="+engine, "BIGFOOT_REGISTRY_INPUT="+path)
	input, err := cmd.StdinPipe()
	must(t, err)
	output, err := cmd.StdoutPipe()
	must(t, err)
	// Connection failures must not expose driver configuration in test output.
	cmd.Stderr = io.Discard
	must(t, cmd.Start())
	events := make(chan string, 4)
	done := make(chan struct{})
	exit := make(chan error, 1)
	go func() {
		scan := bufio.NewScanner(output)
		send := func(event string) {
			select {
			case events <- event:
			case <-ctx.Done():
				// Drain stdout even if the test has stopped reading events.
			}
		}
		for scan.Scan() {
			if strings.Contains(scan.Text(), "_test.go:") {
				// Only our fixed child failure locations are diagnostic; never echo
				// driver errors, connection strings or the private input document.
				send("child-test-failure")
			}
			if event, ok := strings.CutPrefix(strings.TrimPrefix(scan.Text(), "\x16"), "REGISTRY "); ok {
				send(event)
			}
		}
		close(events)
		exit <- cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() { cancel(); _ = input.Close(); <-done })
	return &registryProcess{command: cmd, input: input, events: events, exit: exit}
}

func (p *registryProcess) event(t *testing.T) string {
	t.Helper()
	select {
	case event, ok := <-p.events:
		if !ok {
			t.Fatal("registry process ended without expected event")
		}
		return event
	case <-t.Context().Done():
		t.Fatal("registry process test cancelled")
	}
	return ""
}
func (p *registryProcess) commandInput(t *testing.T, value string) {
	t.Helper()
	_, err := io.WriteString(p.input, value+"\n")
	must(t, err)
}
