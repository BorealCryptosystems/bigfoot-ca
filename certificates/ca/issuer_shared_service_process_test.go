// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/smallstep/linkedca"
	"github.com/smallstep/nosql/testutil"
	"github.com/stretchr/testify/require"
)

// Only an instrumented test binary installs a barrier controller.
var attachIssuerProbe func(*testing.T, *CA, *LocalIssuerService, registry.Digest) func(string) bool

type issuerProcessInput struct {
	Partition   bool
	Probe       bool
	Scope       registry.Digest
	RuntimeFile string
	Config      *config.Config
	Service     IssuerServiceFile
	Engine      string
	Next        *IssuerBootstrapFile
	Candidate   registry.Digest
}

type issuerProcess struct {
	process *os.Process
	input   io.WriteCloser
	events  <-chan string
	exit    <-chan error
}

// Pipes control only the test lifetime. Both real listeners use the ordinary
// service loaders and independent NoSQL connections for all product state.
func startIssuerProcess(t *testing.T, input issuerProcessInput) *issuerProcess {
	t.Helper()
	return startIssuerProcessUntil(t, t, input)
}

func startIssuerProcessUntil(t, lifetime *testing.T, input issuerProcessInput) *issuerProcess {
	t.Helper()
	copy := *input.Config
	database := *copy.DB
	if isSQLAuthorityStore(&database) {
		database.DataSource = ""
	}
	copy.DB = &database
	input.Config = &copy
	file := filepath.Join(lifetime.TempDir(), "process.json")
	raw, err := json.Marshal(input)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, raw, 0600))
	ctx, cancel := context.WithTimeout(lifetime.Context(), 240*time.Second)
	executable, err := os.Executable()
	require.NoError(t, err)
	cmd := exec.CommandContext(ctx, executable, "-test.run=^TestIssuerSharedServiceProcesses$", "-test.timeout=235s")
	cmd.Env = append(os.Environ(), "BIGFOOT_ISSUER_PROCESS="+file)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	cmd.Stderr = io.Discard
	require.NoError(t, cmd.Start())
	events := make(chan string, 16)
	exit := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		scan := bufio.NewScanner(stdout)
		for scan.Scan() {
			line := strings.TrimPrefix(scan.Text(), "\x16")
			if event, ok := strings.CutPrefix(line, "ISSUER "); ok {
				select {
				case events <- event:
				case <-ctx.Done():
				}
			}
			if strings.Contains(line, "_test.go:") {
				select {
				case events <- "child-test-failure:" + regexp.MustCompile(`[a-zA-Z0-9_]+_test.go:[0-9]+`).FindString(line):
				default:
				}
			}
		}
		exit <- cmd.Wait()
		close(events)
	}()
	lifetime.Cleanup(func() { cancel(); _ = stdin.Close(); <-done })
	p := &issuerProcess{process: cmd.Process, input: stdin, events: events, exit: exit}
	require.Equal(t, fmt.Sprintf("ready %d", cmd.Process.Pid), p.event(t))
	return p
}

func (p *issuerProcess) event(t *testing.T) string {
	t.Helper()
	select {
	case event, ok := <-p.events:
		require.True(t, ok, "issuer process closed")
		return event
	case <-time.After(90 * time.Second):
		t.Fatal("issuer process event timed out")
	}
	return ""
}

func (p *issuerProcess) stop(t *testing.T) {
	t.Helper()
	_, err := io.WriteString(p.input, "stop\n")
	require.NoError(t, err)
	require.Equal(t, "stopped", p.event(t))
	require.NoError(t, <-p.exit)
}

func runIssuerServiceProcess(t *testing.T, file string) {
	t.Helper()
	require.NotEmpty(t, file)
	raw, err := os.ReadFile(file)
	require.NoError(t, err)
	var in issuerProcessInput
	require.NoError(t, json.Unmarshal(raw, &in))
	for _, target := range testutil.SQLBackends(t) {
		if target.Name == in.Engine && isSQLAuthorityStore(in.Config.DB) {
			in.Config.DB.DataSource = target.DSN
			if in.Partition {
				require.True(t, in.Probe)
				data, err := os.ReadFile(in.Service.RegistryDatabase.DataSourceFile)
				require.NoError(t, err)
				in.Config.DB.DataSource = string(data)
				clear(data)
			}
		}
	}
	require.NotEmpty(t, in.Config.DB.DataSource)
	serviceFile := in.RuntimeFile
	if serviceFile == "" {
		serviceFile = filepath.Join(t.TempDir(), "service.json")
		writeIssuerDocument(t, serviceFile, in.Service)
	}
	owned, err := LoadIssuerService(t.Context(), in.Config, serviceFile)
	if err != nil {
		t.Fatal("shared issuer load failed")
	}
	t.Cleanup(func() { require.NoError(t, owned.Close()) })
	if in.Next != nil {
		owned.administration, err = owned.Service().Runtime().EnableAdministration([]authority.IssuerAdminGrant{{
			Authority: in.Service.RegistryConfiguration.Site.Authority, AdminAuthority: "test-admin", AdminID: "operator", LoginProvisioner: "local",
			Read: true, Validate: true, Activate: true, Restrict: true,
		}})
		require.NoError(t, err)
	}
	instance, err := New(in.Config, WithQuiet(true), WithIssuerService(owned.Service()))
	if err != nil {
		t.Fatal("shared authority load failed")
	}
	var control func(string) bool
	if in.Probe {
		require.NotNil(t, attachIssuerProbe)
		control = attachIssuerProbe(t, instance, owned, in.Scope)
	}
	for _, endpoint := range []struct {
		addr string
		kind int
	}{{in.Config.Address, 0}, {in.Config.InsecureAddress, 1}, {in.Config.ACMEAddress, 2}} {
		if endpoint.kind == 2 && endpoint.addr == "" {
			continue
		}
		listener, err := net.Listen("tcp", endpoint.addr)
		require.NoError(t, err)
		switch endpoint.kind {
		case 0:
			serveBudgetListener(t, instance, instance.srv, listener)
		case 1:
			serveBudgetListener(t, instance, instance.insecureSrv, listener)
		case 2:
			serveBudgetListener(t, instance, instance.acmeSrv, listener)
		}
	}
	fmt.Println("ISSUER ready", os.Getpid())
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		command := input.Text()
		if command == "stop" {
			break
		}
		if control != nil && control(command) {
			continue
		}
		management := owned.Service().Runtime()
		switch command {
		case "check-acme", "await-acme", "check-acme-offline":
			require.True(t, in.Partition)
			store, ok := instance.acmeDB.(interface {
				CheckClassicSQLBarrier(context.Context) error
			})
			require.True(t, ok)
			switch command {
			case "check-acme-offline":
				require.Error(t, store.CheckClassicSQLBarrier(t.Context()))
				fmt.Println("ISSUER read-offline")
			case "await-acme":
				// A reconnected registry does not refresh idle connections in
				// the authority pool. Poll only its read-only barrier within
				// the parent process event deadline, never the signing POST.
				require.Eventually(t, func() bool {
					return store.CheckClassicSQLBarrier(t.Context()) == nil
				}, 75*time.Second, 250*time.Millisecond)
				fmt.Println("ISSUER read-ok")
			default:
				require.NoError(t, store.CheckClassicSQLBarrier(t.Context()))
				fmt.Println("ISSUER read-ok")
			}
		case "stage":
			require.NotNil(t, in.Next)
			next := *in.Next
			next.Service = in.Service
			next.Service.Administration = nil
			next.Service.PendingRevision = nil
			manifest := filepath.Join(t.TempDir(), "next.json")
			writeBootstrap(t, manifest, next)
			candidate, err := owned.loadRevisionCandidate(t.Context(), in.Config, in.Config, manifest, in.Candidate)
			require.NoError(t, err)
			admin := owned.administration
			require.NotNil(t, admin)
			require.NoError(t, admin.Stage(candidate.candidate))
			permit := candidate.permit
			permit.Action = authority.InspectRevision
			require.NoError(t, management.Validate(t.Context(), permit, candidate.candidate))
			fmt.Println("ISSUER staged")
		case "activate", "busy":
			actor := &linkedca.Admin{Id: "operator", AuthorityId: "test-admin", ProvisionerId: "local", Type: linkedca.Admin_SUPER_ADMIN}
			ctx := linkedca.NewContextWithAdmin(t.Context(), actor)
			status, err := owned.administration.Activate(ctx, authority.RevisionSelection{
				Authority: in.Service.RegistryConfiguration.Site.Authority, Expected: in.Service.Revision.Number,
				Candidate: in.Candidate, Epoch: owned.store.Epoch(),
			})
			if command == "busy" {
				require.ErrorIs(t, err, registry.ErrBusy)
				fmt.Println("ISSUER busy")
				continue
			}
			require.NoError(t, err)
			require.Equal(t, in.Service.Revision.Number+1, status.Revision.Number)
			fmt.Println("ISSUER activated")
		case "withdraw":
			require.NoError(t, owned.administration.Withdraw())
			fmt.Println("ISSUER withdrawn")
		case "observe-lag":
			// A transport switch does not prove this replica can see the
			// committed revision. Observe it without synchronizing or signing.
			require.True(t, in.Partition)
			head, err := owned.store.CurrentRevision()
			require.NoError(t, err)
			require.Equal(t, in.Candidate, head.Candidate)
			_, err = management.Current()
			require.ErrorIs(t, err, registry.ErrConflict)
			fmt.Println("ISSUER lagging")
		case "current":
			current, err := management.Current()
			require.NoError(t, err)
			require.Equal(t, in.Candidate, current.Revision.Candidate)
			fmt.Println("ISSUER current")
		default:
			t.Fatal("unexpected test command")
		}
	}
	require.NoError(t, input.Err())
	require.NoError(t, instance.Stop())
	fmt.Println("ISSUER stopped")
}
