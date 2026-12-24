// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	adminAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/smallstep/linkedca"
)

// TestAdminRemoteManagementIntegration requires matching CLI and CA binaries.
// The listener and admin credentials exist only for this local test.
func TestAdminRemoteManagementIntegration(t *testing.T) {
	cli, server := os.Getenv("BIGFOOT_CLI_BIN"), os.Getenv("BIGFOOT_CA_BIN")
	if cli == "" || server == "" {
		t.Skip("set BIGFOOT_CLI_BIN and BIGFOOT_CA_BIN for the integration test")
	}
	check := func(stage string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s failed (%T)", stage, err)
		}
	}
	listen := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		check("reserve port", err)
		return l
	}
	first, second := listen(), listen()
	addr, acmeAddr := first.Addr().String(), second.Addr().String()
	check("release CA port", first.Close())
	check("release ACME port", second.Close())
	dir := t.TempDir()
	home := filepath.Join(dir, "ca")
	pw := filepath.Join(dir, "pw")
	root := filepath.Join(home, "certs", "root_ca.crt")
	t.Setenv("BIGFOOTPATH", home)
	check("password", os.WriteFile(pw, []byte(rand.Text()), 0600))
	run := func(stage string, args ...string) {
		t.Helper()
		check(stage, exec.CommandContext(t.Context(), cli, args...).Run())
	}
	const subject = "wire.local"
	run("initialize", "ca", "init", "--deployment-type=standalone", "--name=wire",
		"--dns=127.0.0.1", "--address="+addr, "--acme-address="+acmeAddr,
		"--acme-public-url=https://"+acmeAddr, "--provisioner=baseline",
		"--password-file="+pw, "--provisioner-password-file="+pw, "--ssh", "--acme",
		"--remote-management", "--admin-subject="+subject)
	configureStatusTest(t, home, "https://"+addr+"/1.0/crl")
	configureSSHBastion(t, filepath.Join(home, "config", "ca.json"))
	roots, err := pemutil.ReadCertificateBundle(root)
	check("read root", err)
	pool := x509.NewCertPool()
	pool.AddCert(roots[0])
	hc := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}},
	}
	defer hc.CloseIdleConnections()
	url := "https://" + addr
	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, server, filepath.Join(home, "config", "ca.json"), "--password-file="+pw)
	defer cancel()
	check("start CA", cmd.Start())
	defer func() {
		cancel()
		if err := cmd.Wait(); err == nil {
			t.Error("CA exited unexpectedly")
		}
	}()
	// Use the same startup supervision window as the Linux listener smoke test.
	deadline := time.Now().Add(30 * time.Second)
	for {
		res, err := hc.Get(url + "/health")
		if err == nil {
			check("health response", res.Body.Close())
			if res.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("CA did not become ready")
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Run("SSH", func(t *testing.T) { exerciseSSHClients(t, cli, dir, url, root, pw, hc) })
	crt, key := filepath.Join(dir, "admin.crt"), filepath.Join(dir, "admin.key")
	run("issue administrator certificate", "ca", "certificate", subject, crt, key,
		"--ca-url="+url, "--root="+root, "--issuer=baseline", "--provisioner-password-file="+pw, "--password-file="+pw)
	chain, err := pemutil.ReadCertificateBundle(crt)
	check("admin chain", err)
	k, err := pemutil.Read(key, pemutil.WithPasswordFile(pw))
	check("admin key", err)
	c, err := NewAdminClient(url, WithRootFile(root), WithAdminX5C(chain, k, pw))
	check("admin client", err)
	// A standalone administration database alone does not activate the
	// KEM service. A refusal must leave no provisioner in the cache or store.
	disabled := &linkedca.Provisioner{
		Name: "missing-kem-service", Type: linkedca.Provisioner_ACME,
		Details: &linkedca.ProvisionerDetails{Data: &linkedca.ProvisionerDetails_ACME{
			ACME: &linkedca.ACMEProvisioner{
				KemPolicy: &linkedca.KEMPolicy{AllowedProfiles: []string{"ML-KEM-768"}},
				KemEnrollment: &linkedca.KEMEnrollment{
					AllowedMethods:            []string{"acme-pop-01"},
					DefaultMethod:             "acme-pop-01",
					RequireCryptographicProof: true,
				},
			},
		}},
	}
	if _, err := c.CreateProvisioner(disabled); err == nil {
		t.Fatal("KEM policy accepted without the service")
	}
	if _, err := c.GetProvisioner(WithProvisionerName(disabled.Name)); err == nil {
		t.Fatal("refused KEM policy persisted")
	}
	list, err := c.GetAdmins()
	check("list admins", err)
	if len(list) != 1 || list[0].Subject != subject {
		t.Fatal("initial account mismatch")
	}
	id := list[0].Id
	res, err := hc.Get(url + "/admin/admins/" + id)
	check("unsigned GET", err)
	check("unsigned response", res.Body.Close())
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned GET returned %d", res.StatusCode)
	}
	readCLI := func(certPath, keyPath, adminID string) ([]byte, error) {
		return exec.CommandContext(t.Context(), cli, "ca", "admin", "get", adminID,
			"--ca-url="+url, "--root="+root, "--admin-cert="+certPath, "--admin-key="+keyPath, "--admin-password-file="+pw).Output()
	}
	got, err := c.GetAdminWithContext(t.Context(), id)
	check("authenticated read", err)
	if got.Id != id || got.Subject != subject || got.Type != linkedca.Admin_SUPER_ADMIN {
		t.Fatal("unexpected administrator")
	}
	data, err := readCLI(crt, key, id)
	check("CLI read", err)
	var viaCLI linkedca.Admin
	check("CLI JSON", protojson.Unmarshal(data, &viaCLI))
	if !proto.Equal(&viaCLI, got) {
		t.Fatal("CLI and SDK administrator differ")
	}
	if _, err := readCLI(crt, key, "absent"); err == nil {
		t.Fatal("CLI accepted missing administrator")
	}
	cancelled, cancelRead := context.WithCancel(t.Context())
	cancelRead()
	if _, err := c.GetAdminWithContext(cancelled, id); err != context.Canceled {
		t.Fatal("cancelled administrator request accepted")
	}
	// Drop only the first outgoing authorization. The real server must
	// return 401 and the retry must carry a newly signed proof.
	var attempts [][sha256.Size]byte
	retry, err := NewAdminClient(url, WithRootFile(root), WithAdminX5C(chain, k, pw),
		WithRetryFunc(func(code int) bool { return code == http.StatusUnauthorized }),
		WithTransportDecorator(func(base http.RoundTripper) http.RoundTripper {
			return adminAttemptTransport{base: base, attempts: &attempts}
		}))
	check("retry client", err)
	_, err = retry.GetAdmin(id)
	check("read after 401", err)
	if len(attempts) != 2 || attempts[0] == attempts[1] || attempts[0] == sha256.Sum256(nil) {
		t.Fatal("admin proof was not renewed")
	}

	attempts = nil
	_, err = retry.GetProvisioner(WithProvisionerName("baseline"))
	check("read provisioner after 401", err)
	if len(attempts) != 2 || attempts[0] == attempts[1] {
		t.Fatal("provisioner read reused its authorization")
	}
	// The same callback may authorize a fresh proof on a read. It must
	// never repeat a mutation after a missing or rejected credential.
	attempts = nil
	if _, err := retry.CreateAdmin(&adminAPI.CreateAdminRequest{Subject: "must-not-retry", Provisioner: "baseline", Type: linkedca.Admin_ADMIN}); err == nil || len(attempts) != 1 {
		t.Fatal("administrative mutation retried after unauthorized response")
	}
	otherCert, otherKey := filepath.Join(dir, "other.crt"), filepath.Join(dir, "other.key")
	run("issue non-administrator certificate", "ca", "certificate", "other.local", otherCert, otherKey,
		"--ca-url="+url, "--root="+root, "--issuer=baseline", "--provisioner-password-file="+pw, "--password-file="+pw)
	chain, err = pemutil.ReadCertificateBundle(otherCert)
	check("other chain", err)
	k, err = pemutil.Read(otherKey, pemutil.WithPasswordFile(pw))
	check("other key", err)
	other, err := NewAdminClient(url, WithRootFile(root), WithAdminX5C(chain, k, pw))
	check("other client", err)
	if _, err := readCLI(otherCert, otherKey, id); err == nil {
		t.Fatal("CLI accepted non-administrator")
	}
	if _, err := other.GetAdmin(id); err == nil {
		t.Fatal("read allowed for non-administrator")
	}
	t.Run("policy-and-bindings", func(t *testing.T) {
		exerciseAdminMutations(t, c, other, cli, url, "https://"+acmeAddr, root, crt, key, pw)
	})
	exerciseRevocationReads(t, cli, home, url, pw, root, crt, key, otherCert, chain, k, c, other, hc, pool)
	if _, err := c.GetAdmin("absent"); err == nil {
		t.Fatal("missing admin accepted")
	}
	created, err := c.CreateAdmin(&adminAPI.CreateAdminRequest{Subject: "secondary.local", Provisioner: "baseline", Type: linkedca.Admin_ADMIN})
	check("create admin", err)
	page, err := c.GetAdminsPaginate(WithAdminLimit(1))
	check("first admin page", err)
	if len(page.Admins) != 1 || page.NextCursor == "" {
		t.Fatal("missing admin cursor")
	}
	rest, err := c.GetAdmins(WithAdminCursor(page.NextCursor), WithAdminLimit(1))
	check("next admin", err)
	if len(rest) != 1 || rest[0].Id == page.Admins[0].Id {
		t.Fatal("admin cursor ignored")
	}
	provs, err := c.GetProvisionersPaginate(WithProvisionerLimit(1))
	check("first provisioner page", err)
	if len(provs.Provisioners) != 1 || provs.NextCursor == "" {
		t.Fatal("missing provisioner cursor")
	}
	more, err := c.GetProvisioners(WithAdminCursor(provs.NextCursor), WithAdminLimit(1))
	check("next provisioner", err)
	if len(more) != 1 || more[0].GetName() == provs.Provisioners[0].GetName() {
		t.Fatal("provisioner selection ignored")
	}
	promote := &adminAPI.UpdateAdminRequest{Type: linkedca.Admin_SUPER_ADMIN}
	demote := &adminAPI.UpdateAdminRequest{Type: linkedca.Admin_ADMIN}
	for _, change := range []*adminAPI.UpdateAdminRequest{promote, demote, promote} {
		updated, err := c.UpdateAdmin(created.Id, change)
		check("update role", err)
		got, err := c.GetAdmin(created.Id)
		check("read after update", err)
		if got.Type != change.Type || updated.Type != change.Type {
			t.Fatal("incorrect role")
		}
	}
	check("remove second super admin", c.RemoveAdmin(created.Id))
	if _, err := c.UpdateAdmin(id, demote); err == nil {
		t.Fatal("last super admin demoted")
	}
	if err := c.RemoveAdmin(id); err == nil {
		t.Fatal("last super admin removed")
	}
	got, err = c.GetAdmin(id)
	check("read after refusals", err)
	if got.Type != linkedca.Admin_SUPER_ADMIN {
		t.Fatal("last administrator role lost")
	}
}

type adminAttemptTransport struct {
	base     http.RoundTripper
	attempts *[][sha256.Size]byte
}

func (m adminAttemptTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	*m.attempts = append(*m.attempts, sha256.Sum256([]byte(req.Header.Get("Authorization"))))
	if len(*m.attempts) == 1 {
		req = req.Clone(req.Context())
		req.Header.Del("Authorization")
	}
	return m.base.RoundTrip(req)
}
