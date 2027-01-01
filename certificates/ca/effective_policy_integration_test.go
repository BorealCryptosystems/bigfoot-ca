// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// Exercise both executables. All CA files, passwords and orders are local
// to the fixture. A port override confines HTTP-01 to a loopback listener.
func TestEffectivePolicyCLI(t *testing.T) {
	cli, server := os.Getenv("BIGFOOT_CLI_BIN"), os.Getenv("BIGFOOT_CA_BIN")
	if cli == "" || server == "" {
		t.Skip("set BIGFOOT_CLI_BIN and BIGFOOT_CA_BIN")
	}
	home := t.TempDir()
	t.Setenv("BIGFOOTPATH", home)
	file := func(name string) string { return filepath.Join(home, name) }
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	reserve := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		check(err)
		return l
	}
	a, b, c := reserve(), reserve(), reserve()
	addr, acme, challenge := a.Addr().String(), b.Addr().String(), c.Addr().String()
	check(a.Close())
	check(b.Close())
	check(c.Close())
	pw, accountPassword := file("password"), file("account-password")
	check(os.WriteFile(pw, []byte(rand.Text()), 0600))
	check(os.WriteFile(accountPassword, []byte(rand.Text()), 0600))
	run := func(args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), cli, args...)
		cmd.Dir = home
		if err := cmd.Run(); err != nil {
			t.Fatalf("ca %s: %v", args[1], err)
		}
	}
	url := "https://" + addr
	run("ca", "init", "--deployment-type=standalone", "--name=effective", "--dns=127.0.0.1",
		"--address="+addr, "--acme-address="+acme, "--acme-public-url=https://"+acme, "--provisioner=holder",
		"--password-file="+pw, "--provisioner-password-file="+pw, "--acme")
	path, root := file("config/ca.json"), file("certs/root_ca.crt")
	cfg, err := config.LoadConfiguration(path)
	check(err)
	configurePolicyRestartStore(cfg, home)
	var orders *provisioner.ACME
	var holder *provisioner.JWK
	for _, p := range cfg.AuthorityConfig.Provisioners {
		switch v := p.(type) {
		case *provisioner.JWK:
			holder = v
		case *provisioner.ACME:
			orders = v
		}
	}
	if holder == nil || orders == nil {
		t.Fatal("missing initialized adapters")
	}
	roots, err := pemutil.ReadCertificateBundle(root)
	check(err)
	pool := x509.NewCertPool()
	pool.AddCert(roots[0])
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	defer hc.CloseIdleConnections()
	_, port, err := net.SplitHostPort(challenge)
	check(err)
	args := []string{path, "--password-file=" + pw, "--acme-http-port=" + port, "--insecure"}
	inspect := func(want, op, reason string) {
		t.Helper()
		check(cfg.Save(path))
		raw, err := exec.CommandContext(t.Context(), server, "config", "check", "--json", path).Output()
		var report struct {
			Valid        bool
			Conflict     *admin.PolicyDiagnostic
			Provisioners []struct {
				Name       string
				Operations []string
			}
		}
		check(json.Unmarshal(raw, &report))
		if reason == "" {
			if err != nil || !report.Valid || report.Conflict != nil {
				t.Fatal("viable policy rejected")
			}
			for _, r := range report.Provisioners {
				if r.Name == holder.Name && strings.Join(r.Operations, ",") == op {
					return
				}
			}
			t.Fatalf("wrong effective holder operations, expected %q", op)
		}
		var status *exec.ExitError
		if !errors.As(err, &status) || status.ExitCode() != 1 || report.Valid || report.Conflict == nil || report.Conflict.Provisioner != want || report.Conflict.Operation != op || report.Conflict.Reason != reason {
			t.Fatalf("missing config check diagnostic: %s", reason)
		}
		// Match the existing server-readiness guard and reject timeouts.
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		err = exec.CommandContext(ctx, server, args...).Run()
		if !errors.As(err, &status) || status.ExitCode() != 2 || ctx.Err() != nil {
			t.Fatalf("invalid startup result: %v", err)
		}
	}
	orders.SignaturePolicy = &provisioner.SignaturePolicy{AllowedProfiles: []string{"RSA", "ECDSA"}, AllowedKeyUsages: []string{"digitalSignature"}}
	inspect(orders.Name, "issue", "rsa_key_encipherment_required")
	orders.SignaturePolicy.AllowedKeyUsages = append(orders.SignaturePolicy.AllowedKeyUsages, "keyEncipherment")
	cfg.AuthorityConfig.Claims = &provisioner.Claims{DisableRenewal: new(true)}
	holder.SignaturePolicy = &provisioner.SignaturePolicy{AllowedProfiles: []string{"ECDSA"}}
	inspect("", "issue,revoke", "")
	for _, op := range []string{"renew", "rekey"} {
		for _, ops := range [][]string{{op}, {"issue", op}} {
			holder.SignaturePolicy.AllowedOperations = ops
			for _, local := range []*bool{nil, new(true)} {
				holder.Claims = &provisioner.Claims{DisableRenewal: local}
				inspect(holder.Name, op, "renewal_disabled")
			}
			holder.Claims.DisableRenewal = new(false)
			inspect("", strings.Join(ops, ","), "")
		}
	}
	holder.SignaturePolicy.AllowedOperations = nil
	holder.Claims = nil
	inspect("", "issue,revoke", "")
	stop := startProfileCA(t, server, hc, url, append(args, "--initialize-local-store")...)
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	restart := func(op string) {
		t.Helper()
		stop()
		stop = nil
		holder.SignaturePolicy.AllowedOperations = []string{op}
		inspect("", op, "")
		stop = startProfileCA(t, server, hc, url, args...)
	}
	leaf := func(name string) *x509.Certificate {
		t.Helper()
		chain, err := pemutil.ReadCertificateBundle(file(name))
		check(err)
		intermediates := x509.NewCertPool()
		for _, issuer := range chain[1:] {
			intermediates.AddCert(issuer)
		}
		_, err = chain[0].Verify(x509.VerifyOptions{Roots: pool, Intermediates: intermediates, DNSName: "127.0.0.1", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		check(err)
		return chain[0]
	}
	acmeLeaf := func(label, kind string, want x509.KeyUsage) {
		t.Helper()
		cert, key := file(label+".crt"), file(label+".key")
		flags := []string{"--acme=https://" + acme + "/acme/acme/directory", "--root=" + root, "--ca-root=" + root, "--acme-account-file=" + file(label+".account"), "--acme-account-password-file=" + accountPassword, "--kty=" + kind, "--password-file=" + pw}
		run(slices.Concat([]string{"ca", "certificate", "--standalone", "--http-listen=" + challenge}, flags, []string{"127.0.0.1", cert, key})...)
		got := leaf(label + ".crt")
		if got.KeyUsage != want || len(got.ExtKeyUsage) != 2 || !slices.Contains(got.ExtKeyUsage, x509.ExtKeyUsageClientAuth) || !slices.Contains(got.ExtKeyUsage, x509.ExtKeyUsageServerAuth) ||
			kind == "RSA" && got.PublicKeyAlgorithm != x509.RSA || kind == "EC" && got.PublicKeyAlgorithm != x509.ECDSA {
			t.Fatalf("wrong %s DER key, KU or EKU", label)
		}
		run(slices.Concat([]string{"ca", "acme", "order", "retrieve", "--order-file=" + cert + ".order"}, flags, []string{"127.0.0.1", cert + ".copy", key})...)
		if !got.Equal(leaf(label + ".crt.copy")) {
			t.Fatal("recovery returned a different certificate")
		}
	}
	acmeLeaf("default-ec", "EC", x509.KeyUsageDigitalSignature)
	acmeLeaf("default-rsa", "RSA", x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment)
	cert, key := file("original.crt"), file("original.key")
	run("ca", "certificate", "127.0.0.1", cert, key, "--ca-url="+url, "--root="+root, "--issuer=holder", "--provisioner-password-file="+pw, "--password-file="+pw)
	original := leaf("original.crt")
	// The unchanged holder can renew only after the explicit local override.
	denied := file("denied.crt")
	err = exec.CommandContext(t.Context(), cli, "ca", "renew", cert, key, "--out="+denied, "--ca-url="+url, "--root="+root, "--password-file="+pw).Run()
	var rejected *exec.ExitError
	if !errors.As(err, &rejected) || rejected.ExitCode() != 1 {
		t.Fatalf("unexpected inherited renewal result: %v", err)
	}
	if _, err := os.Stat(denied); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("disabled renewal wrote a certificate")
	}
	holder.Claims = &provisioner.Claims{DisableRenewal: new(false)}
	orders.SignaturePolicy.AllowedKeyUsages = []string{"digitalSignature"}
	orders.Options = &provisioner.Options{X509: &provisioner.X509Options{Template: `{"subject":{{ toJson .Subject }},"sans":{{ toJson .SANs }},"keyUsage":["digitalSignature"],"extKeyUsage":["clientAuth","serverAuth"]}`}}
	restart("renew")
	acmeLeaf("custom-rsa", "RSA", x509.KeyUsageDigitalSignature)
	run("ca", "renew", cert, key, "--out="+file("renewed.crt"), "--ca-url="+url, "--root="+root, "--password-file="+pw)
	renewed := leaf("renewed.crt")
	if original.SerialNumber.Cmp(renewed.SerialNumber) == 0 || !bytes.Equal(original.RawSubjectPublicKeyInfo, renewed.RawSubjectPublicKeyInfo) {
		t.Fatal("incorrect renewal")
	}
	restart("rekey")
	run("ca", "rekey", file("renewed.crt"), key, "--out-cert="+file("rekeyed.crt"), "--out-key="+file("rekeyed.key"), "--ca-url="+url, "--root="+root, "--password-file="+pw)
	rekeyed := leaf("rekeyed.crt")
	if renewed.SerialNumber.Cmp(rekeyed.SerialNumber) == 0 || bytes.Equal(renewed.RawSubjectPublicKeyInfo, rekeyed.RawSubjectPublicKeyInfo) {
		t.Fatal("incorrect rekey")
	}
}
