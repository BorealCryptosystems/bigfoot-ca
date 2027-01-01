// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/linkedca"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// Policy tests kill and reopen the real server. Windows Badger can
// require log truncation after Kill. Use a single durable NoSQL store
// across the forced restarts without authorizing destructive recovery.
func configurePolicyRestartStore(cfg *config.Config, home string) {
	if runtime.GOOS == "windows" {
		cfg.DB.Type = "bbolt"
		cfg.DB.DataSource = filepath.Join(home, "policy.db")
	}
}

func TestProfileAdminLifecycleIntegration(t *testing.T) {
	cli, server := os.Getenv("BIGFOOT_CLI_BIN"), os.Getenv("BIGFOOT_CA_BIN")
	if cli == "" || server == "" {
		t.Skip("set BIGFOOT_CLI_BIN and BIGFOOT_CA_BIN for the integration test")
	}
	check := func(stage string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", stage, err)
		}
	}
	reserve := func() net.Listener {
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		check("reserve listener", err)
		return l
	}
	l1, l2 := reserve(), reserve()
	addr, acmeAddr := l1.Addr().String(), l2.Addr().String()
	check("release listener", l1.Close())
	check("release ACME listener", l2.Close())
	home := t.TempDir()
	t.Setenv("BIGFOOTPATH", home)
	root := filepath.Join(home, "certs", "root_ca.crt")
	configFile := filepath.Join(home, "config", "ca.json")
	pw := filepath.Join(home, "password")
	check("create password", os.WriteFile(pw, []byte(rand.Text()), 0600))
	run := func(stage string, args ...string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), cli, args...)
		check(stage, cmd.Run())
	}
	run("initialize", "ca", "init", "--deployment-type=standalone", "--name=profile-test",
		"--dns=127.0.0.1", "--address="+addr, "--acme-address="+acmeAddr,
		"--acme-public-url=https://"+acmeAddr, "--provisioner=baseline",
		"--password-file="+pw, "--provisioner-password-file="+pw, "--acme")
	cfg, err := config.LoadConfiguration(configFile)
	check("load configuration", err)
	configurePolicyRestartStore(cfg, home)
	cfg.AuthorityConfig.EnableAdmin = true
	cfg.AuthorityConfig.Claims = &provisioner.Claims{DisableRenewal: new(true)}
	cfg.AuthorityConfig.AuthorityID = uuid.NewString()
	cfg.ACMEPoP = &config.ACMEPoPConfig{
		MaxActiveOrders: 8, MaxActivePerAccount: 2, MaxStoredOrderBytes: 65536,
		SweepBatchSize: 2, SweepIntervalSeconds: 60,
	}
	check("select KEM storage", cfg.Save(configFile))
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
	start := func(initialize bool) func() {
		t.Helper()
		args := []string{configFile, "--password-file=" + pw}
		if initialize {
			args = append(args, "--initialize-kem-store")
		}
		return startProfileCA(t, server, hc, url, args...)
	}
	stop := start(true)
	defer func() {
		if stop != nil {
			stop()
		}
	}()
	for _, test := range []struct {
		command string
		pem     bool
	}{
		{command: "roots"},
		{command: "roots", pem: true},
		{command: "federation"},
	} {
		out := filepath.Join(t.TempDir(), "roots.pem")
		args := []string{"ca", test.command, "--ca-url=" + url, "--root=" + root}
		if test.pem {
			args = append(args, "--pem")
		}
		run(test.command, append(args, out)...)
		downloaded, err := pemutil.ReadCertificateBundle(out)
		check("read downloaded roots", err)
		if len(roots) == 0 || len(downloaded) != len(roots) {
			t.Fatalf("%s root count mismatch", test.command)
		}
		for i := range downloaded {
			if !bytes.Equal(downloaded[i].Raw, roots[i].Raw) {
				t.Fatalf("%s returned a different root", test.command)
			}
		}
	}
	jsonPath := filepath.Join(home, "issuer-from-json.pem")
	pemPath := filepath.Join(home, "issuer-from-pem.pem")
	run("issuer JSON", "ca", "intermediates", "--ca-url="+url, "--root="+root, "--ca-root="+root, jsonPath)
	run("issuer PEM", "ca", "intermediates", "--ca-url="+url, "--root="+root, "--ca-root="+root, "--pem", pemPath)
	jsonBundle, err := os.ReadFile(jsonPath)
	check("read JSON issuer", err)
	pemBundle, err := os.ReadFile(pemPath)
	check("read PEM issuer", err)
	for _, invalid := range []struct {
		wire string
		pem  bool
	}{
		{wire: `{"crts":[]}`},
		{wire: `{"crts":[],"crts":[]}`},
		{wire: `{"crts":[` + strconv.Quote(string(pemBundle)) + `],"other":[]}`},
		{wire: string(pemBundle) + string(pemBundle), pem: true},
		{wire: "prefix" + string(pemBundle), pem: true},
		{wire: string(pemBundle) + "suffix", pem: true},
	} {
		if _, err := parseCABundle([]byte(invalid.wire), invalid.pem); err == nil {
			t.Fatal("accepted an ambiguous CA bundle")
		}
	}
	if !bytes.Equal(jsonBundle, pemBundle) {
		t.Fatal("issuer endpoints returned different certificates")
	}
	active, err := pemutil.ReadCertificateBundle(cfg.IntermediateCert)
	check("read active issuer", err)
	received, err := pemutil.ReadCertificateBundle(jsonPath)
	check("parse downloaded issuer", err)
	if len(received) == 0 || len(received) != len(active) {
		t.Fatal("issuer count mismatch")
	}
	for i := range received {
		if !received[i].Equal(active[i]) {
			t.Fatal("downloaded issuer differs from configured certificate")
		}
	}
	crt, key := filepath.Join(home, "admin.crt"), filepath.Join(home, "admin.key")
	run("issue administrator certificate", "ca", "certificate", "bigfoot", crt, key,
		"--ca-url="+url, "--root="+root, "--issuer=baseline", "--provisioner-password-file="+pw, "--password-file="+pw)
	chain, err := pemutil.ReadCertificateBundle(crt)
	check("admin chain", err)
	k, err := pemutil.Read(key, pemutil.WithPasswordFile(pw))
	check("admin key", err)
	client, err := NewAdminClient(url, WithRootFile(root), WithAdminX5C(chain, k, pw))
	check("admin client", err)
	adminArgs := func(action string, args ...string) []string {
		t.Helper()
		argv := []string{"ca", "provisioner", action, "--ca-url=" + url, "--root=" + root,
			"--admin-cert=" + crt, "--admin-key=" + key, "--admin-password-file=" + pw}
		return append(argv, args...)
	}
	command := func(action string, args ...string) {
		t.Helper()
		run(action, adminArgs(action, args...)...)
	}
	policy := filepath.Join(home, "policy.json")
	const body = `{"kemEnrollment":{"allowedMethods":["acme-pop-01"],"defaultMethod":"acme-pop-01","requireCryptographicProof":true},"kemPolicy":{"allowedProfiles":["ML-KEM-768"]}}`
	check("policy file", os.WriteFile(policy, []byte(body), 0600))
	const name = "proof"
	command("add", "--type=ACME", "--kem-policy="+policy, name)
	command("list", "--admin")
	selected := WithProvisionerName(name)
	read := func(profile string) *linkedca.Provisioner {
		t.Helper()
		p, err := client.GetProvisioner(selected)
		check("read provisioner", err)
		ac := p.GetDetails().GetACME()
		names := ac.GetKemPolicy().GetAllowedProfiles()
		if ac.GetKemRevision() == "" || len(names) != 1 || names[0] != profile || !ac.GetKemEnrollment().GetRequireCryptographicProof() {
			t.Fatal("administrative read lost the configured policy")
		}
		return p
	}
	old := read("ML-KEM-768")
	lost := proto.Clone(old).(*linkedca.Provisioner)
	lost.Details.GetACME().KemPolicy = nil
	lost.Details.GetACME().KemEnrollment = nil
	if err := client.UpdateProvisioner(name, lost); err == nil {
		t.Fatal("field loss was accepted")
	}
	check("new policy file", os.WriteFile(policy, []byte(strings.ReplaceAll(body, "768", "1024")), 0600))
	command("update", "--kem-policy="+policy, name)
	current := read("ML-KEM-1024")
	if old.Details.GetACME().KemRevision == current.Details.GetACME().KemRevision {
		t.Fatal("unchanged revision")
	}
	if err := client.UpdateProvisioner(name, old); err == nil {
		t.Fatal("stale write accepted")
	}
	if err := client.RemoveProvisioner(selected, WithProvisionerRevision(old.Details.GetACME().KemRevision)); err == nil {
		t.Fatal("stale deletion accepted")
	}
	if err := client.RemoveProvisioner(selected); err == nil {
		t.Fatal("unconditional deletion accepted")
	}
	requireProfileRevisionConflicts(t, client, current, admin.ProfileRevision(old), "active")
	current.Details.GetACME().ForceCn = true
	check("authenticated conditional update", client.UpdateProvisioner(name, current))
	// Use a dedicated public JWK. The bootstrap provisioner must remain
	// available throughout the test, including across the restart.
	const jwkName = "signature-proof"
	jwkSelected := WithProvisionerName(jwkName)
	public, private, err := ed25519.GenerateKey(rand.Reader)
	check("generate public JWK", err)
	clear(private)
	encoded, err := json.Marshal(&jose.JSONWebKey{Key: public, KeyID: uuid.NewString(), Use: "sig", Algorithm: "EdDSA"})
	check("marshal public JWK", err)
	jwkPath := filepath.Join(home, "signature.jwk")
	check("write public JWK", os.WriteFile(jwkPath, encoded, 0600))
	signaturePath := filepath.Join(home, "signature-policy.json")
	check("initial signature policy", os.WriteFile(signaturePath, []byte(`{"allowedProfiles":["ML-DSA-44"],"allowedOperations":["issue","revoke"],"allowedExtendedKeyUsages":["clientAuth"]}`), 0600))
	templatePath := filepath.Join(home, "client.tpl")
	check("client-only template", os.WriteFile(templatePath, []byte(`{"subject":{{ toJson .Subject }},"sans":{{ toJson .SANs }},"keyUsage":["digitalSignature"],"extKeyUsage":["clientAuth"]}`), 0600))
	command("add", "--type=JWK", "--public-key="+jwkPath, "--signature-policy="+signaturePath, "--x509-template="+templatePath, jwkName)
	readJWK := func(profile string) *linkedca.Provisioner {
		t.Helper()
		p, e := client.GetProvisioner(jwkSelected)
		check("read JWK provisioner", e)
		details := p.GetDetails().GetJWK()
		allowed := details.GetSignaturePolicy().GetAllowedProfiles()
		if details.GetPolicyRevision() == "" || details.GetDisableSignaturePolicy() ||
			!slices.Equal(details.GetSignaturePolicy().GetAllowedOperations().GetValues(), []string{"issue", "revoke"}) ||
			!slices.Equal(details.GetSignaturePolicy().GetAllowedExtendedKeyUsages().GetValues(), []string{"clientAuth"}) ||
			len(allowed) != 1 || allowed[0] != profile {
			t.Fatal("JWK profile policy or revision lost")
		}
		return p
	}
	previousJWK := readJWK("ML-DSA-44")
	verifyOverrides := checkAdminPolicyConflicts(t, client, cli, home, adminArgs, previousJWK)
	verifyOverrides()
	obsolete := proto.Clone(previousJWK).(*linkedca.Provisioner)
	obsolete.Details.GetJWK().SignaturePolicy.AllowedOperations = nil
	if err := client.UpdateProvisioner(jwkName, obsolete); err == nil {
		t.Fatal("old client silently removed operation restrictions")
	}
	check("replace signature policy", os.WriteFile(signaturePath, []byte(`{"allowedProfiles":["id-MLDSA65-ECDSA-P256-SHA512"]}`), 0600))
	command("update", "--signature-policy="+signaturePath, jwkName)
	currentJWK := readJWK("id-MLDSA65-ECDSA-P256-SHA512")
	requireProfileRevisionConflicts(t, client, currentJWK, admin.ProfileRevision(previousJWK), "active")
	currentJWK.Details.GetJWK().SignaturePolicy.AllowedProfiles = []string{"Ed25519"}
	check("authenticated JWK conditional update", client.UpdateProvisioner(jwkName, currentJWK))
	const x5cName = "holder-proof"
	x5cSelector := WithProvisionerName(x5cName)
	check("write native policy", os.WriteFile(signaturePath, []byte(`{"allowedProfiles":["ECDSA"],"allowedOperations":["issue","revoke"]}`), 0600))
	command("add", "--type=X5C", "--x5c-roots="+root, "--signature-policy="+signaturePath, x5cName)
	firstX5C, err := client.GetProvisioner(x5cSelector)
	check("read X5C policy", err)
	if admin.ProfileRevision(firstX5C) == "" || !slices.Equal(admin.SignaturePolicy(firstX5C).GetAllowedProfiles(), []string{"ECDSA"}) {
		t.Fatal("X5C creation dropped the policy")
	}
	check("write X5C restriction", os.WriteFile(signaturePath, []byte(`{"allowedProfiles":["Ed25519"]}`), 0600))
	command("update", "--signature-policy="+signaturePath, x5cName)
	currentX5C, err := client.GetProvisioner(x5cSelector)
	check("read X5C update", err)
	if !slices.Equal(admin.SignaturePolicy(currentX5C).GetAllowedProfiles(), []string{"Ed25519"}) || !slices.Equal(admin.SignaturePolicy(currentX5C).GetAllowedOperations().GetValues(), []string{"issue", "revoke"}) {
		t.Fatal("incomplete X5C update")
	}
	requireProfileRevisionConflicts(t, client, currentX5C, admin.ProfileRevision(firstX5C), "active")
	dropped := proto.Clone(currentX5C).(*linkedca.Provisioner)
	dropped.Details.GetX5C().SignaturePolicy = nil
	if client.UpdateProvisioner(x5cName, dropped) == nil {
		t.Fatal("unrequested X5C policy loss succeeded")
	}

	stop()
	stop = nil
	stop = start(false)
	verifyOverrides()
	reloaded := read("ML-KEM-1024")
	if !proto.Equal(reloaded.Details, current.Details) {
		t.Fatal("restart lost policy or revision")
	}
	if !proto.Equal(readJWK("Ed25519"), currentJWK) {
		t.Fatal("restart lost JWK policy or revision")
	}
	reloadedX5C, err := client.GetProvisioner(x5cSelector)
	check("read restarted X5C", err)
	if !proto.Equal(reloadedX5C, currentX5C) {
		t.Fatal("restart lost X5C controls")
	}
	command("update", "--disable-signature-policy", x5cName)
	disabledX5C, err := client.GetProvisioner(x5cSelector)
	check("read disabled X5C", err)
	if admin.SignaturePolicy(disabledX5C) != nil || admin.DisablesSignaturePolicy(disabledX5C) {
		t.Fatal("X5C disable did not persist")
	}
	requireProfileRevisionConflicts(t, client, disabledX5C, admin.ProfileRevision(currentX5C), "disabled")
	command("remove", x5cName)
	if _, err := client.GetProvisioner(x5cSelector); err == nil {
		t.Fatal("deleted X5C still available")
	}
	command("update", "--disable-signature-policy", jwkName)
	disabledJWK, err := client.GetProvisioner(jwkSelected)
	check("read disabled JWK record", err)
	if jwk := disabledJWK.GetDetails().GetJWK(); jwk == nil || jwk.SignaturePolicy != nil || jwk.DisableSignaturePolicy {
		t.Fatal("JWK disable action was not durable")
	}
	requireProfileRevisionConflicts(t, client, disabledJWK, admin.ProfileRevision(currentJWK), "disabled")
	command("remove", jwkName)
	if _, err := client.GetProvisioner(jwkSelected); err == nil {
		t.Fatal("removed JWK still returned")
	}
	command("update", "--disable-kem", name)
	disabled, err := client.GetProvisioner(selected)
	check("disabled record", err)
	if ac := disabled.GetDetails().GetACME(); ac.GetKemRevision() == "" || ac.GetKemPolicy() != nil || ac.GetKemEnrollment() != nil || ac.GetDisableKem() {
		t.Fatal("disable was not durable")
	}
	requireProfileRevisionConflicts(t, client, disabled, admin.ProfileRevision(reloaded), "disabled")
	command("remove", name)
	if _, err := client.GetProvisioner(selected); err == nil {
		t.Fatal("removed provisioner still returned")
	}
	if res, err := hc.Get(url + "/admin/provisioners/baseline"); err != nil {
		t.Fatal(err)
	} else {
		check("unsigned read", res.Body.Close())
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatal("unsigned access status " + strconv.Itoa(res.StatusCode))
		}
	}
}

// Exercise the HTTP preconditions directly. A transport failure, a client-side
// receipt mismatch or an authorization failure must not count as a conflict.
func requireProfileRevisionConflicts(t *testing.T, client *AdminClient, current *linkedca.Provisioner, stale, state string) {
	t.Helper()
	revision := admin.ProfileRevision(current)
	if revision == "" || stale == "" || stale == revision {
		t.Fatal("expected two distinct stored revisions")
	}
	family := current.Type.String()
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		for _, test := range []struct {
			name  string
			value string
		}{
			{name: "absent"},
			{name: "stale", value: stale},
		} {
			if !t.Run(family+"/"+state+"/"+method+"/"+test.name, func(t *testing.T) {
				target := client.endpoint.JoinPath("admin", "provisioners", current.Name)
				var input []byte
				var err error
				if method == http.MethodPut {
					proposal := proto.Clone(current).(*linkedca.Provisioner)
					field := "kemRevision"
					if ac := proposal.Details.GetACME(); ac != nil {
						ac.ForceCn = !ac.ForceCn
						ac.KemRevision = test.value
					} else if x5c := proposal.Details.GetX5C(); x5c != nil {
						field = "policyRevision"
						x5c.SignaturePolicy = &linkedca.SignaturePolicy{AllowedProfiles: []string{"RSA"}}
						x5c.PolicyRevision = test.value
					} else {
						field = "policyRevision"
						jwk := proposal.Details.GetJWK()
						jwk.SignaturePolicy = &linkedca.SignaturePolicy{AllowedProfiles: []string{"Ed25519"}}
						jwk.PolicyRevision = test.value
					}
					input, err = protojson.Marshal(proposal)
					if err != nil {
						t.Fatal("marshal profile update")
					}
					// Check omission in the actual JSON, including after the
					// policy has been disabled and only its revision remains.
					var body struct {
						Details map[string]map[string]json.RawMessage
					}
					if err = json.Unmarshal(input, &body); err != nil || body.Details[family] == nil {
						t.Fatal("unexpected profile update representation")
					}
					raw, present := body.Details[family][field]
					var sent string
					if present != (test.value != "") || present && (json.Unmarshal(raw, &sent) != nil || sent != test.value) {
						t.Fatal("unexpected PUT revision")
					}
				}
				req, err := http.NewRequestWithContext(t.Context(), method, target.String(), bytes.NewReader(input))
				if err != nil {
					t.Fatal("prepare profile write")
				}
				if method == http.MethodPut {
					req.Header.Set("Content-Type", "application/json")
				} else if test.value != "" {
					req.Header.Set("If-Match", strconv.Quote(test.value))
				}
				token, err := client.generateAdminToken(target)
				if err != nil {
					t.Fatal("authorize profile write")
				}
				req.Header.Set("Authorization", token)
				resp, err := client.client.Do(req)
				if err != nil {
					t.Fatal("admin request did not reach the server")
				}
				var problem *AdminClientError
				responseErr := readAdminError(resp.Body)
				if resp.StatusCode != http.StatusConflict || !errors.As(responseErr, &problem) ||
					problem.Type != admin.ErrorConflictType.String() || !strings.Contains(problem.Message, "revision") {
					t.Fatalf("expected revision conflict, got HTTP %d", resp.StatusCode)
				}
				got, err := client.GetProvisioner(WithProvisionerName(current.Name))
				if err != nil || !proto.Equal(got, current) {
					t.Fatal("rejected write changed the stored provisioner or revision")
				}
				t.Log("HTTP 409 revision conflict, authenticated read unchanged")
			}) {
				t.FailNow()
			}
		}
	}
}

func startProfileCA(t *testing.T, server string, hc *http.Client, url string, args ...string) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, server, args...)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := func() { cancel(); <-done; hc.CloseIdleConnections() }
	// Same supervision window as TestAdminRemoteManagementIntegration.
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			cancel()
			t.Fatalf("server exited during startup: %v", err)
		default:
		}
		res, err := hc.Get(url + "/health")
		if err == nil {
			if err := res.Body.Close(); err != nil {
				stop()
				t.Fatal(err)
			}
			if res.StatusCode == http.StatusOK {
				return stop
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	t.Fatal("server readiness deadline")
	return nil
}
