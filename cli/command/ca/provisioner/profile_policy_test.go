// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package provisioner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
)

const examplePolicy = `{"kemEnrollment":{"allowedMethods":["acme-pop-01"],"defaultMethod":"acme-pop-01","requireCryptographicProof":true},"kemPolicy":{"allowedProfiles":["ML-KEM-768"],"requireCompositeSubject":false,"requireCompositeIssuer":false,"allowAlgorithmFallback":false}}`

func TestProfileFileLifecycle(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "ca.json")
	policy := filepath.Join(dir, "policy.json")
	write := func(path, data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(cfg, `{"authority":{"provisioners":[{"type":"ACME","name":"baseline"}]}}`)
	write(policy, examplePolicy)
	run := func(ok bool, args ...string) {
		t.Helper()
		app := cli.NewApp()
		app.Commands = []cli.Command{Command()}
		app.ExitErrHandler = func(*cli.Context, error) {}
		argv := []string{"bigfoot", "provisioner", args[0], "--ca-config", cfg}
		err := app.Run(append(argv, args[1:]...))
		if (err == nil) != ok {
			t.Fatalf("%s: success=%t, error=%v", args[0], ok, err)
		}
	}
	load := func() *caConfigClient {
		t.Helper()
		client, err := openConfigClient(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return client
	}
	run(true, "add", "--type", "ACME", "--kem-policy", policy, "proof")
	run(true, "list")
	stale := load()
	selected := ca.WithProvisionerName("proof")
	p, err := stale.GetProvisioner(selected)
	if err != nil || p.GetDetails().GetACME().GetKemEnrollment().GetDefaultMethod() != "acme-pop-01" {
		t.Fatalf("policy not persisted: %v", err)
	}
	write(policy, strings.ReplaceAll(examplePolicy, "ML-KEM-768", "ML-KEM-1024"))
	run(true, "update", "--kem-policy", policy, "proof")
	if err := stale.UpdateProvisioner("proof", p); err == nil {
		t.Fatal("stale writer accepted")
	}
	run(true, "update", "--disable-renewal=true", "proof")
	run(false, "update", "--disable-renewal=false", "--reset-disable-renewal", "proof")
	run(false, "update", "--reset-disable-renewal=false", "proof")
	run(true, "update", "--force-cn", "proof")
	checkOverride := func(want *bool) {
		t.Helper()
		got, err := load().GetProvisioner(selected)
		if err != nil {
			t.Fatal(err)
		}
		var value *bool
		if got.Claims != nil {
			value = got.Claims.DisableRenewal
		}
		if (value == nil) != (want == nil) || (want != nil && *want != *value) {
			t.Fatal("unexpected renewal override after reopening local configuration")
		}
	}
	checkOverride(new(true))
	run(true, "update", "--disable-renewal=false", "proof")
	checkOverride(new(false))
	run(true, "update", "--reset-disable-renewal", "proof")
	checkOverride(nil)
	p, err = load().GetProvisioner(selected)
	if err != nil || !p.GetDetails().GetACME().GetForceCn() || p.GetDetails().GetACME().GetKemPolicy().GetAllowedProfiles()[0] != "ML-KEM-1024" {
		t.Fatalf("updated policy lost: %v", err)
	}
	for _, bad := range []string{
		`{}`, `{"kemEnrollment":null,"kemPolicy":{}}`, strings.Replace(examplePolicy, "false", "true", 1),
		strings.Replace(examplePolicy, "kemEnrollment", `kemEnrollment":{},"kemEnrollment`, 1),
		strings.Replace(examplePolicy, "ML-KEM-768", "unknown", 1), strings.Repeat(" ", maxPolicyBytes+1),
	} {
		write(policy, bad)
		run(false, "update", "--kem-policy", policy, "proof")
	}
	write(policy, examplePolicy)
	run(false, "update", "--kem-policy", policy, "--disable-kem", "proof")
	run(true, "update", "--disable-kem", "proof")
	p, err = load().GetProvisioner(selected)
	if err != nil || p.GetDetails().GetACME().GetKemEnrollment() != nil || p.GetDetails().GetACME().GetKemPolicy() != nil {
		t.Fatalf("disable not durable: %v", err)
	}
	run(false, "update", "--disable-kem", "proof")
	run(true, "remove", "proof")
	if _, err := load().GetProvisioner(selected); err == nil {
		t.Fatal("removed provisioner persisted")
	}
	// A classic CA can opt into a composite subject. Reject a KEM name
	// in the signing list and check that the previous policy survives.
	write(policy, `{"allowedProfiles":["id-MLDSA44-Ed25519-SHA512"]}`)
	run(true, "update", "--signature-policy", policy, "baseline")
	write(policy, `{"allowedProfiles":["ML-KEM-768"]}`)
	run(false, "update", "--signature-policy", policy, "baseline")
	classic, err := load().GetProvisioner(ca.WithProvisionerName("baseline"))
	if err != nil {
		t.Fatal(err)
	}
	profiles := classic.GetDetails().GetACME().GetSignaturePolicy().GetAllowedProfiles()
	if len(profiles) != 1 || profiles[0] != "id-MLDSA44-Ed25519-SHA512" {
		t.Fatalf("classic issuer subject policy changed after refusal: %v", profiles)
	}
	write(policy, `{"allowedProfiles":["id-MLDSA44-Ed25519-SHA512"]}`)
	write(cfg, `{"authority":{"x509Profile":"id-MLDSA44-Ed25519-SHA512","provisioners":[{"type":"ACME","name":"baseline"}]}}`)
	run(true, "update", "--signature-policy", policy, "baseline")
	baseline, err := load().GetProvisioner(ca.WithProvisionerName("baseline"))
	if err != nil || len(baseline.GetDetails().GetACME().GetSignaturePolicy().GetAllowedProfiles()) != 1 {
		t.Fatalf("signature profile lost: %v", err)
	}
	write(policy, `{"allowedProfiles":["ECDSA","RSA"],"allowedOperations":["issue","revoke"],"allowedKeyUsages":["digitalSignature"],"allowedRSABits":[3072],"allowedECDSACurves":["P-256"],"allowedExtendedKeyUsages":["serverAuth"]}`)
	// The built-in leaf carries both EKUs, so the client must first
	// reject a server-only ceiling. Pair it with a compatible template.
	run(false, "update", "--signature-policy", policy, "baseline")
	tpl := filepath.Join(dir, "server.tpl")
	write(tpl, `{"subject":{{ toJson .Subject }},"sans":{{ toJson .SANs }},"keyUsage":["digitalSignature"],"extKeyUsage":["serverAuth"]}`)
	run(true, "update", "--x509-template", tpl, "--signature-policy", policy, "baseline")
	write(policy, `{"allowedOperations":["issue"]}`)
	run(true, "update", "--signature-policy", policy, "baseline")
	write(policy, `{"allowedOperations":[]}`)
	run(false, "update", "--signature-policy", policy, "baseline")
	current, err := load().GetProvisioner(ca.WithProvisionerName("baseline"))
	if err != nil {
		t.Fatal(err)
	}
	sig := current.GetDetails().GetACME().GetSignaturePolicy()
	if len(sig.GetAllowedProfiles()) != 2 || len(sig.GetAllowedOperations().GetValues()) != 1 ||
		len(sig.GetAllowedKeyUsages().GetValues()) != 1 || len(sig.GetAllowedExtendedKeyUsages().GetValues()) != 1 ||
		len(sig.GetAllowedRsaBits().GetValues()) != 1 || len(sig.GetAllowedEcdsaCurves().GetValues()) != 1 {
		t.Fatal("partial update lost restrictions")
	}
	run(true, "list")
	run(true, "update", "--disable-signature-policy", "baseline")
	run(false, "update", "--disable-signature-policy", "baseline")
}
