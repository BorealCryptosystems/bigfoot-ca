package cautils

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// The lifecycle fixture owns a real provisioner and two distinct accounts.
// Never disable the account used for the remaining lifecycle cases.
func checkMaintenanceCommands(t *testing.T, binary string, common, trusted []string, cert, key string) {
	t.Helper()
	run := func(ok bool, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), binary, append([]string{"ca", "acme"}, args...)...)
		out, err := cmd.Output()
		if (err == nil) != ok {
			if exit, yes := err.(*exec.ExitError); yes {
				t.Fatalf("%s %s: %v %.240s", args[0], args[1], err, exit.Stderr)
			}
			t.Fatalf("unexpected result of %s %s", args[0], args[1])
		}
		return out
	}
	invoke := func(ok bool, files []string, category, op string, args ...string) []byte {
		t.Helper()
		command := append([]string{category, op}, files...)
		return run(ok, append(command, args...)...)
	}
	// Both the certificate and reference were installed by the real client.
	var snapshot struct {
		Status         string
		Authorizations []string
		Certificate    string
	}
	data := invoke(true, common, "order", "show", "--order-file", cert+".order")
	if json.Unmarshal(data, &snapshot) != nil || snapshot.Status != "valid" || len(snapshot.Authorizations) == 0 || snapshot.Certificate == "" {
		t.Fatal("incomplete order")
	}
	data = invoke(true, common, "order", "list")
	var orders struct{ Orders []string }
	if json.Unmarshal(data, &orders) != nil || orders.Orders == nil {
		t.Fatal("invalid order list")
	}
	for _, url := range snapshot.Authorizations {
		if !bytes.Contains(invoke(true, common, "authorization", "show", url), []byte("valid")) {
			t.Fatal("authorization is not valid")
		}
	}
	invoke(true, trusted, "order", "retrieve", "--order-file", cert+".order", "--provisioner", "pop-acme", "--kty", "ML-KEM-512", "127.0.0.1", cert+".again", key)
	original, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	restored, err := os.ReadFile(cert + ".again")
	if err != nil || !bytes.Equal(original, restored) {
		t.Fatal("retrieved chain differs")
	}
	var ari struct {
		Available bool
		CertID    string
		NextCheck time.Time
	}
	leaf, err := readKEMCertificateBundle(cert)
	if err != nil {
		t.Fatal(err)
	}
	id, err := acme.ARIIdentifier(leaf[0])
	if err != nil {
		t.Fatal(err)
	}
	response := run(true, "renewal-info", "--json", "--acme", common[1], "--root", common[3], cert)
	if json.Unmarshal(response, &ari) != nil || !ari.Available || ari.CertID != id || ari.NextCheck.IsZero() {
		t.Fatal("incorrect ARI result")
	}
	second := append([]string(nil), common...)
	second[5] = filepath.Join(t.TempDir(), "other.jwe")
	_, err = OpenOrCreateKEMACMEAccount(second[1], second[5], second[7], jose.ES256, nil, ca.WithNoDefaultIdentity(), ca.WithRootFile(second[3]))
	if err != nil {
		t.Fatal(err)
	}
	invoke(false, second, "order", "show", "--order-file", cert+".order")
	invoke(false, second, "authorization", "deactivate", snapshot.Authorizations[0])
	invoke(true, second, "account", "update", "--contact", "mailto:ops@example.test")
	if !bytes.Contains(invoke(true, second, "account", "show"), []byte("ops@example.test")) {
		t.Fatal("missing contact update")
	}
	next := second[5] + ".next"
	invoke(true, second, "account", "rotate-key", "--new-account-file", next)
	invoke(false, second, "account", "show")
	second[5] = next
	invoke(true, second, "account", "show")
	if !bytes.Contains(invoke(true, second, "account", "deactivate"), []byte("deactivated")) {
		t.Fatal("deactivation not confirmed")
	}
}
