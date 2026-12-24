// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// Set the process-wide HTTP-01 override before starting the ACME handler.
// The CLI owns the listener. Drain all requests before restoring the port.
func prepareMTCChallengeListener(t *testing.T, ca *CA) string {
	t.Helper()
	if os.Getenv("BIGFOOT_MTC_CLI_BIN") == "" {
		return ""
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().(*net.TCPAddr)
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	previousPort := acme.InsecurePortHTTP01
	acme.InsecurePortHTTP01 = addr.Port
	t.Cleanup(func() {
		if err := ca.Stop(); err != nil {
			t.Error(err)
		}
		acme.InsecurePortHTTP01 = previousPort
	})
	return addr.String()
}

// The CLI process uses a real ACME account, HTTP-01 listener, CA, journal,
// guard, mirror and proof validator configured by the calling test.
func exerciseMTCClientLifecycleCLI(t *testing.T, dir string, ca *CA,
	client *ACMEClient, rootPath, challengeAddress string, policy, previousDER []byte,
	previousKey ed25519.PrivateKey,
) {
	t.Helper()
	cliPath := os.Getenv("BIGFOOT_MTC_CLI_BIN")
	if cliPath == "" {
		t.Log("NOT RUN: set BIGFOOT_MTC_CLI_BIN for the real lifecycle CLI cycle")
		return
	}
	accountKey, err := json.Marshal(client.Key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(accountKey)
	keyBlock, err := pemutil.Serialize(previousKey,
		pemutil.WithPassword([]byte("password")))
	if err != nil {
		t.Fatal(err)
	}
	cliDir := filepath.Join(dir, "lifecycle-cli")
	if err := os.Mkdir(cliDir, 0700); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"account.json": accountKey,
		"previous.der": previousDER,
		"previous.key": pem.EncodeToMemory(keyBlock),
		"password.txt": []byte("password"),
		"policy.json":  policy,
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(cliDir, name), data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	oldLeaf, err := x509.ParseCertificate(previousDER)
	if err != nil {
		t.Fatal(err)
	}
	acmeDB := acme.MustDatabaseFromContext(ca.srv.BaseContext(nil))
	initialCSR, err := x509.CreateCertificateRequest(rand.Reader,
		&x509.CertificateRequest{
			Subject:     pkix.Name{CommonName: "127.0.0.1"},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}, previousKey)
	if err != nil {
		t.Fatal(err)
	}
	initialCSRPath := filepath.Join(cliDir, "initial.csr")
	initialReceiptPath := filepath.Join(cliDir, "initial.json")
	if err := os.WriteFile(initialCSRPath, initialCSR, 0600); err != nil {
		t.Fatal(err)
	}
	initialArgs := []string{"certificate", "issue-mtc",
		client.dirLoc, filepath.Join(cliDir, "account.json"),
		initialCSRPath, initialReceiptPath,
		"--root", rootPath,
		"--http-listen", challengeAddress,
	}
	initialCommand := exec.Command(cliPath, initialArgs...)
	initialCommand.Env = append(os.Environ(),
		"BIGFOOTPATH="+filepath.Join(cliDir, "profile-initial"))
	if output, err := initialCommand.CombinedOutput(); err != nil {
		t.Fatalf("real initial MTC ACME CLI issue: %v: %s", err, output)
	}
	initialReceipt, err := os.ReadFile(initialReceiptPath)
	if err != nil {
		t.Fatal(err)
	}
	var first struct {
		OrderURL string `json:"orderURL"`
	}
	if err := json.Unmarshal(initialReceipt, &first); err != nil ||
		first.OrderURL == "" {
		t.Fatalf("invalid initial MTC CLI receipt: %v", err)
	}
	initialDeadline := time.Now().Add(10 * time.Second)
	initialValid := false
	for time.Now().Before(initialDeadline) {
		order, err := acmeDB.GetOrder(context.Background(), path.Base(first.OrderURL))
		if err != nil {
			t.Fatal(err)
		}
		if order.Status == acme.StatusValid {
			issued, err := acmeDB.GetCertificate(context.Background(), order.CertificateID)
			if err != nil || issued.Leaf == nil ||
				issued.Leaf.SerialNumber.Cmp(oldLeaf.SerialNumber) == 0 {
				t.Fatalf("initial MTC CLI certificate is unavailable: %v", err)
			}
			previousDER = issued.Leaf.Raw
			oldLeaf = issued.Leaf
			initialValid = true
			break
		}
		if order.Status == acme.StatusInvalid {
			t.Fatalf("initial MTC CLI order became invalid: %+v", order)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !initialValid {
		t.Fatal("initial MTC CLI order did not become valid")
	}
	if err := os.WriteFile(filepath.Join(cliDir, "previous.der"),
		previousDER, 0600); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"renew", "rekey"} {
		t.Run("CLI-"+operation, func(t *testing.T) {
			signer := previousKey
			if operation == "rekey" {
				_, signer, err = ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
			}
			csrDER, err := x509.CreateCertificateRequest(rand.Reader,
				&x509.CertificateRequest{
					Subject:        oldLeaf.Subject,
					IPAddresses:    oldLeaf.IPAddresses,
					DNSNames:       oldLeaf.DNSNames,
					EmailAddresses: oldLeaf.EmailAddresses,
					URIs:           oldLeaf.URIs,
				}, signer)
			if err != nil {
				t.Fatal(err)
			}
			csrPath := filepath.Join(cliDir, operation+".csr")
			receiptPath := filepath.Join(cliDir, operation+".json")
			if err := os.WriteFile(csrPath, csrDER, 0600); err != nil {
				t.Fatal(err)
			}
			args := []string{"certificate", "issue-mtc",
				client.dirLoc, filepath.Join(cliDir, "account.json"),
				csrPath, receiptPath,
				"--root", rootPath,
				"--lifecycle-operation", operation,
				"--proof-lifetime", "60s",
				"--previous-certificate", filepath.Join(cliDir, "previous.der"),
				"--previous-key", filepath.Join(cliDir, "previous.key"),
				"--previous-key-password-file", filepath.Join(cliDir, "password.txt"),
				"--trust-policy", filepath.Join(cliDir, "policy.json"),
				"--http-listen", challengeAddress,
			}
			command := exec.Command(cliPath, args...)
			command.Env = append(os.Environ(),
				"BIGFOOTPATH="+filepath.Join(cliDir, "profile-"+operation))
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("real MTC %s CLI cycle: %v: %s", operation, err, output)
			}
			receiptBytes, err := os.ReadFile(receiptPath)
			if err != nil {
				t.Fatal(err)
			}
			var receipt struct {
				OrderURL string `json:"orderURL"`
			}
			if err := json.Unmarshal(receiptBytes, &receipt); err != nil ||
				receipt.OrderURL == "" {
				t.Fatalf("invalid MTC %s CLI receipt: %v", operation, err)
			}
			deadline := time.Now().Add(10 * time.Second)
			var order *acme.Order
			for time.Now().Before(deadline) {
				order, err = acmeDB.GetOrder(context.Background(),
					path.Base(receipt.OrderURL))
				if err != nil {
					t.Fatal(err)
				}
				if order.Status == acme.StatusValid {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if order == nil || order.Status != acme.StatusValid ||
				order.MTCLifecycle == nil || order.MTCLifecycle.Operation != operation {
				t.Fatalf("MTC %s CLI order was not valid: %+v", operation, order)
			}
			issued, err := acmeDB.GetCertificate(context.Background(),
				order.CertificateID)
			if err != nil || issued.Leaf == nil ||
				issued.Leaf.SerialNumber.Cmp(oldLeaf.SerialNumber) == 0 {
				t.Fatalf("MTC %s CLI certificate was not new: %v", operation, err)
			}
			if _, err := ca.mtc.gate.VerifyMTCLifecyclePrevious(
				context.Background(), issued.Leaf.Raw); err != nil {
				t.Fatalf("MTC %s CLI result is not trusted: %v", operation, err)
			}
			previousDER = issued.Leaf.Raw
			oldLeaf = issued.Leaf
			if err := os.WriteFile(filepath.Join(cliDir, "previous.der"),
				previousDER, 0600); err != nil {
				t.Fatal(err)
			}
		})
	}
}
