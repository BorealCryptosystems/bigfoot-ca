//go:build cgo && softhsm2

package pkcs11

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/ThalesGroup/crypto11"
	"github.com/miekg/pkcs11"
)

var softHSM2Once sync.Once

// mustPKCS11 uses a caller-provided SoftHSM module and an isolated test token.
// The runner owns token initialization and removal; no token or PIN is assumed.
func mustPKCS11(t TBTesting) *PKCS11 {
	t.Helper()
	testModule = "SoftHSM2"
	path := os.Getenv("BIGFOOT_PKCS11_TEST_MODULE")
	label := os.Getenv("BIGFOOT_PKCS11_TEST_TOKEN")
	pin := os.Getenv("BIGFOOT_PKCS11_TEST_PIN")
	if path == "" || label == "" || pin == "" {
		t.Fatalf("SoftHSM2 tests require BIGFOOT_PKCS11_TEST_MODULE, BIGFOOT_PKCS11_TEST_TOKEN and BIGFOOT_PKCS11_TEST_PIN")
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		t.Fatalf("SoftHSM2 test module is not a regular file")
	}
	p11, err := crypto11.Configure(&crypto11.Config{
		Path:       path,
		TokenLabel: label,
		Pin:        pin,
	})
	if err != nil {
		t.Fatalf("failed to configure SoftHSM2: %s", strings.ReplaceAll(err.Error(), pin, "[REDACTED]"))
	}

	k := &PKCS11{
		p11: p11,
	}

	// A fresh token is prepared by the runner, so no prior objects are removed.
	softHSM2Once.Do(func() {
		setup(t, k)
	})

	return k
}

// This checks refusal at the real module boundary, rather than at a Cryptoki
// double. SoftHSM v2.40 cannot provide the PKCS #11 v3.2 PQ profiles.
func TestSoftHSMRejectsUnavailablePQProfiles(t *testing.T) {
	module := os.Getenv("BIGFOOT_PKCS11_TEST_MODULE")
	label := os.Getenv("BIGFOOT_PKCS11_TEST_TOKEN")
	pin := os.Getenv("BIGFOOT_PKCS11_TEST_PIN")
	if module == "" || label == "" || pin == "" {
		t.Fatal("SoftHSM module, token and PIN are required")
	}
	moduleBytes, err := os.ReadFile(module)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(moduleBytes)
	manager, err := New(context.Background(), apiv1.Options{
		URI: "pkcs11:module-path=" + module + ";module-sha256=" +
			hex.EncodeToString(digest[:]) + ";token=" + label + ";sign-timeout=30s",
		Pin: pin,
	})
	if err != nil {
		t.Fatalf("SoftHSM initialization failed: %s", strings.ReplaceAll(err.Error(), pin, "[REDACTED]"))
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Error(err)
		}
	})

	ctx := pkcs11.New(module)
	if ctx == nil {
		t.Fatal("SoftHSM module unavailable")
	}
	defer ctx.Destroy()
	info, err := ctx.GetInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info.CryptokiVersion.Major != 2 || info.CryptokiVersion.Minor != 40 {
		t.Skipf("Cryptoki %d.%d requires separate qualification", info.CryptokiVersion.Major,
			info.CryptokiVersion.Minor)
	}
	keyName := "pkcs11:id=7065;object=classical-pinned"
	created, err := manager.CreateKey(&apiv1.CreateKeyRequest{
		Name: keyName, SignatureAlgorithm: apiv1.ECDSAWithSHA256,
	})
	if err != nil || created == nil {
		t.Fatalf("pinned classical key creation failed: %v", err)
	}
	signer, err := manager.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: keyName})
	if err != nil {
		t.Fatal(err)
	}
	public, ok := created.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatal("classical key is not ECDSA")
	}
	challenge := sha256.Sum256([]byte("pinned classical SoftHSM key"))
	signature, err := signer.Sign(rand.Reader, challenge[:], crypto.SHA256)
	if err != nil || !ecdsa.VerifyASN1(public, challenge[:], signature) {
		t.Fatalf("pinned classical signature failed: %v", err)
	}

	profiles := []string{"Ed25519"}
	if mldsa.Supported {
		profiles = append(profiles, "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
	}
	for _, profile := range slhdsa.Profiles() {
		profiles = append(profiles, profile.String())
	}
	for _, profile := range profiles {
		t.Run(profile, func(t *testing.T) {
			name := "pkcs11:id=7063;object=unavailable-" + profile
			algorithm := apiv1.UnspecifiedSignAlgorithm
			if profile == "Ed25519" {
				algorithm = apiv1.PureEd25519
			}
			created, err := manager.CreateKey(&apiv1.CreateKeyRequest{
				Name: name, SignatureProfile: profile, SignatureAlgorithm: algorithm,
			})
			if created != nil || err == nil || !strings.Contains(err.Error(), "v3.2 module is required") {
				t.Fatalf("unsupported profile did not fail at Cryptoki version check: response=%v error=%v", created, err)
			}
			if public, err := manager.GetPublicKey(&apiv1.GetPublicKeyRequest{
				Name: name, SignatureProfile: profile,
			}); public != nil || err == nil {
				t.Fatalf("unsupported profile returned a public key: %v", err)
			}
			if signer, err := manager.CreateSigner(&apiv1.CreateSignerRequest{
				SigningKey: name, SignatureProfile: profile,
			}); signer != nil || err == nil {
				t.Fatalf("unsupported profile returned a signer: %v", err)
			}
		})
	}
}
