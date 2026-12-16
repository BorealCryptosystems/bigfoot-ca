//go:build go1.27

package softkms_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	kmsbinding "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type mldsaKMSCase struct {
	name      string
	params    mldsa.Parameters
	algorithm apiv1.SignatureAlgorithm
	oid       asn1.ObjectIdentifier
	t0Start   int
	expanded  func(*[32]byte) []byte
}

func mldsaKMSCases() []mldsaKMSCase {
	return []mldsaKMSCase{
		{
			name:      "44",
			params:    mldsa.MLDSA44(),
			algorithm: apiv1.MLDSA44,
			oid:       asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
			t0Start:   128 + 256*8*3/8,
			expanded: func(seed *[32]byte) []byte {
				_, key := mldsa44.NewKeyFromSeed(seed)
				return key.Bytes()
			},
		},
		{
			name:      "65",
			params:    mldsa.MLDSA65(),
			algorithm: apiv1.MLDSA65,
			oid:       asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
			t0Start:   128 + 256*11*4/8,
			expanded: func(seed *[32]byte) []byte {
				_, key := mldsa65.NewKeyFromSeed(seed)
				return key.Bytes()
			},
		},
		{
			name:      "87",
			params:    mldsa.MLDSA87(),
			algorithm: apiv1.MLDSA87,
			oid:       asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19},
			t0Start:   128 + 256*15*3/8,
			expanded: func(seed *[32]byte) []byte {
				_, key := mldsa87.NewKeyFromSeed(seed)
				return key.Bytes()
			},
		},
	}
}

func TestMLDSASoftKMSLifecycle(t *testing.T) {
	kms, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer kms.Close()

	allCases := mldsaKMSCases()
	for caseIndex, tc := range allCases {
		t.Run(tc.name, func(t *testing.T) {
			generated, err := kms.CreateKey(&apiv1.CreateKeyRequest{SignatureAlgorithm: tc.algorithm})
			if err != nil {
				t.Fatal(err)
			}
			generatedSigner, ok := generated.PrivateKey.(crypto.Signer)
			if !ok || keyutil.VerifyPair(generated.PublicKey, generatedSigner) != nil {
				t.Fatal("CreateKey did not return a matching signer and public key")
			}
			verifyMLDSASignature(t, generatedSigner, generated.PublicKey)
			generatedPath := filepath.Join(t.TempDir(), "generated-key.pem")
			if _, err := pemutil.Serialize(generated.PrivateKey,
				pemutil.WithPKCS8(true), pemutil.ToFile(generatedPath, 0o600)); err != nil {
				t.Fatal(err)
			}
			reopened, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: generatedPath})
			if err != nil || keyutil.VerifyPair(generated.PublicKey, reopened) != nil {
				t.Fatalf("generated key changed identity after persistence: %v", err)
			}
			verifyMLDSASignature(t, reopened, generated.PublicKey)
			boundGenerated, err := kmsbinding.CreateSignerForPublicKey(kms,
				&apiv1.CreateSignerRequest{SigningKey: generatedPath}, generated.PublicKey)
			if err != nil {
				t.Fatalf("generated key binding failed: %v", err)
			}
			verifyMLDSASignature(t, boundGenerated, generated.PublicKey)

			var seed [32]byte
			if _, err := rand.Read(seed[:]); err != nil {
				t.Fatal(err)
			}
			expected, err := mldsa.NewPrivateKey(tc.params, seed[:])
			if err != nil {
				t.Fatal(err)
			}
			expanded := tc.expanded(&seed)
			seedDER, err := x509.MarshalPKCS8PrivateKey(expected)
			if err != nil {
				t.Fatal(err)
			}
			expandedDER := marshalMLDSAKMSForm(t, tc.oid, expanded)
			bothChoice, err := asn1.Marshal(struct {
				Seed     []byte
				Expanded []byte
			}{seed[:], expanded})
			if err != nil {
				t.Fatal(err)
			}
			bothDER := marshalMLDSAKMSPrivateInfo(t, tc.oid, bothChoice)

			for _, form := range []struct {
				name string
				der  []byte
			}{
				{"seed", seedDER},
				{"expandedKey", expandedDER},
				{"both", bothDER},
			} {
				t.Run(form.name, func(t *testing.T) {
					plain := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: form.der})
					path := filepath.Join(t.TempDir(), "signing-key.pem")
					if err := os.WriteFile(path, plain, 0o600); err != nil {
						t.Fatal(err)
					}
					fromFile, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: path})
					if err != nil || keyutil.VerifyPair(expected.Public(), fromFile) != nil {
						t.Fatalf("file import changed public identity: %v", err)
					}
					fromPEM, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKeyPEM: plain})
					if err != nil || keyutil.VerifyPair(expected.Public(), fromPEM) != nil {
						t.Fatalf("PEM import changed public identity: %v", err)
					}
					public, err := kms.GetPublicKey(&apiv1.GetPublicKeyRequest{Name: path})
					if err != nil || !keyutil.Equal(expected.Public(), public) {
						t.Fatalf("GetPublicKey changed identity: %v", err)
					}
					verifyMLDSASignature(t, fromFile, expected.Public())
					bound, err := kmsbinding.CreateSignerForPublicKey(kms,
						&apiv1.CreateSignerRequest{SigningKey: path}, expected.Public())
					if err != nil {
						t.Fatalf("file key binding failed: %v", err)
					}
					verifyMLDSASignature(t, bound, expected.Public())

					password := make([]byte, 32)
					if _, err := rand.Read(password); err != nil {
						t.Fatal(err)
					}
					encrypted, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, form.der, password, pemutil.DefaultEncCipher)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, pem.EncodeToMemory(encrypted), 0o600); err != nil {
						t.Fatal(err)
					}
					decrypted, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: path, Password: password})
					if err != nil || keyutil.VerifyPair(expected.Public(), decrypted) != nil {
						t.Fatalf("encrypted file import changed public identity: %v", err)
					}
					verifyMLDSASignature(t, decrypted, expected.Public())
					wrong := bytes.Clone(password)
					wrong[0] ^= 1
					if _, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: path, Password: wrong}); err == nil {
						t.Fatal("wrong password accepted")
					} else {
						assertNoPasswordEcho(t, err, wrong)
					}
					if signer, err := kmsbinding.CreateSignerForPublicKey(kms,
						&apiv1.CreateSignerRequest{SigningKey: path, Password: wrong}, expected.Public()); err == nil || signer != nil {
						t.Fatal("wrong password escaped the KMS binding")
					} else {
						assertNoPasswordEcho(t, err, wrong)
					}
					verifyMLDSAInNewProcess(t, path, password, expected.Public())
				})
			}
			t.Run("changed-seed-oid", func(t *testing.T) {
				var info struct {
					Version    int
					Algorithm  pkix.AlgorithmIdentifier
					PrivateKey []byte
				}
				rest, err := asn1.Unmarshal(seedDER, &info)
				if err != nil || len(rest) != 0 {
					t.Fatal("cannot parse seed envelope")
				}
				info.Algorithm.Algorithm = allCases[(caseIndex+1)%len(allCases)].oid
				changed, err := asn1.Marshal(info)
				if err != nil {
					t.Fatal(err)
				}
				changedPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: changed})
				signer, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKeyPEM: changedPEM})
				if err != nil {
					t.Fatalf("changed OID should form a different valid key: %v", err)
				}
				if keyutil.VerifyPair(expected.Public(), signer) == nil {
					t.Fatal("changed OID escaped the key identity check")
				}
				if _, err := kmsbinding.CreateSignerForPublicKey(kms,
					&apiv1.CreateSignerRequest{SigningKeyPEM: changedPEM}, expected.Public()); err == nil {
					t.Fatal("changed OID escaped the KMS binding")
				}
			})

			t.Run("inconsistent-t0", func(t *testing.T) {
				changed := bytes.Clone(expanded)
				changed[tc.t0Start] ^= 1
				malformed := pem.EncodeToMemory(&pem.Block{
					Type:  "PRIVATE KEY",
					Bytes: marshalMLDSAKMSForm(t, tc.oid, changed),
				})
				if _, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKeyPEM: malformed}); err == nil {
					t.Fatal("KMS accepted an inconsistent expanded key")
				}
			})
			wrongKey, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				t.Fatal(err)
			}
			if keyutil.VerifyPair(wrongKey.Public(), expected) == nil {
				t.Fatal("mismatched issuer key accepted")
			}
			unverifiedSigner, err := kms.CreateSigner(&apiv1.CreateSignerRequest{Signer: wrongKey})
			if err != nil || keyutil.VerifyPair(expected.Public(), unverifiedSigner) == nil {
				t.Fatal("direct signer bypassed the issuer identity check")
			}
			if _, err := kmsbinding.CreateSignerForPublicKey(kms,
				&apiv1.CreateSignerRequest{Signer: wrongKey}, expected.Public()); err == nil {
				t.Fatal("direct signer escaped the KMS binding")
			}
			if _, err := kmsbinding.CreateSignerForPublicKey(kms,
				&apiv1.CreateSignerRequest{Signer: failingMLDSASigner{Signer: expected}}, expected.Public()); err == nil {
				t.Fatal("signer unable to sign escaped the KMS binding")
			}
		})
	}
}

func TestMLDSASoftKMSRefusals(t *testing.T) {
	kms, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer kms.Close()
	missing := filepath.Join(t.TempDir(), "absent.pem")
	if _, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: missing}); err == nil {
		t.Fatal("missing key file accepted")
	}
	malformed := filepath.Join(t.TempDir(), "malformed.pem")
	if err := os.WriteFile(malformed, []byte("invalid PEM"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: malformed}); err == nil {
		t.Fatal("malformed PEM accepted")
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	var missingManager *softkms.SoftKMS
	var missingExpected *mldsa.PublicKey
	for _, input := range []struct {
		name     string
		manager  kmsbinding.KeyManager
		request  *apiv1.CreateSignerRequest
		expected crypto.PublicKey
	}{
		{"manager", missingManager, &apiv1.CreateSignerRequest{Signer: key}, key.Public()},
		{"request", kms, nil, key.Public()},
		{"expected", kms, &apiv1.CreateSignerRequest{Signer: key}, missingExpected},
	} {
		t.Run("missing-"+input.name, func(t *testing.T) {
			if _, err := kmsbinding.CreateSignerForPublicKey(input.manager, input.request, input.expected); err == nil {
				t.Fatal("missing binding input accepted")
			}
		})
	}
	publicDER, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
	if _, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKeyPEM: publicPEM}); err == nil {
		t.Fatal("public-only PEM accepted as signer")
	}
	var missingSigner *mldsa.PrivateKey
	for _, input := range []struct {
		name    string
		request *apiv1.CreateSignerRequest
	}{
		{"missing-file", &apiv1.CreateSignerRequest{SigningKey: missing}},
		{"malformed-pem", &apiv1.CreateSignerRequest{SigningKey: malformed}},
		{"public-only", &apiv1.CreateSignerRequest{SigningKeyPEM: publicPEM}},
		{"typed-nil-signer", &apiv1.CreateSignerRequest{Signer: missingSigner}},
	} {
		t.Run("binding-"+input.name, func(t *testing.T) {
			if signer, err := kmsbinding.CreateSignerForPublicKey(kms, input.request, key.Public()); err == nil || signer != nil {
				t.Fatal("invalid signer escaped the KMS binding")
			}
		})
	}
	for _, algorithm := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		for _, provider := range []string{"cloudkms", "awskms", "azurekms", "pkcs11", "yubikey", "tpmkms", "sshagentkms", "capi", "mackms", "kms"} {
			err := capability.CheckKeyGeneration(algorithm, provider)
			var unavailable *capability.Error
			if !errors.As(err, &unavailable) || unavailable.Code != capability.ProviderUnknownCode {
				t.Fatalf("provider %s was not refused before use", provider)
			}
		}
	}
}

func marshalMLDSAKMSForm(t *testing.T, oid asn1.ObjectIdentifier, expanded []byte) []byte {
	t.Helper()
	choice, err := asn1.Marshal(expanded)
	if err != nil {
		t.Fatal(err)
	}
	return marshalMLDSAKMSPrivateInfo(t, oid, choice)
}

func marshalMLDSAKMSPrivateInfo(t *testing.T, oid asn1.ObjectIdentifier, choice []byte) []byte {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{Algorithm: pkix.AlgorithmIdentifier{Algorithm: oid}, PrivateKey: choice})
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func verifyMLDSASignature(t *testing.T, signer crypto.Signer, public crypto.PublicKey) {
	t.Helper()
	message := []byte("bigfoot-ca KMS lifecycle")
	signature, err := signer.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	key, ok := public.(*mldsa.PublicKey)
	if !ok || mldsa.Verify(key, message, signature, nil) != nil {
		t.Fatal("signature failed verification")
	}
}

type failingMLDSASigner struct {
	crypto.Signer
}

func (failingMLDSASigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signing failed")
}

func assertNoPasswordEcho(t *testing.T, err error, password []byte) {
	t.Helper()
	if len(password) != 0 && strings.Contains(err.Error(), string(password)) {
		t.Fatal("KMS error echoed the password")
	}
}

func verifyMLDSAInNewProcess(t *testing.T, path string, password []byte, public crypto.PublicKey) {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	command := exec.Command(binary, "-test.run=^TestMLDSASoftKMSChild$")
	command.Env = append(os.Environ(), "BIGFOOT_KMS_TEST_CHILD=1", "BIGFOOT_KMS_TEST_KEY_PATH="+path)
	command.Stdin = bytes.NewReader(password)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("subprocess signing failed: %v", err)
	}
	for _, line := range strings.Split(string(output), "\n") {
		if !strings.HasPrefix(line, "SIGNATURE=") {
			continue
		}
		signature, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(line, "SIGNATURE="))
		if err != nil {
			t.Fatal("subprocess signature encoding invalid")
		}
		key, ok := public.(*mldsa.PublicKey)
		if !ok || mldsa.Verify(key, []byte("bigfoot-ca KMS subprocess"), signature, nil) != nil {
			t.Fatal("subprocess signature failed verification")
		}
		return
	}
	t.Fatal("subprocess did not sign")
}

func TestMLDSASoftKMSChild(t *testing.T) {
	if os.Getenv("BIGFOOT_KMS_TEST_CHILD") != "1" {
		return
	}
	path := os.Getenv("BIGFOOT_KMS_TEST_KEY_PATH")
	if path == "" {
		t.Fatal("missing test key path")
	}
	password, err := io.ReadAll(io.LimitReader(os.Stdin, 128))
	if err != nil {
		t.Fatal("cannot read test password")
	}
	kms, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := kms.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: path, Password: password})
	if err != nil {
		t.Fatal("cannot reopen test key")
	}
	signature, err := signer.Sign(rand.Reader, []byte("bigfoot-ca KMS subprocess"), crypto.Hash(0))
	if err != nil {
		t.Fatal("subprocess cannot sign")
	}
	fmt.Printf("SIGNATURE=%s\n", base64.StdEncoding.EncodeToString(signature))
}
