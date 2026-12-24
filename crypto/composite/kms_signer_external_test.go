package composite_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

var kmsTestLimits = composite.DERLimits{MaxBytes: 4096, MaxDepth: 8, MaxElements: 64}

func encryptedKMSKey(t *testing.T, name string, key any, password []byte) composite.KMSKeyReference {
	t.Helper()
	block, err := pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(password))
	if err != nil {
		t.Fatal(err)
	}
	if block.Type != "ENCRYPTED PRIVATE KEY" {
		t.Fatalf("unencrypted test key: %s", block.Type)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
		t.Fatal(err)
	}
	return composite.KMSKeyReference{Name: path, Password: password}
}

func kmsTestKeys(t *testing.T, profile composite.Profile) (composite.KMSKeyReference, composite.KMSKeyReference) {
	t.Helper()
	var parameters mldsa.Parameters
	switch profile {
	case composite.MLDSA44Ed25519:
		parameters = mldsa.MLDSA44()
	case composite.MLDSA65P256:
		parameters = mldsa.MLDSA65()
	case composite.MLDSA87P384:
		parameters = mldsa.MLDSA87()
	default:
		t.Fatal("unsupported test profile")
	}
	pq, err := mldsa.GenerateKey(parameters)
	if err != nil {
		t.Fatal(err)
	}
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	pqReference := encryptedKMSKey(t, "pq.pem", pq, password)
	switch profile {
	case composite.MLDSA44Ed25519:
		_, traditional, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pqReference, encryptedKMSKey(t, "traditional.pem", traditional, password)
	case composite.MLDSA65P256, composite.MLDSA87P384:
		curve := elliptic.P256()
		if profile == composite.MLDSA87P384 {
			curve = elliptic.P384()
		}
		traditional, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pqReference, encryptedKMSKey(t, "traditional.pem", traditional, password)
	default:
		return composite.KMSKeyReference{}, composite.KMSKeyReference{}
	}
}

func TestKMSSoftKMSRoundTripAllProfiles(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	manager, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	for _, profile := range composite.Profiles() {
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			if !profile.Available() {
				if os.Getenv("BIGFOOT_REQUIRE_OPENSSL") == "1" || (profile != composite.MLDSA65BrainpoolP256 && profile != composite.MLDSA87BrainpoolP384) {
					t.Fatalf("required profile %s unavailable", name)
				}
				t.Skip("Brainpool requires the OpenSSL backend")
			}
			path := filepath.Join(t.TempDir(), "managed pair.key")
			ref, err := softkms.CompositeReference(path)
			if err != nil {
				t.Fatal(err)
			}
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				t.Fatal(err)
			}
			defer clear(password)
			created, err := manager.CreateCompositePair(ref, profile, password)
			if err != nil {
				t.Fatal(err)
			}
			pq, traditional, err := softkms.CompositeReferences(ref, password)
			if err != nil {
				t.Fatal(err)
			}
			spki, err := composite.EnrollKMSPublicKey(manager, profile, pq, traditional, kmsTestLimits)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(created, spki) {
				t.Fatal("enrolled key changed")
			}
			signer, err := composite.OpenKMSSigner(manager, profile, pq, traditional, spki, kmsTestLimits)
			if err != nil {
				t.Fatal(err)
			}
			message := []byte("KMS composite round trip")
			signature, err := signer.Sign(message, []byte("application"))
			if err != nil {
				t.Fatal(err)
			}
			public, err := signer.PublicKey()
			if err != nil || composite.Verify(public, message, signature, []byte("application")) != nil {
				t.Fatal("KMS signature failed composite verification")
			}
			for _, offset := range []int{0, len(signature) - 1} {
				damaged := bytes.Clone(signature)
				damaged[offset] ^= 1
				if composite.Verify(public, message, damaged, []byte("application")) == nil {
					t.Fatal("damaged signature component accepted")
				}
			}
			if _, err := composite.OpenKMSSigner(manager, profile, pq, traditional, nil, kmsTestLimits); err == nil {
				t.Fatal("missing expected SPKI accepted")
			}
			wrong := append([]byte(nil), spki...)
			wrong[len(wrong)-1] ^= 1
			if _, err := composite.OpenKMSSigner(manager, profile, pq, traditional, wrong, kmsTestLimits); err == nil {
				t.Fatal("wrong expected SPKI accepted")
			}
			if !bytes.Equal(spki, mustKMSPublicSPKI(t, public)) {
				t.Fatal("enrolled and opened SPKI differ")
			}
			exerciseKMSX509(t, signer, public)
			if err := signer.Close(); err != nil {
				t.Fatal(err)
			}
			if sig, err := signer.Sign(message, nil); err == nil || sig != nil {
				t.Fatal("closed pair signed")
			}
			if _, err := composite.OpenKMSSigner(manager, profile, traditional, pq, spki, kmsTestLimits); err == nil {
				t.Fatal("reversed roles accepted")
			}
			if _, err := manager.CreateSigner(&apiv1.CreateSignerRequest{SigningKey: pq.Name, Password: password}); err == nil {
				t.Fatal("single component opened")
			}
		})
	}
}

// Preserve coverage of the two existing independent-reference inputs to
// the generic library. A Bigfoot SoftKMS CA only accepts managed pairs.
func TestKMSIndependentReferences(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	manager, err := softkms.New(t.Context(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	for _, profile := range []composite.Profile{composite.MLDSA44Ed25519, composite.MLDSA65P256, composite.MLDSA87P384} {
		name, err := profile.Name()
		if err != nil {
			t.Fatal(err)
		}
		t.Run(name, func(t *testing.T) {
			pq, traditional := kmsTestKeys(t, profile)
			spki, err := composite.EnrollKMSPublicKey(manager, profile, pq, traditional, kmsTestLimits)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := composite.OpenKMSSigner(manager, profile, pq, traditional, spki, kmsTestLimits)
			if err != nil {
				t.Fatal(err)
			}
			defer signer.Close()
			pub, err := signer.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			exerciseKMSX509(t, signer, pub)
		})
	}
}

func exerciseKMSX509(t *testing.T, signer *composite.KMSSigner, public *composite.PublicKey) {
	t.Helper()
	limits := composite.DERLimits{MaxBytes: 64 << 10, MaxDepth: 24, MaxElements: 256}
	now := time.Now().UTC().Truncate(time.Second)
	rootDER, err := signer.CreateCertificate(&x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "KMS composite root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, public, limits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := composite.ParseCertificate(rootDER, limits)
	if err != nil || root.VerifySignature(public) != nil {
		t.Fatalf("root certificate: %v", err)
	}
	rootMetadata, err := root.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "KMS composite leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err := signer.CreateCertificateFromIssuer(leafTemplate, root, public, limits)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := composite.ParseCertificate(leafDER, limits)
	if err != nil || leaf.VerifySignature(public) != nil {
		t.Fatalf("issued certificate: %v", err)
	}
	if _, err := signer.CreateCertificate(leafTemplate, rootMetadata, public, limits); err != nil {
		t.Fatal(err)
	}
	csrDER, err := signer.CreateCertificateRequest(&x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "KMS composite request"},
	}, limits)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := composite.ParseCertificateRequest(csrDER, limits)
	if err != nil || csr.VerifySignature(public) != nil {
		t.Fatalf("certificate request: %v", err)
	}
	crlDER, err := signer.CreateRevocationListFromIssuer(&x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now,
		NextUpdate: now.Add(time.Hour),
	}, root, limits)
	if err != nil {
		t.Fatal(err)
	}
	crl, err := composite.ParseRevocationList(crlDER, limits)
	if err != nil || crl.VerifySignature(public) != nil {
		t.Fatalf("revocation list: %v", err)
	}
	if _, err := signer.CreateRevocationList(&x509.RevocationList{
		Number:     big.NewInt(2),
		ThisUpdate: now,
		NextUpdate: now.Add(time.Hour),
	}, rootMetadata, limits); err != nil {
		t.Fatal(err)
	}
	wrongParent := *rootMetadata
	wrongParent.RawSubjectPublicKeyInfo = []byte{0x30, 0x00}
	if der, err := signer.CreateCertificate(leafTemplate, &wrongParent, public, limits); err == nil || der != nil {
		t.Fatal("certificate accepted wrong parent SPKI")
	}
	if der, err := signer.CreateRevocationList(&x509.RevocationList{
		Number:     big.NewInt(3),
		ThisUpdate: now,
		NextUpdate: now.Add(time.Hour),
	}, &wrongParent, limits); err == nil || der != nil {
		t.Fatal("CRL accepted wrong parent SPKI")
	}
}

func mustKMSPublicSPKI(t *testing.T, key *composite.PublicKey) []byte {
	t.Helper()
	spki, err := composite.MarshalSubjectPublicKeyInfo(key, kmsTestLimits)
	if err != nil {
		t.Fatal(err)
	}
	return spki
}

func TestKMSMissingAndWrongPasswordNeverPrompts(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	manager, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	previousPrompt := pemutil.PromptPassword
	called := 0
	pemutil.PromptPassword = func(string) ([]byte, error) {
		called++
		return []byte("unexpected prompt"), nil
	}
	defer func() { pemutil.PromptPassword = previousPrompt }()
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		pq, traditional := kmsTestKeys(t, profile)
		spki, err := composite.EnrollKMSPublicKey(manager, profile, pq, traditional, kmsTestLimits)
		if err != nil {
			t.Fatal(err)
		}
		for _, component := range []string{"pq", "traditional"} {
			for _, invalid := range []struct {
				name     string
				password []byte
				missing  bool
			}{
				{"absent password", nil, false},
				{"empty password", make([]byte, 0), false},
				{"wrong password", []byte("wrong"), false},
				{"absent key", nil, true},
			} {
				name, _ := profile.Name()
				t.Run(name+"/"+component+"/"+invalid.name, func(t *testing.T) {
					badPQ, badTraditional := pq, traditional
					bad := &badPQ
					if component == "traditional" {
						bad = &badTraditional
					}
					if invalid.missing {
						bad.Name = filepath.Join(t.TempDir(), "absent.pem")
					} else {
						bad.Password = invalid.password
					}
					want := composite.ErrKMSMLDSAOpen
					if component == "traditional" {
						want = composite.ErrKMSTraditionalOpen
					}
					if _, err := composite.EnrollKMSPublicKey(manager, profile, badPQ, badTraditional, kmsTestLimits); !errors.Is(err, want) {
						t.Fatalf("enrollment error = %v, want %v", err, want)
					}
					if _, err := composite.OpenKMSSigner(manager, profile, badPQ, badTraditional, spki, kmsTestLimits); !errors.Is(err, want) {
						t.Fatalf("opening error = %v, want %v", err, want)
					}
				})
			}
		}
	}
	if called != 0 {
		t.Fatalf("global password prompt called %d times", called)
	}
}
