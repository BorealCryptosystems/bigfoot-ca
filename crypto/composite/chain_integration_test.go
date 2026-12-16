package composite_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var integrationProfiles = []composite.Profile{
	composite.MLDSA44Ed25519,
	composite.MLDSA65P256,
	composite.MLDSA87P384,
}

var integrationLimits = composite.DERLimits{
	MaxBytes:    1 << 20,
	MaxDepth:    32,
	MaxElements: 10000,
}

func integrationPassword(t *testing.T) []byte {
	t.Helper()
	password := make([]byte, 32)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(password) })
	return password
}

func integrationLocalSigner(t *testing.T, profile composite.Profile, filename string) *localkey.Signer {
	t.Helper()
	password := integrationPassword(t)
	path := filepath.Join(t.TempDir(), filename)
	spki, err := localkey.CreateEncrypted(path, profile, password)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := localkey.OpenEncrypted(path, profile, spki, password)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func integrationOptions(now time.Time, certificates, crls int) composite.ChainOptions {
	return composite.ChainOptions{
		Time:            now,
		Purpose:         x509.ExtKeyUsageServerAuth,
		DERLimits:       integrationLimits,
		MaxCertificates: certificates,
		MaxCRLs:         crls,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
}

func integrationRootTemplate(now time.Time) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "composite root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLen:            1,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
}

func integrationCRLTemplate(now time.Time, number int64) *x509.RevocationList {
	return &x509.RevocationList{
		Number:     big.NewInt(number),
		ThisUpdate: now.Add(-time.Minute),
		NextUpdate: now.Add(time.Hour),
	}
}

func integrationAlterPQSignature(t *testing.T, encoded, signature []byte) []byte {
	t.Helper()
	index := bytes.Index(encoded, signature)
	if index < 0 || index != bytes.LastIndex(encoded, signature) {
		t.Fatal("signature not uniquely located in DER")
	}
	altered := append([]byte(nil), encoded...)
	altered[index] ^= 1
	return altered
}

func integrationAssertChainRefused(t *testing.T, anchor []byte, path, crls [][]byte, options composite.ChainOptions) {
	t.Helper()
	chain, err := composite.VerifyChain(anchor, path, crls, options)
	if chain != nil || !errors.Is(err, composite.ErrChain) {
		t.Fatalf("expected empty chain and ErrChain, got chain=%d error=%v", len(chain), err)
	}
}

func TestLocalEncryptedChainAndCRLsAllProfiles(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	for _, profile := range integrationProfiles {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			now := time.Now().UTC().Truncate(time.Second)
			rootSigner := integrationLocalSigner(t, profile, "root.pem")
			intermediateSigner := integrationLocalSigner(t, profile, "intermediate.pem")
			rootDER, err := rootSigner.CreateCertificate(integrationRootTemplate(now), nil, rootSigner.PublicKey(), integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := composite.ParseCertificate(rootDER, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			intermediateDER, err := rootSigner.CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber:          big.NewInt(2),
				Subject:               pkix.Name{CommonName: "composite intermediate"},
				NotBefore:             now.Add(-time.Hour),
				NotAfter:              now.Add(12 * time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				MaxPathLen:            0,
				MaxPathLenZero:        true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, root, intermediateSigner.PublicKey(), integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			intermediate, err := composite.ParseCertificate(intermediateDER, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			leafKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			leafPublic, err := leafKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			leafDER, err := intermediateSigner.CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(3),
				Subject:      pkix.Name{CommonName: "composite leaf"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, intermediate, leafPublic, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			rootCRL, err := rootSigner.CreateRevocationListFromIssuer(integrationCRLTemplate(now, 1), root, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			intermediateCRL, err := intermediateSigner.CreateRevocationListFromIssuer(integrationCRLTemplate(now, 2), intermediate, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			path := [][]byte{intermediateDER, leafDER}
			crls := [][]byte{rootCRL, intermediateCRL}
			options := integrationOptions(now, 3, 2)
			chain, err := composite.VerifyChain(rootDER, path, crls, options)
			if err != nil || len(chain) != 3 {
				t.Fatalf("complete local chain refused: %v", err)
			}
			leaf, err := composite.ParseCertificate(leafDER, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			alteredLeaf := integrationAlterPQSignature(t, leafDER, leaf.Signature())
			integrationAssertChainRefused(t, rootDER, [][]byte{intermediateDER, alteredLeaf}, crls, options)
			alteredCRL := append([]byte(nil), intermediateCRL...)
			alteredCRL[len(alteredCRL)-1] ^= 1
			integrationAssertChainRefused(t, rootDER, path, [][]byte{rootCRL, alteredCRL}, options)
			integrationAssertChainRefused(t, rootDER, path, crls[:1], options)
			integrationAssertChainRefused(t, rootDER, path, [][]byte{rootCRL, nil}, options)
			revokedTemplate := integrationCRLTemplate(now, 3)
			revokedTemplate.RevokedCertificateEntries = []x509.RevocationListEntry{{
				SerialNumber:   big.NewInt(3),
				RevocationTime: now.Add(-time.Minute),
			}}
			revokedCRL, err := intermediateSigner.CreateRevocationListFromIssuer(revokedTemplate, intermediate, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			integrationAssertChainRefused(t, rootDER, path, [][]byte{rootCRL, revokedCRL}, options)
		})
	}
}

func TestSoftKMSBenchRootVerifiesWithChain(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite requires Go 1.27")
	}
	manager, err := softkms.New(context.Background(), apiv1.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	for _, profile := range integrationProfiles {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			pq, traditional := kmsTestKeys(t, profile)
			spki, err := composite.EnrollKMSPublicKey(manager, profile, pq, traditional, kmsTestLimits)
			if err != nil {
				t.Fatal(err)
			}
			rootSigner, err := composite.OpenKMSSigner(manager, profile, pq, traditional, spki, kmsTestLimits)
			if err != nil {
				t.Fatal(err)
			}
			rootPublic, err := rootSigner.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			rootDER, err := rootSigner.CreateCertificate(integrationRootTemplate(now), nil, rootPublic, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := composite.ParseCertificate(rootDER, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			leafKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			leafPublic, err := leafKey.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			leafDER, err := rootSigner.CreateCertificateFromIssuer(&x509.Certificate{
				SerialNumber: big.NewInt(2),
				Subject:      pkix.Name{CommonName: "composite KMS bench leaf"},
				NotBefore:    now.Add(-time.Hour),
				NotAfter:     now.Add(time.Hour),
				KeyUsage:     x509.KeyUsageDigitalSignature,
				ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			}, root, leafPublic, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			rootCRL, err := rootSigner.CreateRevocationListFromIssuer(integrationCRLTemplate(now, 1), root, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			options := integrationOptions(now, 2, 1)
			chain, err := composite.VerifyChain(rootDER, [][]byte{leafDER}, [][]byte{rootCRL}, options)
			if err != nil || len(chain) != 2 {
				t.Fatalf("KMS bench chain refused: %v", err)
			}
			alteredCRL := append([]byte(nil), rootCRL...)
			alteredCRL[len(alteredCRL)-1] ^= 1
			integrationAssertChainRefused(t, rootDER, [][]byte{leafDER}, [][]byte{alteredCRL}, options)
			leaf, err := composite.ParseCertificate(leafDER, integrationLimits)
			if err != nil {
				t.Fatal(err)
			}
			alteredLeaf := integrationAlterPQSignature(t, leafDER, leaf.Signature())
			integrationAssertChainRefused(t, rootDER, [][]byte{alteredLeaf}, [][]byte{rootCRL}, options)
			integrationAssertChainRefused(t, rootDER, [][]byte{leafDER}, nil, options)
		})
	}
}
