//go:build go1.27

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

func compositeResponseFixture(t *testing.T, profile composite.Profile) (
	*cli.Context, *composite.PublicKey, [][]byte,
) {
	t.Helper()
	return compositeResponseWithUsage(t, profile, x509.ExtKeyUsageServerAuth)
}

func compositeResponseWithUsage(t *testing.T, profile composite.Profile, usages ...x509.ExtKeyUsage) (
	*cli.Context, *composite.PublicKey, [][]byte,
) {
	t.Helper()
	rootKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, _ := rootKey.PublicKey()
	issuerPublic, _ := issuerKey.PublicKey()
	leafPublic, _ := leafKey.PublicKey()
	now := time.Now().UTC()
	rootDER, err := composite.CreateCertificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootPublic, rootKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	root, err := composite.ParseCertificate(rootDER, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	issuerDER, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "issuer"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, root, issuerPublic, rootKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := composite.ParseCertificate(issuerDER, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: usages,
	}, issuer, leafPublic, issuerKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: rootDER,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("composite", flag.ContinueOnError)
	set.String("ca-root", "", "")
	if err := set.Parse([]string{"--ca-root=" + rootPath}); err != nil {
		t.Fatal(err)
	}
	return cli.NewContext(cli.NewApp(), set, nil), leafPublic,
		[][]byte{leafDER, issuerDER}
}

func TestCompositeResponseMissingUsage(t *testing.T) {
	profile := composite.MLDSA44Ed25519
	for _, tc := range []struct {
		name   string
		usages []x509.ExtKeyUsage
	}{
		{"absent", nil},
		{"client only", []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, public, chain := compositeResponseWithUsage(t, profile, tc.usages...)
			err := validateCompositeSignResponse(ctx, profile, public, compositeAPIResponse(chain))
			if err == nil || !strings.Contains(err.Error(), "lacks a required usage") {
				t.Fatalf("default usage not enforced: %v", err)
			}
		})
	}
}

func TestCompositeResponseValidation(t *testing.T) {
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519, composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			ctx, public, chain := compositeResponseFixture(t, profile)
			response := compositeAPIResponse(chain)
			if err := validateCompositeSignResponse(ctx, profile, public, response); err != nil {
				t.Fatal(err)
			}
			wrong := *response
			wrong.ServerPEM = api.Certificate{}
			if err := validateCompositeSignResponse(ctx, profile, public, &wrong); err == nil {
				t.Fatal("missing leaf accepted")
			}
			wrong = *response
			wrong.CaPEM = api.Certificate{}
			if err := validateCompositeSignResponse(ctx, profile, public, &wrong); err == nil {
				t.Fatal("missing issuer accepted")
			}
			wrong = *response
			wrong.CertChainPEM = append([]api.Certificate(nil), response.CertChainPEM...)
			wrong.CertChainPEM[1] = api.Certificate{}
			if err := validateCompositeSignResponse(ctx, profile, public, &wrong); err == nil {
				t.Fatal("empty chain entry accepted")
			}
			wrong = *response
			wrong.ServerPEM = response.CaPEM
			if err := validateCompositeSignResponse(ctx, profile, public, &wrong); err == nil {
				t.Fatal("inconsistent response fields accepted")
			}
			wrong = *response
			wrong.CertChainPEM = append([]api.Certificate(nil), response.CertChainPEM...)
			wrong.CertChainPEM[0].Certificate = &x509.Certificate{
				Raw: bytes.Repeat([]byte{0}, len(chain[0])),
			}
			if err := validateCompositeSignResponse(ctx, profile, public, &wrong); err == nil {
				t.Fatal("tampered leaf accepted")
			}
			other, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			wrongPublic, _ := other.PublicKey()
			if err := validateCompositeSignResponse(ctx, profile, wrongPublic, response); err == nil {
				t.Fatal("mismatched subject key accepted")
			}
		})
	}
}

func TestCompositeInputRejectsTrailingData(t *testing.T) {
	_, _, chain := compositeResponseFixture(t, composite.MLDSA44Ed25519)
	path := filepath.Join(t.TempDir(), "chain.pem")
	var encoded []byte
	for _, der := range chain {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		})...)
	}
	encoded = append(encoded, []byte("not a certificate")...)
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	_, _, selected, err := compositeInput(path)
	if !selected || err == nil || !strings.Contains(err.Error(), "bundle is invalid") {
		t.Fatalf("trailing data refusal: selected=%v, err=%v", selected, err)
	}
}

func TestCompositeResponseLongerIssuerChain(t *testing.T) {
	profile := composite.MLDSA44Ed25519
	rootKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	parentKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	issuerKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, _ := rootKey.PublicKey()
	parentPublic, _ := parentKey.PublicKey()
	issuerPublic, _ := issuerKey.PublicKey()
	leafPublic, _ := leafKey.PublicKey()
	now := time.Now().UTC()
	caTemplate := func(serial int64, name string) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
			NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	rootDER, err := composite.CreateCertificate(caTemplate(1, "root"), nil,
		rootPublic, rootKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := composite.ParseCertificate(rootDER, compositeCLILimits)
	parentDER, err := composite.CreateCertificateFromIssuer(caTemplate(2, "parent"),
		root, parentPublic, rootKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	parent, _ := composite.ParseCertificate(parentDER, compositeCLILimits)
	issuerDER, err := composite.CreateCertificateFromIssuer(caTemplate(3, "issuer"),
		parent, issuerPublic, parentKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	issuer, _ := composite.ParseCertificate(issuerDER, compositeCLILimits)
	leafDER, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, issuer, leafPublic, issuerKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: rootDER,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("composite", flag.ContinueOnError)
	set.String("ca-root", "", "")
	// This chain authenticates the holder of a JOSE renewal proof.
	set.Var(new(cli.StringSlice), "expected-eku", "")
	if err := set.Parse([]string{"--ca-root=" + rootPath, "--expected-eku=clientAuth"}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	chain := [][]byte{leafDER, issuerDER, parentDER}
	if err := validateCompositeSignResponse(ctx, profile, leafPublic,
		compositeAPIResponse(chain)); err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(t.TempDir(), "chain.pem")
	var encoded []byte
	for _, cert := range chain {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: cert,
		})...)
	}
	if err := os.WriteFile(bundle, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	parsed, _, selected, err := compositeInput(bundle)
	if err != nil || !selected || len(parsed) != 3 {
		t.Fatalf("issuer chain not accepted: selected=%v, length=%d, err=%v", selected, len(parsed), err)
	}
	proof, err := compositeProof(chain, profile,
		func(payload []byte) ([]byte, error) { return leafKey.Sign(payload, nil) },
		"leaf", "https://ca.example.invalid/1.0/renew", "renew", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = jose.ParseCompositeX5cInsecure(proof, profile, [][]byte{rootDER},
		composite.ChainOptions{
			Time: now, DERLimits: compositeCLILimits,
			MaxCertificates: 32, MaxCRLs: 1,
			MaxPolicyWork: 10000, MaxNameWork: 10000,
		}, new(compositeLifecycleClaims))
	if err != nil {
		t.Fatalf("three-certificate JOSE proof rejected: %v", err)
	}
	invalid := append(append([][]byte(nil), chain...), parentDER)
	if err := validateCompositeSignResponse(ctx, profile, leafPublic,
		compositeAPIResponse(invalid)); err == nil {
		t.Fatal("repeated issuer accepted")
	}
}

func TestCompositeResponseMaximumIssuerChain(t *testing.T) {
	profile := composite.MLDSA44Ed25519
	rootKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	rootPublic, err := rootKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTemplate := func(serial int64) *x509.Certificate {
		return &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "issuer-" + big.NewInt(serial).String()},
			NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}
	}
	rootDER, err := composite.CreateCertificate(caTemplate(1), nil,
		rootPublic, rootKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	parent, err := composite.ParseCertificate(rootDER, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	issuers := [][]byte{rootDER}
	parentKey := rootKey
	for serial := int64(2); serial <= 32; serial++ {
		key, err := composite.Generate(profile)
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.PublicKey()
		if err != nil {
			t.Fatal(err)
		}
		der, err := composite.CreateCertificateFromIssuer(caTemplate(serial),
			parent, public, parentKey, compositeCLILimits)
		if err != nil {
			t.Fatal(err)
		}
		parent, err = composite.ParseCertificate(der, compositeCLILimits)
		if err != nil {
			t.Fatal(err)
		}
		issuers = append(issuers, der)
		parentKey = key
	}
	leafKey, err := composite.Generate(profile)
	if err != nil {
		t.Fatal(err)
	}
	leafPublic, err := leafKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	leafDER, err := composite.CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(33), Subject: pkix.Name{CommonName: "leaf"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, parent, leafPublic, parentKey, compositeCLILimits)
	if err != nil {
		t.Fatal(err)
	}
	chain := [][]byte{leafDER}
	for i := len(issuers) - 1; i >= 0; i-- {
		chain = append(chain, issuers[i])
	}
	if len(chain) != maxCompositeCLIChainCertificates {
		t.Fatalf("unexpected chain length %d", len(chain))
	}
	rootPath := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: rootDER,
	}), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("composite", flag.ContinueOnError)
	set.String("ca-root", "", "")
	// This chain authenticates the holder of a JOSE renewal proof.
	set.Var(new(cli.StringSlice), "expected-eku", "")
	if err := set.Parse([]string{"--ca-root=" + rootPath, "--expected-eku=clientAuth"}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := validateCompositeSignResponse(ctx, profile, leafPublic,
		compositeAPIResponse(chain)); err != nil {
		t.Fatalf("maximum issuer chain was rejected: %v", err)
	}
	bundle := filepath.Join(t.TempDir(), "chain.pem")
	var encoded []byte
	for _, der := range chain {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: der,
		})...)
	}
	if err := os.WriteFile(bundle, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	parsed, _, selected, err := compositeInput(bundle)
	if err != nil || !selected || len(parsed) != len(chain) {
		t.Fatalf("maximum PEM chain was rejected: selected=%v, count=%d, err=%v",
			selected, len(parsed), err)
	}
	proof, err := compositeProof(chain, profile,
		func(payload []byte) ([]byte, error) { return leafKey.Sign(payload, nil) },
		"leaf", "https://ca.example.invalid/1.0/renew", "renew", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = jose.ParseCompositeX5cInsecureWithLimit(proof, profile,
		[][]byte{rootDER}, composite.ChainOptions{
			Time: now, DERLimits: compositeCLILimits,
			MaxCertificates: maxCompositeCLIChainCertificates,
			MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
		}, new(compositeLifecycleClaims), int64(len(proof)))
	if err != nil {
		t.Fatalf("maximum issuer JOSE chain was rejected: %v", err)
	}
}

func TestCompositeOutputPathIdentity(t *testing.T) {
	root := t.TempDir()
	certificate := filepath.Join(root, "leaf.crt")
	if err := os.WriteFile(certificate, []byte("certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	if !sameCompositePath(certificate, filepath.Join(root, ".", "leaf.crt")) {
		t.Fatal("equivalent paths were not detected")
	}
	if sameCompositePath(certificate, filepath.Join(root, "leaf.key")) {
		t.Fatal("distinct output paths were confused")
	}
}

func TestCompositeRenewRefusesKeyOutput(t *testing.T) {
	root := t.TempDir()
	key := filepath.Join(root, "leaf.key")
	if err := os.WriteFile(key, []byte("encrypted-key-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("renew", flag.ContinueOnError)
	set.String("out", "", "")
	if err := set.Parse([]string{"--out=" + filepath.Join(root, ".", "leaf.key")}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := compositeRenew(ctx, filepath.Join(root, "leaf.crt"), key); err == nil ||
		!strings.Contains(err.Error(), "cannot overwrite the private key") {
		t.Fatalf("key output was not refused: %v", err)
	}
	contents, err := os.ReadFile(key)
	if err != nil || string(contents) != "encrypted-key-marker" {
		t.Fatal("private key file changed on refusal")
	}
}

func TestCompositeInputOversizeDoesNotFallBack(t *testing.T) {
	_, _, chain := compositeResponseFixture(t, composite.MLDSA44Ed25519)
	path := filepath.Join(t.TempDir(), "oversize.pem")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[0]})
	encoded = append(encoded, bytes.Repeat([]byte(" "), 2<<20)...)
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	_, _, selected, err := compositeInputWithLimit(path, 2<<20)
	if !selected || err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize composite certificate fell back: selected=%v, err=%v", selected, err)
	}
}

func TestUnsupportedCompositeProfileDoesNotFallBack(t *testing.T) {
	_, _, chain := compositeResponseFixture(t, composite.MLDSA44Ed25519)
	certificate, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	oldOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 39})
	// Arc 40 is a supported RFC 10073 signature. Arc 55 is a KEM,
	// which must never be accepted as the subject signing key here.
	newOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 55})
	spki := bytes.Replace(certificate.RawSubjectPublicKeyInfo, oldOID, newOID, 1)
	if bytes.Equal(spki, certificate.RawSubjectPublicKeyInfo) {
		t.Fatal("subject key algorithm not found")
	}
	leaf := bytes.Clone(chain[0])
	offset := bytes.Index(leaf, certificate.RawSubjectPublicKeyInfo)
	if offset < 0 {
		t.Fatal("subject key not found in certificate")
	}
	copy(leaf[offset:offset+len(spki)], spki)
	if _, err := x509.ParseCertificate(leaf); err != nil {
		t.Fatalf("test certificate rejected before dispatch: %v", err)
	}
	path := filepath.Join(t.TempDir(), "unsupported.pem")
	key := filepath.Join(t.TempDir(), "key.pem")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf})
	encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[1]})...)
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("key marker"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, selected, err := compositeInput(path)
	if !selected || !errors.Is(err, composite.ErrProfile) {
		t.Fatalf("unsupported profile dispatch: selected=%v, err=%v", selected, err)
	}
	_, _, selected, err = compositeInputWithLimit(path, 1024)
	if !selected || !errors.Is(err, composite.ErrProfile) {
		t.Fatalf("unsupported profile under small limit: selected=%v, err=%v", selected, err)
	}
	for name, action := range map[string]func(*cli.Context) error{
		"renew": renewCertificateAction,
		"rekey": rekeyCertificateAction,
	} {
		set := flag.NewFlagSet(name, flag.ContinueOnError)
		if err := set.Parse([]string{path, key}); err != nil {
			t.Fatal(err)
		}
		ctx := cli.NewContext(cli.NewApp(), set, nil)
		if err := action(ctx); !errors.Is(err, composite.ErrProfile) {
			t.Fatalf("%s selected classic fallback: %v", name, err)
		}
		bounded := flag.NewFlagSet(name+"-bounded", flag.ContinueOnError)
		bounded.Int64("composite-max-bytes", 1024, "")
		if err := bounded.Parse([]string{"--composite-max-bytes=1024", path, key}); err != nil {
			t.Fatal(err)
		}
		if err := action(cli.NewContext(cli.NewApp(), bounded, nil)); !errors.Is(err, composite.ErrProfile) {
			t.Fatalf("%s selected classic fallback under small limit: %v", name, err)
		}
	}
	contents, err := os.ReadFile(key)
	if err != nil || string(contents) != "key marker" {
		t.Fatal("private key changed on refusal")
	}
	encoded = append([]byte{0xef, 0xbb, 0xbf}, encoded...)
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{1024, 208 << 20} {
		_, _, selected, err := compositeInputWithLimit(path, limit)
		if !selected || !errors.Is(err, composite.ErrProfile) {
			t.Fatalf("unsupported profile with BOM: selected=%v limit=%d err=%v", selected, limit, err)
		}
		for actionName, action := range map[string]func(*cli.Context) error{
			"renew": renewCertificateAction,
			"rekey": rekeyCertificateAction,
		} {
			set := flag.NewFlagSet(actionName, flag.ContinueOnError)
			set.Int64("composite-max-bytes", limit, "")
			if err := set.Parse([]string{path, key}); err != nil {
				t.Fatal(err)
			}
			if err := action(cli.NewContext(cli.NewApp(), set, nil)); !errors.Is(err, composite.ErrProfile) {
				t.Fatalf("%s selected classic with BOM: limit=%d err=%v", actionName, limit, err)
			}
		}
	}
	contents, err = os.ReadFile(key)
	if err != nil || string(contents) != "key marker" {
		t.Fatal("private key changed on BOM refusal")
	}
}

func TestCompositeSmallLimitNeverSelectsClassic(t *testing.T) {
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			_, _, chain := compositeResponseFixture(t, profile)
			path := filepath.Join(t.TempDir(), "chain.pem")
			key := filepath.Join(t.TempDir(), "private.key")
			var encoded []byte
			for _, der := range chain {
				encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
			}
			if err := os.WriteFile(path, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(key, []byte("key marker"), 0600); err != nil {
				t.Fatal(err)
			}
			_, _, selected, err := compositeInputWithLimit(path, 1024)
			if !selected || err == nil || !strings.Contains(err.Error(), "composite certificate bundle exceeds") {
				t.Fatalf("small-limit dispatch: selected=%v, err=%v", selected, err)
			}
			for actionName, action := range map[string]func(*cli.Context) error{
				"renew": renewCertificateAction,
				"rekey": rekeyCertificateAction,
			} {
				set := flag.NewFlagSet(actionName, flag.ContinueOnError)
				set.Int64("composite-max-bytes", 1024, "")
				if err := set.Parse([]string{"--composite-max-bytes=1024", path, key}); err != nil {
					t.Fatal(err)
				}
				ctx := cli.NewContext(cli.NewApp(), set, nil)
				if err := action(ctx); err == nil || !strings.Contains(err.Error(), "composite certificate bundle exceeds") {
					t.Fatalf("%s selected classic fallback: %v", actionName, err)
				}
			}
			contents, err := os.ReadFile(key)
			if err != nil || string(contents) != "key marker" {
				t.Fatal("private key changed on refusal")
			}
		})
	}
}

func TestCompositeBOMNeverSelectsClassic(t *testing.T) {
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			_, _, chain := compositeResponseFixture(t, profile)
			for _, bundle := range []bool{false, true} {
				for _, limit := range []int64{1024, 208 << 20} {
					path := filepath.Join(t.TempDir(), "certificate.pem")
					key := filepath.Join(t.TempDir(), "private.key")
					encoded := []byte{0xef, 0xbb, 0xbf}
					encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[0]})...)
					if bundle {
						encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: chain[1]})...)
					}
					if err := os.WriteFile(path, encoded, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(key, []byte("key marker"), 0600); err != nil {
						t.Fatal(err)
					}
					_, _, selected, err := compositeInputWithLimit(path, limit)
					if !selected {
						t.Fatalf("BOM composite selected classic: bundle=%v limit=%d err=%v", bundle, limit, err)
					}
					want := ""
					switch {
					case limit == 1024:
						want = "exceeds"
					case !bundle:
						want = "requires leaf and issuer"
					}
					if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
						t.Fatalf("BOM composite dispatch: bundle=%v limit=%d err=%v", bundle, limit, err)
					}
					for actionName, action := range map[string]func(*cli.Context) error{
						"renew": renewCertificateAction,
						"rekey": rekeyCertificateAction,
					} {
						set := flag.NewFlagSet(actionName, flag.ContinueOnError)
						set.Int64("composite-max-bytes", limit, "")
						set.String("root", "", "")
						if actionName == "rekey" {
							set.String("out-cert", filepath.Join(t.TempDir(), "out.crt"), "")
							set.String("out-key", filepath.Join(t.TempDir(), "out.key"), "")
						}
						if err := set.Parse([]string{path, key}); err != nil {
							t.Fatal(err)
						}
						got := action(cli.NewContext(cli.NewApp(), set, nil))
						actionWant := want
						if actionWant == "" {
							actionWant = "composite certificate requires --password-file"
						}
						if got == nil || !strings.Contains(got.Error(), actionWant) {
							t.Fatalf("%s selected classic: bundle=%v limit=%d err=%v", actionName, bundle, limit, got)
						}
					}
					contents, err := os.ReadFile(key)
					if err != nil || string(contents) != "key marker" {
						t.Fatal("private key changed on BOM refusal")
					}
				}
			}
		})
	}
}

func TestCompositeUTF16AndUTF32BOMNeverSelectClassic(t *testing.T) {
	_, _, chain := compositeResponseFixture(t, composite.MLDSA44Ed25519)
	for _, mark := range [][]byte{
		{0xfe, 0xff},
		{0xff, 0xfe},
		{0x00, 0x00, 0xfe, 0xff},
		{0xff, 0xfe, 0x00, 0x00},
	} {
		for _, limit := range []int64{1024, 208 << 20} {
			path := filepath.Join(t.TempDir(), "certificate.pem")
			key := filepath.Join(t.TempDir(), "private.key")
			encoded := bytes.Clone(mark)
			for _, der := range chain {
				encoded = append(encoded, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
			}
			if err := os.WriteFile(path, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(key, []byte("key marker"), 0600); err != nil {
				t.Fatal(err)
			}
			_, _, selected, err := compositeInputWithLimit(path, limit)
			if !selected || limit == 1024 && (err == nil || !strings.Contains(err.Error(), "exceeds")) ||
				limit != 1024 && err != nil {
				t.Fatalf("mark %x limit=%d selected=%v err=%v", mark, limit, selected, err)
			}
			for name, action := range map[string]func(*cli.Context) error{
				"renew": renewCertificateAction,
				"rekey": rekeyCertificateAction,
			} {
				set := flag.NewFlagSet(name, flag.ContinueOnError)
				set.Int64("composite-max-bytes", limit, "")
				set.String("root", "", "")
				if name == "rekey" {
					set.String("out-cert", filepath.Join(t.TempDir(), "out.crt"), "")
					set.String("out-key", filepath.Join(t.TempDir(), "out.key"), "")
				}
				if err := set.Parse([]string{path, key}); err != nil {
					t.Fatal(err)
				}
				got := action(cli.NewContext(cli.NewApp(), set, nil))
				want := "exceeds"
				if limit != 1024 {
					want = "composite certificate requires --password-file"
				}
				if got == nil || !strings.Contains(got.Error(), want) {
					t.Fatalf("%s selected classic with mark %x: %v", name, mark, got)
				}
			}
			contents, err := os.ReadFile(key)
			if err != nil || string(contents) != "key marker" {
				t.Fatal("private key changed on BOM refusal")
			}
		}
	}
}

func TestClassicalBOMKeepsInheritedDispatch(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "classical"},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "classical.pem")
	for _, mark := range [][]byte{
		{0xef, 0xbb, 0xbf},
		{0xfe, 0xff},
		{0xff, 0xfe},
		{0x00, 0x00, 0xfe, 0xff},
		{0xff, 0xfe, 0x00, 0x00},
	} {
		encoded := append(bytes.Clone(mark), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
		if err := os.WriteFile(path, encoded, 0600); err != nil {
			t.Fatal(err)
		}
		_, _, selected, err := compositeInputWithLimit(path, 1024)
		if selected || err != nil {
			t.Fatalf("classical BOM %x dispatch changed: selected=%v err=%v", mark, selected, err)
		}
	}
}

func TestCompositeRekeyRejectsOutputCollisionBeforeRemoteWork(t *testing.T) {
	key := filepath.Join(t.TempDir(), "private.key")
	if err := os.WriteFile(key, []byte("key marker"), 0600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("rekey", flag.ContinueOnError)
	set.String("out-cert", key, "")
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := compositeRekey(ctx, filepath.Join(t.TempDir(), "missing.crt"), key); err == nil || !strings.Contains(err.Error(), "output paths must differ") {
		t.Fatalf("collision was not refused first: %v", err)
	}
	contents, err := os.ReadFile(key)
	if err != nil || string(contents) != "key marker" {
		t.Fatal("private key changed on refusal")
	}
}

func TestCompositeIdentityMissingBundleFailsClosed(t *testing.T) {
	ctx := cli.NewContext(cli.NewApp(), flag.NewFlagSet("renew", flag.ContinueOnError), nil)
	_, _, signer, _, err := compositeLocalIdentity(ctx, filepath.Join(t.TempDir(), "missing.pem"), "missing.key")
	if err == nil || signer != nil {
		t.Fatalf("missing composite bundle: signer=%v, err=%v", signer, err)
	}
}

func TestCompositeInputMalformedKeyDoesNotFallBack(t *testing.T) {
	_, _, chain := compositeResponseFixture(t, composite.MLDSA44Ed25519)
	certificate, err := x509.ParseCertificate(chain[0])
	if err != nil {
		t.Fatal(err)
	}
	var subjectKey struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}
	if _, err := asn1.Unmarshal(certificate.RawSubjectPublicKeyInfo, &subjectKey); err != nil {
		t.Fatal(err)
	}
	spkiOffset := bytes.Index(chain[0], certificate.RawSubjectPublicKeyInfo)
	keyOffset := bytes.Index(certificate.RawSubjectPublicKeyInfo, subjectKey.Key.Bytes)
	if spkiOffset < 0 || keyOffset < 0 || len(subjectKey.Key.Bytes) == 0 {
		t.Fatal("composite subject key not found")
	}
	corrupt := append([]byte(nil), chain[0]...)
	if len(subjectKey.Key.Bytes) < 32 {
		t.Fatal("composite subject key is too short")
	}
	traditionalOffset := spkiOffset + keyOffset + len(subjectKey.Key.Bytes) - 32
	clear(corrupt[traditionalOffset : traditionalOffset+32])
	if _, err := x509.ParseCertificate(corrupt); err != nil {
		t.Fatalf("test certificate was rejected before composite dispatch: %v", err)
	}
	path := filepath.Join(t.TempDir(), "invalid.pem")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: corrupt})
	encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: chain[1],
	})...)
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	_, _, selected, err := compositeInput(path)
	if !selected || err == nil || !strings.Contains(err.Error(), "invalid composite certificate") {
		t.Fatalf("malformed composite key fell back: selected=%v, err=%v", selected, err)
	}
	keyPath := filepath.Join(t.TempDir(), "encrypted.key")
	if err := os.WriteFile(keyPath, []byte("encrypted-key-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []struct {
		name string
		run  func(*cli.Context) error
	}{
		{name: "renew", run: renewCertificateAction},
		{name: "rekey", run: rekeyCertificateAction},
	} {
		t.Run(operation.name, func(t *testing.T) {
			set := flag.NewFlagSet(operation.name, flag.ContinueOnError)
			if err := set.Parse([]string{path, keyPath}); err != nil {
				t.Fatal(err)
			}
			ctx := cli.NewContext(cli.NewApp(), set, nil)
			if err := operation.run(ctx); err == nil ||
				!strings.Contains(err.Error(), "invalid composite certificate") {
				t.Fatalf("wrong composite refusal: %v", err)
			}
			contents, err := os.ReadFile(keyPath)
			if err != nil || string(contents) != "encrypted-key-marker" {
				t.Fatal("private key changed on refusal")
			}
		})
	}
}
