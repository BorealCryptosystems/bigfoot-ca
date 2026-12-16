// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
	"github.com/urfave/cli"
)

func randomSLHOfflinePassword(t *testing.T) []byte {
	t.Helper()
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		clear(secret)
		t.Fatal(err)
	}
	password := make([]byte, hex.EncodedLen(len(secret)))
	hex.Encode(password, secret)
	clear(secret)
	return password
}

func TestCreateSLHOfflineHierarchy(t *testing.T) {
	for _, profile := range slhdsa.Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			folder := t.TempDir()
			password := randomSLHOfflinePassword(t)
			passwordPath := filepath.Join(folder, "password")
			if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
				t.Fatal(err)
			}
			defer clear(password)
			rootPath := filepath.Join(folder, "root.crt")
			rootKeyPath := filepath.Join(folder, "root.key")
			createSLHOfflineTestCertificate(t, profile.String(),
				profileRootCA, "root", rootPath, rootKeyPath,
				passwordPath, "", "")
			issuerPath := filepath.Join(folder, "issuer.crt")
			issuerKeyPath := filepath.Join(folder, "issuer.key")
			createSLHOfflineTestCertificate(t, profile.String(),
				profileIntermediateCA, "issuer", issuerPath, issuerKeyPath,
				passwordPath, rootPath, rootKeyPath)
			leafPath := filepath.Join(folder, "leaf.crt")
			leafKeyPath := filepath.Join(folder, "leaf.key")
			createSLHOfflineTestCertificate(t, profile.String(),
				profileLeaf, "leaf.example.invalid", leafPath, leafKeyPath,
				passwordPath, issuerPath, issuerKeyPath)
			rootDER := readSLHOfflineTestCertificate(t, rootPath)
			issuerDER := readSLHOfflineTestCertificate(t, issuerPath)
			leafDER := readSLHOfflineTestCertificate(t, leafPath)
			options := composite.ChainOptions{
				Time:    time.Now(),
				Purpose: x509.ExtKeyUsageServerAuth,
				DERLimits: composite.DERLimits{
					MaxBytes:    1 << 20,
					MaxDepth:    32,
					MaxElements: 10000,
				},
				MaxCertificates: 4,
				MaxCRLs:         1,
				MaxPolicyWork:   10000,
				MaxNameWork:     10000,
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
				[][]byte{issuerDER, leafDER}, options); err != nil {
				t.Fatalf("offline hierarchy invalid: %v", err)
			}
		})
	}
}

func TestCreateSLHOfflineWithNonSLHIssuer(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	families := []string{"Ed25519", "ECDSA-P256", "RSA-2048"}
	if mldsa.Supported {
		families = append(families, "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
	}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			var signer crypto.Signer
			switch family {
			case "Ed25519":
				_, signer, err = ed25519.GenerateKey(rand.Reader)
			case "ECDSA-P256":
				signer, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			case "RSA-2048":
				signer, err = rsa.GenerateKey(rand.Reader, 2048)
			case "ML-DSA-44":
				signer, err = mldsa.GenerateKey(mldsa.MLDSA44())
			case "ML-DSA-65":
				signer, err = mldsa.GenerateKey(mldsa.MLDSA65())
			case "ML-DSA-87":
				signer, err = mldsa.GenerateKey(mldsa.MLDSA87())
			}
			if err != nil {
				t.Fatal(err)
			}
			folder := t.TempDir()
			password := randomSLHOfflinePassword(t)
			defer clear(password)
			passwordPath := filepath.Join(folder, "password")
			if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			rootTemplate := &x509.Certificate{
				SerialNumber: big.NewInt(71), Subject: pkix.Name{CommonName: family + " root"},
				NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
				IsCA: true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign,
			}
			rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate,
				rootTemplate, signer.Public(), signer)
			if err != nil {
				t.Fatal(err)
			}
			rootPath := filepath.Join(folder, "root.crt")
			if err := os.WriteFile(rootPath, pem.EncodeToMemory(&pem.Block{
				Type: "CERTIFICATE", Bytes: rootDER,
			}), 0o600); err != nil {
				t.Fatal(err)
			}
			privateBlock, err := pemutil.Serialize(signer,
				pemutil.WithPassword(password))
			if err != nil {
				t.Fatal(err)
			}
			rootKeyPath := filepath.Join(folder, "root.key")
			if err := os.WriteFile(rootKeyPath, pem.EncodeToMemory(privateBlock),
				0o600); err != nil {
				t.Fatal(err)
			}
			leafPath := filepath.Join(folder, "leaf.crt")
			leafKeyPath := filepath.Join(folder, "leaf.key")
			createSLHOfflineTestCertificate(t, profile.String(), profileLeaf,
				"leaf.example.invalid", leafPath, leafKeyPath,
				passwordPath, rootPath, rootKeyPath)
			leafDER := readSLHOfflineTestCertificate(t, leafPath)
			options := composite.ChainOptions{
				Time: time.Now(), Purpose: x509.ExtKeyUsageServerAuth,
				DERLimits: composite.DERLimits{
					MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
				},
				MaxCertificates: 3, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
				[][]byte{leafDER}, options); err != nil {
				t.Fatalf("mixed offline chain: %v", err)
			}
		})
	}
}

func TestCreateNonSLHSubjectWithSLHIssuer(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	password := randomSLHOfflinePassword(t)
	defer clear(password)
	passwordPath := filepath.Join(folder, "password")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(folder, "root.crt")
	rootKeyPath := filepath.Join(folder, "root.key")
	createSLHOfflineTestCertificate(t, profile.String(), profileRootCA,
		"SLH root", rootPath, rootKeyPath, passwordPath, "", "")
	rootDER := readSLHOfflineTestCertificate(t, rootPath)
	families := []string{"EC", "OKP", "RSA"}
	if mldsa.Supported {
		families = append(families, "ML-DSA-44", "ML-DSA-65", "ML-DSA-87")
	}
	for _, family := range families {
		t.Run(family, func(t *testing.T) {
			certificatePath := filepath.Join(folder, family+".crt")
			keyPath := filepath.Join(folder, family+".key")
			set := flag.NewFlagSet("slh-issuer", flag.ContinueOnError)
			set.String("kty", "EC", "")
			set.String("profile", profileLeaf, "")
			set.String("ca", "", "")
			set.String("ca-key", "", "")
			set.String("ca-password-file", "", "")
			set.String("password-file", "", "")
			arguments := []string{
				"--kty=" + family,
				"--ca=" + rootPath,
				"--ca-key=" + rootKeyPath,
				"--ca-password-file=" + passwordPath,
				"--password-file=" + passwordPath,
				"leaf.example.invalid", certificatePath, keyPath,
			}
			if err := set.Parse(arguments); err != nil {
				t.Fatal(err)
			}
			if err := createAction(cli.NewContext(cli.NewApp(), set, nil)); err != nil {
				t.Fatalf("classical subject under SLH issuer: %v", err)
			}
			leafDER := readSLHOfflineTestCertificate(t, certificatePath)
			options := composite.ChainOptions{
				Time: time.Now(), Purpose: x509.ExtKeyUsageServerAuth,
				DERLimits: composite.DERLimits{
					MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000,
				},
				MaxCertificates: 3, MaxCRLs: 1,
				MaxPolicyWork: 10000, MaxNameWork: 10000,
			}
			if _, err := composite.VerifySLHChainWithoutRevocation(rootDER,
				[][]byte{leafDER}, options); err != nil {
				t.Fatalf("mixed path: %v", err)
			}
		})
	}
}

func TestCreateSLHSelfSignedLeafRequiresSubtle(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	password := randomSLHOfflinePassword(t)
	defer clear(password)
	passwordPath := filepath.Join(folder, "password")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	certificatePath := filepath.Join(folder, "self.crt")
	keyPath := filepath.Join(folder, "self.key")
	set := flag.NewFlagSet("slh-self-signed", flag.ContinueOnError)
	set.String("kty", "", "")
	set.String("profile", profileLeaf, "")
	set.String("password-file", "", "")
	set.Bool("subtle", false, "")
	arguments := []string{
		"--kty=" + profile.String(),
		"--profile=" + profileSelfSigned,
		"--password-file=" + passwordPath,
		"leaf.example.invalid", certificatePath, keyPath,
	}
	if err := set.Parse(arguments); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := createAction(ctx); err == nil {
		t.Fatal("self-signed leaf accepted without --subtle")
	}
	if _, err := os.Stat(certificatePath); !os.IsNotExist(err) {
		t.Fatal("certificate was written after refusal")
	}
	if err := set.Set("subtle", "true"); err != nil {
		t.Fatal(err)
	}
	if err := createAction(ctx); err != nil {
		t.Fatalf("self-signed SLH leaf: %v", err)
	}
	der := readSLHOfflineTestCertificate(t, certificatePath)
	certificate, err := composite.ParseSLHCertificate(der,
		composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32,
			MaxElements: 10000})
	if err != nil || certificate.VerifySignature(certificate) != nil {
		t.Fatalf("self-signed signature invalid: %v", err)
	}
}

func createSLHOfflineTestCertificate(t *testing.T, algorithm, role,
	subject, certPath, keyPath, passwordPath, issuerPath, issuerKeyPath string,
) {
	t.Helper()
	set := flag.NewFlagSet("slh-offline", flag.ContinueOnError)
	set.String("kty", "", "")
	set.String("profile", profileLeaf, "")
	set.String("password-file", "", "")
	set.String("ca", "", "")
	set.String("ca-key", "", "")
	set.String("ca-password-file", "", "")
	arguments := []string{
		"--kty=" + algorithm,
		"--profile=" + role,
		"--password-file=" + passwordPath,
	}
	if issuerPath != "" {
		arguments = append(arguments,
			"--ca="+issuerPath,
			"--ca-key="+issuerKeyPath,
			"--ca-password-file="+passwordPath)
	}
	arguments = append(arguments, subject, certPath, keyPath)
	if err := set.Parse(arguments); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if err := createAction(ctx); err != nil {
		t.Fatalf("create offline %s: %v", role, err)
	}
}

func readSLHOfflineTestCertificate(t *testing.T, path string) []byte {
	t.Helper()
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "CERTIFICATE" ||
		len(bytes.TrimSpace(rest)) != 0 {
		t.Fatalf("invalid offline certificate at %s", path)
	}
	return block.Bytes
}

func TestCreateSLHOfflineRejectsInputAlias(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	inputs := map[string]string{
		"ca":               filepath.Join(folder, "issuer.crt"),
		"ca-key":           filepath.Join(folder, "issuer.key"),
		"ca-password-file": filepath.Join(folder, "issuer.password"),
		"template":         filepath.Join(folder, "template.tpl"),
	}
	contents := make(map[string][]byte, len(inputs))
	for name, path := range inputs {
		value := make([]byte, 32)
		if _, err := rand.Read(value); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, value, 0o600); err != nil {
			t.Fatal(err)
		}
		contents[name] = value
	}
	passwordPath := filepath.Join(folder, "password")
	password := randomSLHOfflinePassword(t)
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	defer clear(password)
	for name, path := range inputs {
		for _, target := range []string{"certificate", "key"} {
			t.Run(name+"/"+target, func(t *testing.T) {
				certificatePath := filepath.Join(folder, "out.crt")
				keyPath := filepath.Join(folder, "out.key")
				if target == "certificate" {
					certificatePath = path
				} else {
					keyPath = path
				}
				set := flag.NewFlagSet("slh-offline-alias", flag.ContinueOnError)
				set.String("kty", "", "")
				set.String("profile", profileLeaf, "")
				set.String("password-file", "", "")
				set.String("ca", "", "")
				set.String("ca-key", "", "")
				set.String("ca-password-file", "", "")
				set.String("template", "", "")
				arguments := []string{
					"--kty=" + profile.String(),
					"--password-file=" + passwordPath,
					"--ca=" + inputs["ca"],
					"--ca-key=" + inputs["ca-key"],
					"--ca-password-file=" + inputs["ca-password-file"],
				}
				if name == "template" {
					arguments = append(arguments, "--template="+path)
				}
				arguments = append(arguments, "leaf.example.invalid", certificatePath, keyPath)
				if err := set.Parse(arguments); err != nil {
					t.Fatal(err)
				}
				if err := createAction(cli.NewContext(cli.NewApp(), set, nil)); err == nil {
					t.Fatal("output alias was accepted")
				}
				current, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(current, contents[name]) {
					t.Fatal("input file changed after refusal")
				}
			})
		}
	}
}

func TestSLHOfflineRejectsSymlinkedOutputParents(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	realParent := filepath.Join(folder, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	aliasParent := filepath.Join(folder, "alias")
	if err := os.Symlink(realParent, aliasParent); err != nil {
		t.Skipf("directory symlinks are unavailable: %v", err)
	}
	certificatePath := filepath.Join(realParent, "out.pem")
	keyPath := filepath.Join(aliasParent, "out.pem")
	if !slhPathsAlias(certificatePath, keyPath) {
		t.Fatal("nonexistent outputs through symlinked parents were not recognized as aliases")
	}
	password := randomSLHOfflinePassword(t)
	defer clear(password)
	passwordPath := filepath.Join(folder, "password")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("slh-offline-symlink-alias", flag.ContinueOnError)
	set.String("kty", "", "")
	set.String("profile", "", "")
	set.String("password-file", "", "")
	arguments := []string{
		"--kty=" + profile.String(),
		"--profile=" + profileRootCA,
		"--password-file=" + passwordPath,
		"root.example.invalid", certificatePath, keyPath,
	}
	if err := set.Parse(arguments); err != nil {
		t.Fatal(err)
	}
	if err := createAction(cli.NewContext(cli.NewApp(), set, nil)); err == nil {
		t.Fatal("aliased SLH certificate and key outputs were accepted")
	}
	if _, err := os.Stat(certificatePath); !os.IsNotExist(err) {
		t.Fatalf("output was created before alias refusal: %v", err)
	}
}

func TestSLHOfflineTemplateInputBounds(t *testing.T) {
	folder := t.TempDir()
	templatePath := filepath.Join(folder, "template.tpl")
	template := []byte(x509util.DefaultLeafTemplate)
	if err := os.WriteFile(templatePath, template, 0o600); err != nil {
		t.Fatal(err)
	}
	set := flag.NewFlagSet("slh-template-bound", flag.ContinueOnError)
	set.String("template", "", "")
	set.String("set-file", "", "")
	set.String("profile", profileLeaf, "")
	if err := set.Set("template", templatePath); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(cli.NewApp(), set, nil)
	if _, _, err := slhOfflineTemplate(ctx, "leaf.example.invalid",
		profileLeaf, int64(len(template))); err != nil {
		t.Fatalf("template at limit: %v", err)
	}
	if _, _, err := slhOfflineTemplate(ctx, "leaf.example.invalid",
		profileLeaf, int64(len(template)-1)); err == nil {
		t.Fatal("template beyond limit accepted")
	}
	if err := set.Set("template", ""); err != nil {
		t.Fatal(err)
	}
	setPath := filepath.Join(folder, "set.json")
	if err := os.WriteFile(setPath, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := set.Set("set-file", setPath); err != nil {
		t.Fatal(err)
	}
	if _, _, err := slhOfflineTemplate(ctx, "leaf.example.invalid",
		profileLeaf, 2); err != nil {
		t.Fatalf("set-file at limit: %v", err)
	}
	if err := os.WriteFile(setPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := slhOfflineTemplate(ctx, "leaf.example.invalid",
		profileLeaf, 2); err == nil {
		t.Fatal("set-file beyond limit accepted")
	}
}

func TestCreateClassicalOfflineKeepsInheritedRoute(t *testing.T) {
	folder := t.TempDir()
	password := randomSLHOfflinePassword(t)
	defer clear(password)
	passwordPath := filepath.Join(folder, "password")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	rootPath := filepath.Join(folder, "classic-root.crt")
	rootKeyPath := filepath.Join(folder, "classic-root.key")
	createClassicalOfflineTestCertificate(t, "classic root", profileRootCA,
		rootPath, rootKeyPath, passwordPath, "", "")
	leafPath := filepath.Join(folder, "classic-leaf.crt")
	leafKeyPath := filepath.Join(folder, "classic-leaf.key")
	createClassicalOfflineTestCertificate(t, "leaf.example.invalid", profileLeaf,
		leafPath, leafKeyPath, passwordPath, rootPath, rootKeyPath)
	rootDER := readSLHOfflineTestCertificate(t, rootPath)
	leafDER := readSLHOfflineTestCertificate(t, leafPath)
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil || leaf.CheckSignatureFrom(root) != nil {
		t.Fatalf("inherited classical route changed: %v", err)
	}
}

func TestCreateOfflineRejectsMismatchedSLHIssuerKey(t *testing.T) {
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	if err != nil {
		t.Fatal(err)
	}
	folder := t.TempDir()
	password := randomSLHOfflinePassword(t)
	defer clear(password)
	passwordPath := filepath.Join(folder, "password")
	if err := os.WriteFile(passwordPath, password, 0o600); err != nil {
		t.Fatal(err)
	}
	firstCertificatePath := filepath.Join(folder, "first.crt")
	firstKeyPath := filepath.Join(folder, "first.key")
	createSLHOfflineTestCertificate(t, profile.String(), profileRootCA,
		"first root", firstCertificatePath, firstKeyPath,
		passwordPath, "", "")
	secondCertificatePath := filepath.Join(folder, "second.crt")
	secondKeyPath := filepath.Join(folder, "second.key")
	createSLHOfflineTestCertificate(t, profile.String(), profileRootCA,
		"second root", secondCertificatePath, secondKeyPath,
		passwordPath, "", "")
	for _, family := range []string{profile.String(), "EC"} {
		t.Run(family, func(t *testing.T) {
			certificatePath := filepath.Join(folder, family+".crt")
			keyPath := filepath.Join(folder, family+".key")
			set := flag.NewFlagSet("slh-wrong-issuer", flag.ContinueOnError)
			set.String("kty", "EC", "")
			set.String("profile", profileLeaf, "")
			set.String("password-file", "", "")
			set.String("ca", "", "")
			set.String("ca-key", "", "")
			set.String("ca-password-file", "", "")
			arguments := []string{
				"--kty=" + family,
				"--password-file=" + passwordPath,
				"--ca=" + firstCertificatePath,
				"--ca-key=" + secondKeyPath,
				"--ca-password-file=" + passwordPath,
				"leaf.example.invalid", certificatePath, keyPath,
			}
			if err := set.Parse(arguments); err != nil {
				t.Fatal(err)
			}
			if err := createAction(cli.NewContext(cli.NewApp(), set, nil)); err == nil {
				t.Fatal("mismatched issuer key was accepted")
			}
			if _, err := os.Stat(certificatePath); !os.IsNotExist(err) {
				t.Fatal("certificate was written after mismatch")
			}
			if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
				t.Fatal("subject key was written after mismatch")
			}
		})
	}
}

func createClassicalOfflineTestCertificate(t *testing.T, subject,
	role, certificatePath, keyPath, passwordPath, issuerPath, issuerKeyPath string,
) {
	t.Helper()
	set := flag.NewFlagSet("classic-offline", flag.ContinueOnError)
	set.String("kty", "EC", "")
	set.String("profile", profileLeaf, "")
	set.String("password-file", "", "")
	set.String("ca", "", "")
	set.String("ca-key", "", "")
	set.String("ca-password-file", "", "")
	arguments := []string{
		"--kty=OKP", "--profile=" + role,
		"--password-file=" + passwordPath,
	}
	if issuerPath != "" {
		arguments = append(arguments,
			"--ca="+issuerPath,
			"--ca-key="+issuerKeyPath,
			"--ca-password-file="+passwordPath)
	}
	arguments = append(arguments, subject, certificatePath, keyPath)
	if err := set.Parse(arguments); err != nil {
		t.Fatal(err)
	}
	if err := createAction(cli.NewContext(cli.NewApp(), set, nil)); err != nil {
		t.Fatalf("inherited create %s: %v", role, err)
	}
}
