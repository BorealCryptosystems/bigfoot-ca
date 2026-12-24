// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// LocalRootImport points to the original encrypted root key. An empty
// password selects the new CA password. No private file is copied.
type LocalRootImport struct {
	CertificateDER []byte
	KeyPath        string
	Password       []byte
}

type hierarchyKey interface {
	public() crypto.PublicKey
	certify(*x509.Certificate, []byte, crypto.PublicKey) ([]byte, error)
	check([]byte) error
}

type singleCAKey struct{ crypto.Signer }
type compositeCAKey struct{ *localkey.Signer }

func (k singleCAKey) public() crypto.PublicKey    { return k.Public() }
func (k compositeCAKey) public() crypto.PublicKey { return k.PublicKey() }

func (k compositeCAKey) check(der []byte) error {
	cert, err := composite.ParseCompositeIssuer(der, hierarchyDERLimits)
	if err != nil {
		return err
	}
	return apiv1.ProveCompositeIssuer(cert, k.Signer)
}

func (k singleCAKey) check(der []byte) error {
	cert, err := composite.ParseMixedCertificate(der, hierarchyDERLimits)
	if err != nil {
		return err
	}
	return keyutil.VerifyPair(cert.PublicKey, k.Signer)
}

func (k singleCAKey) certify(tpl *x509.Certificate, parent []byte, subject crypto.PublicKey) ([]byte, error) {
	if pair, ok := subject.(*composite.PublicKey); ok {
		return composite.CreateCompositeSubjectCertificate(tpl, parent, pair, k.Signer, hierarchyDERLimits)
	}
	if _, ok := k.Public().(*slhdsa.PublicKey); ok {
		return composite.CreateSLHCertificateFromIssuer(tpl, parent, subject, k.Signer, hierarchyDERLimits)
	}
	if slh, ok := subject.(*slhdsa.PublicKey); ok {
		return composite.CreateSLHSubjectCertificateFromIssuer(tpl, parent, slh, k.Signer, hierarchyDERLimits)
	}
	issuer := tpl
	if parent != nil {
		var err error
		issuer, err = x509.ParseCertificate(parent)
		if err != nil {
			return nil, err
		}
	}
	return x509.CreateCertificate(rand.Reader, tpl, issuer, subject, k.Signer)
}

func (k compositeCAKey) certify(tpl *x509.Certificate, parent []byte, subject crypto.PublicKey) ([]byte, error) {
	if parent == nil {
		return k.CreateCertificate(tpl, nil, k.PublicKey(), hierarchyDERLimits)
	}
	return composite.CreateMixedCertificate(tpl, parent, subject, k.Signer, hierarchyDERLimits)
}

func profileOfCA(key crypto.PublicKey) (string, error) {
	switch pub := key.(type) {
	case *composite.PublicKey:
		return pub.Profile().Name()
	case *slhdsa.PublicKey:
		return pub.Profile().String(), nil
	case *mldsa.PublicKey:
		return pub.Parameters().String(), nil
	default:
		if _, err := x509.MarshalPKIXPublicKey(key); err != nil {
			return "", err
		}
		return "classic", nil
	}
}

func (p *PKI) newHierarchyKey(profile, path string, password []byte) (hierarchyKey, error) {
	if capability.IsComposite(profile) {
		id, err := composite.ProfileFromName(profile)
		if err != nil {
			return nil, err
		}
		spki, err := localkey.CreateEncrypted(path, id, password)
		if err != nil {
			return nil, err
		}
		key, err := localkey.OpenEncrypted(path, id, spki, password)
		if err != nil {
			return nil, err
		}
		return compositeCAKey{key}, nil
	}
	var signer crypto.Signer
	var err error
	switch {
	case profile == "classic":
		signer, err = keyutil.GenerateDefaultSigner()
	case capability.IsMLDSA(profile):
		signer, err = keyutil.GenerateSigner(profile, "", 0)
	case capability.IsSLH(profile):
		for _, selected := range slhdsa.Profiles() {
			if selected.String() == profile {
				signer, err = slhdsa.GenerateKey(rand.Reader, selected)
				break
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, errors.New("unavailable CA signer")
	}
	block, err := pemutil.Serialize(signer, pemutil.WithPKCS8(true), pemutil.WithPassword(password))
	if err != nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		return nil, errors.New("CA key encryption failed")
	}
	p.Files[path] = pem.EncodeToMemory(block)
	return singleCAKey{signer}, nil
}

func openLocalRoot(profile string, imported *LocalRootImport, password []byte, now time.Time) (hierarchyKey, error) {
	if err := composite.ValidateMixedTrustAnchor(imported.CertificateDER, now, hierarchyDERLimits); err != nil {
		return nil, errors.New("invalid imported root")
	}
	cert, err := composite.ParseMixedCertificate(imported.CertificateDER, hierarchyDERLimits)
	if err != nil || cert.KeyUsage&x509.KeyUsageCRLSign == 0 || cert.MaxPathLenZero {
		return nil, errors.New("imported root cannot issue this intermediate")
	}
	actual, err := profileOfCA(cert.PublicKey)
	if err != nil || actual != profile {
		return nil, errors.New("imported root public key does not match --root-x509-profile")
	}
	if len(imported.Password) > 0 {
		password = imported.Password
	}
	if pub, ok := cert.PublicKey.(*composite.PublicKey); ok {
		key, err := localkey.OpenEncrypted(imported.KeyPath, pub.Profile(), cert.RawSubjectPublicKeyInfo, password)
		if err != nil {
			return nil, err
		}
		return compositeCAKey{key}, nil
	}
	file, err := fileutil.OpenRegularReadOnly(imported.KeyPath)
	if err != nil {
		return nil, err
	}
	const limit = 1 << 20
	encoded, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	if err := errors.Join(readErr, file.Close()); err != nil {
		return nil, err
	}
	defer clear(encoded)
	if len(encoded) > limit {
		return nil, errors.New("root key exceeds 1 MiB")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.HasPrefix(bytes.TrimSpace(encoded), []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) || bytes.Count(encoded, []byte("-----BEGIN ")) != 1 {
		return nil, errors.New("one encrypted PKCS#8 root private key is required")
	}
	key, err := pemutil.Parse(encoded, pemutil.WithPassword(password))
	signer, ok := key.(crypto.Signer)
	if err != nil || !ok || keyutil.VerifyPair(cert.PublicKey, signer) != nil {
		return nil, errors.New("root key does not match imported certificate")
	}
	return singleCAKey{signer}, nil
}

func hierarchyTemplate(name, org string, now time.Time, parent []byte) (*x509.Certificate, error) {
	serial, err := compositeSerial()
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: name + " Root CA", Organization: []string{org}},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(10 * 365 * 24 * time.Hour),
		IsCA:         true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if parent != nil {
		tpl.Subject.CommonName = name + " Intermediate CA"
		tpl.NotBefore, tpl.NotAfter, err = pqcIntermediateValidity(parent, now)
		if err != nil {
			return nil, err
		}
		tpl.MaxPathLen = 0
		tpl.MaxPathLenZero = true
	}
	return tpl, nil
}

// GenerateLocalHierarchy selects an explicit root and a distinct issuer
// profile from WithX509Profile. Local only. Generated composite PKCS#8
// files are created exclusively at their final locations, the other
// encrypted files and public certificates are written through PKI.Save.
func (p *PKI) GenerateLocalHierarchy(name, org string, password []byte, rootProfile string, imported *LocalRootImport) error {
	if p == nil || p.options == nil || !p.casOptions.Is(apiv1.SoftCAS) || p.casOptions.KeyManager != nil || p.Kms != nil ||
		p.options.kmsURI != "" || p.options.rootKeyURI != "" || p.options.intermediateKeyURI != "" || p.options.deploymentType != StandaloneDeployment || p.options.isHelm {
		return errors.New("explicit local hierarchy requires standalone SoftCAS with local keys")
	}
	if name == "" || org == "" || len(password) == 0 || len(p.Root) != 1 || len(p.RootKey) != 1 || p.Intermediate == "" || p.IntermediateKey == "" {
		return errors.New("missing CA name, password or file paths")
	}
	issuerProfile := p.options.x509Profile
	for _, profile := range []string{rootProfile, issuerProfile} {
		if profile == "" {
			return errors.New("missing root or issuer signing profile")
		}
		if err := capability.CheckX509Profile(profile, "softkms"); err != nil {
			return err
		}
	}
	rootPath := p.RootKey[0]
	outputs := []string{p.Root[0], p.Intermediate, p.IntermediateKey}
	if imported != nil {
		rootPath = imported.KeyPath
	} else {
		outputs = append(outputs, rootPath)
	}
	service := capability.IsComposite(rootProfile) || capability.IsSLH(rootProfile) || capability.IsComposite(issuerProfile) || capability.IsSLH(issuerProfile)
	serviceCert := filepath.Join(filepath.Dir(p.Intermediate), "service_tls.crt")
	serviceKey := filepath.Join(filepath.Dir(p.IntermediateKey), "service_tls_key")
	if service && !p.options.pkiOnly {
		if len(p.DnsNames) == 0 {
			return errors.New("missing service TLS names")
		}
		outputs = append(outputs, serviceCert, serviceKey)
	}
	if rootPath == "" {
		return errors.New("missing root key path")
	}
	if err := p.checkSLHOutputPaths(rootPath); err != nil {
		return err
	}
	for _, out := range outputs {
		if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
			return errors.New("hierarchy requires new file paths")
		}
		dir, err := os.Stat(filepath.Dir(out))
		if err != nil || !dir.IsDir() {
			return errors.New("hierarchy output directory unavailable")
		}
	}
	now := time.Now().UTC()
	var root hierarchyKey
	var der []byte
	var err error
	if imported != nil {
		root, err = openLocalRoot(rootProfile, imported, password, now)
		if err != nil {
			return err
		}
		der = bytes.Clone(imported.CertificateDER)
		p.RootKey[0] = rootPath
	} else {
		template, err := hierarchyTemplate(name, org, now, nil)
		if err != nil {
			return err
		}
		root, err = p.newHierarchyKey(rootProfile, rootPath, password)
		if err != nil {
			return err
		}
		der, err = root.certify(template, nil, root.public())
		if err != nil {
			return err
		}
	}
	if composite.ValidateMixedTrustAnchor(der, now, hierarchyDERLimits) != nil || root.check(der) != nil {
		return errors.New("CA root validation or key proof failed")
	}
	template, err := hierarchyTemplate(name, org, now, der)
	if err != nil {
		return err
	}
	issuer, err := p.newHierarchyKey(issuerProfile, p.IntermediateKey, password)
	if err != nil {
		return err
	}
	child, err := root.certify(template, der, issuer.public())
	if err != nil {
		return err
	}
	opts := composite.ChainOptions{
		Time: now, DERLimits: hierarchyDERLimits, MaxCertificates: 2, MaxCRLs: 1,
		MaxNameWork: 10000, MaxPolicyWork: 10000,
	}
	if _, err := composite.VerifyMixedIssuerChain(der, [][]byte{child}, opts); err != nil {
		return err
	}
	if err := issuer.check(child); err != nil {
		return err
	}
	rootCert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	if err := p.WriteRootCertificate(rootCert, nil, nil); err != nil {
		return err
	}
	p.Files[p.Intermediate] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: child})
	if service {
		p.mixedRootFingerprint = p.Defaults.Fingerprint
		if !p.options.pkiOnly {
			return p.generatePQCServiceTLS(name, password, serviceCert, serviceKey)
		}
	}
	return nil
}
