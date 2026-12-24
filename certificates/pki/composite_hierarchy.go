package pki

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"path/filepath"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

var hierarchyDERLimits = composite.DERLimits{
	MaxBytes:    composite.MaxTransportChainDERBytes,
	MaxDepth:    32,
	MaxElements: 10000,
}

// CompositeRootImport selects an existing encrypted root key. The private
// key remains at KeyPath; only the public certificate is copied to the PKI.
type CompositeRootImport struct {
	CertificateDER []byte
	KeyPath        string
	Password       []byte
}

// GenerateCompositeHierarchy creates one RFC 10073 root and intermediate
// hierarchy and, for a runnable CA, a separate classical HTTPS identity.
// Keys are stored in one encrypted PKCS#8 file apiece. Direct file writes
// follow the existing step ca init failure semantics; no backup is created.
func (p *PKI) GenerateCompositeHierarchy(name, organization string,
	password []byte, imported *CompositeRootImport,
) error {
	return p.generateCompositeHierarchy(name, organization, password, imported, "")
}

// GenerateCompositeHierarchyWithRootProfile generates a fresh RFC 10073
// root with an explicit profile. WithX509Profile selects the intermediate.
// Both profiles must be available with the same provider before key creation.
func (p *PKI) GenerateCompositeHierarchyWithRootProfile(name, organization string,
	password []byte, rootProfile string,
) error {
	if rootProfile == "" {
		return errors.New("a composite root profile is required")
	}
	return p.generateCompositeHierarchy(name, organization, password, nil, rootProfile)
}

type hierarchyCompositeSigner interface {
	apiv1.CompositeIssuerSigner
	composite.CompositeCertificateSigner
	CreateCertificate(*x509.Certificate, *x509.Certificate, *composite.PublicKey, composite.DERLimits) ([]byte, error)
}

func (p *PKI) createCompositeSigner(path string, profile composite.Profile, password []byte) (hierarchyCompositeSigner, error) {
	if !p.usesCompositeSoftKMS() {
		spki, err := localkey.CreateEncrypted(path, profile, password)
		if err != nil {
			return nil, err
		}
		return localkey.OpenEncrypted(path, profile, spki, password)
	}
	manager, ok := p.keyManager.(*softkms.SoftKMS)
	if !ok || manager == nil {
		return nil, errors.New("SoftKMS composite manager is unavailable")
	}
	ref, err := softkms.CompositeReference(path)
	if err != nil {
		return nil, err
	}
	pq, traditional, err := softkms.CompositeReferences(ref, password)
	if err != nil {
		return nil, err
	}
	spki, err := manager.CreateCompositePair(ref, profile, password)
	if err != nil {
		return nil, err
	}
	return composite.OpenKMSSigner(manager, profile, pq, traditional, spki, hierarchyDERLimits)
}

func closeHierarchySigner(signer hierarchyCompositeSigner, result *error) {
	if handle, ok := signer.(*composite.KMSSigner); ok {
		*result = errors.Join(*result, handle.Close())
	}
}

func (p *PKI) generateCompositeHierarchy(name, organization string,
	password []byte, imported *CompositeRootImport, rootName string,
) (result error) {
	if p == nil || p.options == nil {
		return errors.New("composite PKI is unavailable")
	}
	profile, err := composite.ProfileFromName(p.options.x509Profile)
	if err != nil {
		return err
	}
	if rootName == "" {
		rootName = p.options.x509Profile
	}
	rootProfile, err := composite.ProfileFromName(rootName)
	if err != nil {
		return err
	}
	provider := "softkms"
	if p.options.kmsURI != "" {
		provider = "pkcs11"
	}
	for _, name := range []string{rootName, p.options.x509Profile} {
		if err := capability.CheckX509Profile(name, provider); err != nil {
			return err
		}
	}
	if provider == "pkcs11" {
		return p.generatePKCS11CompositeHierarchy(name, organization,
			password, imported, rootProfile, profile)
	}
	if p.usesCompositeSoftKMS() && imported != nil {
		return errors.New("SoftKMS requires generated CA pairs")
	}
	if !p.casOptions.Is(apiv1.SoftCAS) || (!p.usesCompositeSoftKMS() && p.casOptions.KeyManager != nil) ||
		(p.Kms != nil && !p.usesCompositeSoftKMS()) || p.options.rootKeyURI != "" ||
		p.options.intermediateKeyURI != "" ||
		p.options.deploymentType != StandaloneDeployment ||
		p.options.enableAdmin || p.options.enableSSH ||
		p.options.noDB || p.options.isHelm {
		return errors.New("composite initialization requires standalone local CA")
	}
	if len(password) == 0 {
		return localkey.ErrPassword
	}
	if name == "" || organization == "" || len(p.Root) == 0 ||
		len(p.RootKey) == 0 || p.Intermediate == "" ||
		p.IntermediateKey == "" {
		return errors.New("composite hierarchy name or paths are missing")
	}

	var rootDER []byte
	var rootSigner hierarchyCompositeSigner
	if imported != nil {
		if len(imported.CertificateDER) == 0 || imported.KeyPath == "" {
			return errors.New("composite root import requires a certificate and key")
		}
		rootDER = append([]byte(nil), imported.CertificateDER...)
		root, err := composite.ValidateTrustAnchor(rootDER, time.Now(), hierarchyDERLimits)
		if err != nil || !root.SubjectPublicKey().Profile().Available() {
			return errors.New("imported composite root is invalid or unavailable")
		}
		spki, err := composite.MarshalSubjectPublicKeyInfo(root.SubjectPublicKey(), hierarchyDERLimits)
		if err != nil {
			return err
		}
		rootSigner, err = localkey.OpenEncrypted(imported.KeyPath, root.SubjectPublicKey().Profile(), spki, imported.Password)
		if err != nil {
			return err
		}
		p.RootKey[0] = imported.KeyPath
	} else {
		rootSigner, err = p.createCompositeSigner(p.RootKey[0], rootProfile, password)
		if err != nil {
			return err
		}
		defer closeHierarchySigner(rootSigner, &result)
		rootPublic, err := rootSigner.IssuerPublicKey()
		if err != nil {
			return err
		}
		now := time.Now().UTC()
		serial, err := compositeSerial()
		if err != nil {
			return err
		}
		rootDER, err = rootSigner.CreateCertificate(&x509.Certificate{
			SerialNumber: serial,
			Subject: pkix.Name{
				CommonName:   name + " Root CA",
				Organization: []string{organization},
			},
			NotBefore:             now.Add(-time.Minute),
			NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
			IsCA:                  true,
			BasicConstraintsValid: true,
			MaxPathLen:            1,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		}, nil, rootPublic, hierarchyDERLimits)
		if err != nil {
			return err
		}
	}
	root, err := composite.ValidateTrustAnchor(rootDER, time.Now(), hierarchyDERLimits)
	if err != nil || root.SubjectPublicKey().Profile() != rootSigner.Profile() {
		return errors.New("composite root is invalid")
	}
	if err := apiv1.ProveCompositeIssuer(root, rootSigner); err != nil {
		return err
	}
	issuerSigner, err := p.createCompositeSigner(p.IntermediateKey, profile, password)
	if err != nil {
		return err
	}
	defer closeHierarchySigner(issuerSigner, &result)
	issuerPublic, err := issuerSigner.IssuerPublicKey()
	if err != nil {
		return err
	}
	serial, err := compositeSerial()
	if err != nil {
		return err
	}
	notBefore, notAfter, err := pqcIntermediateValidity(rootDER, time.Now())
	if err != nil {
		return err
	}
	issuerDER, err := rootSigner.CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   name + " Intermediate CA",
			Organization: []string{organization},
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, root, issuerPublic, hierarchyDERLimits)
	if err != nil {
		return err
	}
	issuer, err := composite.ParseCertificate(issuerDER, hierarchyDERLimits)
	if err != nil || issuer.SubjectPublicKey().Profile() != profile || issuer.Profile() != rootSigner.Profile() ||
		issuer.VerifySignature(root.SubjectPublicKey()) != nil {
		return errors.New("composite intermediate is invalid")
	}
	if err := apiv1.ProveCompositeIssuer(issuer, issuerSigner); err != nil {
		return err
	}
	p.Files[p.Root[0]] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	p.Files[p.Intermediate] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})
	rootHash := sha256.Sum256(rootDER)
	p.compositeRootFingerprint = hex.EncodeToString(rootHash[:])
	p.Defaults.Fingerprint = p.compositeRootFingerprint
	if !p.options.pkiOnly {
		if err := p.generateCompositeServiceTLS(name, password); err != nil {
			return err
		}
	}
	return nil
}

// Keep both ends of the intermediate's validity inside the signed root
// interval, including when the operator imports a recently created or
// short-lived root. X.509 validity is encoded at whole-second precision.
func pqcIntermediateValidity(rootDER []byte, now time.Time) (time.Time, time.Time, error) {
	root, err := x509.ParseCertificate(rootDER)
	if err != nil || !root.IsCA || !root.BasicConstraintsValid || now.Before(root.NotBefore) || !now.Before(root.NotAfter) {
		return time.Time{}, time.Time{}, errors.New("no current validity interval for the issuing root")
	}
	now = now.UTC().Truncate(time.Second)
	start := now.Add(-time.Minute)
	end := now.Add(10 * 365 * 24 * time.Hour)
	if start.Before(root.NotBefore) {
		start = root.NotBefore
	}
	if end.After(root.NotAfter) {
		end = root.NotAfter
	}
	return start, end, nil
}

func compositeSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for {
		serial, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		if serial.Sign() > 0 {
			return serial, nil
		}
	}
}

func (p *PKI) generateCompositeServiceTLS(name string, password []byte) error {
	return p.generatePQCServiceTLS(name, password,
		filepath.Join(GetPublicPath(), "service_tls.crt"),
		filepath.Join(GetSecretsPath(), "service_tls_key"))
}

func (p *PKI) generatePQCServiceTLS(name string, password []byte,
	certPath, keyPath string,
) error {
	if len(p.DnsNames) == 0 {
		return errors.New("service TLS DNS names are missing")
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(private)
	serial, err := compositeSerial()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name + " Service TLS"},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, host := range p.DnsNames {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = append(template.IPAddresses, ip)
		} else {
			template.DNSNames = append(template.DNSNames, host)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		return err
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return err
	}
	defer clear(privateDER)
	block, err := pemutil.EncryptPKCS8PrivateKey(rand.Reader, privateDER,
		password, x509.PEMCipherAES256)
	if err != nil {
		return err
	}
	p.Files[certPath] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	p.Files[keyPath] = pem.EncodeToMemory(block)
	p.serviceTLS = &config.ServiceTLSConfig{
		Cert: certPath,
		Key:  keyPath,
		Root: certPath,
	}
	p.Defaults.Root = certPath
	hash := sha256.Sum256(der)
	p.Defaults.Fingerprint = hex.EncodeToString(hash[:])
	return nil
}
