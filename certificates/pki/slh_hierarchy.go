// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// SLHRootImport retains the original key path. Initialization copies only
// the public certificate; it never creates a second persistent key file.
type SLHRootImport struct {
	CertificateDER []byte
	KeyPath        string
	Password       []byte
}

// GenerateSLHHierarchy creates an RFC 9909 root and intermediate with one
// encrypted PKCS#8 file per local key and a separate classical TLS identity.
// Files are written by the existing PKI.Save path, with its failure semantics.
func (p *PKI) GenerateSLHHierarchy(name, organization string,
	password []byte, imported *SLHRootImport,
) error {
	if p == nil || p.options == nil || len(password) == 0 {
		return errors.New("SLH CA initialization requires a password")
	}
	var profile slhdsa.Profile
	for _, candidate := range slhdsa.Profiles() {
		if candidate.String() == p.options.x509Profile {
			profile = candidate
			break
		}
	}
	if profile.String() != p.options.x509Profile {
		return slhdsa.ErrProfile
	}
	if p.options.kmsURI != "" {
		return p.generatePKCS11SLHHierarchy(name, organization, password, imported, profile)
	}
	if _, ok := p.keyManager.(*pkcs11.PKCS11); ok {
		return errors.New("SLH PKCS #11 initialization requires a configured KMS URI")
	}
	if !p.casOptions.Is(apiv1.SoftCAS) || p.casOptions.KeyManager != nil ||
		p.Kms != nil || p.options.rootKeyURI != "" ||
		p.options.intermediateKeyURI != "" ||
		p.options.deploymentType != StandaloneDeployment ||
		p.options.enableAdmin || p.options.enableSSH ||
		p.options.noDB || p.options.isHelm {
		return errors.New("SLH initialization requires standalone local CA")
	}
	if name == "" || organization == "" || len(p.Root) == 0 ||
		len(p.RootKey) == 0 || p.Intermediate == "" || p.IntermediateKey == "" {
		return errors.New("SLH hierarchy name or paths are missing")
	}
	if imported != nil {
		if err := p.checkSLHOutputPaths(imported.KeyPath); err != nil {
			return err
		}
	} else if err := p.checkSLHOutputPaths(p.RootKey[0]); err != nil {
		return err
	}
	limits := hierarchyDERLimits
	now := time.Now().UTC()
	var rootDER []byte
	var rootSigner *slhdsa.PrivateKey
	var err error
	if imported != nil {
		rootDER, rootSigner, err = openImportedSLHRoot(imported, profile,
			password, limits, now)
		if err != nil {
			return err
		}
		p.RootKey[0] = imported.KeyPath
	} else {
		rootSigner, err = slhdsa.GenerateKey(rand.Reader, profile)
		if err != nil {
			return err
		}
		if err := p.storeEncryptedSLHKey(p.RootKey[0], rootSigner, password); err != nil {
			return err
		}
		serial, err := compositeSerial()
		if err != nil {
			return err
		}
		rootDER, err = composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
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
		}, nil, rootSigner.PublicKey(), rootSigner, limits)
		if err != nil {
			return err
		}
	}
	options := composite.ChainOptions{
		Time:            now,
		DERLimits:       limits,
		MaxCertificates: 2,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	if _, err := composite.VerifySLHIssuerChain(rootDER, nil, options); err != nil {
		return errors.New("SLH root certificate is invalid")
	}
	issuerSigner, err := slhdsa.GenerateKey(rand.Reader, profile)
	if err != nil {
		return err
	}
	if err := p.storeEncryptedSLHKey(p.IntermediateKey, issuerSigner, password); err != nil {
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
	issuerDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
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
	}, rootDER, issuerSigner.PublicKey(), rootSigner, limits)
	if err != nil {
		return err
	}
	if _, err := composite.VerifySLHIssuerChain(rootDER,
		[][]byte{issuerDER}, options); err != nil {
		return errors.New("SLH intermediate certificate is invalid")
	}
	p.Files[p.Root[0]] = pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: rootDER,
	})
	p.Files[p.Intermediate] = pem.EncodeToMemory(&pem.Block{
		Type: "CERTIFICATE", Bytes: issuerDER,
	})
	rootHash := sha256.Sum256(rootDER)
	p.slhRootFingerprint = hex.EncodeToString(rootHash[:])
	p.Defaults.Fingerprint = p.slhRootFingerprint
	if !p.options.pkiOnly {
		if err := p.generatePQCServiceTLS(name, password,
			filepath.Join(filepath.Dir(p.Intermediate), "service_tls.crt"),
			filepath.Join(filepath.Dir(p.IntermediateKey), "service_tls_key")); err != nil {
			return err
		}
	}
	return nil
}

// Key and certificate destinations must not overwrite an imported root key
// or one another. Existing hard links and symlink targets are compared too.
func (p *PKI) checkSLHOutputPaths(rootKeyPath string) error {
	paths := []string{
		rootKeyPath,
		p.Root[0],
		p.Intermediate,
		p.IntermediateKey,
		filepath.Join(filepath.Dir(p.Intermediate), "service_tls.crt"),
		filepath.Join(filepath.Dir(p.IntermediateKey), "service_tls_key"),
		p.config,
		p.defaults,
		p.profileDefaults,
	}
	for path := range p.Files {
		paths = append(paths, path)
	}
	for i, left := range paths {
		if left == "" {
			continue
		}
		for _, right := range paths[i+1:] {
			if right == "" {
				continue
			}
			aliases, err := slhPathsAlias(left, right)
			if err != nil {
				return err
			}
			if aliases {
				return errors.New("SLH CA output paths must be distinct")
			}
		}
	}
	return nil
}

func slhPathsAlias(left, right string) (bool, error) {
	leftPath, err := slhResolvedPath(left)
	if err != nil {
		return false, err
	}
	rightPath, err := slhResolvedPath(right)
	if err != nil {
		return false, err
	}
	if runtime.GOOS == "windows" {
		if strings.EqualFold(leftPath, rightPath) {
			return true, nil
		}
	} else if leftPath == rightPath {
		return true, nil
	}
	leftInfo, leftErr := os.Stat(left)
	rightInfo, rightErr := os.Stat(right)
	if leftErr != nil && !errors.Is(leftErr, os.ErrNotExist) {
		return false, leftErr
	}
	if rightErr != nil && !errors.Is(rightErr, os.ErrNotExist) {
		return false, rightErr
	}
	return leftErr == nil && rightErr == nil &&
		os.SameFile(leftInfo, rightInfo), nil
}

func slhResolvedPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		return real, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(abs))
	if err == nil {
		return filepath.Join(parent, filepath.Base(abs)), nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return abs, nil
	}
	return "", err
}

func (p *PKI) storeEncryptedSLHKey(path string, key *slhdsa.PrivateKey,
	password []byte,
) error {
	block, err := pemutil.Serialize(key, pemutil.WithPassword(password))
	if err != nil {
		return err
	}
	if block.Type != "ENCRYPTED PRIVATE KEY" {
		return errors.New("SLH private key encryption failed")
	}
	p.Files[path] = pem.EncodeToMemory(block)
	return nil
}

func openImportedSLHRoot(imported *SLHRootImport, profile slhdsa.Profile,
	defaultPassword []byte, limits composite.DERLimits, now time.Time,
) ([]byte, *slhdsa.PrivateKey, error) {
	if imported.KeyPath == "" || len(imported.CertificateDER) == 0 {
		return nil, nil, errors.New("SLH root import requires certificate and key")
	}
	root, err := composite.ParseSLHCertificate(imported.CertificateDER, limits)
	if err != nil {
		return nil, nil, errors.New("SLH root certificate is invalid")
	}
	public, err := slhdsa.ParseSPKI(root.SubjectPublicKeyInfoDER())
	if err != nil || public.Profile() != profile {
		return nil, nil, errors.New("SLH root profile does not match")
	}
	options := composite.ChainOptions{
		Time:            now,
		DERLimits:       limits,
		MaxCertificates: 2,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	if _, err := composite.VerifySLHIssuerChain(imported.CertificateDER,
		nil, options); err != nil {
		return nil, nil, errors.New("SLH root is not a valid self-signed CA")
	}
	file, err := fileutil.OpenRegularReadOnly(imported.KeyPath)
	if err != nil {
		return nil, nil, err
	}
	encoded, readErr := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, nil, err
	}
	if len(encoded) > 1<<20 {
		return nil, nil, errors.New("SLH root key file exceeds 1 MiB")
	}
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("SLH root key must be one encrypted PKCS#8 object")
	}
	password := imported.Password
	if len(password) == 0 {
		password = defaultPassword
	}
	privateValue, err := pemutil.Parse(encoded, pemutil.WithPassword(password))
	if err != nil {
		return nil, nil, errors.New("SLH root key decryption failed")
	}
	private, ok := privateValue.(*slhdsa.PrivateKey)
	if !ok || private.Profile() != profile || !public.Equal(private.PublicKey()) {
		return nil, nil, errors.New("SLH root key does not match certificate")
	}
	return bytes.Clone(imported.CertificateDER), private, nil
}
