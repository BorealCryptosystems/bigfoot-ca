// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// generatePKCS11SLHHierarchy keeps both CA signing keys on the selected token.
// An error after CreateKey can leave an object on that token; it is never
// retried or silently replaced with a software key.
func (p *PKI) generatePKCS11SLHHierarchy(name, organization string,
	password []byte, imported *SLHRootImport, profile slhdsa.Profile,
) error {
	manager, ok := p.keyManager.(*pkcs11.PKCS11)
	if !ok || manager == nil || !p.casOptions.Is(apiv1.SoftCAS) ||
		p.Kms != nil || imported != nil ||
		p.options.deploymentType != StandaloneDeployment ||
		p.options.enableAdmin || p.options.enableSSH ||
		p.options.noDB || p.options.isHelm || p.options.pkiOnly {
		return errors.New("SLH PKCS #11 initialization requires a standalone token-backed CA")
	}
	rootURI := p.options.rootKeyURI
	intermediateURI := p.options.intermediateKeyURI
	if !strings.HasPrefix(rootURI, "pkcs11:") ||
		!strings.HasPrefix(intermediateURI, "pkcs11:") ||
		rootURI == intermediateURI {
		return errors.New("SLH PKCS #11 root and intermediate require distinct key URIs")
	}
	if err := ValidatePKCS11KeyURI(rootURI); err != nil {
		return err
	}
	if err := ValidatePKCS11KeyURI(intermediateURI); err != nil {
		return err
	}
	if name == "" || organization == "" || len(p.Root) == 0 ||
		len(p.RootKey) == 0 || p.Intermediate == "" || p.IntermediateKey == "" {
		return errors.New("SLH hierarchy name or paths are missing")
	}
	if err := p.checkSLHOutputPaths(p.RootKey[0]); err != nil {
		return err
	}
	serviceTLSKeyPath := filepath.Join(filepath.Dir(p.IntermediateKey), "service_tls_key")
	rootSerial, err := compositeSerial()
	if err != nil {
		return err
	}
	issuerSerial, err := compositeSerial()
	if err != nil {
		return err
	}
	createSigner := func(keyURI string) (*slhdsa.PublicKey, error) {
		created, err := manager.CreateKey(&kmsapi.CreateKeyRequest{
			Name:             keyURI,
			SignatureProfile: profile.String(),
		})
		if err != nil {
			return nil, err
		}
		if created == nil {
			return nil, errors.New("SLH PKCS #11 key creation returned no public key")
		}
		public, ok := created.PublicKey.(*slhdsa.PublicKey)
		if !ok || public == nil || public.Profile() != profile {
			return nil, errors.New("SLH PKCS #11 key profile does not match")
		}
		return public, nil
	}
	rootPublic, err := createSigner(rootURI)
	if err != nil {
		return errors.New("SLH PKCS #11 root key creation failed; token state must be inspected")
	}
	rootSigner, err := kms.CreateSignerForPublicKey(manager,
		&kmsapi.CreateSignerRequest{
			SigningKey:       rootURI,
			SignatureProfile: profile.String(),
		}, rootPublic)
	if err != nil {
		return errors.New("SLH PKCS #11 root key may remain on token after signer failure")
	}
	now := time.Now().UTC()
	rootDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: rootSerial,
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
	}, nil, rootPublic, rootSigner, hierarchyDERLimits)
	if err != nil {
		return errors.New("SLH PKCS #11 root key may remain on token after certificate failure")
	}
	options := composite.ChainOptions{
		Time:            now,
		DERLimits:       hierarchyDERLimits,
		MaxCertificates: 2,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	if _, err := composite.VerifySLHIssuerChain(rootDER, nil, options); err != nil {
		return errors.New("SLH PKCS #11 root certificate is invalid; key may remain on token")
	}
	issuerPublic, err := createSigner(intermediateURI)
	if err != nil {
		return errors.New("SLH PKCS #11 root key may remain on token after intermediate creation failure")
	}
	_, err = kms.CreateSignerForPublicKey(manager,
		&kmsapi.CreateSignerRequest{
			SigningKey:       intermediateURI,
			SignatureProfile: profile.String(),
		}, issuerPublic)
	if err != nil {
		return errors.New("SLH PKCS #11 issuer key may remain on token after signer failure")
	}
	notBefore, notAfter, err := pqcIntermediateValidity(rootDER, time.Now())
	if err != nil {
		return errors.New("root validity is unavailable; token keys may remain")
	}
	issuerDER, err := composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: issuerSerial,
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
	}, rootDER, issuerPublic, rootSigner, hierarchyDERLimits)
	if err != nil {
		return errors.New("SLH PKCS #11 issuer key may remain on token after certificate failure")
	}
	if _, err := composite.VerifySLHIssuerChain(rootDER,
		[][]byte{issuerDER}, options); err != nil {
		return errors.New("SLH PKCS #11 issuer certificate is invalid; keys may remain on token")
	}
	p.RootKey[0] = rootURI
	p.IntermediateKey = intermediateURI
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
			serviceTLSKeyPath); err != nil {
			return err
		}
	}
	return nil
}
