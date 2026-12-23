// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"path/filepath"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
)

func (p *PKI) generatePKCS11CompositeHierarchy(name, organization string,
	password []byte, imported *CompositeRootImport, rootProfile, profile composite.Profile,
) (result error) {
	manager, ok := p.keyManager.(*pkcs11.PKCS11)
	if !ok || manager == nil || imported != nil ||
		!p.casOptions.Is(casapi.SoftCAS) || p.Kms != nil ||
		p.options.deploymentType != StandaloneDeployment ||
		p.options.enableAdmin || p.options.enableSSH ||
		p.options.noDB || p.options.isHelm || p.options.pkiOnly {
		return errors.New("composite PKCS #11 initialization requires a standalone token-backed CA")
	}
	if name == "" || organization == "" || len(password) == 0 ||
		len(p.Root) == 0 || len(p.RootKey) == 0 ||
		p.Intermediate == "" || p.IntermediateKey == "" {
		return errors.New("composite PKCS #11 hierarchy is incomplete")
	}
	if err := p.checkSLHOutputPaths(p.RootKey[0]); err != nil {
		return err
	}
	rootPQ := p.options.rootKeyURI
	issuerPQ := p.options.intermediateKeyURI
	rootTraditional := p.options.compositeRootTraditionalURI
	issuerTraditional := p.options.compositeIssuerTraditionalURI
	keys := []string{rootPQ, issuerPQ, rootTraditional, issuerTraditional}
	for i, key := range keys {
		if err := ValidatePKCS11KeyURI(key); err != nil {
			return err
		}
		for j := 0; j < i; j++ {
			if key == keys[j] {
				return errors.New("composite PKCS #11 component URIs must be distinct")
			}
		}
	}
	rootName, _ := rootProfile.Name()
	profileName, _ := profile.Name()
	rootManifest, err := composite.MarshalTokenKeyManifest(composite.TokenKeyManifest{
		Profile: rootName, MLDSA: rootPQ, Traditional: rootTraditional,
	}, rootProfile)
	if err != nil {
		return err
	}
	issuerManifest, err := composite.MarshalTokenKeyManifest(composite.TokenKeyManifest{
		Profile: profileName, MLDSA: issuerPQ, Traditional: issuerTraditional,
	}, profile)
	if err != nil {
		return err
	}
	rootSerial, err := compositeSerial()
	if err != nil {
		return err
	}
	issuerSerial, err := compositeSerial()
	if err != nil {
		return err
	}
	closePair := func(signer *composite.KMSSigner, result *error) {
		if err := signer.Close(); err != nil {
			*result = errors.Join(*result, errors.New("composite token signer close failed"))
		}
	}
	createPair := func(profile composite.Profile, pqURI, traditionalURI string) (*composite.KMSSigner, error) {
		pqAlgorithm, traditionalAlgorithm := compositeTokenAlgorithms(profile)
		if _, err := manager.CreateKey(&kmsapi.CreateKeyRequest{
			Name: pqURI, SignatureAlgorithm: pqAlgorithm,
		}); err != nil {
			return nil, errors.New("composite ML-DSA token key creation failed; token state must be inspected")
		}
		if _, err := manager.CreateKey(&kmsapi.CreateKeyRequest{
			Name: traditionalURI, SignatureAlgorithm: traditionalAlgorithm,
		}); err != nil {
			return nil, errors.New("composite traditional token key creation failed; ML-DSA key may remain")
		}
		pq := composite.KMSKeyReference{Name: pqURI}
		traditional := composite.KMSKeyReference{Name: traditionalURI}
		spki, err := composite.EnrollKMSPublicKey(manager, profile,
			pq, traditional, hierarchyDERLimits)
		if err != nil {
			return nil, errors.New("composite token keys could not be enrolled; keys may remain")
		}
		signer, err := composite.OpenKMSSigner(manager, profile,
			pq, traditional, spki, hierarchyDERLimits)
		if err != nil {
			return nil, errors.New("composite token keys could not be bound; keys may remain")
		}
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			err = errors.New("cannot verify composite token keys; keys may remain")
			closePair(signer, &err)
			return nil, err
		}
		if _, err := signer.Sign(challenge[:], nil); err != nil {
			err = errors.New("composite token key proof failed; keys may remain")
			closePair(signer, &err)
			return nil, err
		}
		return signer, nil
	}
	rootSigner, err := createPair(rootProfile, rootPQ, rootTraditional)
	if err != nil {
		return err
	}
	defer closePair(rootSigner, &result)
	rootPublic, err := rootSigner.PublicKey()
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	rootDER, err := rootSigner.CreateCertificate(&x509.Certificate{
		SerialNumber: rootSerial,
		Subject: pkix.Name{
			CommonName: name + " Root CA", Organization: []string{organization},
		},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, rootPublic, hierarchyDERLimits)
	if err != nil {
		return errors.New("composite root certificate failed; token keys may remain")
	}
	root, err := composite.ValidateTrustAnchor(rootDER, now, hierarchyDERLimits)
	if err != nil || root.Profile() != rootProfile {
		return errors.New("composite root certificate is invalid; token keys may remain")
	}
	if err := casapi.ProveCompositeIssuer(root, rootSigner); err != nil {
		return err
	}
	issuerSigner, err := createPair(profile, issuerPQ, issuerTraditional)
	if err != nil {
		return err
	}
	defer closePair(issuerSigner, &result)
	issuerPublic, err := issuerSigner.PublicKey()
	if err != nil {
		return err
	}
	notBefore, notAfter, err := pqcIntermediateValidity(rootDER, time.Now())
	if err != nil {
		return errors.New("root validity is unavailable; token keys may remain")
	}
	issuerDER, err := rootSigner.CreateCertificateFromIssuer(&x509.Certificate{
		SerialNumber: issuerSerial,
		Subject: pkix.Name{
			CommonName: name + " Intermediate CA", Organization: []string{organization},
		},
		NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, root, issuerPublic, hierarchyDERLimits)
	if err != nil {
		return errors.New("composite issuer certificate failed; token keys may remain")
	}
	issuer, err := composite.ParseCertificate(issuerDER, hierarchyDERLimits)
	if err != nil || issuer.Profile() != rootProfile || issuer.SubjectPublicKey().Profile() != profile ||
		issuer.VerifySignature(root.SubjectPublicKey()) != nil {
		return errors.New("composite issuer certificate is invalid; token keys may remain")
	}
	if err := casapi.ProveCompositeIssuer(issuer, issuerSigner); err != nil {
		return err
	}
	if err := p.generatePQCServiceTLS(name, password,
		filepath.Join(filepath.Dir(p.Intermediate), "service_tls.crt"),
		filepath.Join(filepath.Dir(p.IntermediateKey), "service_tls_key")); err != nil {
		return errors.New("service TLS identity failed; composite token keys may remain")
	}
	p.Files[p.RootKey[0]] = rootManifest
	p.Files[p.IntermediateKey] = issuerManifest
	p.Files[p.Root[0]] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	p.Files[p.Intermediate] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER})
	rootHash := sha256.Sum256(rootDER)
	p.compositeRootFingerprint = hex.EncodeToString(rootHash[:])
	return nil
}

func compositeTokenAlgorithms(profile composite.Profile) (kmsapi.SignatureAlgorithm, kmsapi.SignatureAlgorithm) {
	switch profile {
	case composite.MLDSA44Ed25519:
		return kmsapi.MLDSA44, kmsapi.PureEd25519
	case composite.MLDSA65P256:
		return kmsapi.MLDSA65, kmsapi.ECDSAWithSHA256
	case composite.MLDSA87P384:
		return kmsapi.MLDSA87, kmsapi.ECDSAWithSHA384
	default:
		return kmsapi.UnspecifiedSignAlgorithm, kmsapi.UnspecifiedSignAlgorithm
	}
}
