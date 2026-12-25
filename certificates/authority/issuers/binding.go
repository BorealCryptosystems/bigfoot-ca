// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"io"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Bound late success by the same administrative supervision budget used
// for the existing synchronous composite activation proof.
const proofWindow = 300 * time.Second

func limits() composite.DERLimits {
	return composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
}

type signingKey interface {
	prove(message []byte) error
	csr(template *x509.CertificateRequest) ([]byte, error)
	close() error
}

type pairKey struct {
	signer *composite.KMSSigner
	public *composite.PublicKey
}

func (k pairKey) prove(message []byte) error {
	context := []byte("Bigfoot CA issuer possession v1")
	sig, err := k.signer.Sign(message, context)
	if err != nil || composite.Verify(k.public, message, sig, context) != nil {
		return ErrProof
	}
	return nil
}

func (k pairKey) csr(template *x509.CertificateRequest) ([]byte, error) {
	return k.signer.CreateCertificateRequest(template, limits())
}

func (k pairKey) close() error {
	if k.signer.Close() != nil {
		return ErrClose
	}
	return nil
}

type singleKey struct {
	signer crypto.Signer
	public crypto.PublicKey
}

func (k singleKey) close() error {
	if c, ok := k.signer.(io.Closer); ok && c.Close() != nil {
		return ErrClose
	}
	return nil
}

func (k singleKey) prove(message []byte) error {
	digest := sha256.Sum256(message)
	switch pub := k.public.(type) {
	case *ecdsa.PublicKey:
		sig, err := k.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return ErrProof
		}
	case *rsa.PublicKey:
		sig, err := k.signer.Sign(rand.Reader, digest[:], crypto.SHA256)
		if err != nil || rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig) != nil {
			return ErrProof
		}
	case ed25519.PublicKey:
		sig, err := k.signer.Sign(rand.Reader, message, crypto.Hash(0))
		if err != nil || !ed25519.Verify(pub, message, sig) {
			return ErrProof
		}
	case *mldsa.PublicKey:
		sig, err := k.signer.Sign(rand.Reader, message, crypto.Hash(0))
		if err != nil || mldsa.Verify(pub, message, sig, nil) != nil {
			return ErrProof
		}
	case *slhdsa.PublicKey:
		opts := slhdsa.SigningOptions{Profile: pub.Profile()}
		sig, err := k.signer.Sign(rand.Reader, message, opts)
		if err != nil || slhdsa.Verify(pub, pub.Profile(), message, sig) != nil {
			return ErrProof
		}
	default:
		return ErrProof
	}
	return nil
}

func (k singleKey) csr(template *x509.CertificateRequest) ([]byte, error) {
	if _, ok := k.public.(*slhdsa.PublicKey); ok {
		return composite.CreateSLHCertificateRequest(template, k.signer, limits())
	}
	return x509.CreateCertificateRequest(rand.Reader, template, k.signer)
}

func nativePublic(spki []byte) (crypto.PublicKey, decision.Algorithm, error) {
	var profile decision.Algorithm
	if slh, err := slhdsa.ParseSPKI(spki); err == nil {
		profile.Name = slh.Profile().String()
		return slh, profile, nil
	}
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, profile, ErrSource
	}
	switch pub := parsed.(type) {
	case *ecdsa.PublicKey:
		profile.Name = "ECDSA"
		profile.Curve = pub.Curve.Params().Name
		if profile.Curve != "P-256" && profile.Curve != "P-384" && profile.Curve != "P-521" {
			return nil, profile, ErrSource
		}
	case *rsa.PublicKey:
		bits := pub.N.BitLen()
		if bits < 2048 || bits > identity.MaxRSAModulusBits || bits%8 != 0 {
			return nil, profile, ErrSource
		}
		profile.Name = "RSA"
		profile.Bits = uint32(bits)
	case ed25519.PublicKey:
		profile.Name = "Ed25519"
	case *mldsa.PublicKey:
		profile.Name = pub.Parameters().String()
	default:
		return nil, profile, ErrSource
	}
	return parsed, profile, nil
}

func publicDER(key crypto.PublicKey) ([]byte, error) {
	if pub, ok := key.(*slhdsa.PublicKey); ok {
		return slhdsa.MarshalSPKI(pub)
	}
	return x509.MarshalPKIXPublicKey(key)
}

func (s Source) open(spki []byte) (signingKey, error) {
	if !s.valid() {
		return nil, ErrSource
	}
	if _, err := identity.ParseSPKI(spki); err != nil {
		return nil, ErrSource
	}
	if info, err := composite.ParseSubjectPublicKeyInfo(spki, limits()); err == nil {
		profile := info.Profile()
		name, err := profile.Name()
		if err != nil || !profile.Available() || s.profile != (decision.Algorithm{Name: name}) {
			return nil, ErrSource
		}
		signer, err := s.openPair(profile, spki)
		if err != nil || signer == nil {
			if signer != nil && signer.Close() != nil {
				return nil, errors.Join(ErrSource, ErrClose)
			}
			return nil, ErrSource
		}
		return pairKey{signer: signer, public: info.Key()}, nil
	}
	pub, actual, err := nativePublic(spki)
	if err != nil || s.profile != actual {
		return nil, ErrSource
	}
	signer, err := s.openSingle()
	key := singleKey{signer: signer, public: pub}
	if err != nil || signer == nil {
		return nil, errors.Join(ErrSource, key.close())
	}
	actualDER, err := publicDER(signer.Public())
	if err != nil || !bytes.Equal(actualDER, spki) {
		return nil, errors.Join(ErrSource, key.close())
	}
	return key, nil
}

// Verify the actual signer against the expected SPKI, rather than trusting
// the provider's public-key accessor as evidence of possession.
func (s Source) bind(spki, nonce []byte, version registry.Digest) (signingKey, error) {
	if len(nonce) != 32 {
		return nil, ErrProof
	}
	start := time.Now()
	key, err := s.open(spki)
	if err != nil {
		return nil, err
	}
	ref := s.Reference()
	digest := sha256.Sum256(spki)
	message := []byte("Bigfoot CA\x00issuer-possession\x00v1\x00")
	message = append(message, ref[:]...)
	message = append(message, digest[:]...)
	message = append(message, version[:]...)
	message = append(message, nonce...)
	if time.Since(start) >= proofWindow || key.prove(message) != nil || time.Since(start) >= proofWindow {
		return nil, errors.Join(ErrProof, key.close())
	}
	return key, nil
}

// CheckPossession is the registry.Resume callback. It never creates a key.
func (s Source) CheckPossession(site registry.Site, spki, challenge []byte) error {
	if site.KeyPlan != s.Reference() {
		return ErrSource
	}
	key, err := s.bind(spki, challenge, registry.Digest{})
	if err != nil {
		return err
	}
	return key.close()
}

// CreateCSR signs one local PKCS#10 request using the existing key. Use it
// during explicit site initialization, retaining its exact bytes before any
// delivery. For subsequent generations use PrepareCSR for durable replay.
func (s Source) CreateCSR(rawSubject, spki []byte) ([]byte, error) {
	name, err := identity.ParseDN(rawSubject)
	if err != nil {
		return nil, ErrSource
	}
	key, err := s.open(spki)
	if err != nil {
		return nil, err
	}
	der, err := key.csr(&x509.CertificateRequest{RawSubject: name.RawDER()})
	closeErr := key.close()
	if err != nil || closeErr != nil || len(der) == 0 || len(der) > limits().MaxBytes {
		return nil, errors.Join(ErrProof, closeErr)
	}
	return der, nil
}
