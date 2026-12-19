// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
)

// configurePQClientTLSProfile limits the classical HTTPS listener to the
// negotiated parameters of the explicitly selected PQ interoperability profile.
func configurePQClientTLSProfile(server *tls.Config) error {
	if server == nil || server.GetCertificate == nil ||
		server.ClientAuth != tls.RequireAndVerifyClientCert ||
		server.GetConfigForClient != nil || server.VerifyConnection != nil {
		return errors.New("PQ client TLS profile requires a fixed strict HTTPS configuration")
	}
	certificate, err := server.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil {
		return err
	}
	if err := validatePQServerCertificate(certificate); err != nil {
		return err
	}
	previous := server.GetCertificate
	server.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		current, err := previous(hello)
		if err != nil {
			return nil, err
		}
		if err := validatePQServerCertificate(current); err != nil {
			return nil, err
		}
		return current, nil
	}
	server.MinVersion = tls.VersionTLS13
	server.MaxVersion = tls.VersionTLS13
	server.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
	server.SessionTicketsDisabled = true
	server.VerifyConnection = verifyPQClientTLSConnection
	return nil
}

func validatePQServerCertificate(certificate *tls.Certificate) error {
	if certificate == nil || len(certificate.Certificate) == 0 {
		return errors.New("PQ client TLS profile requires a server certificate")
	}
	leaf, err := validateMLDSA87Chain(certificate.Certificate)
	if err != nil {
		return err
	}
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("PQ client TLS profile requires a signing server key")
	}
	key, ok := signer.Public().(*mldsa.PublicKey)
	if !ok || key.Parameters() != mldsa.MLDSA87() || !key.Equal(leaf.PublicKey) {
		return errors.New("PQ client TLS profile server key does not match its ML-DSA-87 certificate")
	}
	return nil
}

func validateMLDSA87Chain(encoded [][]byte) (*x509.Certificate, error) {
	var leaf *x509.Certificate
	for index, der := range encoded {
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, errors.New("PQ client TLS profile has an invalid certificate chain")
		}
		key, ok := certificate.PublicKey.(*mldsa.PublicKey)
		if !ok || key.Parameters() != mldsa.MLDSA87() ||
			certificate.SignatureAlgorithm != x509.MLDSA87 {
			return nil, errors.New("PQ client TLS profile requires an ML-DSA-87 certificate chain")
		}
		if index == 0 {
			leaf = certificate
		}
	}
	return leaf, nil
}

func verifyPQClientTLSConnection(state tls.ConnectionState) error {
	if state.DidResume || state.Version != tls.VersionTLS13 ||
		state.CipherSuite != tls.TLS_AES_256_GCM_SHA384 ||
		state.CurveID != tls.SecP384r1MLKEM1024 ||
		len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return errors.New("PQ client TLS profile negotiated incompatible TLS parameters")
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) == 0 || chain[0] == nil ||
			!chain[0].Equal(state.PeerCertificates[0]) {
			return errors.New("PQ client TLS profile has an invalid client chain")
		}
		for _, certificate := range chain {
			if certificate == nil {
				return errors.New("PQ client TLS profile has an invalid client chain")
			}
			key, ok := certificate.PublicKey.(*mldsa.PublicKey)
			if !ok || key.Parameters() != mldsa.MLDSA87() ||
				certificate.SignatureAlgorithm != x509.MLDSA87 {
				return errors.New("PQ client TLS profile requires an ML-DSA-87 client chain")
			}
		}
	}
	return nil
}
