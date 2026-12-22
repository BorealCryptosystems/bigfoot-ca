// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package tls

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// VerifyServerPath verifies an ordered, leaf-first HTTPS identity for the
// nonempty DNS name or IP address in opts.DNSName. For ordinary X.509, set
// opts.Roots and opts.Intermediates. For paths containing SLH-DSA, anchors
// is the exclusive trust store and certs must supply the intermediates.
// The returned chains are leaf-first. Treat all certificates as immutable.
// Invalid paths return an error. Revocation and key possession are separate.
func VerifyServerPath(certs []*x509.Certificate, opts x509.VerifyOptions, anchors []*x509.Certificate) ([][]*x509.Certificate, error) {
	if opts.DNSName == "" || len(opts.KeyUsages) > 1 ||
		len(opts.KeyUsages) == 1 && opts.KeyUsages[0] != x509.ExtKeyUsageServerAuth {
		return nil, errors.New("tls: expected server authentication with a server name")
	}
	// The handshake owns its slice, but configuration can be shared by listeners.
	return verifyPeerPath(append([]*x509.Certificate(nil), certs...), opts, anchors)
}

// verifyPeerPath is called on parsed handshake certificates. Go's X.509
// parser preserves the DER of SLH-DSA objects but has no native algorithm
// identifiers for them. Never use a failed signature check as a dispatch
// mechanism. Unknown algorithms must pass the entire SLH path verifier.
func verifyPeerPath(certs []*x509.Certificate, opts x509.VerifyOptions, anchors []*x509.Certificate) ([][]*x509.Certificate, error) {
	if len(certs) == 0 {
		return nil, errors.New("tls: empty peer certificate chain")
	}
	for _, cert := range certs {
		if cert == nil || len(cert.Raw) == 0 {
			return nil, errors.New("tls: invalid peer certificate")
		}
	}
	if !hasSLHPath(certs) {
		return certs[0].Verify(opts)
	}
	if len(certs) > composite.MaxTransportCertificates || len(anchors) == 0 {
		return nil, composite.ErrSLHPath
	}

	purpose := x509.ExtKeyUsageServerAuth
	if len(opts.KeyUsages) == 1 {
		purpose = opts.KeyUsages[0]
	}
	if len(opts.KeyUsages) > 1 || purpose != x509.ExtKeyUsageClientAuth && purpose != x509.ExtKeyUsageServerAuth ||
		purpose == x509.ExtKeyUsageServerAuth && opts.DNSName == "" {
		return nil, composite.ErrSLHPath
	}
	at := opts.CurrentTime
	if at.IsZero() {
		at = time.Now()
	}
	// Use the CA's DER and path-work budgets, further restricted by the
	// caller's name comparison limit when supplied.
	const maxWork = 10000
	options := composite.ChainOptions{
		Time:            at,
		Purpose:         purpose,
		MaxCertificates: composite.MaxTransportCertificates,
		MaxCRLs:         1,
		MaxPolicyWork:   maxWork,
		MaxNameWork:     maxWork,
		PolicyOIDs:      opts.CertificatePolicies,
		DERLimits: composite.DERLimits{
			MaxBytes:    composite.MaxTransportChainDERBytes,
			MaxDepth:    32,
			MaxElements: maxWork,
		},
	}
	if opts.MaxConstraintComparisions != 0 {
		options.MaxNameWork = min(options.MaxNameWork, opts.MaxConstraintComparisions)
	}

	// The verifier consumes a trusted anchor followed by its children,
	// opposite to the TLS Certificate message order.
	path := make([][]byte, len(certs))
	for i, cert := range certs {
		path[len(certs)-1-i] = cert.Raw
	}
	if composite.CheckTransportChain(path) != nil {
		return nil, composite.ErrSLHPath
	}
	// Bound same-name issuer trials as in crypto/x509's chain builder.
	const maxIssuerTrials = 100
	trials := 0
	for _, anchor := range anchors {
		if anchor == nil || len(anchor.Raw) == 0 {
			continue
		}
		candidate := path
		if bytes.Equal(path[0], anchor.Raw) {
			candidate = path[1:]
		}
		if len(candidate) == 0 || !bytes.Equal(certs[len(candidate)-1].RawIssuer, anchor.RawSubject) {
			continue
		}
		trials++
		if trials > maxIssuerTrials {
			return nil, composite.ErrSLHPath
		}
		verified, err := composite.VerifySLHChainWithoutRevocation(anchor.Raw, candidate, options)
		if err != nil {
			continue
		}
		chain, err := projectSLHPath(verified, opts.DNSName)
		if err != nil || len(chain) != len(candidate)+1 {
			continue
		}
		// Only replace pointers, never fields of globally cached certificates.
		copy(certs, chain)
		return [][]*x509.Certificate{chain}, nil
	}
	return nil, composite.ErrSLHPath
}

func projectSLHPath(verified []*composite.VerifiedPathCertificate, name string) ([]*x509.Certificate, error) {
	if len(verified) < 2 {
		return nil, composite.ErrSLHPath
	}
	chain := make([]*x509.Certificate, len(verified))
	for i, item := range verified {
		cert, err := item.StepCAMetadata()
		if err != nil {
			return nil, composite.ErrSLHPath
		}
		if key, ok := cert.PublicKey.(*slhdsa.PublicKey); ok && key.Profile().Mode() != slhdsa.Pure {
			return nil, composite.ErrSLHPath
		}
		chain[len(chain)-1-i] = cert
	}
	leaf := chain[0]
	if leaf.IsCA || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, composite.ErrSLHPath
	}
	if name != "" {
		if err := leaf.VerifyHostname(name); err != nil {
			return nil, err
		}
	}
	return chain, nil
}

// certificateSignatureScheme maps a verified path edge. In particular the
// subject's key need not use the algorithm that signed its certificate.
func certificateSignatureScheme(cert, issuer *x509.Certificate) (SignatureScheme, error) {
	if cert == nil || issuer == nil {
		return 0, errors.New("tls: missing certificate or issuer")
	}
	switch cert.SignatureAlgorithm {
	case x509.SHA256WithRSA:
		return PKCS1WithSHA256, nil
	case x509.SHA384WithRSA:
		return PKCS1WithSHA384, nil
	case x509.SHA512WithRSA:
		return PKCS1WithSHA512, nil
	case x509.SHA256WithRSAPSS:
		return PSSWithSHA256, nil
	case x509.SHA384WithRSAPSS:
		return PSSWithSHA384, nil
	case x509.SHA512WithRSAPSS:
		return PSSWithSHA512, nil
	case x509.PureEd25519:
		return Ed25519, nil
	case x509.MLDSA44:
		return MLDSA44, nil
	case x509.MLDSA65:
		return MLDSA65, nil
	case x509.MLDSA87:
		return MLDSA87, nil
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		key, ok := issuer.PublicKey.(*ecdsa.PublicKey)
		if !ok || key == nil {
			break
		}
		switch {
		case key.Curve == elliptic.P256() && cert.SignatureAlgorithm == x509.ECDSAWithSHA256:
			return ECDSAWithP256AndSHA256, nil
		case key.Curve == elliptic.P384() && cert.SignatureAlgorithm == x509.ECDSAWithSHA384:
			return ECDSAWithP384AndSHA384, nil
		case key.Curve == elliptic.P521() && cert.SignatureAlgorithm == x509.ECDSAWithSHA512:
			return ECDSAWithP521AndSHA512, nil
		}
	case x509.UnknownSignatureAlgorithm:
		key, ok := issuer.PublicKey.(*slhdsa.PublicKey)
		if !ok || key == nil {
			break
		}
		var envelope struct {
			TBS       asn1.RawValue
			Algorithm pkix.AlgorithmIdentifier
			Signature asn1.BitString
		}
		rest, err := asn1.Unmarshal(cert.Raw, &envelope)
		if err != nil || len(rest) != 0 || len(envelope.Algorithm.Parameters.FullBytes) != 0 {
			break
		}
		profile, err := slhdsa.ProfileByOID(envelope.Algorithm.Algorithm)
		if err != nil || profile != key.Profile() || profile.Mode() != slhdsa.Pure {
			break
		}
		if scheme, ok := slhScheme(profile); ok {
			return scheme, nil
		}
	}
	return 0, errors.New("tls: unsupported certificate signature scheme")
}
