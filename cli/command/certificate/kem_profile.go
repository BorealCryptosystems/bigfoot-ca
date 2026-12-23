// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Select by OID before validating the full key. A malformed key from a known
// profile must never fall through to a generic X.509 implementation.
func kemSubject(spki []byte) bool {
	var envelope struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.RawValue
	}
	rest, err := asn1.Unmarshal(spki, &envelope)
	if err != nil || len(rest) != 0 {
		return false
	}
	_, err = mlkem.ProfileByOID(envelope.Algorithm.Algorithm)
	return err == nil
}

func inspectKEMCertificate(cert *x509.Certificate, maxBytes int64) (compositeInspection, error) {
	var result compositeInspection
	parsed, key, err := composite.ParseKEMSubjectCertificate(cert.Raw, utils.CompositeDERLimits(maxBytes))
	if err != nil || !bytes.Equal(parsed.RawSubjectPublicKeyInfo, cert.RawSubjectPublicKeyInfo) {
		return result, composite.ErrKEMIssuance
	}
	var envelope struct {
		TBS       asn1.RawValue
		Signature pkix.AlgorithmIdentifier
		Value     asn1.BitString
	}
	rest, err := asn1.Unmarshal(parsed.Raw, &envelope)
	if err != nil || len(rest) != 0 {
		return result, composite.ErrKEMIssuance
	}
	oid := envelope.Signature.Algorithm
	name := parsed.SignatureAlgorithm.String()
	if profile, err := composite.ProfileFromOID(oid); err == nil {
		name, err = profile.Name()
		if err != nil {
			return result, err
		}
	} else if profile, err := slhdsa.ProfileByOID(oid); err == nil {
		name = profile.String()
	} else if parsed.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		return result, composite.ErrKEMIssuance
	}
	publicOID, err := key.Profile().OID()
	if err != nil {
		return result, err
	}
	result.Subject = parsed.Subject.String()
	result.Issuer = parsed.Issuer.String()
	result.SerialNumber = parsed.SerialNumber.String()
	result.NotBefore = parsed.NotBefore.UTC().Format(time.RFC3339)
	result.NotAfter = parsed.NotAfter.UTC().Format(time.RFC3339)
	result.SubjectKeyInfo.KeyAlgorithm = inspectedAlgorithm{Name: string(key.Profile()), OID: publicOID.String()}
	result.SignatureAlgorithm = inspectedAlgorithm{Name: name, OID: oid.String()}
	return result, nil
}

func verifyKEMCertificate(ctx *cli.Context, cert *x509.Certificate, chainDER [][]byte, maxBytes int64) error {
	if ctx.String("roots") == "" {
		return errors.New("KEM verification requires --roots")
	}
	if ctx.Bool("verify-ocsp") || ctx.String("ocsp-endpoint") != "" || ctx.String("issuing-ca") != "" {
		return errors.New("KEM verification uses the issuer from the ordered chain and does not support OCSP")
	}
	if ctx.Bool("insecure") {
		return errors.New("KEM verification cannot skip trust checks")
	}
	crlFile, endpoint := ctx.String("crl-file"), ctx.String("crl-endpoint")
	if crlFile != "" && endpoint != "" || !ctx.Bool("verify-crl") && (crlFile != "" || endpoint != "") {
		return errors.New("specify one CRL source with --verify-crl")
	}
	if len(chainDER) >= composite.MaxTransportCertificates {
		return composite.ErrChain
	}
	leaf, _, err := composite.ParseKEMSubjectCertificate(cert.Raw, utils.CompositeDERLimits(maxBytes))
	if err != nil || !bytes.Equal(cert.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
		return composite.ErrKEMIssuance
	}
	chain := []*x509.Certificate{leaf}
	for _, der := range chainDER {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return composite.ErrChain
		}
		chain = append(chain, c)
	}
	anchors, err := readProfileRoots(ctx.String("roots"), maxBytes)
	if err != nil {
		return err
	}
	roots := make([]*x509.Certificate, 0, len(anchors))
	for _, der := range anchors {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return composite.ErrChain
		}
		roots = append(roots, c)
	}
	if err := composite.VerifyKEMChain(chain, roots, time.Now()); err != nil {
		return err
	}
	if host := ctx.String("host"); host != "" {
		if err := leaf.VerifyHostname(host); err != nil {
			return err
		}
	}
	// Only consult CRL distribution points after establishing issuer trust.
	if ctx.Bool("verify-crl") {
		crl, err := readCompositeLeafCRL(ctx, leaf, compositeCRLLimit(ctx, maxBytes))
		if err != nil {
			return err
		}
		if err := composite.VerifyKEMChainWithLeafCRL(chain, roots, time.Now(), crl); err != nil {
			return err
		}
	}
	if ctx.Bool("verbose") {
		fmt.Println("KEM certificate validated against local roots")
		if ctx.Bool("verify-crl") {
			fmt.Println("leaf absent from the verified complete direct CRL")
		}
	}
	return nil
}
