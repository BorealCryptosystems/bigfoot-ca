// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"fmt"
	"math/big"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc/merkle"
)

var mldsa44AlgorithmOID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}

// ValidateRevocationIssuer checks that a configured CA certificate delegates
// MTC signing and CRL signing to the pinned CA key. It does not establish a
// trust chain; the caller must obtain this certificate from trusted config.
func ValidateRevocationIssuer(der, caID []byte,
	public *mldsa.PublicKey,
) (*x509.Certificate, error) {
	if !standaloneAvailable || public == nil || len(der) == 0 {
		return nil, ErrCertificate
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid ||
		ca.KeyUsage&x509.KeyUsageCRLSign == 0 ||
		ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, ErrCertificate
	}
	name, err := IssuerName(caID)
	if err != nil || !bytes.Equal(ca.RawSubject, name) {
		return nil, ErrCertificate
	}
	spki, err := x509.MarshalPKIXPublicKey(public)
	if err != nil || !bytes.Equal(ca.RawSubjectPublicKeyInfo, spki) {
		return nil, ErrCertificate
	}
	count := 0
	for _, extension := range ca.Extensions {
		if extension.Id.Equal(mtc.CertificationAuthoritySHA256OID()) {
			count++
			if !extension.Critical || !validMTCACapability(extension.Value, nil) {
				return nil, ErrCertificate
			}
		}
	}
	if count != 1 {
		return nil, ErrCertificate
	}
	for _, oid := range ca.UnhandledCriticalExtensions {
		if !oid.Equal(mtc.CertificationAuthoritySHA256OID()) {
			return nil, ErrCertificate
		}
	}
	return ca, nil
}

// EncodeMTCACapability encodes the draft-09 id-pe 38 extension for exactly
// one log's configured serial capacity. The caller marks it critical.
func EncodeMTCACapability(logNumber uint16, maxEntries uint64) ([]byte, error) {
	return EncodeMTCACapabilityRange(logNumber, logNumber, maxEntries)
}

// EncodeMTCACapabilityRange delegates consecutive logs in the draft-09
// id-pe 38 extension. maxEntries bounds the final log's inclusive serial
// range; an operational per-log capacity must also be enforced by the issuer.
// The extension describes one contiguous serial interval, not separate quotas
// for the intervening logs. The caller must mark this extension critical.
func EncodeMTCACapabilityRange(firstLog, lastLog uint16, maxEntries uint64) ([]byte, error) {
	if firstLog == 0 || lastLog < firstLog || maxEntries == 0 || maxEntries > merkle.MaxTreeSize {
		return nil, ErrCertificate
	}
	minimum := new(big.Int).Lsh(new(big.Int).SetUint64(uint64(firstLog)), 48)
	maximum := new(big.Int).Add(new(big.Int).Lsh(new(big.Int).SetUint64(uint64(lastLog)), 48),
		new(big.Int).SetUint64(maxEntries-1))
	value, err := asn1.Marshal(struct {
		Algorithm struct{ OID asn1.ObjectIdentifier }
		Minimum   *big.Int
		Maximum   *big.Int
	}{
		Algorithm: struct{ OID asn1.ObjectIdentifier }{mldsa44AlgorithmOID},
		Minimum:   minimum,
		Maximum:   maximum,
	})
	if err != nil || !validMTCACapability(value, nil) {
		return nil, ErrCertificate
	}
	return value, nil
}

// ValidateConfiguredMTCIssuer binds an MTC intermediate to its configured
// identity, cosigner, exact log capacity, and trusted PKIX root at startup.
// It recognizes only the validated MTC critical extension during path checks.
func ValidateConfiguredMTCIssuer(der, caID []byte, public *mldsa.PublicKey,
	logNumber uint16, maxEntries uint64, roots *x509.CertPool,
	now time.Time,
) (*x509.Certificate, error) {
	return ValidateConfiguredMTCIssuerRange(der, caID, public, logNumber,
		logNumber, maxEntries, roots, now)
}

// ValidateConfiguredMTCIssuerRange verifies the exact configured delegation,
// CA identity, cosigner key and PKIX path. It never expands an existing
// certificate's authority to cover another log. Successful validation does not
// select a current log or authorize appending to an old or future log.
func ValidateConfiguredMTCIssuerRange(der, caID []byte, public *mldsa.PublicKey,
	firstLog, lastLog uint16, maxEntries uint64, roots *x509.CertPool,
	now time.Time,
) (*x509.Certificate, error) {
	if roots == nil || now.IsZero() {
		return nil, ErrCertificate
	}
	expected, err := EncodeMTCACapabilityRange(firstLog, lastLog, maxEntries)
	if err != nil {
		return nil, err
	}
	issuer, err := ValidateRevocationIssuer(der, caID, public)
	if err != nil {
		return nil, err
	}
	found := false
	for _, extension := range issuer.Extensions {
		if extension.Id.Equal(mtc.CertificationAuthoritySHA256OID()) {
			if found || !bytes.Equal(extension.Value, expected) {
				return nil, ErrCertificate
			}
			found = true
		}
	}
	if !found {
		return nil, ErrCertificate
	}
	validated := *issuer
	validated.UnhandledCriticalExtensions = nil
	for _, oid := range issuer.UnhandledCriticalExtensions {
		if !oid.Equal(mtc.CertificationAuthoritySHA256OID()) {
			validated.UnhandledCriticalExtensions = append(
				validated.UnhandledCriticalExtensions, oid)
		}
	}
	chains, err := validated.Verify(x509.VerifyOptions{
		Roots:       roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, ErrCertificate
	}
	for _, chain := range chains {
		if mtcPathSignerKeysDistinct(chain, public) {
			return issuer, nil
		}
	}
	return nil, fmt.Errorf("%w: MTC cosigner key used in X.509 certificate path",
		ErrCertificate)
}

// No certificate in the PKIX path may sign a TBSCertificate with the MTC
// checkpoint cosigner key. The first certificate is included only when the
// path contains a self-signed MTC CA certificate.
func mtcPathSignerKeysDistinct(chain []*x509.Certificate, public *mldsa.PublicKey) bool {
	if len(chain) == 0 || public == nil {
		return false
	}
	signers := chain
	if len(chain) > 1 {
		signers = chain[1:]
	}
	for _, signer := range signers {
		if signer == nil || keyutil.Equal(signer.PublicKey, public) {
			return false
		}
	}
	return true
}

func validCAChain(leaf *x509.Certificate, trust Trust, allowExpiredLeaf bool) bool {
	return len(validatedCAPath(leaf, trust, allowExpiredLeaf)) != 0
}

func validatedCAPath(leaf *x509.Certificate, trust Trust,
	allowExpiredLeaf bool,
) []*x509.Certificate {
	ca, err := x509.ParseCertificate(trust.CACertificateDER)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid ||
		ca.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil
	}
	if trust.Revocation == RevocationCRLRequired &&
		ca.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return nil
	}
	name, err := IssuerName(trust.CAID)
	if err != nil || !bytes.Equal(ca.RawSubject, name) ||
		!bytes.Equal(leaf.RawIssuer, ca.RawSubject) {
		return nil
	}
	actualSPKI, err := x509.MarshalPKIXPublicKey(trust.CAPublic)
	if err != nil || !bytes.Equal(actualSPKI, ca.RawSubjectPublicKeyInfo) {
		return nil
	}
	extensionCount := 0
	for _, extension := range ca.Extensions {
		if !extension.Id.Equal(mtc.CertificationAuthoritySHA256OID()) {
			continue
		}
		extensionCount++
		if !extension.Critical || !validMTCACapability(extension.Value,
			leaf.SerialNumber) {
			return nil
		}
	}
	if extensionCount != 1 {
		return nil
	}
	// Go does not know the draft MTC CA extension. Remove only this already
	// validated critical extension from the parsed copy used for CA path
	// validation. The signed DER and all other critical extensions remain.
	validatedCA := *ca
	validatedCA.UnhandledCriticalExtensions = nil
	for _, oid := range ca.UnhandledCriticalExtensions {
		if !oid.Equal(mtc.CertificationAuthoritySHA256OID()) {
			validatedCA.UnhandledCriticalExtensions = append(
				validatedCA.UnhandledCriticalExtensions, oid)
		}
	}
	intermediates := x509.NewCertPool()
	for _, encoded := range trust.IntermediateDER {
		certificate, err := x509.ParseCertificate(encoded)
		if err != nil {
			return nil
		}
		intermediates.AddCert(certificate)
	}
	chains, err := validatedCA.Verify(x509.VerifyOptions{
		Roots: trust.Roots, Intermediates: intermediates,
		CurrentTime: trust.Now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil
	}
	policy := composite.ChainOptions{
		Time: trust.Now, Purpose: trust.Purpose,
		DERLimits: composite.DERLimits{
			MaxBytes:    trust.MaxChainBytes,
			MaxDepth:    trust.Limits.MaxASN1Depth,
			MaxElements: trust.Limits.MaxASN1Elements,
		},
		MaxNameWork:   trust.MaxNameWork,
		MaxPolicyWork: trust.MaxPolicyWork,
	}
	for _, chain := range chains {
		if !mtcPathSignerKeysDistinct(chain, trust.CAPublic) {
			continue
		}
		if len(chain)+1 > trust.MaxChainCertificates {
			continue
		}
		var pathErr error
		if allowExpiredLeaf {
			pathErr = composite.CheckExternallyVerifiedMTCLeafPathForLifecycle(
				leaf, chain, policy)
		} else {
			pathErr = composite.CheckExternallyVerifiedMTCLeafPath(
				leaf, chain, policy)
		}
		if pathErr != nil {
			continue
		}
		return chain
	}
	return nil
}

func validMTCACapability(encoded []byte, serial *big.Int) bool {
	fields, err := rawFields(encoded)
	if err != nil || len(fields) != 3 {
		return false
	}
	algorithm, err := asn1.Marshal(struct{ OID asn1.ObjectIdentifier }{
		OID: mldsa44AlgorithmOID,
	})
	if err != nil || !bytes.Equal(fields[0], algorithm) {
		return false
	}
	var minSerial *big.Int
	var maxSerial *big.Int
	if rest, err := asn1.Unmarshal(fields[1], &minSerial); err != nil ||
		len(rest) != 0 || minSerial == nil {
		return false
	}
	if rest, err := asn1.Unmarshal(fields[2], &maxSerial); err != nil ||
		len(rest) != 0 || maxSerial == nil {
		return false
	}
	first := new(big.Int).Lsh(big.NewInt(1), 48)
	last := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 64),
		big.NewInt(1))
	if minSerial.Cmp(first) < 0 || maxSerial.Cmp(last) > 0 ||
		minSerial.Cmp(maxSerial) > 0 {
		return false
	}
	return serial == nil || serial.Cmp(minSerial) >= 0 &&
		serial.Cmp(maxSerial) <= 0
}
