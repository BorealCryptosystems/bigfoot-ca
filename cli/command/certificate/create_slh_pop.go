// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net"
	"net/url"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// The normal offline create path follows Step-CA's CSR possession check.
// --skip-csr-signature deliberately bypasses this local check.
func proveSLHOfflineSubject(template *x509.Certificate,
	key *slhdsa.PrivateKey, subject *slhdsa.PublicKey,
	limits composite.DERLimits,
) error {
	if template == nil || key == nil || subject == nil {
		return errors.New("SLH subject key possession is unavailable")
	}
	request := &x509.CertificateRequest{
		RawSubject:     bytes.Clone(template.RawSubject),
		Subject:        template.Subject,
		DNSNames:       append([]string(nil), template.DNSNames...),
		EmailAddresses: append([]string(nil), template.EmailAddresses...),
		IPAddresses:    append([]net.IP(nil), template.IPAddresses...),
		URIs:           append([]*url.URL(nil), template.URIs...),
	}
	encoded, err := composite.CreateSLHCertificateRequest(request, key, limits)
	if err != nil {
		return errors.New("SLH subject CSR possession check failed")
	}
	parsed, err := composite.ParseSLHCertificateRequest(encoded, limits)
	if err != nil || parsed.VerifySignature() != nil {
		return errors.New("SLH subject CSR possession check failed")
	}
	requestedSPKI, err := slhdsa.MarshalSPKI(parsed.PublicKey())
	if err != nil {
		return errors.New("SLH subject CSR possession check failed")
	}
	subjectSPKI, err := slhdsa.MarshalSPKI(subject)
	if err != nil || !bytes.Equal(requestedSPKI, subjectSPKI) {
		return errors.New("SLH subject CSR key does not match issued certificate")
	}
	return nil
}
