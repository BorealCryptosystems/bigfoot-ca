// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"testing"
)

func TestWithCertificateOverridesDefaultIdentityCallback(t *testing.T) {
	defaultCertificate := tls.Certificate{Certificate: [][]byte{{1}}}
	explicitCertificate := tls.Certificate{Certificate: [][]byte{{2}}}
	options := &clientOptions{
		certificate: defaultCertificate,
		getClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &defaultCertificate, nil
		},
	}
	if err := WithCertificate(explicitCertificate)(options); err != nil {
		t.Fatal(err)
	}
	if options.getClientCertificate != nil {
		t.Fatal("default identity callback remains after explicit client certificate")
	}
	if len(options.certificate.Certificate) != 1 || options.certificate.Certificate[0][0] != 2 {
		t.Fatal("explicit client certificate was not selected")
	}
}
