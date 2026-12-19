// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto/tls"
	"testing"
)

func TestWithNoDefaultIdentityRequiresExplicitClientCertificate(t *testing.T) {
	options := defaultClientOptions()
	options.certificate = tls.Certificate{Certificate: [][]byte{{1}}}
	options.getClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &tls.Certificate{}, nil
	}
	if err := WithNoDefaultIdentity()(&options); err != nil {
		t.Fatal(err)
	}
	if len(options.certificate.Certificate) != 0 || options.getClientCertificate != nil {
		t.Fatal("ambient client identity was retained")
	}
	explicit := tls.Certificate{Certificate: [][]byte{{2}}}
	if err := WithCertificate(explicit)(&options); err != nil {
		t.Fatal(err)
	}
	if len(options.certificate.Certificate) != 1 || options.certificate.Certificate[0][0] != 2 {
		t.Fatal("explicit client identity was not selected")
	}
}
