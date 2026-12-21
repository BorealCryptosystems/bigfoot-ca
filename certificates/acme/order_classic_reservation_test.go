// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package acme

import (
	"crypto/x509"
	"net/http"
	"testing"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
)

func TestClassicReservationMissingAuthorityIsInternal(t *testing.T) {
	reserved, err := classicCSRForReservation(nil, &x509.CertificateRequest{}, casapi.X509Request{}, nil)
	if err == nil || reserved != nil {
		t.Fatal("missing authority did not prevent reservation")
	}
	problem := WrapErrorISE(err, "error finalizing order")
	if problem.StatusCode() != http.StatusInternalServerError ||
		problem.Type != "urn:ietf:params:acme:error:serverInternal" {
		t.Fatalf("authority failure returned %s (%d)", problem.Type, problem.StatusCode())
	}
}
