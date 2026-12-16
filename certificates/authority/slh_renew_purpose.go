// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// validateSLHRenewalStoredPath verifies the old chain without assigning a
// TLS or application EKU to renewal. The caller still owns proof of
// possession, revocation and provisioner authorization.
func validateSLHRenewalStoredPath(record *db.SLHProofCertificateRecord,
	anchors slhProofV1Anchors, policy config.SLHProofPolicy,
	options composite.ChainOptions, leaf *x509.Certificate,
) (slhProofV1PathResult, error) {
	if record == nil || leaf == nil ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		!bytes.Equal(record.LeafDER, leaf.Raw) {
		return slhProofV1PathResult{}, errors.New("SLH renewal leaf is invalid")
	}
	options.Purpose = x509.ExtKeyUsageAny
	return validateSLHProofV1StoredRenewalPath(record, anchors,
		policy, options)
}
