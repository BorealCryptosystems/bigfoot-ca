// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package composite

import "github.com/BorealCryptosystems/bigfoot-ca/crypto/slhx509"

// parseSLHPathCertificate is the first adapter into the existing path engine.
// Parsing does not establish trust; path validation and signature verification
// remain separate. A positive DER limit is required at this boundary.
func parseSLHPathCertificate(der []byte, limits DERLimits) (*slhx509.Certificate, error) {
	if err := validateDER(der, limits); err != nil {
		return nil, ErrChain
	}
	certificate, err := slhx509.ParseCertificate(der, limits.MaxBytes)
	if err != nil {
		return nil, ErrChain
	}
	return certificate, nil
}
