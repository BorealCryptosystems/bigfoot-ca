// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
)

// NewRAProvisioner builds a private verifier. The ordinary collection must
// never resolve an RA key, including through legacy token audiences.
func (a *Authority) NewRAProvisioner(ctx context.Context, sign, revoke string) (*provisioner.JWK, error) {
	if a.config.RAOperations == nil || a.config.ValidateRAOperations() != nil {
		return nil, errors.New("RA operations disabled")
	}
	cfg := a.config.RAOperations
	key, e := cfg.VerificationKey()
	if e != nil {
		return nil, e
	}
	pc, e := a.generateProvisionerConfig(ctx)
	if e != nil {
		return nil, e
	}
	pc.Audiences = provisioner.Audiences{Sign: []string{cfg.Origin + sign}, Revoke: []string{cfg.Origin + revoke}}
	p := &provisioner.JWK{ID: cfg.Provisioner, Name: cfg.Provisioner, Type: "JWK", Key: key}
	if e = p.Init(pc); e != nil {
		return nil, e
	}
	return p, nil
}

// MatchesLocalCRLScope requires the exact, full issuing distribution point
// used by the local publisher. Delta and indirect lists are not evidence.
func (a *Authority) MatchesLocalCRLScope(list *x509.RevocationList) bool {
	if list == nil || !a.config.CRL.IsEnabled() {
		return false
	}
	name := a.config.CRL.IDPurl
	if name == "" {
		names := a.config.Audience("/1.0/crl")
		if len(names) == 0 {
			return false
		}
		name = names[0]
	}
	expected, err := marshalDistributionPoint(name)
	if err != nil {
		return false
	}
	seen := false
	for _, ext := range list.Extensions {
		if ext.Id.Equal(oidExtensionIssuingDistributionPoint) {
			if seen || !ext.Critical || !bytes.Equal(expected, ext.Value) {
				return false
			}
			seen = true
		} else if ext.Critical || ext.Id.String() == "2.5.29.27" {
			return false
		}
	}
	return seen
}
