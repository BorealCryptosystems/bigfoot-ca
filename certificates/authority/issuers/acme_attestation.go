// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package issuers

import (
	"context"
	"crypto/x509"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

type attestedLeafSubject struct {
	signedLeafSubject
	identifier string
}

func (s attestedLeafSubject) prepare(template *x509.Certificate, issuer, spki []byte) (*composite.RoutedLeaf, error) {
	return composite.PrepareRoutedAttestedLeaf(template, issuer, spki, s.identifier, limits())
}

// IssueACMEAttested requires the adapter's verified permanent identifier.
// Classification must compare the rendered identity with the persisted
// order and device authorization before dispatching its one-use claim.
func (c *Catalog) IssueACMEAttested(ctx context.Context, guard *registry.Guard, s *registry.Store,
	head registry.Revision, auth registry.Authorization, csrDER []byte, template *x509.Certificate,
	identifier string, classify ACMEClassification, dispatch func(context.Context, int, int) error,
) (registry.Result, error) {
	if identifier == "" || len(identifier) > limits().MaxBytes {
		return registry.Result{}, registry.ErrInvalid
	}
	subject := attestedLeafSubject{
		signedLeafSubject: signedLeafSubject(csrDER),
		identifier:        identifier,
	}
	return c.issueACMESubject(ctx, guard, s, head, auth, subject, template, classify, dispatch)
}
