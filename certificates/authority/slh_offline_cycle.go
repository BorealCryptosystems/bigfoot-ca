// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"reflect"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// RenewSLHOffline renews or rekeys an SLH-signed certificate in the local CA.
// oldChain is leaf DER followed by its issuers, with an optional trusted root;
// the caller owns all input slices and the signer. limits.MaxBytes bounds their
// aggregate DER size, while MaxDepth and MaxElements bound ASN.1 parsing.
// replacementDER is nil for renewal or a signed CSR DER for rekey. This method
// verifies the CSR signature before accessing the CA. It validates the current
// trust path, proves possession of the old key,
// then applies the existing provisioner, revocation, issuance and storage
// policy. It does not require an HTTP proof, authority ID or replay store.
func (a *Authority) RenewSLHOffline(ctx context.Context, oldChain [][]byte,
	oldSigner crypto.Signer, replacementDER []byte,
	limits composite.DERLimits,
) ([]casapi.X509Certificate, error) {
	if a.UsesIssuerRuntime() {
		return nil, ErrRevisionRequired
	}
	if a != nil && a.mtcRole {
		return nil, errs.Forbidden("classical renewal is unavailable in an MTC authority")
	}
	if a == nil || ctx == nil || oldSigner == nil {
		return nil, errs.BadRequest("offline SLH signer is unavailable")
	}
	signerValue := reflect.ValueOf(oldSigner)
	if signerValue.Kind() == reflect.Pointer && signerValue.IsNil() {
		return nil, errs.BadRequest("offline SLH signer is unavailable")
	}
	var replacement *casapi.X509Request
	if replacementDER != nil {
		if len(replacementDER) == 0 || len(replacementDER) > limits.MaxBytes {
			return nil, errs.BadRequest("offline SLH replacement CSR is invalid")
		}
		if parsed, err := casapi.ParseSLHRequest(replacementDER, limits); err == nil {
			replacement = &parsed
		} else if parsed, err := casapi.ParseClassicRequest(replacementDER); err == nil {
			replacement = &parsed
		} else {
			return nil, errs.BadRequest("offline SLH replacement CSR is invalid")
		}
	}
	old, issuerDER, err := a.verifySLHOfflineOldCertificate(oldChain, limits)
	if err != nil {
		return nil, err
	}
	if err := proveSLHOfflineOldKey(oldChain[0], oldSigner, limits); err != nil {
		return nil, err
	}
	chain, issuedBy, err := a.renewSLH(ctx, old, replacement, issuerDER)
	var projected []*x509.Certificate
	if err == nil {
		projected, err = projectSLHChain(chain)
	}
	if replacement == nil {
		a.meter.X509Renewed(projected, issuedBy, err)
	} else {
		a.meter.X509Rekeyed(projected, issuedBy, err)
	}
	return chain, err
}

func proveSLHOfflineOldKey(leafDER []byte, signer crypto.Signer,
	limits composite.DERLimits,
) error {
	challenge := make([]byte, 32)
	if _, err := rand.Read(challenge); err != nil {
		return errs.InternalServer("offline SLH challenge is unavailable")
	}
	defer clear(challenge)
	if _, err := jose.SignSLHProofV1(challenge, leafDER, signer,
		limits, config.DefaultSLHProofJWSBytes,
		config.DefaultSLHProofHeaderBytes); err != nil {
		return errs.Unauthorized("offline SLH old-key proof is invalid")
	}
	return nil
}

func (a *Authority) verifySLHOfflineOldCertificate(oldChain [][]byte,
	limits composite.DERLimits,
) (casapi.X509Certificate, []byte, error) {
	invalid := errs.Unauthorized("offline SLH certificate path is invalid")
	if a.config == nil || len(oldChain) < 2 ||
		len(oldChain) > maxCompositeIssuerCertificates+1 ||
		limits.MaxBytes <= 0 || limits.MaxDepth <= 0 ||
		limits.MaxElements <= 0 {
		return casapi.X509Certificate{}, nil, invalid
	}
	var total int
	for _, certificate := range oldChain {
		if len(certificate) == 0 || len(certificate) > limits.MaxBytes-total {
			return casapi.X509Certificate{}, nil, invalid
		}
		total += len(certificate)
	}
	old, err := casapi.ParseSLHCertificate(oldChain[0], limits)
	if err != nil {
		return casapi.X509Certificate{}, nil, invalid
	}
	metadata, err := x509.ParseCertificate(oldChain[0])
	if err != nil || metadata.SerialNumber == nil ||
		metadata.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return casapi.X509Certificate{}, nil, invalid
	}
	now := time.Now().UTC()
	verificationTime := now
	if metadata.NotAfter.Before(now) {
		verificationTime = metadata.NotAfter.Add(-time.Nanosecond)
	}
	options := composite.ChainOptions{
		Time:            verificationTime,
		Purpose:         x509.ExtKeyUsageAny,
		DERLimits:       limits,
		MaxCertificates: maxCompositeIssuerCertificates + 1,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	for _, root := range a.rootX509Certs {
		if root == nil || len(root.Raw) == 0 {
			continue
		}
		last := len(oldChain)
		if bytes.Equal(oldChain[last-1], root.Raw) {
			last--
		}
		path := make([][]byte, 0, last)
		for i := last - 1; i >= 0; i-- {
			path = append(path, oldChain[i])
		}
		verified, err := verifySLHProofV1Path(root.Raw, path, options,
			slhProofRenewal)
		if err == nil && verified != nil &&
			bytes.Equal(verified.Raw, oldChain[0]) {
			return old, bytes.Clone(oldChain[1]), nil
		}
	}
	return casapi.X509Certificate{}, nil, invalid
}
