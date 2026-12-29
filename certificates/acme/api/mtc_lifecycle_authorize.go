// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math"
	"reflect"
	"slices"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
)

func prepareMTCLifecycle(ctx context.Context, raw json.RawMessage,
	csr *x509.CertificateRequest, issuer acme.MTCLifecycleIssuer,
	ca acme.CertificateAuthority, prov acme.Provisioner,
	accountID, orderID string,
) (acme.MTCLifecycleBinding, string, time.Time, error) {
	var empty acme.MTCLifecycleBinding
	if ctx == nil || ctx.Err() != nil || csr == nil || issuer == nil ||
		ca == nil || prov == nil || accountID == "" || orderID == "" {
		return empty, "", time.Time{}, acme.NewErrorISE(
			"MTC lifecycle context is unavailable")
	}
	policy, enabled := issuer.MTCLifecycleProofPolicy()
	if !enabled || policy.MaxTokenBytes <= 0 || policy.MaxHeaderBytes <= 0 ||
		policy.MaxTokenBytes > math.MaxInt ||
		policy.MaxHeaderBytes > policy.MaxTokenBytes || policy.MaxLifetime <= 0 ||
		policy.ClockSkew < 0 {
		return empty, "", time.Time{}, acme.NewError(
			acme.ErrorNotImplementedType, "MTC lifecycle is unavailable")
	}
	request, err := parseMTCLifecycle(raw, int(policy.MaxTokenBytes))
	if err != nil {
		return empty, "", time.Time{}, acme.NewError(
			acme.ErrorMalformedType, "invalid MTC lifecycle extension")
	}
	// An untrusted serial selects only a candidate verifier, never authority.
	// The exact old certificate is verified below under its own journal. The
	// new order remains bound to the independently selected current issuer.
	previousIssuer, err := selectMTCLifecyclePreviousIssuer(ctx, issuer, request.PreviousCertificate)
	if err != nil {
		return empty, "", time.Time{}, acme.NewError(acme.ErrorUnauthorizedType, "previous MTC journal is unavailable")
	}
	previous, err := previousIssuer.VerifyMTCLifecyclePrevious(ctx,
		request.PreviousCertificate)
	if err != nil || previous == nil ||
		!bytes.Equal(previous.Raw, request.PreviousCertificate) {
		return empty, "", time.Time{}, acme.NewError(
			acme.ErrorUnauthorizedType, "previous MTC certificate is not trusted")
	}
	caID, logNumber := previousIssuer.MTCLifecycleIdentity()
	caIdentity, origin, index, err := canonicalMTCPrevious(previous,
		caID, logNumber)
	if err != nil || origin != previousIssuer.Origin() {
		return empty, "", time.Time{}, acme.NewError(
			acme.ErrorUnauthorizedType, "previous MTC issuance differs from the selected log")
	}
	jti, expiresAt, err := verifyMTCLifecycleProof(request, csr.Raw,
		previous, caIdentity, prov.GetID(), accountID, orderID,
		time.Now().UTC(), policy.MaxTokenBytes, policy.MaxHeaderBytes,
		policy.MaxLifetime, policy.ClockSkew)
	if err != nil {
		return empty, "", time.Time{}, acme.NewError(
			acme.ErrorUnauthorizedType, "invalid MTC lifecycle possession proof")
	}
	revoked, err := ca.IsRevoked(previous.SerialNumber.String())
	if err != nil {
		return empty, "", time.Time{}, acme.WrapErrorISE(err,
			"cannot check previous MTC revocation state")
	}
	if revoked {
		return empty, "", time.Time{}, acme.NewError(
			acme.ErrorUnauthorizedType, "previous MTC certificate is revoked")
	}
	renewalPolicy, ok := prov.(interface {
		AuthorizeRenew(context.Context, *x509.Certificate) error
	})
	if !ok || renewalPolicy.AuthorizeRenew(ctx, previous) != nil {
		return empty, "", time.Time{}, acme.NewError(
			acme.ErrorUnauthorizedType, "MTC provisioner does not authorize lifecycle issuance")
	}
	sameKey := bytes.Equal(previous.RawSubjectPublicKeyInfo,
		csr.RawSubjectPublicKeyInfo)
	if request.Operation == "renew" &&
		(!sameKey || !sameMTCLifecycleIdentity(previous, csr)) ||
		request.Operation == "rekey" && sameKey {
		return empty, "", time.Time{}, acme.NewError(
			acme.ErrorBadCSRType, "MTC lifecycle CSR has the wrong identity or key")
	}
	return acme.MTCLifecycleBinding{
		Version: 1, Operation: request.Operation,
		CAIdentity: caIdentity, PreviousOrigin: origin,
		PreviousIndex: index, CSRHash: sha256.Sum256(csr.Raw),
	}, jti, expiresAt, nil
}

func sameMTCLifecycleIdentity(previous *x509.Certificate,
	csr *x509.CertificateRequest,
) bool {
	if previous == nil || csr == nil ||
		!reflect.DeepEqual(previous.Subject, csr.Subject) ||
		!sameStrings(previous.DNSNames, csr.DNSNames) ||
		!sameStrings(previous.EmailAddresses, csr.EmailAddresses) {
		return false
	}
	priorIP := make([]string, len(previous.IPAddresses))
	nextIP := make([]string, len(csr.IPAddresses))
	for i, ip := range previous.IPAddresses {
		priorIP[i] = ip.String()
	}
	for i, ip := range csr.IPAddresses {
		nextIP[i] = ip.String()
	}
	if !sameStrings(priorIP, nextIP) {
		return false
	}
	priorURI := make([]string, len(previous.URIs))
	nextURI := make([]string, len(csr.URIs))
	for i, uri := range previous.URIs {
		priorURI[i] = uri.String()
	}
	for i, uri := range csr.URIs {
		nextURI[i] = uri.String()
	}
	return sameStrings(priorURI, nextURI)
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	first := slices.Clone(left)
	second := slices.Clone(right)
	slices.Sort(first)
	slices.Sort(second)
	return slices.Equal(first, second)
}

func selectMTCLifecyclePreviousIssuer(ctx context.Context, issuer acme.MTCLifecycleIssuer, der []byte) (acme.MTCLifecycleIssuer, error) {
	previous, err := x509.ParseCertificate(der)
	if err != nil || previous.SerialNumber == nil || previous.SerialNumber.Sign() <= 0 || previous.SerialNumber.BitLen() > 64 {
		return nil, acme.NewError(acme.ErrorMalformedType, "invalid previous MTC certificate")
	}
	caID, _ := issuer.MTCLifecycleIdentity()
	origin, err := certificate.LogOrigin(caID, uint16(previous.SerialNumber.Uint64()>>48))
	if err != nil {
		return nil, err
	}
	selected, err := acme.SelectMTCOrderIssuer(ctx, issuer, &origin)
	if err != nil {
		return nil, err
	}
	previousIssuer, ok := selected.(acme.MTCLifecycleIssuer)
	if !ok {
		return nil, acme.NewError(acme.ErrorNotImplementedType, "previous MTC lifecycle verifier is unavailable")
	}
	return previousIssuer, nil
}
