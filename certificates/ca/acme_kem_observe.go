// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

// KEMOrderReader exposes only authenticated reads on one Bigfoot provisioner.
type KEMOrderReader struct{ client *ACMEClient }

// Bigfoot mounts the directory under both prefixes. Its canonical linker
// issues account, order and nonce URLs under /acme, even for discovery via
// /2.0/acme. Only normalize that exact directory shape. The requested URL,
// stored credential binding and protected JWS URL remain byte-for-byte exact.
func managedResourceBase(directory string) string {
	base := strings.TrimSuffix(directory, "/directory")
	parsed, err := url.Parse(directory)
	if err != nil || strings.ContainsAny(directory, "%?#") || parsed.User != nil || path.Clean(parsed.Path) != parsed.Path {
		return base
	}
	provisioner, ok := strings.CutPrefix(parsed.Path, "/2.0/acme/")
	if !ok {
		return base
	}
	name, ok := strings.CutSuffix(provisioner, "/directory")
	if !ok || name == "" || strings.Contains(name, "/") {
		return base
	}
	return strings.TrimSuffix(directory, parsed.Path) + "/acme/" + name
}

func validKEMResource(directory, raw, kind string) bool {
	if !validACMEResourceSyntax(directory) || !validACMEResourceSyntax(raw) ||
		validateACMEResourceURL(directory, raw) != nil || strings.ContainsAny(directory+raw, "%?#") {
		return false
	}
	d, err := url.Parse(directory)
	if err != nil || path.Clean(d.Path) != d.Path || !strings.HasSuffix(d.Path, "/directory") {
		return false
	}
	prefix := managedResourceBase(directory) + "/" + kind + "/"
	id, ok := strings.CutPrefix(raw, prefix)
	if !ok || len(id) == 0 || len(id) > 256 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// ValidateKEMOrderURL validates an order reference before use or disclosure.
func ValidateKEMOrderURL(directory, ref string) error {
	if !validKEMResource(directory, ref, "order") {
		return errors.New("invalid ACME PoP order reference")
	}
	return nil
}

// Preserve cancellation and deadlines without including the protected URL or
// an arbitrary remote error in transport diagnostics.
func orderReadError(ctx context.Context, message string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return errors.New(message)
}

// NewKEMOrderReader loads directory metadata and binds a local credential.
// It never registers an account or updates the credential.
func NewKEMOrderReader(ctx context.Context, directory, account string, key *jose.JSONWebKey, opts ...ClientOption) (*KEMOrderReader, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, err
	}
	if !validKEMResource(directory, account, "account") {
		return nil, errors.New("invalid ACME account reference")
	}
	client, err := newACMEClientWithKeyModeContext(ctx, directory, key, true, opts...)
	if err != nil {
		return nil, orderReadError(ctx, "ACME directory unavailable")
	}
	if client.dir.NewNonce != managedResourceBase(directory)+"/new-nonce" {
		return nil, errors.New("unexpected ACME nonce resource")
	}
	client.kid = account
	client.strictResources = true
	return &KEMOrderReader{client}, nil
}

// Observe reads the order and, only for a valid order, its certificate.
// The caller must match the returned order and DER to the local intent.
func (r *KEMOrderReader) Observe(ctx context.Context, ref string) (*acme.Order, []*x509.Certificate, error) {
	if err := validateACMERequestContext(ctx); err != nil {
		return nil, nil, err
	}
	if r == nil || r.client == nil || ValidateKEMOrderURL(r.client.dirLoc, ref) != nil {
		return nil, nil, errors.New("invalid ACME order observation")
	}
	c := r.client
	resp, err := c.postWithAcceptContext(ctx, nil, ref, "application/json", withKid(c))
	if err != nil {
		return nil, nil, orderReadError(ctx, "ACME order read failed")
	}
	defer resp.Body.Close()
	var order acme.Order
	if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Location")) != 1 || resp.Header.Get("Location") != ref ||
		readStrictACMEJSON(resp, &order) != nil || !validACMEOrderSnapshot(&order) ||
		order.ID != path.Base(ref) || order.FinalizeURL != ref+"/finalize" || order.PopKey == "" ||
		order.Status != acme.StatusValid && order.CertificateURL != "" {
		return nil, nil, orderReadError(ctx, "ACME order unavailable or inconsistent")
	}
	order.ID = ref
	if order.Status != acme.StatusValid {
		return &order, nil, ctx.Err()
	}
	if !validKEMResource(c.dirLoc, order.CertificateURL, "certificate") ||
		path.Base(order.CertificateURL) != "pop-"+path.Base(ref) {
		return &order, nil, errors.New("invalid ACME certificate reference")
	}
	response, err := c.postWithAcceptContext(ctx, nil, order.CertificateURL, "application/pem-certificate-chain", withKid(c))
	if err != nil {
		return &order, nil, orderReadError(ctx, "ACME certificate read failed")
	}
	defer response.Body.Close()
	if !validACMECertificateResponse(response) {
		return &order, nil, errors.New("invalid ACME certificate response")
	}
	data, err := readLimitedClientBody(response.Body, composite.MaxTransportPEMBundleBytes)
	if err != nil {
		return &order, nil, orderReadError(ctx, "ACME certificate body unavailable")
	}
	var chain []*x509.Certificate
	for len(bytes.TrimSpace(data)) > 0 {
		data = bytes.TrimSpace(data)
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(chain) >= composite.MaxTransportCertificates ||
			!bytes.HasPrefix(data, []byte("-----BEGIN CERTIFICATE-----")) ||
			bytes.Count(data[:len(data)-len(rest)], []byte("-----BEGIN")) != 1 {
			return &order, nil, errors.New("invalid ACME certificate bundle")
		}
		crt, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return &order, nil, errors.New("invalid ACME certificate")
		}
		chain = append(chain, crt)
		data = rest
	}
	if len(chain) == 0 {
		return &order, nil, errors.New("missing ACME certificate")
	}
	return &order, chain, ctx.Err()
}
