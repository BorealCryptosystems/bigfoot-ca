// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
)

// Observer reads operation receipts over mTLS. Origin is the HTTPS origin
// without path or credentials. Root is the sole trust anchor for the server
// and, unless IssuerRoot is set, for the issued chain. Credential is the dedicated TLS identity.
// The caller owns these objects and must keep them immutable during use.
type Observer struct {
	Origin     string
	Root       *x509.Certificate
	Credential tls.Certificate
	// IssuerRoot optionally pins a separate, locally selected issuance anchor
	// for this intention. It never grants trust to a TLS endpoint.
	IssuerRoot *x509.Certificate
	// ExpectedSubjectDER is the exact post-template X.509 Name derived from
	// local policy before submission. Never derive it from the returned leaf.
	// Nil requires the CSR subject unchanged. The CSR common name and SAN
	// extension must match in either case.
	ExpectedSubjectDER []byte
}

var (
	errObservation  = errors.New("RA observation unavailable")
	errReceipt      = errors.New("RA receipt does not match the local intention")
	observationName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
)

// Observe sends one GET, with no token, redirects, proxy, retries or fallback.
// A 404 with the specified UNKNOWN body preserves uncertainty. Pass the last
// accepted receipt as prior to detect rollback, or nil on first observation.
// On error, retain the local intention and any previously accepted receipt.
// The caller may shorten the default 15-second CA client budget via ctx.
func (o Observer) Observe(ctx context.Context, scope Scope, id string, request Request, prior *Receipt) (*Receipt, error) {
	if ctx == nil {
		return nil, errObservation
	}
	u, err := o.endpoint()
	if err != nil {
		return nil, err
	}
	digest, err := observationDigest(scope, id, request)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, o.Origin+ReadPath, nil)
	if err != nil {
		return nil, errObservation
	}
	req.Header.Set(IDHeader, id)
	req.Header.Set(ProvisionerHeader, scope.Provisioner)
	req.Header.Set(DigestHeader, digest)
	req.Header.Set("Cache-Control", "no-store")
	status, data, err := o.exchange(ctx, u, req, http.StatusOK)
	if err != nil {
		return nil, err
	}
	if status == http.StatusNotFound {
		var unknown struct {
			State string `json:"state"`
		}
		if rajson.Decode(data, &unknown) != nil || unknown.State != "UNKNOWN" ||
			prior != nil && prior.State != "UNKNOWN" {
			return nil, errReceipt
		}
		return &Receipt{State: "UNKNOWN"}, nil
	}
	var receipt Receipt
	if rajson.Decode(data, &receipt) != nil || o.verify(scope, id, request, digest, &receipt, prior) != nil {
		return nil, errReceipt
	}
	return &receipt, nil
}

func (o Observer) endpoint() (*url.URL, error) {
	u, err := url.Parse(o.Origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		o.Origin != "https://"+u.Host || strings.Contains(u.Host, "%") ||
		o.Root == nil || !o.Root.IsCA || o.IssuerRoot != nil && !o.IssuerRoot.IsCA || len(o.Credential.Certificate) == 0 || o.Credential.PrivateKey == nil {
		return nil, errObservation
	}
	return u, nil
}

// A fresh transport per request prevents replay on reused connections.
// Both reading and submission require the server to request the credential.
func (o Observer) exchange(ctx context.Context, u *url.URL, req *http.Request, success int) (int, []byte, error) {
	roots := x509.NewCertPool()
	roots.AddCert(o.Root)
	tr := &http.Transport{
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: MaxReceipt,
		DialTLSContext: func(_ context.Context, network, address string) (net.Conn, error) {
			// Check the actual handshake before disclosing any operation
			// headers. A valid server certificate alone is insufficient.
			requested := false
			cfg := &tls.Config{
				MinVersion: tls.VersionTLS12,
				ServerName: u.Hostname(),
				RootCAs:    roots,
				GetClientCertificate: func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
					if info.SupportsCertificate(&o.Credential) != nil {
						return nil, errObservation
					}
					requested = true
					return &o.Credential, nil
				},
			}
			d := tls.Dialer{Config: cfg}
			conn, err := d.DialContext(ctx, network, address)
			if err != nil {
				return nil, errObservation
			}
			if !requested {
				_ = conn.Close()
				return nil, errObservation
			}
			return conn, nil
		},
	}
	defer tr.CloseIdleConnections()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, nil, ctx.Err()
		}
		return 0, nil, errObservation
	}
	defer resp.Body.Close()
	if resp.StatusCode != success && !(req.Method == http.MethodGet && resp.StatusCode == http.StatusNotFound) ||
		!singleValue(resp.Header, "Content-Type", "application/json") ||
		!singleValue(resp.Header, "Cache-Control", "no-store") ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > MaxReceipt {
		return 0, nil, errObservation
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxReceipt+1))
	if err != nil || len(data) > MaxReceipt || len(resp.Trailer) != 0 {
		return 0, nil, errObservation
	}
	return resp.StatusCode, data, nil
}

func singleValue(h http.Header, name, value string) bool {
	v := h.Values(name)
	return len(v) == 1 && v[0] == value
}

func observationDigest(scope Scope, id string, request Request) (string, error) {
	if scope.Profile != "classic" || !observationName.MatchString(scope.Owner) ||
		!observationName.MatchString(scope.Provisioner) || !observationName.MatchString(request.Module) ||
		len(scope.Authority) > 128 || len(request.CSR) > MaxRequest || len(request.Previous) > 43 ||
		len(request.NotBefore) > 20 || len(request.NotAfter) > 20 || len(id) != 43 || len(scope.Issuer) != 43 {
		return "", errReceipt
	}
	digest, err := scope.Digest(id, request)
	if err != nil {
		return "", errReceipt
	}
	return digest, nil
}

// VerifyReceipt checks the public contents of a receipt against the local
// intention and a previous observation. It does not authenticate a JSON copy
// outside the original pinned channel, attest current certificate validity,
// or independently verify a published CRL.
func (o Observer) VerifyReceipt(scope Scope, id string, request Request, receipt, prior *Receipt) error {
	digest, err := observationDigest(scope, id, request)
	if err != nil {
		return err
	}
	return o.verify(scope, id, request, digest, receipt, prior)
}

func (o Observer) verify(scope Scope, id string, request Request, digest string, r, prior *Receipt) error {
	if o.Root == nil || !o.Root.IsCA || o.IssuerRoot != nil && !o.IssuerRoot.IsCA || r == nil || r.Version != 1 || r.ID != id || r.Digest != digest ||
		r.Authority != scope.Authority || r.Owner != scope.Owner || r.Provisioner != scope.Provisioner ||
		r.Profile != scope.Profile || r.Issuer != scope.Issuer || r.Module != request.Module || r.Action != request.Action {
		return errReceipt
	}
	if prior != nil && prior.State != "UNKNOWN" {
		if prior.ID != id || prior.Digest != digest || prior.Revision > r.Revision {
			return errReceipt
		}
		if prior.State != "PENDING" || prior.Revision == r.Revision {
			// Only the CRL observation may change on a repeated terminal read.
			before, after := *prior, *r
			before.CRL, after.CRL = nil, nil
			if !reflect.DeepEqual(before, after) {
				return errReceipt
			}
		}
	}
	at, err := timestamp(r.At)
	if err != nil || at.IsZero() != (r.State == "PENDING") {
		return errReceipt
	}
	if request.Action == "REVOKE" {
		if r.State == "PENDING" && r.Revision == 1 && r.Serial == "" && r.Leaf == "" && r.Reason == 0 && r.CSR == "" && r.Rejection == "" && r.Chain == nil && r.CRL == nil {
			return nil
		}
		if r.State == "REJECTED" && r.Revision == 2 && r.Serial == request.Serial && r.Leaf == request.Previous && r.Reason == request.Reason &&
			r.CSR == "" && r.Chain == nil && r.CRL == nil && (r.Rejection == "NOT_APPLIED" || r.Rejection == "DECISION_CONFLICT") {
			return nil
		}
		if r.State != "REVOKED" || (r.Revision != 1 && r.Revision != 2) || r.Serial != request.Serial || r.Leaf != request.Previous ||
			r.Reason != request.Reason || r.CSR != "" || r.Rejection != "" || r.Chain != nil || !validPublication(r.CRL, at) {
			return errReceipt
		}
		return nil
	}
	csr, err := request.certificateRequest()
	if err != nil || r.CSR != Fingerprint(csr.Raw) || r.CRL != nil || r.Reason != 0 {
		return errReceipt
	}
	switch r.State {
	case "PENDING":
		if (r.Revision != 1 && r.Revision != 2) || r.Rejection != "" {
			return errReceipt
		}
	case "REJECTED":
		if (r.Revision != 2 && r.Revision != 3) || r.Rejection != "NOT_SIGNED" {
			return errReceipt
		}
	case "ISSUED":
		if r.Revision != 3 || r.Rejection != "" || !validSerial(r.Serial) || r.Serial == request.Serial {
			return errReceipt
		}
		return o.verifyIssued(csr, r, at)
	default:
		return errReceipt
	}
	if r.Serial != "" || r.Leaf != "" || r.Chain != nil {
		return errReceipt
	}
	return nil
}

func validPublication(p *Publication, at time.Time) bool {
	if p == nil {
		return false
	}
	observed, err := timestamp(p.Observed)
	if err != nil || observed.IsZero() || observed.Before(at) {
		return false
	}
	if p.State == "DISABLED" || p.State == "UNAVAILABLE" && p.Digest == "" {
		return p.Number == "" && p.Digest == "" && p.ThisUpdate == "" && p.NextUpdate == ""
	}
	number, err := strconv.ParseInt(p.Number, 10, 64)
	if err != nil || number < 0 || strconv.FormatInt(number, 10) != p.Number {
		return false
	}
	if _, err := octets(p.Digest); err != nil {
		return false
	}
	start, err := timestamp(p.ThisUpdate)
	if err != nil || start.IsZero() {
		return false
	}
	end, err := timestamp(p.NextUpdate)
	if err != nil || !start.Before(end) {
		return false
	}
	stale := observed.Before(start) || !observed.Before(end)
	switch p.State {
	case "STALE":
		return stale
	case "LISTED":
		return !stale && !start.Before(at)
	case "NOT_LISTED", "UNAVAILABLE":
		return !stale
	default:
		return false
	}
}

func (o Observer) verifyIssued(csr *x509.CertificateRequest, r *Receipt, at time.Time) error {
	if len(r.Chain) < 2 || len(r.Chain) > 16 {
		return errReceipt
	}
	roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
	anchor := o.Root
	if o.IssuerRoot != nil {
		anchor = o.IssuerRoot
	}
	roots.AddCert(anchor)
	var leaf *x509.Certificate
	total := 0
	for i, item := range r.Chain {
		total += len(item)
		if total > MaxReceipt {
			return errReceipt
		}
		der, err := encoding.DecodeString(item)
		if err != nil || encoding.EncodeToString(der) != item {
			return errReceipt
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || !bytes.Equal(cert.Raw, der) {
			return errReceipt
		}
		if i == 0 {
			leaf = cert
			expected := o.ExpectedSubjectDER
			if expected == nil {
				expected = csr.RawSubject
			}
			if leaf.IsCA || leaf.SerialNumber.String() != r.Serial || Fingerprint(der) != r.Leaf ||
				!bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) ||
				!bytes.Equal(leaf.RawSubject, expected) || leaf.Subject.CommonName != csr.Subject.CommonName ||
				!bytes.Equal(identitySAN(leaf.Extensions), identitySAN(csr.Extensions)) {
				return errReceipt
			}
		} else {
			if i == 1 && Fingerprint(der) != r.Issuer {
				return errReceipt
			}
			intermediates.AddCert(cert)
		}
	}
	// Validate historical evidence even after expiry. A future-dated leaf
	// is verified at the start of its validity, never used for authentication.
	if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return errReceipt
	}
	for _, chain := range chains {
		if len(chain) != len(r.Chain) && len(chain) != len(r.Chain)+1 {
			continue
		}
		exact := true
		for i, item := range r.Chain {
			if encoding.EncodeToString(chain[i].Raw) != item {
				exact = false
				break
			}
		}
		if exact {
			return nil
		}
	}
	return errReceipt
}

func identitySAN(extensions []pkix.Extension) []byte {
	for _, ext := range extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			return ext.Value
		}
	}
	return nil
}
