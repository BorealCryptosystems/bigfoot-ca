// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

type Service struct {
	journal
	auth     *authority.Authority
	verifier *provisioner.JWK
	crl      *config.CRLConfig
	slots    chan struct{}
}

func New(auth *authority.Authority, cfg *config.Config) (*Service, error) {
	if auth == nil || cfg == nil || cfg.RAOperations == nil || cfg.ValidateRAOperations() != nil {
		return nil, errUnavailable
	}
	store, ok := auth.GetDatabase().(*db.DB)
	if !ok || store == nil {
		return nil, errUnavailable
	}
	if err := checkJournalStore(store, cfg); err != nil {
		return nil, err
	}
	role, e := store.GetBounded(table, roleKey, 4096)
	if e != nil {
		return nil, errUnavailable
	}
	j := journal{
		store:    store,
		cfg:      cfg.RAOperations,
		identity: cfg.AuthorityConfig.AuthorityID,
		role:     role,
	}
	if database.ScopeOf(store.DB) == database.SharedTransactions {
		for _, bucket := range [][]byte{table, certificates, attribution, revoked} {
			if store.EnsureClassicSQLValueCapacity(bucket, MaxReceipt, false) != nil {
				return nil, errUnavailable
			}
		}
		if store.VerifyACMESQLTransportCapacity(MaxReceipt) != nil {
			return nil, errUnavailable
		}
	}
	if e = j.audit(); e != nil {
		return nil, errUnavailable
	}
	p, e := auth.NewRAProvisioner(context.Background(), SignPath, RevokePath)
	if e != nil {
		return nil, errUnavailable
	}
	if _, e = auth.PrepareRAIssuer(nil); e != nil {
		return nil, errUnavailable
	}
	s := &Service{journal: j, auth: auth, verifier: p, crl: cfg.CRL, slots: make(chan struct{}, j.cfg.MaxConcurrent)}
	if e = s.reconcileRoutes(); e != nil {
		return nil, errUnavailable
	}
	return s, nil
}

// Check the complete independent index at startup, never on a GET.
func (j *journal) audit() error {
	return j.withWitness(true, func(w database.TransactionalDB) error {
		return w.Modify(context.Background(), witnessLimits(), func(tx database.WriteTransaction) error {
			h, p, e := j.check(tx)
			if e != nil {
				return e
			}
			if e = finish(tx, p); e != nil {
				return e
			}
			count := 0
			e = tx.Scan(table, database.ScanOptions{Limit: h.Count + 2}, func(k, v []byte) (bool, error) {
				if bytes.Equal(k, headKey) {
					return true, nil
				}
				if !bytes.HasPrefix(k, []byte("ra1:o:")) || count >= h.Count {
					return false, errUnavailable
				}
				data, e := j.store.GetBounded(table, k, MaxReceipt)
				var r record
				if e != nil || Fingerprint(data) != string(v) || decodeRecord(data, &r) != nil || !bytes.Equal(operation(r.Receipt.ID), k) || r.Receipt.Authority != j.identity {
					return false, errUnavailable
				}
				marker, e := j.store.GetBounded(table, used(r.TokenHash), 128)
				if e != nil || string(marker) != r.Receipt.ID {
					return false, errUnavailable
				}
				if e = j.verifyEvidence(r); e != nil {
					return false, e
				}
				count++
				return true, nil
			})
			if e != nil || count != h.Count {
				return errUnavailable
			}
			return nil
		})
	})
}

func (s *Service) Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/1.0/ra/") {
			// A caller-supplied trace value must never become the identifier
			// logged and reflected for a durable operation.
			r.Header.Set("X-Request-Id", randomID())
			w.Header().Set("Cache-Control", "no-store")
			if r.RequestURI != r.URL.Path || r.URL.RawPath != "" || r.URL.ForceQuery || r.URL.RawQuery != "" {
				failure(w, 400)
				return
			}
			if r.Method != http.MethodGet && r.Method != http.MethodPost || r.Method == http.MethodGet && r.URL.Path != ReadPath || r.Method == http.MethodPost && r.URL.Path == ReadPath {
				failure(w, 405)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func unique(h http.Header, k string) string {
	values := h.Values(k)
	if len(values) != 1 || strings.ContainsAny(values[0], ",\r\n") {
		return ""
	}
	return values[0]
}

func (s *Service) peer(r *http.Request) (*x509.Certificate, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 || len(r.TLS.VerifiedChains) == 0 {
		return nil, errDenied
	}
	leaf := r.TLS.PeerCertificates[0]
	if leaf == nil || leaf.SerialNumber == nil || leaf.IsCA {
		return nil, errDenied
	}
	roots := x509.NewCertPool()
	for _, root := range s.auth.GetRootCertificates() {
		roots.AddCert(root)
	}
	intermediates := x509.NewCertPool()
	for _, c := range r.TLS.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	if _, e := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); e != nil {
		return nil, errDenied
	}
	stored, e := s.store.GetBounded(certificates, []byte(leaf.SerialNumber.String()), database.MaxBoundedGetValueBytes)
	if database.IsErrNotFound(e) {
		return nil, errDenied
	}
	if e != nil {
		return nil, errUnavailable
	}
	if !bytes.Equal(stored, leaf.Raw) {
		return nil, errDenied
	}
	bad, e := s.store.IsClientCertificateRevoked(leaf.SerialNumber.String())
	if e != nil {
		return nil, errUnavailable
	}
	if bad {
		return nil, errDenied
	}
	return leaf, nil
}

func (s *Service) grant(peer, module, action string) string {
	for _, g := range s.cfg.Grants {
		if g.Peer == peer && (module == "" || g.Module == module) && slices.Contains(g.Actions, action) {
			return g.Owner
		}
	}
	return ""
}

func failure(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if status == 404 {
		_, _ = io.WriteString(w, `{"state":"UNKNOWN"}`)
		return
	}
	_, _ = io.WriteString(w, `{"error":"operation unavailable"}`)
}

func (s *Service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		failure(w, 503)
		return
	}
	receipt, status, e := s.handle(r)
	if e != nil {
		switch {
		case errors.Is(e, errDenied):
			failure(w, 403)
		case errors.Is(e, errRequest):
			failure(w, 400)
		case errors.Is(e, errConflict):
			failure(w, 409)
		case errors.Is(e, errUnknown):
			failure(w, 404)
		default:
			failure(w, 503)
		}
		return
	}
	data, e := encode(receipt)
	if e != nil {
		failure(w, 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (s *Service) handle(r *http.Request) (*Receipt, int, error) {
	leaf, e := s.peer(r)
	if e != nil {
		return nil, 0, e
	}
	fp := Fingerprint(leaf.Raw)
	id := unique(r.Header, IDHeader)
	digest := unique(r.Header, DigestHeader)
	if _, e = octets(id); e != nil {
		return nil, 0, e
	}
	if _, e = octets(digest); e != nil {
		return nil, 0, e
	}
	if unique(r.Header, ProvisionerHeader) != s.cfg.Provisioner {
		return nil, 0, errDenied
	}
	if len(r.Header.Values("Content-Encoding")) != 0 || len(r.Trailer) != 0 {
		return nil, 0, errRequest
	}
	if r.Method == http.MethodGet && r.URL.Path == ReadPath {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("Content-Type")) != 0 {
			return nil, 0, errRequest
		}
		if s.grant(fp, "", "READ") == "" {
			return nil, 0, errDenied
		}
		rec, e := s.read(id)
		if e != nil {
			return nil, 0, e
		}
		out := rec.Receipt
		if out.Provisioner != s.cfg.Provisioner || s.grant(fp, out.Module, "READ") != out.Owner || digest != out.Digest {
			return nil, 0, errUnknown
		}
		if e = s.verifyEvidence(rec); e != nil {
			return nil, 0, e
		}
		if out.State == "REVOKED" {
			out.CRL = s.observe(rec)
		}
		return &out, 200, nil
	}
	if r.Method != http.MethodPost || unique(r.Header, "Content-Type") != "application/json" || r.ContentLength > MaxRequest {
		return nil, 0, errRequest
	}
	data, e := io.ReadAll(io.LimitReader(r.Body, MaxRequest+1))
	var req Request
	if e != nil || len(data) > MaxRequest || rajson.Decode(data, &req) != nil || len(r.Trailer) != 0 {
		return nil, 0, errRequest
	}
	if req.Module == "" || req.Action == "READ" || req.Action == "REVOKE" && r.URL.Path != RevokePath || req.Action != "REVOKE" && r.URL.Path != SignPath {
		return nil, 0, errRequest
	}
	owner := s.grant(fp, req.Module, req.Action)
	if owner == "" {
		return nil, 0, errDenied
	}
	var history *authority.RABinding
	if s.auth.UsesIssuerRuntime() && req.Action == "REVOKE" {
		if !validSerial(req.Serial) {
			return nil, 0, errRequest
		}
		prior, e := s.origin(req, owner)
		if e != nil {
			return nil, 0, e
		}
		history = &prior.Routed.Binding
	}
	prepared, e := s.auth.PrepareRAIssuer(history)
	if e != nil {
		return nil, 0, errUnavailable
	}
	issuer := prepared.IssuerFingerprint()
	scope := Scope{Authority: s.identity, Owner: owner, Provisioner: s.cfg.Provisioner, Profile: "classic", Issuer: encoding.EncodeToString(issuer[:])}
	expected, e := scope.Digest(id, req)
	if e != nil || expected != digest {
		return nil, 0, errRequest
	}
	token, ok := strings.CutPrefix(unique(r.Header, "Authorization"), "Bearer ")
	if !ok {
		return nil, 0, errDenied
	}
	claims, opts, e := s.authorize(r.Context(), token, r.URL.Path, req, owner, id, digest)
	if e != nil {
		return nil, 0, e
	}
	return s.submit(r.Context(), leaf, prepared, scope, req, claims, opts)
}

type header struct {
	Algorithm string `json:"alg"`
	Key       string `json:"kid"`
	Type      string `json:"typ"`
}
type authorization struct {
	Issuer       string   `json:"iss"`
	Subject      string   `json:"sub"`
	Audience     []string `json:"aud"`
	Issued       int64    `json:"iat"`
	Start        int64    `json:"nbf"`
	End          int64    `json:"exp"`
	Token        string   `json:"jti"`
	ID           string   `json:"operationID"`
	Digest       string   `json:"requestSHA256"`
	Owner        string   `json:"owner"`
	SANs         []string `json:"sans,omitempty"`
	Confirmation *struct {
		Fingerprint string `json:"x5rt#S256"`
	} `json:"cnf,omitempty"`
}

func (s *Service) authorize(ctx context.Context, token, path string, r Request, owner, id, digest string) (*authorization, []provisioner.SignOption, error) {
	if len(token) > 16384 || strings.Count(token, ".") != 2 {
		return nil, nil, errDenied
	}
	parts := strings.Split(token, ".")
	var h header
	var a authorization
	for i, part := range parts {
		b, e := encoding.DecodeString(part)
		if e != nil || len(b) == 0 || encoding.EncodeToString(b) != part || i == 0 && rajson.Decode(b, &h) != nil || i == 1 && rajson.Decode(b, &a) != nil {
			return nil, nil, errDenied
		}
	}
	if h.Algorithm != s.cfg.Key.Algorithm || h.Key != s.cfg.Key.ID || h.Type != "JWT" {
		return nil, nil, errDenied
	}
	jwt, e := jose.ParseSigned(token)
	var verified json.RawMessage
	if e != nil || jwt.Claims(s.verifier.Key, &verified) != nil {
		return nil, nil, errDenied
	}
	now := time.Now().Unix()
	if a.Issuer != s.cfg.Provisioner || a.Subject == "" || len(a.Audience) != 1 || a.Audience[0] != s.cfg.Origin+path || a.ID != id || a.Owner != owner || a.Digest != digest ||
		a.Issued <= 0 || a.Issued > a.Start || a.Start > now || now >= a.End || a.End-a.Issued > int64(s.cfg.MaxTokenSeconds) || a.Token == "" || len(a.Token) > 256 {
		return nil, nil, errDenied
	}
	if r.Action == "REVOKE" {
		if a.Confirmation != nil || a.SANs != nil || a.Subject != r.Serial || s.verifier.AuthorizeRevoke(ctx, token) != nil {
			return nil, nil, errDenied
		}
		return &a, nil, nil
	}
	csr, e := r.certificateRequest()
	if e != nil || a.Confirmation == nil || a.Confirmation.Fingerprint != Fingerprint(csr.Raw) || len(a.SANs) == 0 {
		return nil, nil, errDenied
	}
	opts, e := s.verifier.AuthorizeSign(ctx, token)
	if e != nil {
		return nil, nil, errDenied
	}
	return &a, opts, nil
}
