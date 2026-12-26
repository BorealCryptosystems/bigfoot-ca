// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"math/big"
	"reflect"
	"time"

	"github.com/smallstep/nosql/database"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
)

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339) }

func reservation(id string) []byte { return []byte("ra1:reserved:" + id) }

func (j *journal) verifyEvidence(rec record) error {
	r := rec.Receipt
	if r.Profile != "classic" {
		return errUnavailable
	}
	serial := []byte(r.Serial)
	switch r.State {
	case "ISSUED":
		_, err := j.issuedEvidence(rec)
		return err
	case "REVOKED":
		if rec.Phase != complete || !validSerial(r.Serial) {
			return errUnavailable
		}
		data, e := j.store.GetBounded(revoked, serial, MaxReceipt)
		var v db.RevokedCertificateInfo
		if e != nil || json.Unmarshal(data, &v) != nil || v.Serial != r.Serial || v.ReasonCode != r.Reason || v.ProvisionerID != r.Provisioner || v.RevokedAt.UTC().Format(time.RFC3339) != r.At {
			return errUnavailable
		}
		leaf, e := j.store.GetBounded(certificates, serial, MaxReceipt)
		if e != nil || Fingerprint(leaf) != r.Leaf {
			return errUnavailable
		}
	case "PENDING":
		if r.Action == "REVOKE" {
			if rec.Routed == nil || rec.Routed.Revocation == nil || rec.Phase != engaged || !validSerial(rec.Reservation) {
				return errUnavailable
			}
			return nil
		}
		if (rec.Phase != reserved && rec.Phase != engaged) || !validSerial(rec.Reservation) {
			return errUnavailable
		}
		marker, e := j.store.GetBounded(attribution, []byte(rec.Reservation), 128)
		if e != nil || !bytes.Equal(marker, reservation(r.ID)) {
			return errUnavailable
		}
	case "REJECTED":
		if rec.Phase != complete || r.Rejection == "" {
			return errUnavailable
		}
	default:
		return errUnavailable
	}
	return nil
}

// Return the same attribution bytes that were checked, so a later update
// can compare them under lock without taking a second, unverified snapshot.
func (j *journal) issuedEvidence(rec record) ([]byte, error) {
	r := rec.Receipt
	serial := []byte(r.Serial)
	if rec.Phase != complete || len(r.Chain) < 2 || !validSerial(r.Serial) {
		return nil, errUnavailable
	}
	leaf, e := j.store.GetBounded(certificates, serial, MaxReceipt)
	if e != nil || Fingerprint(leaf) != r.Leaf || encoding.EncodeToString(leaf) != r.Chain[0] {
		return nil, errUnavailable
	}
	data, e := j.store.GetBounded(attribution, serial, MaxReceipt)
	var info db.CertificateData
	if e != nil || json.Unmarshal(data, &info) != nil || info.Provisioner == nil || info.Provisioner.ID != r.Provisioner {
		return nil, errUnavailable
	}
	id, e := j.store.GetBounded(table, owner(r.Serial), 128)
	if e != nil || string(id) != r.ID {
		return nil, errUnavailable
	}
	return data, nil
}

type previous struct {
	route    *routeEvidence
	receipt  []byte
	metadata []byte
	id       string
	cert     *x509.Certificate
}

func (s *Service) previous(scope Scope, req Request, csr *x509.CertificateRequest) (*previous, error) {
	if req.Action == "ISSUE" {
		return nil, nil
	}
	id, e := s.store.GetBounded(table, owner(req.Serial), 128)
	if database.IsErrNotFound(e) {
		return nil, errDenied
	}
	if e != nil {
		return nil, errUnavailable
	}
	rec, e := s.read(string(id))
	if e != nil {
		return nil, errUnavailable
	}
	if (rec.Routed != nil) != s.auth.UsesIssuerRuntime() {
		return nil, errUnavailable
	}
	if e = s.verifyEvidence(rec); e != nil {
		return nil, e
	}
	metadata, e := s.issuedEvidence(rec)
	if e != nil {
		return nil, e
	}
	raw, e := encode(rec)
	if e != nil {
		return nil, errUnavailable
	}
	r := rec.Receipt
	if r.State != "ISSUED" || r.Owner != scope.Owner || r.Provisioner != scope.Provisioner || r.Profile != scope.Profile ||
		r.Issuer != scope.Issuer && (rec.Routed == nil || req.Action == "REVOKE") || r.Module != req.Module || r.Leaf != req.Previous || r.Serial != req.Serial {
		return nil, errDenied
	}
	der, e := encoding.DecodeString(r.Chain[0])
	if e != nil {
		return nil, errUnavailable
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil || leaf.SerialNumber.String() != req.Serial {
		return nil, errUnavailable
	}
	bad, e := s.store.IsClientCertificateRevoked(req.Serial)
	if e != nil {
		return nil, errUnavailable
	}
	if bad {
		return nil, errConflict
	}
	if req.Action != "REVOKE" {
		same := bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo)
		if (req.Action == "REPLACE") != same || leaf.Subject.CommonName != csr.Subject.CommonName ||
			!reflect.DeepEqual(leaf.DNSNames, csr.DNSNames) || !reflect.DeepEqual(leaf.IPAddresses, csr.IPAddresses) ||
			!reflect.DeepEqual(leaf.EmailAddresses, csr.EmailAddresses) || !reflect.DeepEqual(leaf.URIs, csr.URIs) {
			return nil, errDenied
		}
	}
	return &previous{route: rec.Routed,
		id:       string(id),
		cert:     leaf,
		receipt:  raw,
		metadata: metadata,
	}, nil
}

func checkPeer(tx *database.Tx, peer *x509.Certificate, prev *previous) {
	key := []byte(peer.SerialNumber.String())
	tx.Cmp(certificates, key, peer.Raw)
	tx.Cmp(revoked, key, nil)
	if prev != nil {
		serial := prev.cert.SerialNumber.String()
		tx.Cmp(table, owner(serial), []byte(prev.id))
		tx.Cmp(table, operation(prev.id), prev.receipt)
		tx.Cmp(attribution, []byte(serial), prev.metadata)
		tx.Cmp(certificates, []byte(serial), prev.cert.Raw)
		tx.Cmp(revoked, []byte(serial), nil)
	}
}

func (s *Service) take(tx *database.Tx, peer *x509.Certificate, prev *previous, a *authorization, rec record) {
	checkPeer(tx, peer, prev)
	tx.Cmp(table, used(rec.TokenHash), nil)
	skew := time.Duration(s.cfg.MaxClockSkewSeconds) * time.Second
	start, end := time.Unix(a.Start, 0), time.Unix(a.End, 0)
	if peer.NotBefore.After(start) {
		start = peer.NotBefore
	}
	if peer.NotAfter.Before(end) {
		end = peer.NotAfter
	}
	tx.AssertServerTimeWindow(start, end, skew)
	tx.Set(table, used(rec.TokenHash), []byte(a.ID))
}

func (s *Service) submit(ctx context.Context, peer *x509.Certificate, p *authority.PreparedPreauthorizedSign, scope Scope, req Request, a *authorization, opts []provisioner.SignOption) (*Receipt, int, error) {
	var serial *big.Int
	if req.Action != "REVOKE" {
		var e error
		serial, e = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 159))
		if e != nil {
			return nil, 0, errUnavailable
		}
	}
	return s.submitWithSerial(ctx, peer, p, scope, req, a, opts, serial)
}

func (s *Service) submitWithSerial(ctx context.Context, peer *x509.Certificate, p *authority.PreparedPreauthorizedSign, scope Scope, req Request, a *authorization, opts []provisioner.SignOption, serial *big.Int) (*Receipt, int, error) {
	if scope.Profile != "classic" || p == nil || s == nil || s.auth == nil || s.cfg == nil || a == nil || peer == nil ||
		scope.Authority != s.identity || scope.Provisioner != s.cfg.Provisioner {
		return nil, 0, errDenied
	}
	issuer := p.IssuerFingerprint()
	if issuer == [32]byte{} || scope.Issuer != encoding.EncodeToString(issuer[:]) {
		return nil, 0, errDenied
	}
	var csr *x509.CertificateRequest
	var e error
	if req.Action != "REVOKE" {
		csr, e = req.certificateRequest()
		if e != nil {
			return nil, 0, e
		}
	}
	prev, e := s.previous(scope, req, csr)
	if e != nil {
		return nil, 0, e
	}
	r := Receipt{Version: 1, Revision: 1, State: "PENDING", ID: a.ID, Digest: a.Digest, Authority: scope.Authority, Owner: a.Owner, Module: req.Module, Provisioner: scope.Provisioner, Profile: scope.Profile, Issuer: scope.Issuer, Action: req.Action}
	rec := record{Receipt: r, Phase: reserved, TokenHash: Fingerprint([]byte(a.Token))}
	if s.grant(Fingerprint(peer.Raw), req.Module, req.Action) != scope.Owner {
		return nil, 0, errDenied
	}
	policy, e := s.policyDigest(peer, req)
	if e != nil {
		return nil, 0, e
	}
	rec.PolicyHash = policy
	if ctx.Err() != nil {
		return nil, 0, errUnavailable
	}
	if req.Action == "REVOKE" {
		if prev.route != nil {
			return s.revokeRouted(ctx, peer, prev, req, a, rec)
		}
		return s.revoke(peer, prev, req, a, rec)
	}
	if serial == nil || serial.Sign() <= 0 || serial.BitLen() > 159 {
		return nil, 0, errUnavailable
	}
	rec.Reservation = serial.String()
	rec.Receipt.CSR = Fingerprint(csr.Raw)
	if s.auth.UsesIssuerRuntime() {
		b, err := p.BindRA(ctx, raIntent(rec.Receipt), raPrincipal(rec.Receipt), sha256.Sum256([]byte(rec.Receipt.Digest)), sha256.Sum256(csr.Raw))
		if err != nil {
			return nil, 0, errConflict
		}
		rec.Routed = &routeEvidence{Binding: *b}
	}
	key := []byte(rec.Reservation)
	e = s.move(nil, rec, func(tx *database.Tx) error {
		tx.Cmp(certificates, key, nil)
		tx.Cmp(attribution, key, nil)
		tx.Cmp(revoked, key, nil)
		tx.Cmp(table, owner(rec.Reservation), nil)
		s.take(tx, peer, prev, a, rec)
		tx.Set(attribution, key, reservation(a.ID))
		return nil
	})
	if e != nil {
		return nil, 0, e
	}
	if rec.Routed != nil {
		if e = racut.Check(ctx, racut.Reserved); e != nil {
			return nil, 0, e
		}
	}
	start, e := timestamp(req.NotBefore)
	if e != nil {
		return nil, 0, e
	}
	end, e := timestamp(req.NotAfter)
	if e != nil {
		return nil, 0, e
	}
	signOptions := provisioner.SignOptions{NotBefore: provisioner.NewTimeDuration(start), NotAfter: provisioner.NewTimeDuration(end)}
	begun := rec
	begun.Phase = engaged
	begun.Receipt.Revision++
	// Bind the effective authorization independently of the token and CSR.
	opts = append(opts, provisioner.CertificateEnforcerFunc(func(leaf *x509.Certificate) error {
		if leaf.IsCA || leaf.Subject.CommonName != csr.Subject.CommonName {
			return errDenied
		}
		if prev != nil && leaf.Subject.String() != prev.cert.Subject.String() {
			return errDenied
		}
		raw, err := json.Marshal([]any{a.Digest, policy, leaf.Subject, leaf.NotBefore.UTC(), leaf.NotAfter.UTC(), leaf.KeyUsage, leaf.ExtKeyUsage, leaf.DNSNames, leaf.IPAddresses, leaf.EmailAddresses, leaf.URIs, leaf.ExtraExtensions})
		if err != nil {
			return errDenied
		}
		begun.ApprovalHash = Fingerprint(raw)
		return nil
	}))
	callbacks := authority.PreauthorizedSignCallbacks{
		CheckSize: func(leaf, chain int) error {
			// The record also carries unpadded base64url, field names and bindings.
			// Check the encoded fixed fields and base64 expansion before
			// dispatch, including the internal route and per-certificate padding.
			baseline, err := encode(begun)
			// Up to 16 quoted chain items plus fingerprint, timestamp, serial,
			// revision and JSON punctuation fit in 512 bytes.
			const terminalFields = 512
			if err != nil || leaf <= 0 || chain < leaf || chain > 32<<10 || len(baseline)+encoding.EncodedLen(chain)+terminalFields > MaxReceipt {
				return errDenied
			}
			return nil
		},
		Serial: rec.Reservation, CSRHash: sha256.Sum256(csr.Raw), IssuerFingerprint: p.IssuerFingerprint(),
		BeforeSign: func(ctx context.Context) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if begun.ApprovalHash == "" || s.grant(Fingerprint(peer.Raw), req.Module, req.Action) != scope.Owner {
				return errDenied
			}
			if e := s.checkWebhook(ctx, begun); e != nil {
				return e
			}
			if ctx.Err() != nil || s.grant(Fingerprint(peer.Raw), req.Module, req.Action) != scope.Owner {
				return errDenied
			}
			return s.move(&rec, begun, func(tx *database.Tx) error {
				checkPeer(tx, peer, prev)
				tx.Cmp(attribution, key, reservation(a.ID))
				tx.Cmp(certificates, key, nil)
				tx.Cmp(revoked, key, nil)
				tx.AssertBeforeServerTime(peer.NotAfter)
				return nil
			})
		},
		AfterSign: func(ctx context.Context, chain [][]byte, metadata []byte) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return s.publish(begun, chain, metadata, csr.RawSubjectPublicKeyInfo)
		},
	}
	_, e = p.SignX509(ctx, csr, signOptions, callbacks, opts...)
	if e != nil {
		// The reserved-to-rejected CAS can never cancel an engaged signer.
		if rejectErr := s.reject(rec); rejectErr == nil {
			return nil, 0, errDenied
		}
		if rec.Routed != nil {
			if err := s.settleAfterError(a.ID); err != nil {
				return nil, 0, err
			}
		}
	}
	return s.result(a.ID, "ISSUED", 201)
}

func (j *journal) reject(rec record) error {
	if rec.Phase != reserved {
		return errConflict
	}
	return j.rejectUnsigned(rec)
}

// The caller must prove that no signer can complete. Ordinary rejection
// uses the reserved CAS. A routed engagement requires a registry refusal.
func (j *journal) rejectUnsigned(rec record) error {
	out := rec
	out.Phase = complete
	out.Receipt.State = "REJECTED"
	out.Receipt.Rejection = "NOT_SIGNED"
	out.Receipt.At = nowUTC()
	out.Receipt.Revision++
	key := []byte(rec.Reservation)
	return j.move(&rec, out, func(tx *database.Tx) error {
		tx.Cmp(attribution, key, reservation(rec.Receipt.ID))
		tx.Cmp(certificates, key, nil)
		tx.Del(attribution, key)
		return nil
	})
}

func (s *Service) publish(begun record, chain [][]byte, metadata []byte, spki []byte) error {
	var info db.CertificateData
	if begun.Phase != engaged || len(chain) < 2 || len(chain) > 16 || Fingerprint(chain[1]) != begun.Receipt.Issuer ||
		json.Unmarshal(metadata, &info) != nil || info.Provisioner == nil || info.Provisioner.ID != begun.Receipt.Provisioner {
		return errUnavailable
	}
	done := begun
	done.Phase = complete
	r := &done.Receipt
	r.State = "ISSUED"
	r.Revision++
	r.At = nowUTC()
	r.Serial = begun.Reservation
	r.Leaf = Fingerprint(chain[0])
	var prior *x509.Certificate
	for i, der := range chain {
		cert, e := x509.ParseCertificate(der)
		if e != nil || !bytes.Equal(der, cert.Raw) {
			return errUnavailable
		}
		if i == 0 {
			if cert.IsCA || cert.SerialNumber.String() != r.Serial || !bytes.Equal(cert.RawSubjectPublicKeyInfo, spki) {
				return errUnavailable
			}
		} else if prior.CheckSignatureFrom(cert) != nil {
			return errUnavailable
		}
		prior = cert
		r.Chain = append(r.Chain, encoding.EncodeToString(der))
	}
	key := []byte(r.Serial)
	return s.move(&begun, done, func(tx *database.Tx) error {
		tx.Cmp(attribution, key, reservation(r.ID))
		tx.Cmp(certificates, key, nil)
		tx.Cmp(revoked, key, nil)
		tx.Cmp(table, owner(r.Serial), nil)
		tx.Set(certificates, key, chain[0])
		tx.Set(attribution, key, metadata)
		tx.Set(table, owner(r.Serial), []byte(r.ID))
		return nil
	})
}

func (s *Service) revoke(peer *x509.Certificate, prev *previous, req Request, a *authorization, rec record) (*Receipt, int, error) {
	now := time.Now().UTC().Truncate(time.Second)
	info := db.RevokedCertificateInfo{Serial: req.Serial, ProvisionerID: rec.Receipt.Provisioner, ReasonCode: req.Reason, RevokedAt: now, ExpiresAt: prev.cert.NotAfter, MTLS: true}
	data, e := encode(info)
	if e != nil {
		return nil, 0, e
	}
	if s.grant(Fingerprint(peer.Raw), req.Module, "REVOKE") != a.Owner {
		return nil, 0, errDenied
	}
	rec.PolicyHash, e = s.policyDigest(peer, req)
	if e != nil {
		return nil, 0, e
	}
	rec.ApprovalHash = Fingerprint(data)
	rec.Phase = complete
	rec.Receipt.State = "REVOKED"
	rec.Receipt.Reason = req.Reason
	rec.Receipt.At = now.Format(time.RFC3339)
	rec.Receipt.Leaf = req.Previous
	rec.Receipt.Serial = req.Serial
	e = s.move(nil, rec, func(tx *database.Tx) error {
		s.take(tx, peer, prev, a, rec)
		tx.Set(revoked, []byte(req.Serial), data)
		return nil
	})
	if e != nil {
		return nil, 0, e
	}
	if s.crl.IsEnabled() && s.crl.GenerateOnRevoke {
		if e = s.auth.GenerateCertificateRevocationList(); e != nil {
			// The register already committed. Preserve the result and report
			// publication independently, without a second generation attempt.
			out, status, err := s.result(a.ID, "REVOKED", 200)
			if err == nil {
				out.CRL = &Publication{State: "UNAVAILABLE", Observed: nowUTC()}
			}
			return out, status, err
		}
	}
	return s.result(a.ID, "REVOKED", 200)
}

func (s *Service) result(id, state string, status int) (*Receipt, int, error) {
	rec, e := s.read(id)
	if e != nil || rec.Receipt.State != state || s.verifyEvidence(rec) != nil {
		return nil, 0, errUnavailable
	}
	if state == "REVOKED" {
		rec.Receipt.CRL = s.observe(rec)
	}
	return &rec.Receipt, status, nil
}

func (s *Service) observe(rec record) *Publication {
	r := rec.Receipt
	now := time.Now().UTC()
	out := &Publication{State: "UNAVAILABLE", Observed: now.Format(time.RFC3339)}
	if !s.crl.IsEnabled() {
		out.State = "DISABLED"
		return out
	}
	if rec.Routed != nil {
		if rec.Routed.Revocation == nil {
			return out
		}
		der, err := s.auth.CurrentRAList(rec.Routed.Revocation.input(rec), now)
		if err != nil {
			return out
		}
		list, err := x509.ParseRevocationList(der)
		if err != nil || list.Number == nil || !list.Number.IsInt64() || list.Number.Sign() < 0 || !bytes.Equal(der, list.Raw) {
			return out
		}
		return observeEntries(r, out, now, list, der)
	}
	issuer := s.auth.GetIntermediateCertificate()
	if issuer == nil || Fingerprint(issuer.Raw) != r.Issuer {
		return out
	}
	info, e := s.store.ReadClassicCRLBounded()
	if e != nil || info == nil || len(info.DER) > database.MaxBoundedGetValueBytes {
		return out
	}
	list, e := x509.ParseRevocationList(info.DER)
	if e != nil || list.Number == nil || list.Number.Sign() < 0 || !list.Number.IsInt64() || list.Number.Int64() != info.Number ||
		!bytes.Equal(list.Raw, info.DER) || !bytes.Equal(list.RawIssuer, issuer.RawSubject) || !bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) ||
		list.CheckSignatureFrom(issuer) != nil || !s.auth.MatchesLocalCRLScope(list) || !list.ThisUpdate.Before(list.NextUpdate) {
		return out
	}
	return observeEntries(r, out, now, list, info.DER)
}

func observeEntries(r Receipt, out *Publication, now time.Time, list *x509.RevocationList, der []byte) *Publication {
	out.Digest = Fingerprint(der)
	out.Number = list.Number.String()
	out.ThisUpdate = list.ThisUpdate.UTC().Format(time.RFC3339)
	out.NextUpdate = list.NextUpdate.UTC().Format(time.RFC3339)
	if now.Before(list.ThisUpdate) || !now.Before(list.NextUpdate) {
		out.State = "STALE"
		return out
	}
	out.State = "NOT_LISTED"
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber.String() != r.Serial {
			continue
		}
		if out.State == "LISTED" || entry.ReasonCode != r.Reason || entry.RevocationTime.UTC().Format(time.RFC3339) != r.At || entry.RevocationTime.After(list.ThisUpdate) {
			out.State = "UNAVAILABLE"
			return out
		}
		out.State = "LISTED"
	}
	return out
}

// Only public constraints are committed. Never marshal the full CA
// configuration, which can contain signing keys or storage credentials.
func (s *Service) policyDigest(peer *x509.Certificate, req Request) (string, error) {
	a := s.auth.GetConfig().AuthorityConfig
	raw, e := json.Marshal([]any{"bigfoot-ra-policy-v1", a.AuthorityID, s.cfg.Provisioner, s.cfg.Key, s.cfg.AuthorizationWebhook, Fingerprint(peer.Raw), req.Module, req.Action, a.Policy, a.Template, a.Claims, a.Backdate})
	if e != nil {
		return "", errUnavailable
	}
	return Fingerprint(raw), nil
}
