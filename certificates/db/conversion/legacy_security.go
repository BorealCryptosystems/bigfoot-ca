// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

const (
	securityTokens       = "consumed-ott"
	securityRA           = "consumed-ra"
	securityAdmin        = "admin-inventory"
	securityProofs       = "slh_proof_replay_v1"
	securityHandles      = "slh_proof_handle_v1"
	securityCertificates = "slh_proof_certificate_v1"
	securityPaths        = "slh_proof_certificate_path_v1"
)

// SecurityCounts counts historical denials and referenced evidence, including
// expired proofs. A prior authorization handle never becomes live again.
type SecurityCounts struct {
	UsedTokens            int
	UsedRA                int
	Proofs                int
	Handles               int
	SLHCertificates       int
	SSHCertificates       int
	SSHRevocations        int
	AdministrativeRecords int
}

// LegacySecurity is the immutable deny set of one authenticated conversion.
// Authorize the caller before lookup. A negative answer says nothing about
// reservations taken since conversion, which must be checked separately.
type LegacySecurity struct {
	rows  sourceRows
	limit int
}

// OpenLegacySecurity checks the complete sealed archive against the ACME
// digest pinned by conversion. The caller owns the returned read-only view.
func OpenLegacySecurity(ctx context.Context, dir string, engine registry.Engine, expected registry.Digest, limits SourceLimits) (*LegacySecurity, error) {
	if ctx == nil || !limits.valid() {
		return nil, errSource
	}
	rows, err := verifiedOrderRows(ctx, dir, engine, expected, limits)
	if err != nil {
		return nil, errSource
	}
	security := sourceRows{}
	for _, table := range protectedTables() {
		if rows[table] == nil {
			return nil, errSource
		}
		security[table] = rows[table]
	}
	return &LegacySecurity{rows: security, limit: limits.MaxBytes}, nil
}

func protectedTables() []string {
	return []string{securityTokens, securityRA, securityAdmin, securityProofs, securityHandles, securityCertificates, securityPaths,
		"ssh_certs", "revoked_ssh_certs", "ssh_host_principals", "ssh_hosts", "ssh_users"}
}

// Counts returns the number of retained records by security domain.
func (s *LegacySecurity) Counts() SecurityCounts {
	return SecurityCounts{
		UsedTokens: len(s.rows[securityTokens]), UsedRA: len(s.rows[securityRA]),
		Proofs: len(s.rows[securityProofs]), Handles: len(s.rows[securityHandles]),
		SLHCertificates: len(s.rows[securityCertificates]), SSHCertificates: len(s.rows["ssh_certs"]),
		SSHRevocations: len(s.rows["revoked_ssh_certs"]), AdministrativeRecords: len(s.rows[securityAdmin]),
	}
}

// UsedToken checks a previously consumed identifier, without reading an OTT.
func (s *LegacySecurity) UsedToken(id string) (bool, error) {
	if s == nil || len(id) == 0 || len(id) > s.limit || s.rows[securityTokens] == nil {
		return false, errSource
	}
	key := sha256.Sum256([]byte(id))
	_, ok := s.rows[securityTokens][string(key[:])]
	return ok, nil
}

// UsedRA checks a raw-base64url SHA-256 token fingerprint against the RA
// journal. Passing a bearer token in place of a fingerprint is invalid.
func (s *LegacySecurity) UsedRA(tokenFingerprint string) (bool, error) {
	if s == nil || !legacyRAHash(tokenFingerprint) || s.rows[securityRA] == nil {
		return false, errSource
	}
	_, ok := s.rows[securityRA][tokenFingerprint]
	return ok, nil
}

// ReservedProof checks the original SLH proof replay key, scoped to the
// historical authority identifier across subjects and provisioners.
func (s *LegacySecurity) ReservedProof(authorityID, jti string) (bool, error) {
	if s == nil || len(authorityID) == 0 || len(jti) == 0 || len(authorityID) > s.limit ||
		len(jti) > s.limit || s.rows[securityProofs] == nil {
		return false, errSource
	}
	h := sha256.New()
	for _, field := range []string{"bigfoot-ca/slh-proof-v1", authorityID, jti} {
		sourceField(h, []byte(field))
	}
	_, ok := s.rows[securityProofs][string(h.Sum(nil))]
	return ok, nil
}

func stageLegacySecurity(snap *sourceSnapshot, rows sourceRows) error {
	if snap == nil || rows == nil || len(snap.Unknown) > 0 {
		return errSource
	}
	for _, table := range protectedTables() {
		if _, ok := rows[table]; ok {
			return errSource
		}
		rows[table] = snap.Rows[table]
		if rows[table] == nil {
			rows[table] = map[string][]byte{}
		}
	}
	// The old table stored the bearer itself. A digest of the identifier is
	// sufficient for denial. Retain only a digest of the evidence as value.
	for id, bearer := range snap.Rows["used_ott"] {
		key := sha256.Sum256([]byte(id))
		value := sha256.Sum256(bearer)
		if id == "" || len(bearer) == 0 || rows[securityTokens][string(key[:])] != nil {
			return errSource
		}
		rows[securityTokens][string(key[:])] = value[:]
	}
	for key, op := range snap.Rows[legacyRoles] {
		if id, ok := strings.CutPrefix(key, "ra1:j:"); ok {
			rows[securityRA][id] = op
		}
	}
	// Do not transfer live administrative authorizations to the new site.
	rows[securityHandles] = map[string][]byte{}
	for id := range snap.Rows[securityHandles] {
		rows[securityHandles][id] = []byte{1}
	}
	rows[securityAdmin] = snap.adminRecords()
	if len(rows[securityAdmin]) != 0 && snap.AdminApproval == (registry.Digest{}) {
		return errSource
	}
	return nil
}

func validLegacyProof(key string, raw []byte) bool {
	return len(key) == sha256.Size && len(raw) == 8+sha256.Size &&
		int64(binary.BigEndian.Uint64(raw)) > 0 && registry.Digest(raw[8:]) != (registry.Digest{})
}

func (snap *sourceSnapshot) securityCounts() SecurityCounts {
	count := SecurityCounts{
		UsedTokens: len(snap.Rows["used_ott"]),
		Proofs:     len(snap.Rows[securityProofs]), Handles: len(snap.Rows[securityHandles]),
		SLHCertificates: len(snap.Rows[securityCertificates]), SSHCertificates: len(snap.Rows["ssh_certs"]),
		SSHRevocations: len(snap.Rows["revoked_ssh_certs"]), AdministrativeRecords: len(snap.adminRecords()),
	}
	for k := range snap.Rows[legacyRoles] {
		if strings.HasPrefix(k, "ra1:j:") {
			count.UsedRA++
		}
	}
	return count
}
