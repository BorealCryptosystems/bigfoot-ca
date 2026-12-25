// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"golang.org/x/crypto/ssh"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

// Reuse the deployed CA store's exact wire and leaf/attribution comparisons.
// A detached provider result without a matching order cannot be assigned.
func (s *sourceSnapshot) checkCAResults(driver nosql.DB) bool {
	store := db.DB{DB: driver}
	for serial, raw := range s.Rows["classic_external_ca_certificates_v1"] {
		var v db.ClassicExternalCACertificate
		if len(raw) > 1<<20 || !legacyDecode(raw, &v) || v.Serial != serial ||
			store.VerifyClassicExternalCertificate(v) != nil || len(v.ChainDER) < 2 ||
			sha256.Sum256(v.ChainDER[1]) != v.IssuerFingerprint ||
			s.Rows["acme_order_core_v3"][v.OrderID] == nil ||
			s.Rows["classic_sql_ca_certificates_v1"][serial] != nil {
			return false
		}
	}
	for serial, raw := range s.Rows["classic_sql_ca_certificates_v1"] {
		var v db.ClassicSQLCACertificate
		if len(raw) > 1<<20 || !legacyDecode(raw, &v) || v.Serial != serial ||
			store.VerifyClassicSQLCertificate(v) != nil || len(v.ChainDER) < 2 ||
			sha256.Sum256(v.ChainDER[1]) != v.IssuerFingerprint ||
			s.Rows["acme_order_core_v3"][v.OrderID] == nil {
			return false
		}
	}
	return true
}

func (s *sourceSnapshot) checkSecurity(engine registry.Engine) bool {
	for id, raw := range s.Rows["used_ott"] {
		if id == "" || len(raw) == 0 {
			return false
		}
	}
	for _, name := range []string{securityProofs, securityHandles, securityCertificates, securityPaths} {
		if engine == registry.BadgerV1 && len(s.Rows[name]) != 0 {
			return false
		}
	}
	for id, raw := range s.Rows[securityProofs] {
		if !validLegacyProof(id, raw) {
			return false
		}
	}
	for id, raw := range s.Rows[securityHandles] {
		if len(id) != sha256.Size {
			return false
		}
		if bytes.Equal(raw, []byte{1}) {
			continue
		}
		var handle db.SLHProofHandleRecord
		if len(raw) > 1<<20 || !legacyDecode(raw, &handle) || handle.AuthorityID == "" || handle.AdminID == "" ||
			handle.Method != "GET" && handle.Method != "DELETE" || handle.Route == "" || handle.Parameters == nil ||
			handle.Expires <= 0 || handle.LeafThumb == (registry.Digest{}) ||
			s.Authority != uuid.Nil && handle.AuthorityID != s.Authority.String() {
			return false
		}
	}
	return s.checkProofPaths() && s.checkSSH()
}

// External proof certificates are public evidence, not local issuances.
// This verifies the persisted index. Trust and authorization at a future
// presentation must be established again under the then-effective policy.
func (s *sourceSnapshot) checkProofPaths() bool {
	referenced := map[string]bool{}
	for key, wire := range s.Rows[securityCertificates] {
		var directory struct {
			LeafDER []byte   `json:"leafDER"`
			PathIDs []string `json:"pathIDs"`
		}
		if len(wire) > 1<<20 || !legacyDecode(wire, &directory) || len(directory.PathIDs) == 0 ||
			len(key) != sha256.Size || sha256.Sum256(directory.LeafDER) != registry.Digest([]byte(key)) {
			return false
		}
		leaf, err := x509.ParseCertificate(directory.LeafDER)
		if err != nil || leaf.SerialNumber == nil || leaf.IsCA {
			return false
		}
		seen := map[string]bool{}
		for _, id := range directory.PathIDs {
			hash, err := base64.RawURLEncoding.Strict().DecodeString(id)
			if err != nil || len(hash) != sha256.Size || base64.RawURLEncoding.EncodeToString(hash) != id || seen[id] {
				return false
			}
			seen[id] = true
			raw := s.Rows[securityPaths][string(hash)]
			var path db.SLHProofIssuerChain
			if len(raw) > 1<<20 || sha256.Sum256(raw) != registry.Digest(hash) || !legacyDecode(raw, &path) ||
				len(path.IssuerDER) >= composite.MaxTransportCertificates {
				return false
			}
			switch path.Origin {
			case db.SLHProofLocalCertificate:
				if !bytes.Equal(s.Certificates[leaf.SerialNumber.String()], directory.LeafDER) {
					return false
				}
			case db.SLHProofExternalCertificate:
				if path.ProvisionerID == "" {
					return false
				}
			default:
				return false
			}
			for _, der := range path.IssuerDER {
				cert, err := x509.ParseCertificate(der)
				if err != nil || !cert.IsCA {
					return false
				}
			}
			referenced[string(hash)] = true
		}
	}
	return len(referenced) == len(s.Rows[securityPaths])
}

func (s *sourceSnapshot) checkSSH() bool {
	certs := map[string]*ssh.Certificate{}
	for key, raw := range s.Rows["ssh_certs"] {
		public, err := ssh.ParsePublicKey(raw)
		cert, ok := public.(*ssh.Certificate)
		if err != nil || !ok || strconv.FormatUint(cert.Serial, 10) != key ||
			cert.CertType != ssh.HostCert && cert.CertType != ssh.UserCert {
			return false
		}
		certs[key] = cert
	}
	for key, raw := range s.Rows["revoked_ssh_certs"] {
		var rev db.RevokedCertificateInfo
		if !legacyDecode(raw, &rev) || rev.Serial != key || rev.RevokedAt.IsZero() || certs[key] == nil {
			return false
		}
	}
	if len(s.Rows["ssh_hosts"]) != len(s.Rows["ssh_host_principals"]) {
		return false
	}
	for _, table := range []string{"ssh_hosts", "ssh_users"} {
		for name, serial := range s.Rows[table] {
			cert := certs[string(serial)]
			if cert == nil || (cert.CertType == ssh.HostCert) != (table == "ssh_hosts") {
				return false
			}
			found := false
			for _, principal := range cert.ValidPrincipals {
				if strings.ToLower(principal) == name {
					found = true
					break
				}
			}
			if !found {
				return false
			}
			if table == "ssh_hosts" {
				var link struct {
					Serial string
					Expiry uint64
				}
				if !legacyDecode(s.Rows["ssh_host_principals"][name], &link) || link.Serial != string(serial) || link.Expiry != cert.ValidBefore {
					return false
				}
			}
		}
	}
	return true
}
