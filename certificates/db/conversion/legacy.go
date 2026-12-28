// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/smallstep/nosql/database"

	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	admindb "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

const legacyRoles = "bigfoot_authority_role_v1"

// Only fields admitted for the local X.509 role, in its persisted order.
// SQL ownership fields and MTC-specific roles cannot be interpreted here.
type legacyRole struct {
	LocalSchema     string `json:"localSchema,omitempty"`
	LocalIssuerHash []byte `json:"localIssuerSHA256,omitempty"`
	KEMSchema       string `json:"kemSchema,omitempty"`
	Version         int    `json:"version"`
	RAIdentity      string `json:"raIdentity,omitempty"`
	Role            string `json:"role"`
	CAID            []byte `json:"caId,omitempty"`
}

func legacyTables() [][]byte {
	tables := [][]byte{[]byte(legacyRoles)}
	tables = append(tables, db.AuthorityTableNames()...)
	tables = append(tables, acmedb.TableNames()...)
	return append(tables, admindb.TableNames()...)
}

func legacyDecode(data []byte, v any) bool {
	if len(data) == 0 || json.Unmarshal(data, v) != nil {
		return false
	}
	canonical, err := json.Marshal(v)
	return err == nil && bytes.Equal(canonical, data)
}

func legacySerial(raw string) bool {
	if len(raw) == 0 || len(raw) > 48 {
		return false
	}
	n, ok := new(big.Int).SetString(raw, 10)
	return ok && n.Sign() > 0 && n.BitLen() <= 159 && n.String() == raw
}

func (s *sourceSnapshot) legacyIdentity(src Source) bool {
	raw := s.Rows[legacyRoles]["authority"]
	var r legacyRole
	if len(raw) > 4096 || !legacyDecode(raw, &r) || r.Version != 3 || r.LocalSchema != "bigfoot-local-1" ||
		r.Role != "classic" || (r.KEMSchema != "" && r.KEMSchema != "bigfoot-kem-1") ||
		(len(r.CAID) == 0) == (len(r.LocalIssuerHash) == 0) {
		return false
	}
	if len(src.IssuerPEM) == 0 || len(src.IssuerPEM) > 1<<20 ||
		!bytes.HasPrefix(bytes.TrimSpace(src.IssuerPEM), []byte("-----BEGIN CERTIFICATE-----")) {
		return false
	}
	block, _ := pem.Decode(src.IssuerPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
		return false
	}
	issuer, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !issuer.IsCA || !issuer.BasicConstraintsValid || issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
		return false
	}
	s.IssuerHash = sha256.Sum256(block.Bytes)
	if len(r.CAID) == 0 {
		if !bytes.Equal(r.LocalIssuerHash, s.IssuerHash[:]) || r.RAIdentity != "" || r.KEMSchema != "" {
			return false
		}
	} else {
		id, err := uuid.Parse(string(r.CAID))
		if err != nil || id == uuid.Nil || id.String() != string(r.CAID) ||
			r.RAIdentity != "" && r.RAIdentity != id.String() {
			return false
		}
		s.Authority = id
	}
	if (r.RAIdentity == "") != (src.WitnessPath == "") {
		return false
	}
	if r.RAIdentity != "" {
		scope, err := nosql.ClockedDriverScope(string(src.Engine))
		if err != nil || scope != database.ExclusiveFileTransactions {
			return false
		}
	}
	if r.RAIdentity == "" && len(s.Rows[legacyRoles]) != 1 {
		return false
	}
	meta := s.Rows["acme_order_schema_v3"]
	return string(meta["complete"]) == "v3" && len(meta["quota-policy"]) != 0 &&
		(r.KEMSchema != "") == (len(s.Rows["acme_pop_metadata"]) != 0)
}

func (s *sourceSnapshot) checkLegacy(src Source) bool {
	tables := legacyTables()
	if len(s.Rows) != len(tables) {
		s.unknown("table inventory")
	}
	for _, table := range tables {
		if _, found := s.Rows[string(table)]; !found {
			s.unknown("table inventory")
		}
	}
	if !s.legacyIdentity(src) {
		s.unknown("authority role or schema")
	}
	s.Certificates = s.Rows["x509_certs"]
	s.Retired = make(map[registry.Digest]registry.Digest)
	s.Metadata = make(map[string]db.CertificateData)
	s.Revocations = make(map[string]db.RevokedCertificateInfo)
	for serial, der := range s.Certificates {
		if !legacySerial(serial) || len(der) == 0 || len(der) > 1<<20 {
			s.unknown("certificate serial or size")
			continue
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil || cert.SerialNumber == nil || cert.SerialNumber.String() != serial || cert.IsCA ||
			!bytes.Equal(der, cert.Raw) || !cert.NotBefore.Before(cert.NotAfter) {
			s.unknown("certificate identity")
		}
	}
	for serial, data := range s.Rows["x509_certs_data"] {
		if strings.HasPrefix(serial, "retired-issuer-v1:") {
			key := []byte(strings.TrimPrefix(serial, "retired-issuer-v1:"))
			if len(key) != sha256.Size || len(data) != sha256.Size || registry.Digest(key) == (registry.Digest{}) || registry.Digest(data) == (registry.Digest{}) {
				s.unknown("prior issuer retirement")
				continue
			}
			s.Retired[registry.Digest(key)] = registry.Digest(data)
			continue
		}
		var meta db.CertificateData
		if s.Certificates[serial] == nil || !legacyDecode(data, &meta) ||
			meta.Provisioner != nil && (meta.Provisioner.ID == "" || meta.Provisioner.Name == "" || meta.Provisioner.Type == "") {
			s.unknown("certificate attribution or reservation")
			continue
		}
		s.Metadata[serial] = meta
	}
	for serial, data := range s.Rows["revoked_x509_certs"] {
		var rev db.RevokedCertificateInfo
		if !legacyDecode(data, &rev) || rev.Serial != serial || !legacySerial(serial) || rev.RevokedAt.IsZero() ||
			rev.ReasonCode < 0 || rev.ReasonCode > 10 || rev.ReasonCode == 7 || rev.ReasonCode == 8 || s.Certificates[serial] == nil {
			s.unknown("revocation identity")
			continue
		}
		leaf, err := x509.ParseCertificate(s.Certificates[serial])
		if err != nil || !rev.ExpiresAt.IsZero() && !leaf.NotAfter.Equal(rev.ExpiresAt) {
			s.unknown("revocation expiry")
			continue
		}
		s.Revocations[serial] = rev
	}
	if !s.checkLegacyList() {
		s.unknown("published revocation list")
	}
	return len(s.Unknown) == 0
}

// Verification under the explicitly assigned historical issuer and point
// belongs to the path reconciliation step. This pass verifies that the
// embedded metadata and every published decision agree with the register.
func (s *sourceSnapshot) checkLegacyList() bool {
	table := s.Rows["x509_crl"]
	if len(table) == 0 {
		return true
	}
	var value struct {
		db.CertificateRevocationListInfo
		Writer string `json:"writer,omitempty"`
	}
	if len(table) != 1 || !legacyDecode(table["crl"], &value) ||
		value.Writer != "" && value.Writer != "classic" || len(value.DER) > composite.MaxCompositeCRLDERBytes ||
		value.Number < 0 || value.ExpiresAt.IsZero() {
		return false
	}
	list, err := x509.ParseRevocationList(value.DER)
	if err != nil || list.Number == nil || !list.Number.IsInt64() || list.Number.Int64() != value.Number ||
		!bytes.Equal(list.Raw, value.DER) || !list.ThisUpdate.Before(list.NextUpdate) ||
		!list.NextUpdate.Equal(value.ExpiresAt.Truncate(time.Second)) {
		return false
	}
	seen := map[string]bool{}
	for _, entry := range list.RevokedCertificateEntries {
		if entry.SerialNumber == nil {
			return false
		}
		key := entry.SerialNumber.String()
		rev, ok := s.Revocations[key]
		if seen[key] || !ok || rev.ReasonCode != entry.ReasonCode ||
			!rev.RevokedAt.Truncate(time.Second).Equal(entry.RevocationTime) || entry.RevocationTime.After(list.ThisUpdate) {
			return false
		}
		seen[key] = true
	}
	s.CRL = &value.CertificateRevocationListInfo
	return true
}
