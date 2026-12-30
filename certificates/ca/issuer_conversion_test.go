// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	acmedb "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/db/nosql"
	admindb "github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/admin/db/nosql"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/conversion"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"
)

type conversionFixture struct {
	doc      IssuerConversionFile
	file     string
	leaf     []byte
	password []byte
}

// This is a synthetic stopped authority in a real nosql store. Certificates,
// revocation records and possession signatures are produced by real components.
func issuerConversionFixture(t *testing.T, engine registry.Engine, mode string) conversionFixture {
	t.Helper()
	initial, filename, _ := issuerInitializationFixture(t, engine, mode)
	selection := initial.Source.Local
	if mode == "softkms" {
		selection = initial.Source.Software
	}
	password, err := os.ReadFile(selection.PasswordFile)
	require.NoError(t, err)
	t.Cleanup(func() { clear(password) })
	keyValue, err := pemutil.Read(selection.Reference, pemutil.WithPassword(password))
	require.NoError(t, err)
	key := keyValue.(*ecdsa.PrivateKey)
	at := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Offline conversion issuer"},
		BasicConstraintsValid: true, IsCA: true,
		KeyUsage:  x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		NotBefore: at.Add(-time.Hour), NotAfter: at.Add(24 * time.Hour),
	}
	issuerDER, err := x509.CreateCertificate(rand.Reader, cert, cert, key.Public(), key)
	require.NoError(t, err)
	issuer, err := x509.ParseCertificate(issuerDER)
	require.NoError(t, err)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: cert.Subject}, key)
	require.NoError(t, err)
	const point = "https://conversion.example/crl"
	subject, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(25), Subject: pkix.Name{CommonName: "historical.example"},
		NotBefore: at.Add(-time.Minute), NotAfter: at.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, CRLDistributionPoints: []string{point},
	}, issuer, subject.Public(), key)
	require.NoError(t, err)
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	work := t.TempDir()
	maintenancetest.PrivateDirectory(t, work)
	src := conversion.Source{
		Path: filepath.Join(work, "frozen"), Engine: engine, Format: "0.4.0", WorkDir: work,
		Freeze:    sha256.Sum256([]byte("synthetic independent freeze decision")),
		Limits:    conversion.SourceLimits{MaxFiles: 64, MaxRows: 2048, MaxBytes: 64 << 20},
		IssuerPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuerDER}),
	}
	driver, err := nosql.New(string(engine), src.Path, nosql.WithBadgerFileLoadingMode(nosql.BadgerFileIO))
	require.NoError(t, err)
	closed := false
	t.Cleanup(func() {
		if !closed {
			require.NoError(t, driver.Close())
		}
	})
	roleTable := []byte("bigfoot_authority_role_v1")
	tables := append([][]byte{roleTable}, db.AuthorityTableNames()...)
	tables = append(tables, acmedb.TableNames()...)
	tables = append(tables, admindb.TableNames()...)
	for _, table := range tables {
		require.NoError(t, driver.CreateTable(table))
	}
	issuerHash := sha256.Sum256(issuerDER)
	role, err := json.Marshal(struct {
		Schema  string `json:"localSchema"`
		Issuer  []byte `json:"localIssuerSHA256"`
		Version int    `json:"version"`
		Role    string `json:"role"`
	}{"bigfoot-local-1", issuerHash[:], 3, "classic"})
	require.NoError(t, err)
	tx, _, err := acmedb.BuildEmptyOrdersV3Tx(acmedb.OrderV3Limits{}, roleTable, []byte("authority"), role)
	require.NoError(t, err)
	require.NoError(t, driver.Update(tx))
	store := &db.DB{DB: driver}
	require.NoError(t, store.StoreCertificate(leaf))
	metadata, err := json.Marshal(db.CertificateData{Provisioner: &db.ProvisionerData{ID: "p1", Name: "issuer", Type: "JWK"}})
	require.NoError(t, err)
	require.NoError(t, driver.Set([]byte("x509_certs_data"), []byte("25"), metadata))
	require.NoError(t, store.Revoke(&db.RevokedCertificateInfo{
		Serial: "25", ReasonCode: 1, RevokedAt: at, ExpiresAt: leaf.NotAfter, ProvisionerID: "p1",
	}))
	require.NoError(t, driver.Close())
	closed = true
	src.Seal, err = conversion.SourceSeal(src.Path, engine, src.Limits)
	require.NoError(t, err)
	f := conversionFixture{
		doc:  IssuerConversionFile{Source: src, PublicKeyFile: initial.PublicKeyFile, Key: initial.Source, OtherRoles: [][]byte{}},
		file: filename, leaf: leafDER, password: password,
	}
	f.write(t)
	inspection, err := InspectIssuerConversion(t.Context(), f.file, 4<<20)
	require.NoError(t, err)
	require.Empty(t, inspection.Inventory.Unknown)
	entry := conversion.Issuer{
		Generation: uuid.New(), KeyRef: inspection.KeyRef, Anchor: issuerHash,
		Chain: [][]byte{issuerDER}, At: at, IDP: point, Bound: "0",
	}
	path, err := entry.Reference()
	require.NoError(t, err)
	f.doc.Plan = &conversion.Plan{
		Inventory: inspection.Inventory.Digest, Authority: uuid.New(), CSR: csr,
		Approval:      sha256.Sum256([]byte("synthetic independently approved mapping")),
		Configuration: sha256.Sum256([]byte("synthetic target configuration")),
		Issuers:       []conversion.Issuer{entry},
		Leaves: []conversion.LeafBinding{{
			ID: uuid.New(), Serial: "25", Fingerprint: sha256.Sum256(leafDER), Path: path,
			Principal: sha256.Sum256([]byte("owner")), Profile: sha256.Sum256([]byte("P256")),
			Evidence: sha256.Sum256([]byte("original request evidence")), At: at, Operation: registry.Issue,
		}},
	}
	f.write(t)
	return f
}

func (f conversionFixture) write(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.file, raw, 0600))
}

func (f conversionFixture) verify(t *testing.T, directory string, report conversion.Report) {
	t.Helper()
	require.Equal(t, f.doc.Plan.Inventory, report.Before.Digest)
	require.Equal(t, report.Before.Digest, report.After.Digest)
	require.Equal(t, 1, report.After.Leaves)
	require.Equal(t, 1, report.After.Revocations)
	s, err := registry.Open(directory, report.Config)
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	issued, err := s.Resolve("25", uuid.Nil)
	require.NoError(t, err)
	receipt, err := s.Receipt(issued.ID)
	require.NoError(t, err)
	require.Equal(t, f.leaf, receipt.Leaf)
	revocation, err := s.Revocation(issued.ID)
	require.NoError(t, err)
	require.Equal(t, 1, revocation.Request.Reason)
	seal, err := conversion.SourceSeal(f.doc.Source.Path, f.doc.Source.Engine, f.doc.Source.Limits)
	require.NoError(t, err)
	require.Equal(t, f.doc.Source.Seal, seal)
}

func TestIssuerConversion(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(string(engine)+"/"+mode, func(t *testing.T) {
				f := issuerConversionFixture(t, engine, mode)
				dir := filepath.Join(f.doc.Source.WorkDir, "converted")
				report, err := ConvertIssuerRegistry(t.Context(), dir, f.file, 4<<20)
				require.NoError(t, err, "%+v", report)
				f.verify(t, dir, report)
				_, err = ConvertIssuerRegistry(t.Context(), dir, f.file, 4<<20)
				require.ErrorIs(t, err, registry.ErrConflict)
				f.verify(t, dir, report)
			})
		}
	}
}

func TestIssuerConversionRefusals(t *testing.T) {
	for _, name := range []string{"nil-context", "cancelled", "input-limit", "no-plan", "key-reference", "issuer-key", "unknown-field", "duplicate-field", "missing-roles", "two-modes", "source-seal", "inventory", "wrong-password"} {
		t.Run(name, func(t *testing.T) {
			f := issuerConversionFixture(t, registry.Bolt, "local")
			ctx, limit := t.Context(), 4<<20
			switch name {
			case "nil-context":
				ctx = nil
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "input-limit":
				limit = 16
			case "no-plan":
				f.doc.Plan = nil
			case "key-reference":
				f.doc.Plan.Issuers[0].KeyRef[0] ^= 1
			case "issuer-key":
				foreign, _, _ := issuerInitializationFixture(t, registry.Bolt, "local")
				f.doc.PublicKeyFile = foreign.PublicKeyFile
			case "missing-roles":
				f.doc.OtherRoles = nil
			case "two-modes":
				f.doc.Key.Software = f.doc.Key.Local
			case "source-seal":
				f.doc.Source.Seal[0] ^= 1
			case "inventory":
				f.doc.Plan.Inventory[0] ^= 1
			case "wrong-password":
				require.NoError(t, os.WriteFile(f.doc.Key.Local.PasswordFile, []byte(rand.Text()), 0600))
			}
			f.write(t)
			if name == "unknown-field" || name == "duplicate-field" {
				raw, err := os.ReadFile(f.file)
				require.NoError(t, err)
				field := `"private-marker":"never echo",`
				if name == "duplicate-field" {
					field = `"OtherRoles":[],`
				}
				require.NoError(t, os.WriteFile(f.file, append([]byte("{"+field), raw[1:]...), 0600))
			}
			dir := filepath.Join(f.doc.Source.WorkDir, "refused")
			report, err := ConvertIssuerRegistry(ctx, dir, f.file, limit)
			require.Error(t, err)
			require.NotContains(t, err.Error(), "private-marker")
			require.Equal(t, registry.Config{}, report.Config)
			if name == "wrong-password" {
				intent, err := registry.ReadIntent(dir)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(f.doc.Key.Local.PasswordFile, f.password, 0600))
				_, err = ConvertIssuerRegistry(t.Context(), dir, f.file, 4<<20)
				require.ErrorIs(t, err, registry.ErrConflict)
				after, err := registry.ReadIntent(dir)
				require.NoError(t, err)
				require.Equal(t, intent, after)
			} else {
				_, err := os.Stat(dir)
				require.True(t, os.IsNotExist(err))
			}
		})
	}
}
