// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// Configure the owner exactly as a CA does; a bare DB wrapper has no binding
// between the selected driver and the proof store. All operations remain on
// the existing real database and the source is resealed only after closure.
func changeLegacyOwner(t *testing.T, src Source, change func(*db.DB)) Source {
	t.Helper()
	store, err := db.OpenForRole(&db.Config{
		Type:                  string(src.Engine),
		DataSource:            src.Path,
		BadgerFileLoadingMode: nosql.BadgerFileIO,
	})
	sourceMust(t, err)
	func() {
		defer func() { sourceMust(t, store.Shutdown()) }()
		change(store)
	}()
	src.Seal, err = SourceSeal(src.Path, src.Engine, src.Limits)
	sourceMust(t, err)
	return src
}

type slhPresentation struct {
	issuer []byte
	leaf   []byte
	at     time.Time
	limits composite.DERLimits
}

func newSLHPresentation(t *testing.T) slhPresentation {
	t.Helper()
	profile, err := slhdsa.ProfileFor(slhdsa.SHA2_128s, slhdsa.Pure)
	sourceMust(t, err)
	issuer, err := slhdsa.GenerateKey(rand.Reader, profile)
	sourceMust(t, err)
	subject, err := slhdsa.GenerateKey(rand.Reader, profile)
	sourceMust(t, err)
	material := slhPresentation{
		at: time.Now().UTC(),
		limits: composite.DERLimits{
			MaxBytes:    1 << 20,
			MaxDepth:    32,
			MaxElements: 10000,
		},
	}
	material.issuer, err = composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "External proof issuer"},
		NotBefore:             material.at.Add(-time.Minute),
		NotAfter:              material.at.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil, issuer.PublicKey(), issuer, material.limits)
	sourceMust(t, err)
	material.leaf, err = composite.CreateSLHCertificateFromIssuer(&x509.Certificate{
		SerialNumber: big.NewInt(101),
		Subject:      pkix.Name{CommonName: "External proof holder"},
		NotBefore:    material.at.Add(-time.Minute),
		NotAfter:     material.at.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, material.issuer, subject.PublicKey(), issuer, material.limits)
	sourceMust(t, err)
	material.verify(t, material.leaf, material.issuer)
	return material
}

func (m slhPresentation) verify(t *testing.T, leaf, issuer []byte) {
	t.Helper()
	_, err := composite.VerifySLHChainWithoutRevocation(issuer, [][]byte{leaf}, composite.ChainOptions{
		Time:            m.at,
		Purpose:         x509.ExtKeyUsageClientAuth,
		DERLimits:       m.limits,
		MaxCertificates: 2,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	})
	sourceMust(t, err)
}

type slhHistory struct {
	authority string
	jti       string
	ottID     string
	secret    string
	rows      sourceRows
}

func addSLHHistory(t *testing.T, m *migration, material slhPresentation) slhHistory {
	t.Helper()
	secret := make([]byte, 48)
	_, err := rand.Read(secret)
	sourceMust(t, err)
	history := slhHistory{
		authority: m.plan.Authority.String(),
		jti:       uuid.NewString(),
		ottID:     uuid.NewString(),
		secret:    hex.EncodeToString(secret),
	}
	m.src = changeLegacyOwner(t, m.src, func(store *db.DB) {
		reserved, err := store.UseToken(history.ottID, history.secret)
		sourceMust(t, err)
		if !reserved {
			t.Fatal("fixture token was not reserved")
		}
		replay, err := db.NewLocalSLHProofReplayStore(store, string(m.src.Engine))
		sourceMust(t, err)
		reserved, err = replay.ReserveSLHProof(history.authority, "holder", history.jti,
			history.secret, time.Now().Add(time.Hour))
		sourceMust(t, err)
		if !reserved {
			t.Fatal("fixture proof was not reserved")
		}
		reserved, err = replay.ReserveSLHProof(history.authority, "holder", history.jti,
			history.secret, time.Now().Add(time.Hour))
		sourceMust(t, err)
		if reserved {
			t.Fatal("fixture proof was reserved twice")
		}
		sourceMust(t, store.EnableSLHProofCertificateIndex())
		sourceMust(t, store.StorePresentedLocalSLHProofCertificate("p1", m.der,
			m.plan.Issuers[0].Chain, 1<<20, 1<<20, 2))
		sourceMust(t, store.StorePresentedSLHProofCertificate("external", material.leaf,
			[][]byte{material.issuer}, 1<<20, 1<<20, 2))
		sourceMust(t, store.EnableSLHProofHandles())
		for _, consume := range []bool{false, true} {
			record := db.SLHProofHandleRecord{
				AuthorityID: history.authority,
				LeafThumb:   sha256.Sum256(material.leaf),
				AdminID:     uuid.NewString(),
				Method:      "GET",
				Route:       "/admin",
				Parameters:  map[string]string{},
				Expires:     time.Now().Add(time.Hour).Unix(),
			}
			handle, err := store.CreateSLHProofHandle(t.Context(), record)
			sourceMust(t, err)
			if consume {
				consumed, err := store.ConsumeSLHProofHandle(t.Context(), handle, record)
				sourceMust(t, err)
				if !consumed {
					t.Fatal("fixture handle was not consumed")
				}
			}
		}
	})
	// Read through the nosql snapshot boundary. No unconfigured wrapper and
	// no native engine inspection participates in the assertion.
	history.rows, err = sourceReadRows(m.src.Path, m.src.Engine, m.src.Limits)
	sourceMust(t, err)
	if !m.src.unchanged() {
		t.Fatal("reading proof fixture changed its sealed source")
	}
	return history
}

func checkSLHArchive(t *testing.T, data *LegacySecurity, history slhHistory) {
	t.Helper()
	want := SecurityCounts{
		UsedTokens:      1,
		Proofs:          1,
		Handles:         2,
		SLHCertificates: 2,
	}
	if data.Counts() != want {
		t.Fatal("converted proof counts differ")
	}
	for _, table := range []string{securityProofs, securityCertificates, securityPaths} {
		if len(data.rows[table]) != len(history.rows[table]) {
			t.Fatal("converted proof table has different cardinality")
		}
		for key, value := range history.rows[table] {
			if !bytes.Equal(data.rows[table][key], value) {
				t.Fatal("converted proof bytes differ")
			}
		}
	}
	for key, value := range data.rows[securityHandles] {
		if history.rows[securityHandles][key] == nil || !bytes.Equal(value, []byte{1}) {
			t.Fatal("converted handle is missing or remains active")
		}
	}
	if hit, err := data.UsedToken(history.ottID); err != nil || !hit {
		t.Fatal("converted token denial is missing", err)
	}
	if hit, err := data.ReservedProof(history.authority, history.jti); err != nil || !hit {
		t.Fatal("converted proof denial is missing", err)
	}
	if hit, err := data.ReservedProof(uuid.NewString(), history.jti); err != nil || hit {
		t.Fatal("converted proof denial crossed authority", err)
	}
	for _, rows := range data.rows {
		for key, value := range rows {
			if bytes.Contains([]byte(key), []byte(history.secret)) || bytes.Contains(value, []byte(history.secret)) {
				t.Fatal("converted archive contains bearer material")
			}
		}
	}
}
