// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package conversion

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/smallstep/nosql"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

func TestSLHOfflineConversion(t *testing.T) {
	material := newSLHPresentation(t)
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			m := migrationInput(t, engine)
			history := addSLHHistory(t, &m, material)
			inventory, inspectErr := Inspect(m.src)
			m.plan.Inventory = inventory.Digest
			dir := filepath.Join(m.src.WorkDir, "slh-converted")
			report, err := Convert(t.Context(), m.src, dir, m.plan, m.prove)
			if inspectErr != nil || err != nil {
				t.Fatalf("proof inspection: %v; conversion: %v", inspectErr, err)
			}
			if report.Before.Digest != inventory.Digest || report.Before.Digest != report.After.Digest ||
				report.Before.Security != report.After.Security || !m.src.unchanged() {
				t.Fatal("conversion changed the proof inventory or sealed source")
			}
			// Reopen the actual published target before consulting its archive.
			live, err := registry.Open(dir, report.Config)
			sourceMust(t, err)
			func() {
				defer func() { sourceMust(t, live.Close()) }()
				resolved, err := live.Resolve("25", uuid.Nil)
				sourceMust(t, err)
				receipt, err := live.Receipt(resolved.ID)
				sourceMust(t, err)
				crl, err := live.ImportedList(resolved.Request.Publication)
				sourceMust(t, err)
				if !bytes.Equal(receipt.Leaf, m.der) || !bytes.Equal(crl, m.crl) {
					t.Fatal("conversion changed prior issuance or revocation evidence")
				}
			}()
			for range 2 {
				data, err := OpenLegacySecurity(t.Context(), dir, engine, report.ACME, m.src.Limits)
				sourceMust(t, err)
				checkSLHArchive(t, data, history)
				thumb := sha256.Sum256(material.leaf)
				var directory struct {
					LeafDER []byte   `json:"leafDER"`
					PathIDs []string `json:"pathIDs"`
				}
				sourceMust(t, json.Unmarshal(data.rows[securityCertificates][string(thumb[:])], &directory))
				if !bytes.Equal(directory.LeafDER, material.leaf) {
					t.Fatal("external SLH leaf changed after archive reopen")
				}
				material.verify(t, directory.LeafDER, material.issuer)
			}
			if !m.src.unchanged() {
				t.Fatal("archive observations changed the source")
			}
			wrongSeal := report.ACME
			wrongSeal[0] ^= 1
			if _, err := OpenLegacySecurity(t.Context(), dir, engine, wrongSeal, m.src.Limits); err == nil {
				t.Fatal("altered archive seal was accepted")
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := OpenLegacySecurity(ctx, dir, engine, report.ACME, m.src.Limits); err == nil {
				t.Fatal("cancelled archive read was accepted")
			}
		})
	}
}

func TestSLHConversionRejectsMalformedEvidence(t *testing.T) {
	material := newSLHPresentation(t)
	cases := []struct {
		name  string
		table string
		alter func([]byte) []byte
	}{
		{
			name:  "proof-short",
			table: securityProofs,
			alter: func(v []byte) []byte {
				return v[:len(v)-1]
			},
		},
		{
			name:  "proof-zero-expiry",
			table: securityProofs,
			alter: func(v []byte) []byte {
				clear(v[:8])
				return v
			},
		},
		{
			name:  "proof-zero-digest",
			table: securityProofs,
			alter: func(v []byte) []byte {
				clear(v[8:])
				return v
			},
		},
		{
			name:  "invalid-handle",
			table: securityHandles,
			alter: func([]byte) []byte {
				return []byte{2}
			},
		},
		{
			name:  "invalid-directory",
			table: securityCertificates,
			alter: func([]byte) []byte {
				return []byte("{}")
			},
		},
		{
			name:  "oversized-directory",
			table: securityCertificates,
			alter: func([]byte) []byte {
				return bytes.Repeat([]byte{'x'}, (1<<20)+1)
			},
		},
		{
			name:  "invalid-path",
			table: securityPaths,
			alter: func([]byte) []byte {
				return []byte("{}")
			},
		},
		{
			name:  "missing-path",
			table: securityPaths,
		},
	}
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					m := migrationInput(t, engine)
					history := addSLHHistory(t, &m, material)
					m.src = changeLegacySource(t, m.src, func(store nosql.DB) {
						for key, value := range history.rows[tc.table] {
							if tc.alter == nil {
								sourceMust(t, store.Del([]byte(tc.table), []byte(key)))
							} else {
								sourceMust(t, store.Set([]byte(tc.table), []byte(key), tc.alter(bytes.Clone(value))))
							}
						}
					})
					inventory, err := Inspect(m.src)
					if err == nil || len(inventory.Unknown) == 0 {
						t.Fatal("malformed proof evidence passed inspection")
					}
					m.plan.Inventory = inventory.Digest
					dir := filepath.Join(m.src.WorkDir, "invalid-target")
					report, err := Convert(t.Context(), m.src, dir, m.plan, m.prove)
					if err == nil || report.Config.Site.Authority != uuid.Nil || !m.src.unchanged() {
						t.Fatal("malformed evidence converted or altered the source")
					}
					if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("invalid source created a target", err)
					}
				})
			}
		})
	}
}

func TestSLHConversionRejectsForeignLocalLeaf(t *testing.T) {
	material := newSLHPresentation(t)
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			m := migrationInput(t, engine)
			// This storage API expects the caller to authenticate the leaf as a
			// local issuance. Deliberately violate that precondition: conversion
			// must independently reject the unissued leaf despite valid SLH DER.
			m.src = changeLegacyOwner(t, m.src, func(store *db.DB) {
				sourceMust(t, store.EnableSLHProofCertificateIndex())
				sourceMust(t, store.StorePresentedLocalSLHProofCertificate("p1", material.leaf,
					[][]byte{material.issuer}, 1<<20, 1<<20, 2))
			})
			inventory, err := Inspect(m.src)
			if err == nil || len(inventory.Unknown) == 0 || !m.src.unchanged() {
				t.Fatal("foreign local proof leaf was accepted or source changed")
			}
		})
	}
}
