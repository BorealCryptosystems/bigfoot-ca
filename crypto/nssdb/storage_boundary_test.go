// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package nssdb

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/smallstep/nosql/nssstore"
)

func TestNSSDBResetFailure(t *testing.T) {
	for _, version := range nssVersions {
		t.Run(version.version, func(t *testing.T) {
			db := version.connect(t)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := db.Reset(ctx); !errors.Is(err, context.Canceled) {
				t.Fatal("reset lost cancellation", err)
			}
			objects, err := db.ListObjectsPublic(t.Context())
			if err != nil || len(objects) != 2 {
				t.Fatal("canceled reset modified objects", err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if err := db.Reset(t.Context()); err == nil {
				t.Fatal("closed store reset falsely succeeded")
			}
		})
	}
}

func TestNSSDBMalformedStoredAttribute(t *testing.T) {
	for _, version := range nssVersions {
		for _, size := range []int{0, 1, 3, 5} {
			t.Run(fmt.Sprintf("%s/%d", version.version, size), func(t *testing.T) {
				db := version.connect(t)
				if err := db.store.Insert(t.Context(), nssstore.Public, nssstore.Record{
					ID:         7,
					Attributes: map[string][]byte{"a0": make([]byte, size)},
				}, nil); err != nil {
					t.Fatal(err)
				}
				if _, err := db.GetObjectPublic(t.Context(), 7); err == nil {
					t.Fatal("malformed integer attribute accepted")
				}
			})
		}
	}
}

func TestNSSDBAttributePredicateConjunction(t *testing.T) {
	for _, version := range nssVersions {
		t.Run(version.version, func(t *testing.T) {
			db := version.connect(t)
			for _, test := range []struct {
				class uint32
				name  string
				value uint32
			}{
				{CKO_PUBLIC_KEY, "CKA_CLASS", CKO_PRIVATE_KEY},
				{CKO_CERTIFICATE, "CKA_CERTIFICATE_TYPE", CKC_X_509 + 1},
			} {
				ids, err := db.findByAttr(t.Context(), test.class, test.name, encodeDBUlong(test.value))
				if err != nil || len(ids) != 0 {
					t.Fatal("contradictory attribute predicates accepted", err)
				}
			}
		})
	}
}

func TestNSSDBObjectIDBoundary(t *testing.T) {
	for _, version := range nssVersions {
		t.Run(version.version, func(t *testing.T) {
			db := version.connect(t)
			const maximum = (1 << 30) - 1
			if err := db.store.Insert(t.Context(), nssstore.Public, nssstore.Record{ID: maximum}, nil); err != nil {
				t.Fatal(err)
			}
			for _, start := range []uint32{0, maximum} {
				id, err := db.findObjectID(t.Context(), start)
				if err != nil || id != 1 {
					t.Fatal("reserved zero did not advance to the next free ID", err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if _, err := db.findObjectID(ctx, 0); !errors.Is(err, context.Canceled) {
				t.Fatal("ID scan ignored cancellation", err)
			}
		})
	}
}
