//go:build bigfoot_ra_faults

// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/maintenancetest"
	"github.com/google/uuid"
	"github.com/smallstep/nosql"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type localWriteCut struct {
	Point           racut.Point
	Key             IssuerFileKey
	Directory, File string
	Configuration   registry.Config
	Verify          bool
}

// Terminate without closing the registry or file. Only the parent owns
// cleanup. A second process must reject a duplicate before the signer.
func runLocalCut(t *testing.T) {
	var in localWriteCut
	require.NoError(t, json.NewDecoder(os.Stdin).Decode(&in))
	var allowSigning bool
	var signatures int
	racut.ObserveChild(func(p racut.Point) {
		if in.Verify {
			if p == "csr-signing" {
				signatures++
				if !allowSigning {
					os.Exit(76)
				}
			}
		} else if in.Point == p {
			os.Exit(75)
		}
	})
	if in.Directory == "" && in.File != "" {
		w := issuerWitness{path: in.File, fileDigest: sha256.Sum256([]byte("previous"))}
		require.NoError(t, w.replace(in.File, []byte("replacement")))
		t.Fatal("replacement boundary missed")
	}
	if in.Key.Reference != "" {
		_, err := generatePlanKey("P-256", in.Key)
		require.NoError(t, err)
		t.Fatal("key boundary missed")
	}
	store, err := registry.Open(in.Directory, in.Configuration)
	require.NoError(t, err)
	_, err = CreateIssuerCSR(t.Context(), store, in.File)
	if in.Verify {
		if in.Point == "csr-persisted" {
			require.ErrorIs(t, err, registry.ErrConflict)
			// A fresh ID, generation and key are still rejected solely because
			// this name is taken. Changing only the CN reaches the signer.
			raw, err := os.ReadFile(in.File)
			require.NoError(t, err)
			var original IssuerEnrollmentFile
			require.NoError(t, json.Unmarshal(raw, &original))
			fresh, _, _ := issuerInitializationFixture(t, in.Configuration.Site.Engine, "local")
			fresh.Subject = original.Subject
			next := enrollmentFromInitialization(fresh)
			path := filepath.Join(t.TempDir(), "fresh.json")
			writeEnrollment(t, path, next)
			rejected, err := CreateIssuerCSR(t.Context(), store, path)
			require.ErrorIs(t, err, registry.ErrConflict)
			require.Nil(t, rejected)
			require.Zero(t, signatures)
			_, _, err = store.EnrollmentCSR(uuid.MustParse(next.ID))
			require.ErrorIs(t, err, registry.ErrMissing)
			next.Subject.CommonName = "Available issuer"
			writeEnrollment(t, path, next)
			allowSigning = true
			created, err := CreateIssuerCSR(t.Context(), store, path)
			require.NoError(t, err)
			require.Equal(t, 1, signatures)
			require.Equal(t, next.ID, created.ID.String())
			require.Equal(t, next.Generation, created.Generation.String())
			csr, err := x509.ParseCertificateRequest(created.CSR)
			require.NoError(t, err)
			require.NoError(t, csr.CheckSignature())
			require.Equal(t, next.Subject.CommonName, csr.Subject.CommonName)
		} else {
			require.ErrorIs(t, err, registry.ErrUncertain)
		}
		require.NoError(t, store.Close())
		return
	}
	require.NoError(t, err)
	if in.Point == "csr-persisted" {
		os.Exit(75)
	}
	t.Fatal("CSR boundary missed")
}

func (in localWriteCut) start(t *testing.T) {
	t.Helper()
	exe, err := os.Executable()
	require.NoError(t, err)
	raw, err := json.Marshal(in)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestIssuerLocalWriteInterruptions$")
	cmd.Env = append(os.Environ(), "BIGFOOT_LOCAL_WRITE_CHILD=1")
	cmd.Stdin = bytes.NewReader(raw)
	err = cmd.Run()
	if in.Verify {
		require.NoError(t, err)
		return
	}
	var exit *exec.ExitError
	require.ErrorAs(t, err, &exit)
	require.Equal(t, 75, exit.ExitCode())
}

// Substitute only the physical directory in a different site. A failed
// open must leave the unclean original byte-for-byte intact for its owner.
func rejectForeignJournal(t *testing.T, f enrollmentFixture, engine registry.Engine) {
	t.Helper()
	other := enrollmentSetup(t, engine, "local")
	require.NoError(t, other.store.Close())
	source, target := filepath.Join(f.directory, "store"), filepath.Join(other.directory, "store")
	require.NoError(t, os.Rename(target, target+".saved"))
	require.NoError(t, os.Rename(source, target))
	before, err := nosql.InspectIdleLocalFiles(target)
	require.NoError(t, err)
	opened, err := registry.Open(other.directory, other.configuration)
	require.ErrorIs(t, err, registry.ErrStore)
	require.Nil(t, opened)
	after, err := nosql.InspectIdleLocalFiles(target)
	require.NoError(t, err)
	require.Equal(t, before, after)
	residue, err := filepath.Glob(filepath.Join(other.directory, ".inspect-*"))
	require.NoError(t, err)
	require.Empty(t, residue)
	require.NoError(t, os.Rename(target, source))
}

func TestIssuerLocalWriteInterruptions(t *testing.T) {
	if os.Getenv("BIGFOOT_LOCAL_WRITE_CHILD") == "1" {
		runLocalCut(t)
		return
	}
	for _, point := range []racut.Point{"key-before-generation", "key-generated", "key-file-created", "key-file-synced"} {
		t.Run(string(point), func(t *testing.T) {
			dir := t.TempDir()
			key := IssuerFileKey{Reference: filepath.Join(dir, "key.pem"), PasswordFile: filepath.Join(dir, "password")}
			require.NoError(t, os.WriteFile(key.PasswordFile, []byte(rand.Text()), 0600))
			localWriteCut{Point: point, Key: key}.start(t)
			data, err := os.ReadFile(key.Reference)
			if point == "key-before-generation" || point == "key-generated" {
				require.ErrorIs(t, err, os.ErrNotExist)
			} else {
				require.NoError(t, err)
				info, err := os.Stat(key.Reference)
				require.NoError(t, err)
				require.Equal(t, os.FileMode(0600), info.Mode().Perm())
				if point == "key-file-created" {
					require.Empty(t, data)
				} else {
					block, rest := pem.Decode(data)
					require.NotNil(t, block)
					require.Empty(t, rest)
					require.Equal(t, "ENCRYPTED PRIVATE KEY", block.Type)
					_, err = pemutil.Read(key.Reference, pemutil.WithPasswordFile(key.PasswordFile))
					require.NoError(t, err)
				}
				_, err = generatePlanKey("P-256", key)
				require.ErrorIs(t, err, ErrIssuerServiceFile)
				after, err := os.ReadFile(key.Reference)
				require.NoError(t, err)
				require.True(t, bytes.Equal(data, after))
				key.Reference = filepath.Join(dir, "fresh.pem")
			}
			_, err = generatePlanKey("P-256", key)
			require.NoError(t, err)
		})
	}
	for _, point := range []racut.Point{"replace-created", "replace-synced", "replace-renamed"} {
		t.Run(string(point), func(t *testing.T) {
			dir := t.TempDir()
			maintenancetest.PrivateDirectory(t, dir)
			file := filepath.Join(dir, "witness.json")
			require.NoError(t, os.WriteFile(file, []byte("previous"), 0600))
			localWriteCut{Point: point, File: file}.start(t)
			data, err := os.ReadFile(file)
			require.NoError(t, err)
			expected := "previous"
			if point == "replace-renamed" {
				expected = "replacement"
			}
			require.Equal(t, expected, string(data))
			// A leftover temporary inode must not participate in the next replacement.
			w := issuerWitness{path: file, fileDigest: sha256.Sum256(data)}
			require.NoError(t, w.replace(file, []byte("following")))
			data, err = os.ReadFile(file)
			require.NoError(t, err)
			require.Equal(t, "following", string(data))
		})
	}
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, point := range []racut.Point{"csr-signing", "csr-signed", "csr-persisted"} {
			t.Run(string(engine)+"/"+string(point), func(t *testing.T) {
				f := enrollmentSetup(t, engine, "local")
				require.NoError(t, f.store.Close())
				in := localWriteCut{Point: point, Directory: f.directory, File: f.file, Configuration: f.configuration}
				in.start(t)
				if point == "csr-signed" {
					rejectForeignJournal(t, f, engine)
				}
				in.Verify = true
				in.start(t)
				store, err := registry.Open(f.directory, f.configuration)
				require.NoError(t, err)
				defer func() { require.NoError(t, store.Close()) }()
				req, der, err := store.EnrollmentCSR(uuid.MustParse(f.doc.ID))
				if point != "csr-persisted" {
					require.ErrorIs(t, err, registry.ErrUncertain)
					require.Empty(t, der)
					state, statusErr := store.IssuerState(req.Generation)
					require.ErrorIs(t, statusErr, registry.ErrConflict)
					require.Zero(t, state)
					// Start over with a new key and generation, keeping the exact DN.
					// The interrupted attempt must never acquire a result.
					checkFreshEnrollmentDN(t, store, f, req, false)
					state, statusErr = store.IssuerState(req.Generation)
					require.ErrorIs(t, statusErr, registry.ErrConflict)
					require.Zero(t, state)
					// A different issuer must also remain independent.
					fresh, _, _ := issuerInitializationFixture(t, engine, "local")
					fresh.Subject.CommonName = "Independent issuer"
					file := filepath.Join(t.TempDir(), "independent.json")
					writeEnrollment(t, file, enrollmentFromInitialization(fresh))
					result, err := CreateIssuerCSR(t.Context(), store, file)
					require.NoError(t, err)
					other, err := x509.ParseCertificateRequest(result.CSR)
					require.NoError(t, err)
					require.NoError(t, other.CheckSignature())
					require.NotEqual(t, req.Generation, result.Generation)
					require.NotEqual(t, req.SPKI, other.RawSubjectPublicKeyInfo)
					_, saved, err := store.EnrollmentCSR(result.ID)
					require.NoError(t, err)
					require.Equal(t, result.CSR, saved)
					_, der, err = store.EnrollmentCSR(uuid.MustParse(f.doc.ID))
					require.ErrorIs(t, err, registry.ErrUncertain)
					require.Empty(t, der)
					t.Log("independent CSR verified, prior enrollment still uncertain")
					return
				}
				require.NoError(t, err)
				csr, err := x509.ParseCertificateRequest(der)
				require.NoError(t, err)
				require.NoError(t, csr.CheckSignature())
				require.Equal(t, req.SPKI, csr.RawSubjectPublicKeyInfo)
				checkFreshEnrollmentDN(t, store, f, req, true)
			})
		}
	}
}

func checkFreshEnrollmentDN(t *testing.T, store *registry.Store, f enrollmentFixture, original registry.Enrollment, committed bool) {
	t.Helper()
	fresh, _, public := issuerInitializationFixture(t, f.configuration.Site.Engine, "local")
	fresh.Subject = f.doc.Subject
	next := enrollmentFromInitialization(fresh)
	require.NotEqual(t, original.ID.String(), next.ID)
	require.NotEqual(t, original.Generation.String(), next.Generation)
	require.NotEqual(t, original.SPKI, public)
	file := filepath.Join(t.TempDir(), "same-dn.json")
	writeEnrollment(t, file, next)
	result, err := CreateIssuerCSR(t.Context(), store, file)
	if committed {
		require.ErrorIs(t, err, registry.ErrConflict)
		require.Nil(t, result)
		_, _, err = store.EnrollmentCSR(uuid.MustParse(next.ID))
		require.ErrorIs(t, err, registry.ErrMissing)
		return
	}
	require.NoError(t, err)
	require.Equal(t, next.ID, result.ID.String())
	require.Equal(t, next.Generation, result.Generation.String())
	csr, err := x509.ParseCertificateRequest(result.CSR)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	require.Equal(t, original.SubjectDER, csr.RawSubject)
	require.Equal(t, public, csr.RawSubjectPublicKeyInfo)
	_, saved, err := store.EnrollmentCSR(result.ID)
	require.NoError(t, err)
	require.Equal(t, result.CSR, saved)
}
