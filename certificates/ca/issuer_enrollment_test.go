// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

type enrollmentFixture struct {
	store         *registry.Store
	configuration registry.Config
	directory     string
	file          string
	doc           IssuerEnrollmentFile
}

func enrollmentSetup(t *testing.T, engine registry.Engine, mode string) enrollmentFixture {
	t.Helper()
	initial, file, _ := issuerInitializationFixture(t, engine, "local")
	writeIssuerInitialization(t, file, initial)
	dir := filepath.Join(t.TempDir(), "registry")
	result, err := InitializeIssuerRegistry(t.Context(), dir, file)
	require.NoError(t, err)
	s, err := registry.Open(dir, result.Configuration)
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := s.Close(); !errors.Is(err, registry.ErrClosed) {
			require.NoError(t, err)
		}
	})
	next, _, _ := issuerInitializationFixture(t, engine, mode)
	next.Subject.CommonName = "Next issuer"
	doc := enrollmentFromInitialization(next)
	file = filepath.Join(t.TempDir(), "enrollment.json")
	writeEnrollment(t, file, doc)
	return enrollmentFixture{store: s, configuration: result.Configuration, directory: dir, file: file, doc: doc}
}

func enrollmentFromInitialization(initial IssuerInitializationFile) IssuerEnrollmentFile {
	return IssuerEnrollmentFile{
		ID:            uuid.NewString(),
		Generation:    uuid.NewString(),
		Subject:       initial.Subject,
		PublicKeyFile: initial.PublicKeyFile,
		Source:        initial.Source,
		TokenManagers: initial.TokenManagers,
		OtherRoles:    initial.OtherRoles,
	}
}

func writeEnrollment(t *testing.T, file string, doc IssuerEnrollmentFile) {
	t.Helper()
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(file, raw, 0600))
}

func (f enrollmentFixture) verify(t *testing.T, result *IssuerEnrollmentResult) {
	t.Helper()
	request, exact, err := f.store.EnrollmentCSR(result.ID)
	require.NoError(t, err)
	require.Equal(t, result.CSR, exact)
	require.Equal(t, result.Generation, request.Generation)
	require.Equal(t, result.KeyRef, request.KeyRef)
	csr, err := x509.ParseCertificateRequest(exact)
	require.NoError(t, err)
	require.Equal(t, request.SPKI, csr.RawSubjectPublicKeyInfo)
	root, child, _ := signInitialRequestWithStatus(t, csr)
	pin := sha256.Sum256(root)
	require.NoError(t, f.store.PinAnchor(root, pin, time.Now()))
	path, err := f.store.RegisterPath(result.Generation, result.KeyRef, pin, [][]byte{child}, time.Now())
	require.NoError(t, err)
	require.Equal(t, result.Generation, path.Generation)
	require.Equal(t, registry.Digest(sha256.Sum256(child)), path.Version)
}

func TestIssuerEnrollment(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(string(engine)+"/"+mode, func(t *testing.T) {
				f := enrollmentSetup(t, engine, mode)
				result, err := CreateIssuerCSR(t.Context(), f.store, f.file)
				require.NoError(t, err)
				f.verify(t, result)
				require.NoError(t, os.Remove(f.doc.PublicKeyFile))
				_, err = CreateIssuerCSR(t.Context(), f.store, f.file)
				require.ErrorIs(t, err, registry.ErrConflict)
				require.NoError(t, f.store.Close())
				reopened, err := registry.Open(f.directory, f.configuration)
				require.NoError(t, err)
				_, exact, err := reopened.EnrollmentCSR(result.ID)
				require.NoError(t, err)
				require.Equal(t, result.CSR, exact)
				require.NoError(t, reopened.Close())
			})
		}
	}
}

func TestIssuerEnrollmentUncertain(t *testing.T) {
	f := enrollmentSetup(t, registry.Bolt, "local")
	file := f.doc.Source.Local.PasswordFile
	password, err := os.ReadFile(file)
	require.NoError(t, err)
	defer clear(password)
	require.NoError(t, os.WriteFile(file, []byte(uuid.NewString()), 0600))
	result, err := CreateIssuerCSR(t.Context(), f.store, f.file)
	require.Nil(t, result)
	require.ErrorIs(t, err, registry.ErrUncertain)
	require.ErrorIs(t, err, issuers.ErrSource)
	require.NoError(t, os.WriteFile(file, password, 0600))
	_, err = CreateIssuerCSR(t.Context(), f.store, f.file)
	require.ErrorIs(t, err, registry.ErrUncertain)
	id, err := uuid.Parse(f.doc.ID)
	require.NoError(t, err)
	request, csr, err := f.store.EnrollmentCSR(id)
	require.ErrorIs(t, err, registry.ErrUncertain)
	require.Equal(t, id, request.ID)
	require.Nil(t, csr)
	f.doc.ID = uuid.NewString()
	writeEnrollment(t, f.file, f.doc)
	_, err = CreateIssuerCSR(t.Context(), f.store, f.file)
	require.ErrorIs(t, err, registry.ErrConflict, "new ID cannot bypass an unresolved generation")
}

func TestIssuerEnrollmentConcurrent(t *testing.T) {
	for _, engine := range []registry.Engine{registry.Bolt, registry.BadgerV1, registry.BadgerV2} {
		t.Run(string(engine), func(t *testing.T) {
			f := enrollmentSetup(t, engine, "local")
			type outcome struct {
				result *IssuerEnrollmentResult
				err    error
			}
			start := make(chan struct{})
			done := make(chan outcome, 2)
			for range 2 {
				go func() {
					<-start
					result, err := CreateIssuerCSR(t.Context(), f.store, f.file)
					done <- outcome{result: result, err: err}
				}()
			}
			close(start)
			id, err := uuid.Parse(f.doc.ID)
			require.NoError(t, err)
			var successes [][]byte
			for range 2 {
				got := <-done
				if got.err == nil {
					require.NotNil(t, got.result)
					successes = append(successes, got.result.CSR)
				} else {
					require.True(t, errors.Is(got.err, registry.ErrConflict) || errors.Is(got.err, registry.ErrUncertain), "%v", got.err)
				}
			}
			require.NotEmpty(t, successes)
			_, exact, err := f.store.EnrollmentCSR(id)
			require.NoError(t, err)
			for _, csr := range successes {
				require.Equal(t, exact, csr)
			}
		})
	}
}

func TestIssuerEnrollmentRefusals(t *testing.T) {
	f := enrollmentSetup(t, registry.Bolt, "local")
	for _, name := range []string{"id", "generation", "uppercase", "roles", "role-key", "source", "key-ref", "subject", "unknown", "duplicate", "nil-context", "canceled"} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(f.doc)
			require.NoError(t, err)
			var doc IssuerEnrollmentFile
			require.NoError(t, json.Unmarshal(raw, &doc))
			ctx := t.Context()
			switch name {
			case "id":
				doc.ID = uuid.Nil.String()
			case "generation":
				doc.Generation = "invalid"
			case "uppercase":
				doc.ID = strings.ToUpper(doc.ID)
			case "roles":
				doc.OtherRoles = nil
			case "role-key":
				key, err := initialIssuerSPKI(doc.PublicKeyFile)
				require.NoError(t, err)
				doc.OtherRoles = [][]byte{key}
			case "source":
				doc.Source.Software = doc.Source.Local
			case "key-ref":
				doc.Source.KeyRef = strings.Repeat("0", 64)
			case "subject":
				doc.Subject.CommonName = ""
				doc.Subject.Organization = nil
			case "nil-context":
				ctx = nil
			case "canceled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			file := filepath.Join(t.TempDir(), "bad.json")
			raw, err = json.Marshal(doc)
			require.NoError(t, err)
			if name == "unknown" {
				raw = append(raw[:len(raw)-1], []byte(`,"unknown":true}`)...)
			}
			if name == "duplicate" {
				raw = append(raw[:len(raw)-1], []byte(`,"id":"duplicate"}`)...)
			}
			require.NoError(t, os.WriteFile(file, raw, 0600))
			_, err = CreateIssuerCSR(ctx, f.store, file)
			require.Error(t, err)
			id, err := uuid.Parse(f.doc.ID)
			require.NoError(t, err)
			_, _, err = f.store.EnrollmentCSR(id)
			require.ErrorIs(t, err, registry.ErrMissing)
		})
	}
}

func TestIssuerEnrollmentProfiles(t *testing.T) {
	for _, profile := range []string{"ML-DSA-65", "SLH-DSA-SHA2-128f", "HashSLH-DSA-SHA2-128f", "ML-DSA-44-Ed25519"} {
		for _, mode := range []string{"local", "softkms"} {
			t.Run(profile+"/"+mode, func(t *testing.T) {
				f := enrollmentSetup(t, registry.Bolt, "local")
				initial, _, _, _ := issuerInitializationProfile(t, profile, mode)
				initial.Subject.CommonName = "Next issuer"
				f.doc = enrollmentFromInitialization(initial)
				writeEnrollment(t, f.file, f.doc)
				result, err := CreateIssuerCSR(t.Context(), f.store, f.file)
				require.NoError(t, err)
				f.verify(t, result)
			})
		}
	}
}

func TestIssuerEnrollmentCommands(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("set BIGFOOT_CLI_BIN for real enrollment commands")
	}
	for _, lost := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "lost-output"}[lost], func(t *testing.T) {
			f := enrollmentSetup(t, registry.Bolt, "softkms")
			require.NoError(t, f.store.Close())
			pin := filepath.Join(t.TempDir(), "registry.json")
			raw, err := json.Marshal(f.configuration)
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(pin, raw, 0600))
			run := func(writer io.Writer, args ...string) ([]byte, error) {
				ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
				defer cancel()
				args = append(append([]string{"ca", "issuer"}, args...), "--offline", "--registry-dir", f.directory, "--registry-config", pin)
				cmd := exec.CommandContext(ctx, binary, args...)
				if writer == nil {
					return cmd.CombinedOutput()
				}
				cmd.Stdout = writer
				return nil, cmd.Run()
			}
			var sink io.Writer
			if lost {
				sink = bootstrapOutputFailure{}
			}
			out, err := run(sink, "enroll", f.file, "--json")
			if lost {
				require.ErrorIs(t, err, io.ErrClosedPipe)
			} else {
				require.NoError(t, err, "%s", out)
			}
			_, err = run(nil, "enroll", f.file)
			require.Error(t, err)
			first, err := run(nil, "csr", f.doc.ID)
			require.NoError(t, err, "%s", first)
			block, rest := pem.Decode(first)
			require.NotNil(t, block)
			require.Empty(t, bytes.TrimSpace(rest))
			require.NoError(t, os.Remove(f.doc.PublicKeyFile))
			require.NoError(t, os.Remove(f.doc.Source.Software.PasswordFile))
			again, err := run(nil, "csr", f.doc.ID, "--json")
			require.NoError(t, err, "%s", again)
			var decoded struct {
				CSR string `json:"csr"`
			}
			require.NoError(t, json.Unmarshal(again, &decoded))
			require.Equal(t, string(first), decoded.CSR)
		})
	}
}

func TestIssuerEnrollmentPKCS11(t *testing.T) {
	if os.Getenv("BIGFOOT_PKCS11_TEST_MODULE") == "" || os.Getenv("BIGFOOT_CLI_BIN") == "" {
		t.Skip("requires the real isolated PKCS#11 fixture and CLI")
	}
	f := enrollmentSetup(t, registry.Bolt, "local")
	key, source, selection, manager, closeProvider := issuerTokenTestKey(t)
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	ref := source.Reference()
	closeProvider()
	require.NoError(t, os.WriteFile(f.doc.PublicKeyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}), 0600))
	f.doc.Source = IssuerSourceFile{
		KeyRef: hex.EncodeToString(ref[:]),
		Token:  selection,
	}
	f.doc.TokenManagers = []IssuerTokenManager{*manager}
	writeEnrollment(t, f.file, f.doc)
	result, err := CreateIssuerCSR(t.Context(), f.store, f.file)
	require.NoError(t, err)
	require.Equal(t, ref, result.KeyRef)
	f.verify(t, result)
	// The imported response allows an explicit new request for recertification
	// of this same generation. The first request is never signed again.
	f.doc.ID = uuid.NewString()
	writeEnrollment(t, f.file, f.doc)
	require.NoError(t, f.store.Close())
	configFile := filepath.Join(t.TempDir(), "registry.json")
	raw, err := json.Marshal(f.configuration)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(configFile, raw, 0600))
	run := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
		defer cancel()
		args = append(append([]string{"ca", "issuer"}, args...), "--offline", "--registry-dir", f.directory, "--registry-config", configFile)
		return exec.CommandContext(ctx, os.Getenv("BIGFOOT_CLI_BIN"), args...).CombinedOutput()
	}
	created, err := run("enroll", f.file)
	require.NoError(t, err, "%s", created)
	block, rest := pem.Decode(created)
	require.NotNil(t, block)
	require.Empty(t, rest)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	require.Equal(t, public, csr.RawSubjectPublicKeyInfo)
	require.NotEmpty(t, manager.PINFile)
	require.NoError(t, os.Remove(manager.PINFile))
	observed, err := run("csr", f.doc.ID)
	require.NoError(t, err, "%s", observed)
	require.Equal(t, created, observed)
}
