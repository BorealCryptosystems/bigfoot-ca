// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

// The HTTPS leaf is independently pinned. No CA signing key is necessary
// to serve it, and the fixture cannot issue a certificate for another key.
func configuredServiceIdentity(t *testing.T, password []byte) (*config.ServiceTLSConfig, []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	now := time.Now().UTC()
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "local service"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		BasicConstraintsValid: true,
		NotBefore:             now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	require.NoError(t, err)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "service.crt"), filepath.Join(dir, "service.key")
	require.NoError(t, os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600))
	_, err = pemutil.Serialize(key, pemutil.WithPKCS8(true), pemutil.WithPassword(password), pemutil.ToFile(keyFile, 0600))
	require.NoError(t, err)
	return &config.ServiceTLSConfig{Cert: certFile, Key: keyFile, Root: certFile}, der
}

func TestExplicitServiceIdentityForClassicIssuer(t *testing.T) {
	for _, missing := range []bool{false, true} {
		name := "configured"
		if missing {
			name = "missing-key-refused"
		}
		t.Run(name, func(t *testing.T) {
			cfg := budgetAuthorityConfig(t)
			settings, der := configuredServiceIdentity(t, []byte(cfg.Password))
			cfg.ServiceTLS = settings
			if missing {
				settings.Key = filepath.Join(t.TempDir(), "absent.key")
			}
			instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true))
			if instance != nil {
				t.Cleanup(func() { require.NoError(t, instance.Stop()) })
			}
			if missing {
				require.Error(t, err)
				require.Nil(t, instance)
				return
			}
			require.NoError(t, err)
			identity, err := instance.auth.GetTLSCertificate()
			require.NoError(t, err)
			require.Equal(t, der, identity.Certificate[0])
		})
	}
}

func TestConfiguredIssuerStartupRejectsUnboundRuntime(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	cfg.InsecureAddress = budgetListener(t).Addr().String()
	f := activateIssuerListener(t, cfg, "")
	input := startupInput(t, cfg, f)
	cfg = managedStartupConfiguration(t, cfg, f.store, input.Plan.Spec())
	for _, name := range []string{"absent-runtime", "different-authority", "different-plan", "missing-TLS"} {
		t.Run(name, func(t *testing.T) {
			selected := *cfg
			auth := *cfg.AuthorityConfig
			selected.AuthorityConfig = &auth
			opts := []Option{WithQuiet(true), WithLocalStoreInitialization(true)}
			if name != "absent-runtime" {
				opts = append(opts, WithIssuerService(f.service))
			}
			switch name {
			case "different-authority":
				auth.AuthorityID = uuid.NewString()
			case "different-plan":
				selected.Issuers = bytes.Replace(selected.Issuers, []byte(`"active"`), []byte(`"restricted"`), 1)
			case "missing-TLS":
				selected.ServiceTLS = nil
			}
			instance, err := New(&selected, opts...)
			require.Error(t, err)
			require.Nil(t, instance)
			_, statErr := os.Stat(cfg.DB.DataSource)
			require.ErrorIs(t, statErr, os.ErrNotExist)
		})
	}
}

func managedStartupConfiguration(t *testing.T, cfg *config.Config, store *registry.Store, spec registry.RevisionSpec) *config.Config {
	t.Helper()
	var selection map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(startupSelectionDocument(t, cfg, store, spec), &selection))
	cfg.Issuers, cfg.IssuerBindings = selection["issuers"], selection["issuerBindings"]
	require.NoError(t, json.Unmarshal(selection["root"], &cfg.Root))
	cfg.IntermediateCert, cfg.IntermediateKey, cfg.KMS = "", "", nil
	cfg.AuthorityConfig.AuthorityID = store.AuthorityID().String()
	cfg.Password = rand.Text()
	cfg.ServiceTLS, _ = configuredServiceIdentity(t, []byte(cfg.Password))
	filename := filepath.Join(t.TempDir(), "ca.json")
	require.NoError(t, cfg.Save(filename))
	loaded, err := config.LoadConfiguration(filename)
	require.NoError(t, err)
	require.NoError(t, loaded.Validate())
	require.Empty(t, loaded.IntermediateKey)
	require.Empty(t, loaded.IntermediateCert)
	return loaded
}
