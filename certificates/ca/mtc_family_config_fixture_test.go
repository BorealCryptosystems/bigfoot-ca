// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mtc"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/stretchr/testify/require"
)

type mtcFamilyConfigurationFixture struct {
	configPath          string
	config              *config.Config
	identity            tls.Certificate
	public              *http.Client
	reader              *http.Client
	unlisted            *http.Client
	reserved            []net.Listener
	stopMirror          func()
	mirrorConfiguration mtcLabConfig
}

// All stores are initially absent. New initializes them from the serialized
// configuration, loads encrypted keys, and builds its ordinary CA listeners.
// The peers are real family guard/mirror services, not replacement handlers.
func newMTCFamilyConfigurationFixture(t *testing.T, driver string) *mtcFamilyConfigurationFixture {
	t.Helper()
	return newMTCFamilyConfigurationMode(t, driver, false)
}

func newMTCFamilyConfigurationMode(t *testing.T, driver string, fenced bool) *mtcFamilyConfigurationFixture {
	t.Helper()
	return newMTCFamilyConfigurationCapacity(t, driver, fenced, 1)
}

func newMTCFamilyConfigurationCapacity(t *testing.T, driver string, fenced bool, capacity uint64) *mtcFamilyConfigurationFixture {
	t.Helper()
	return newMTCFamilyConfigurationIdentity(t, driver, fenced, capacity, nil)
}

func newMTCFamilyConfigurationIdentity(t *testing.T, driver string, fenced bool, capacity uint64, caID []byte) *mtcFamilyConfigurationFixture {
	t.Helper()
	dir := t.TempDir()
	lab, roots, guardIdentity, mirrorIdentity := mtcLabFixture(t)
	if caID != nil {
		lab.CAID = append([]byte(nil), caID...)
	}
	lab.FencedProtocol = fenced
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	lab.CAPublic = key.Public().(*mldsa.PublicKey).Bytes()
	lab.LastLogNumber, lab.MaxEntries, lab.MaxBatch = 3, capacity, 1
	lab.ReadHeaderTime, lab.ReadTime, lab.WriteTime = "300s", "300s", "300s"
	guardURL, _, _ := startMTCFamilyPeer(t, lab)
	lab.Role = "mirror"
	if fenced {
		lab.Address = "127.0.0.1:00"
		lab.Public = &mtcMirrorPublicConfig{
			PrefixURL: "https://mirror.example.test/c2sp", Address: "127.0.0.1:0",
			ServerCert: lab.ServerCert, ServerKey: lab.ServerKey,
			MaxResponseBytes: 256 << 10, MaxConcurrent: 8,
			MaxCheckpointAge: "1h", PromotionInterval: "1s",
			ReadHeaderTime: "300s", ReadTime: "300s", WriteTime: "300s", IdleTime: "300s",
		}
	}
	mirrorURL, _, stopMirror := startMTCFamilyPeer(t, lab)
	base := mtcFamilyInitConfig(t, driver)
	cfg := mtcCATestConfig(t, dir)
	cfg.DB, cfg.MTC = base.DB, base.MTC
	m := cfg.MTC
	m.CAID, m.MirrorID = lab.CAID, lab.MirrorID
	m.CAPublic, m.MirrorPublic = lab.CAPublic, lab.MirrorPublic
	m.GuardURL, m.MirrorURL = guardURL, mirrorURL
	m.TransportRoot = lab.ClientRoot
	m.GuardClientCert, m.MirrorClientCert = lab.GuardClientCert, lab.MirrorClientCert
	m.GuardClientKey = strings.TrimSuffix(lab.GuardClientCert, ".crt") + ".key"
	m.MirrorClientKey = strings.TrimSuffix(lab.MirrorClientCert, ".crt") + ".key"
	m.MaxEntries, m.MaxBatch = capacity, 1
	m.MaxOutstanding, m.CompletionPageSize = 8, 1
	m.TransportMaxRequestBytes, m.TransportMaxResponseBytes = 256<<10, 256<<10
	m.MaxLifetime = &provisioner.Duration{Duration: time.Hour}
	deadline := &provisioner.Duration{Duration: 300 * time.Second}
	m.TransportTimeout = deadline
	m.SigningKey = filepath.Join(dir, "mtc-key.pem")
	encoded, err := pemutil.Serialize(key, pemutil.WithPassword([]byte("password")))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(m.SigningKey, pem.EncodeToMemory(encoded), 0600))
	x := &mtcFamilyConfigurationFixture{config: cfg, stopMirror: stopMirror, mirrorConfiguration: lab}
	for range 4 {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		x.reserved = append(x.reserved, listener)
	}
	t.Cleanup(func() {
		for _, listener := range x.reserved {
			_ = listener.Close()
		}
	})
	cfg.Address, cfg.ACMEAddress = x.reserved[0].Addr().String(), x.reserved[1].Addr().String()
	cfg.ACMEPublicURL = "https://" + cfg.ACMEAddress
	cfg.DNSNames = []string{"localhost", "127.0.0.1"}
	m.Distribution = &config.MTCDistributionConfig{
		Address:            x.reserved[2].Addr().String(),
		ServerName:         "localhost",
		ServerCert:         lab.ServerCert,
		ServerKey:          lab.ServerKey,
		ClientRoot:         lab.ClientRoot,
		ReaderCerts:        []string{lab.GuardClientCert},
		MaxResponseBytes:   64 << 10,
		MaxConcurrent:      2,
		MaxActiveLandmarks: 8,
		ReadHeaderTimeout:  deadline,
		ReadTimeout:        deadline,
		WriteTimeout:       deadline,
		IdleTimeout:        deadline,
	}
	publicURL := "https://" + x.reserved[3].Addr().String()
	m.Public = &config.MTCPublicDistributionConfig{
		Address:            x.reserved[3].Addr().String(),
		ServerName:         "localhost",
		ServerCert:         lab.ServerCert,
		ServerKey:          lab.ServerKey,
		PrefixURL:          publicURL + "/proofs",
		CRLURL:             publicURL + "/crl",
		MaxResponseBytes:   64 << 10,
		MaxConcurrent:      2,
		MaxActiveLandmarks: 8,
		MaxCheckpointAge:   &provisioner.Duration{Duration: time.Hour},
		PromotionInterval:  &provisioner.Duration{Duration: time.Second},
		ReadHeaderTimeout:  deadline,
		ReadTimeout:        deadline,
		WriteTimeout:       deadline,
		IdleTimeout:        deadline,
	}
	m.LDP = &config.MTCLDPConfig{
		ExperimentalOID:   "1.3.6.1.4.1.68084.1.2.2.1.1",
		MaxExtensionBytes: 512,
	}
	cfg.CRL = &config.CRLConfig{
		Enabled:          true,
		GenerateOnRevoke: true,
		CacheDuration:    &provisioner.Duration{Duration: time.Minute},
	}
	m.MaxCRLBytes, m.MaxCRLEntries = 64<<10, 8
	writeMTCFamilyConfigurationIssuer(t, dir, cfg, key)
	x.identity, err = loadMTCClientIdentity(lab.ServerCert, lab.ServerKey, []byte("password"))
	require.NoError(t, err)
	for i, identity := range []tls.Certificate{{}, guardIdentity, mirrorIdentity} {
		tlsConfig := &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    roots,
		}
		if len(identity.Certificate) != 0 {
			tlsConfig.Certificates = []tls.Certificate{identity}
		}
		client := &http.Client{
			Timeout:   300 * time.Second,
			Transport: &http.Transport{TLSClientConfig: tlsConfig},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		t.Cleanup(client.CloseIdleConnections)
		switch i {
		case 0:
			x.public = client
		case 1:
			x.reader = client
		case 2:
			x.unlisted = client
		}
	}
	x.configPath = filepath.Join(dir, "ca.json")
	require.NoError(t, cfg.Save(x.configPath))
	x.config, err = config.LoadConfiguration(x.configPath)
	require.NoError(t, err)
	return x
}

func writeMTCFamilyConfigurationIssuer(t *testing.T, dir string, cfg *config.Config, key crypto.Signer) {
	t.Helper()
	root, err := pemutil.ReadCertificate(cfg.Root[0])
	require.NoError(t, err)
	rootKey, err := pemutil.Read(filepath.Join(filepath.Dir(cfg.Root[0]), "root_ca_key"),
		pemutil.WithPassword([]byte("password")))
	require.NoError(t, err)
	name, err := certificate.IssuerName(cfg.MTC.CAID)
	require.NoError(t, err)
	capability, err := certificate.EncodeMTCACapabilityRange(1, cfg.MTC.LastLogNumber, cfg.MTC.MaxEntries)
	require.NoError(t, err)
	prefix, err := transport.EncodeC2SPPrefixURLs([]string{cfg.MTC.Public.PrefixURL})
	require.NoError(t, err)
	now := time.Now().UTC()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(91),
		RawSubject:            name,
		SubjectKeyId:          append([]byte(nil), cfg.MTC.CAID...),
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(2 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtraExtensions: []pkix.Extension{
			{
				Id:       mtc.CertificationAuthoritySHA256OID(),
				Critical: true,
				Value:    capability,
			},
			{
				Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 64829, 2, 2},
				Value: prefix,
			},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, key.Public(), rootKey)
	require.NoError(t, err)
	cfg.MTC.CACertificatePath = filepath.Join(dir, "mtc-ca.crt")
	require.NoError(t, os.WriteFile(cfg.MTC.CACertificatePath,
		pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		}), 0600))
}
