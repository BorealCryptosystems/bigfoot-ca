// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	mtcruntime "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/runtime"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func (ca *CA) mtcOptionsFromConfig(source *config.MTCConfig,
	clientTLS *tls.Config,
) (mtcOptions, error) {
	if source == nil || clientTLS == nil {
		return mtcOptions{}, errMTCServices
	}
	if err := source.ValidateForDatabase(ca.config.Address,
		ca.config.DB); err != nil {
		return mtcOptions{}, err
	}
	if isSQLAuthorityStore(ca.config.DB) &&
		int64(int(source.TransportMaxRequestBytes)) !=
			source.TransportMaxRequestBytes {
		return mtcOptions{}, errors.New("MTC SQL request limit exceeds platform int capacity")
	}
	caPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), source.CAPublic)
	if err != nil {
		return mtcOptions{}, err
	}
	mirrorPublic, err := mldsa.NewPublicKey(mldsa.MLDSA44(), source.MirrorPublic)
	if err != nil {
		return mtcOptions{}, err
	}
	password := ca.opts.password
	if len(password) == 0 && ca.config.Password != "" {
		password = []byte(ca.config.Password)
		defer clear(password)
	}
	var signer crypto.Signer
	if len(source.SigningKey) >= len("pkcs11:") &&
		strings.EqualFold(source.SigningKey[:len("pkcs11:")], "pkcs11:") {
		signer, err = ca.auth.LoadMTCCosignerFromKMS(source.SigningKey, caPublic)
	} else {
		encodedSigner, readErr := readMTCFile(source.SigningKey,
			certificate.DefaultLimits().MaxCertificateBytes)
		if readErr != nil {
			return mtcOptions{}, fmt.Errorf("MTC CA signing key: %w", readErr)
		}
		defer clear(encodedSigner)
		signer, err = ca.auth.LoadMTCCosigner(encodedSigner, caPublic)
	}
	if err != nil {
		return mtcOptions{}, fmt.Errorf("MTC CA signer: %w", err)
	}
	rootPEM, err := readMTCFile(source.TransportRoot,
		4*certificate.DefaultLimits().MaxCertificateBytes)
	if err != nil {
		return mtcOptions{}, fmt.Errorf("MTC transport trust: %w", err)
	}
	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(rootPEM) {
		return mtcOptions{}, errors.New("MTC transport trust has no certificates")
	}
	guardIdentity, err := loadMTCClientIdentity(source.GuardClientCert,
		source.GuardClientKey, password)
	if err != nil {
		return mtcOptions{}, fmt.Errorf("MTC guard identity: %w", err)
	}
	mirrorIdentity, err := loadMTCClientIdentity(source.MirrorClientCert,
		source.MirrorClientKey, password)
	if err != nil {
		return mtcOptions{}, fmt.Errorf("MTC mirror identity: %w", err)
	}
	if bytes.Equal(guardIdentity.Certificate[0], mirrorIdentity.Certificate[0]) {
		return mtcOptions{}, errors.New("MTC guard and mirror client identities must differ")
	}
	guardTLS := mtcClientTLS(clientTLS, rootPool, guardIdentity)
	mirrorTLS := mtcClientTLS(clientTLS, rootPool, mirrorIdentity)
	remoteOptions := transport.ClientOptions{
		Timeout:          source.TransportTimeout.Duration,
		MaxRequestBytes:  source.TransportMaxRequestBytes,
		MaxResponseBytes: source.TransportMaxResponseBytes,
	}
	guardRPC, err := transport.NewClient(source.GuardURL, guardTLS,
		remoteOptions)
	if err != nil {
		return mtcOptions{}, fmt.Errorf("MTC guard transport: %w", err)
	}
	mirrorRPC, err := transport.NewClient(source.MirrorURL, mirrorTLS,
		remoteOptions)
	if err != nil {
		return mtcOptions{}, fmt.Errorf("MTC mirror transport: %w", err)
	}
	origin, err := certificate.LogOrigin(source.CAID, source.LogNumber)
	if err != nil {
		return mtcOptions{}, err
	}
	var caDER []byte
	var issuerExpiry time.Time
	if source.CACertificatePath != "" {
		encoded, err := readMTCFile(source.CACertificatePath,
			certificate.DefaultLimits().MaxCertificateBytes*2)
		if err != nil {
			return mtcOptions{}, err
		}
		block, rest := pem.Decode(encoded)
		if block == nil || block.Type != "CERTIFICATE" ||
			len(bytes.TrimSpace(rest)) != 0 || len(block.Bytes) == 0 {
			return mtcOptions{}, errors.New("MTC CA certificate is invalid")
		}
		caDER = block.Bytes
		issuers := x509.NewCertPool()
		for _, root := range ca.auth.GetRootCertificates() {
			issuers.AddCert(root)
		}
		lastLog := source.LogNumber
		if source.LastLogNumber != 0 {
			lastLog = source.LastLogNumber
		}
		issuerCert, err := certificate.ValidateConfiguredMTCIssuerRange(caDER,
			source.CAID, caPublic, source.LogNumber, lastLog, source.MaxEntries,
			issuers, time.Now())
		if err != nil {
			return mtcOptions{}, fmt.Errorf("MTC CA certificate does not match its configured root and log: %w", err)
		}
		issuerExpiry = issuerCert.NotAfter
	}
	var distribution *mtcDistributionOptions
	if source.Distribution != nil {
		distribution, err = loadMTCDistributionOptions(source.Distribution,
			password)
		if err != nil {
			return mtcOptions{}, fmt.Errorf("MTC private distribution: %w", err)
		}
	}
	var public *mtcPublicDistributionOptions
	if source.Public != nil {
		if source.CACertificatePath == "" || !ca.config.CRL.IsEnabled() {
			return mtcOptions{}, errors.New("public MTC distribution requires a CA certificate and CRL")
		}
		issuer, parseErr := x509.ParseCertificate(caDER)
		if parseErr != nil || !hasPublicMTCCAExtension(issuer,
			source.Public.PrefixURL) {
			return mtcOptions{}, errors.New("public MTC CA certificate lacks its configured noncritical C2SP extension")
		}
		public, err = loadMTCPublicDistributionOptions(source.Public,
			password)
		if err != nil {
			return mtcOptions{}, fmt.Errorf("MTC public distribution: %w", err)
		}
	}
	var lifecycle *mtcLifecycleOptions
	if source.Lifecycle != nil {
		lifecycle, err = loadMTCLifecycleOptions(source,
			clientTLS, rootPool, password, distribution.readers)
		if err != nil {
			return mtcOptions{}, fmt.Errorf("MTC lifecycle validator: %w", err)
		}
		if ca.config.AuthorityConfig != nil {
			lifecycle.authorityID = ca.config.AuthorityConfig.AuthorityID
		}
	}
	var ldpOptions *mtcruntime.LDPIssuanceOptions
	if source.LDP != nil {
		baseURI, err := source.LDPBaseURIForLog(source.LogNumber)
		if err != nil {
			return mtcOptions{}, err
		}
		ldpOptions = &mtcruntime.LDPIssuanceOptions{
			ExperimentalOID:   source.LDP.ExperimentalOID,
			BaseURI:           baseURI,
			MaxExtensionBytes: source.LDP.MaxExtensionBytes,
		}
	}
	return mtcOptions{
		Runtime: mtcruntime.Options{
			JournalPath: source.JournalPath,
			ViewPath:    source.ViewPath,
			Trust: certificate.Trust{
				Mode:          certificate.TrustDirectKey,
				CAID:          source.CAID,
				MirrorID:      source.MirrorID,
				LogNumber:     source.LogNumber,
				CAPublic:      caPublic,
				MirrorPublic:  mirrorPublic,
				Revocation:    certificate.RevocationByPolicyNotRequired,
				MaxCRLBytes:   source.MaxCRLBytes,
				MaxCRLEntries: source.MaxCRLEntries,
				Limits:        certificate.DefaultLimits(),
			},
			Signer: signer,
			Guard:  transport.GuardClient{RPC: guardRPC},
			Mirror: transport.MirrorClient{
				RPC: mirrorRPC, Origin: origin, PublicKey: mirrorPublic,
			},
			MaxEntries:      source.MaxEntries,
			MaxBatch:        source.MaxBatch,
			LandmarkCadence: source.LandmarkCadence.Duration,
			MaxLifetime:     source.MaxLifetime.Duration,
			LDP:             ldpOptions,
		},
		ProvisionerID:             source.ProvisionerID,
		MaxOutstanding:            source.MaxOutstanding,
		CompletionPageSize:        source.CompletionPageSize,
		GroupPatterns:             source.GroupPatterns,
		CACertificateDER:          caDER,
		CertificateValidityMonths: source.CertificateValidityMonths,
		IssuerExpiry:              issuerExpiry,
		LandmarkRetry:             source.LandmarkCadence.Duration,
		WorkerInterval:            source.CheckpointInterval.Duration,
		LandmarkInterval:          source.LandmarkInterval.Duration,
		CompletionInterval:        source.CompletionInterval.Duration,
		MaxRetries:                source.MaxRetries,
		MaxPayloadBytes:           int(source.TransportMaxRequestBytes),
		Distribution:              distribution,
		Public:                    public,
		Lifecycle:                 lifecycle,
	}, nil
}

func hasPublicMTCCAExtension(certificate *x509.Certificate,
	prefixURL string,
) bool {
	return transport.HasC2SPPrefixURL(certificate, prefixURL)
}

func loadMTCDistributionOptions(source *config.MTCDistributionConfig,
	password []byte,
) (*mtcDistributionOptions, error) {
	if source == nil {
		return nil, errMTCServices
	}
	identity, err := loadMTCClientIdentity(source.ServerCert,
		source.ServerKey, password)
	if err != nil || !mtcLabServerUsage(identity.Leaf) {
		return nil, errors.New("MTC private distribution server identity is invalid")
	}
	host, _, err := net.SplitHostPort(source.Address)
	serverName := source.ServerName
	if serverName == "" {
		serverName = host
	}
	if err != nil || identity.Leaf.VerifyHostname(serverName) != nil ||
		time.Now().Before(identity.Leaf.NotBefore) ||
		time.Now().After(identity.Leaf.NotAfter) {
		return nil, errors.New("MTC private distribution certificate does not cover the listener")
	}
	rootPEM, err := readMTCFile(source.ClientRoot,
		4*certificate.DefaultLimits().MaxCertificateBytes)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("MTC private distribution has no client trust roots")
	}
	readers := make([][32]byte, 0, len(source.ReaderCerts))
	for _, readerPath := range source.ReaderCerts {
		fingerprint, err := mtcLabClientFingerprint(readerPath, roots)
		if err != nil {
			return nil, err
		}
		readers = append(readers, fingerprint)
	}
	return &mtcDistributionOptions{
		trustUpdateOrigin: source.TrustUpdateOrigin,
		address:           source.Address,
		tls: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{identity},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    roots,
		},
		readers: readers,
		limits: transport.DistributionLimits{
			MaxResponseBytes:   source.MaxResponseBytes,
			MaxConcurrent:      source.MaxConcurrent,
			MaxActiveLandmarks: source.MaxActiveLandmarks,
		},
		readHeaderTimeout: source.ReadHeaderTimeout.Duration,
		readTimeout:       source.ReadTimeout.Duration,
		writeTimeout:      source.WriteTimeout.Duration,
		idleTimeout:       source.IdleTimeout.Duration,
	}, nil
}

func mtcClientTLS(base *tls.Config, roots *x509.CertPool,
	identity tls.Certificate,
) *tls.Config {
	result := base.Clone()
	result.RootCAs = roots
	result.InsecureSkipVerify = false
	result.MinVersion = tls.VersionTLS13
	// Each private RPC verifies the hostname in its own HTTPS URL.
	result.ServerName = ""
	result.Certificates = []tls.Certificate{identity}
	result.GetClientCertificate = nil
	return result
}

func loadMTCClientIdentity(certPath, keyPath string,
	password []byte,
) (tls.Certificate, error) {
	maximum := 4 * certificate.DefaultLimits().MaxCertificateBytes
	encodedCert, err := readMTCFile(certPath, maximum)
	if err != nil {
		return tls.Certificate{}, err
	}
	encodedKey, err := readMTCFile(keyPath, maximum)
	if err != nil {
		return tls.Certificate{}, err
	}
	privateBlock, trailing := pem.Decode(encodedKey)
	if privateBlock == nil || privateBlock.Type != "ENCRYPTED PRIVATE KEY" ||
		len(bytes.TrimSpace(trailing)) != 0 || len(password) == 0 {
		return tls.Certificate{}, errors.New("MTC mTLS client key must be encrypted")
	}
	parsedKey, err := pemutil.ParseKey(encodedKey,
		pemutil.WithPassword(password))
	if err != nil {
		return tls.Certificate{}, err
	}
	signer, ok := parsedKey.(crypto.Signer)
	if !ok {
		return tls.Certificate{}, errors.New("MTC mTLS key cannot sign")
	}
	var chain [][]byte
	for len(bytes.TrimSpace(encodedCert)) != 0 {
		block, rest := pem.Decode(encodedCert)
		if block == nil || block.Type != "CERTIFICATE" ||
			len(block.Bytes) == 0 || len(chain) == 4 {
			return tls.Certificate{}, errors.New("invalid MTC mTLS certificate chain")
		}
		chain = append(chain, block.Bytes)
		encodedCert = rest
	}
	if len(chain) == 0 {
		return tls.Certificate{}, errors.New("MTC mTLS certificate is absent")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || keyutil.VerifyPair(leaf.PublicKey, signer) != nil {
		return tls.Certificate{}, errors.New("MTC mTLS certificate and key differ")
	}
	return tls.Certificate{Certificate: chain, PrivateKey: signer, Leaf: leaf}, nil
}

func readMTCFile(path string, maximum int) ([]byte, error) {
	if path == "" || maximum <= 0 {
		return nil, errMTCServices
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, int64(maximum)+1))
	if err != nil || len(data) == 0 || len(data) > maximum {
		return nil, errors.New("MTC file is empty or exceeds its limit")
	}
	return data, nil
}
