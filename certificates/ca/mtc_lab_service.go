// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms"
	kmsapi "github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/uri"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type mtcLabService struct {
	server             *http.Server
	listener           net.Listener
	publicServer       *http.Server
	publicListener     net.Listener
	publicDistribution interface {
		Promote(context.Context) error
	}
	fencedPublic      bool
	promotionInterval time.Duration
	closeStore        func() error
	shutdown          time.Duration
}

// RunMTCService runs one private MTC guard or mirror process. Laboratory mode
// confines the listener to loopback; other configurations may bind a nonlocal
// address with mutual TLS. The service owns its durable store until the HTTPS
// server has stopped accepting requests.
func RunMTCService(ctx context.Context, path string,
	password []byte,
) error {
	if ctx == nil || ctx.Err() != nil || len(password) == 0 {
		return errors.New("MTC service requires a context and key password")
	}
	cfg, err := loadMTCLabConfig(path)
	if err != nil {
		return err
	}
	service, err := openMTCLabService(cfg, password)
	if err != nil {
		return err
	}
	return service.run(ctx)
}

func (service *mtcLabService) run(ctx context.Context) error {
	serverCount := 1
	results := make(chan error, 2)
	go func() {
		results <- service.server.Serve(tls.NewListener(service.listener,
			service.server.TLSConfig))
	}()
	if service.publicServer != nil {
		serverCount++
		go func() {
			results <- service.publicServer.Serve(tls.NewListener(
				service.publicListener, service.publicServer.TLSConfig))
		}()
	}
	promotionContext, cancelPromotion := context.WithCancel(ctx)
	promotionDone := make(chan struct{})
	go func() {
		defer close(promotionDone)
		if service.publicDistribution == nil || service.fencedPublic {
			return
		}
		ticker := time.NewTicker(service.promotionInterval)
		defer ticker.Stop()
		for {
			if err := service.publicDistribution.Promote(promotionContext); err != nil &&
				promotionContext.Err() == nil {
				log.Printf("public MTC mirror promotion failed: %v", err)
			}
			select {
			case <-promotionContext.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-results:
		serverCount--
	}
	cancelPromotion()
	shutdownContext, cancelShutdown := context.WithTimeout(context.Background(),
		service.shutdown)
	defer cancelShutdown()
	shutdownErr := service.server.Shutdown(shutdownContext)
	if service.publicServer != nil {
		shutdownErr = errors.Join(shutdownErr,
			service.publicServer.Shutdown(shutdownContext))
	}
	if shutdownErr != nil {
		// An active handler can still own the store after a timed-out drain.
		return fmt.Errorf("MTC service shutdown incomplete: %w", shutdownErr)
	}
	for range serverCount {
		select {
		case err := <-results:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				serveErr = errors.Join(serveErr, err)
			}
		case <-shutdownContext.Done():
			return fmt.Errorf("MTC service did not drain: %w", shutdownContext.Err())
		}
	}
	<-promotionDone
	closeErr := service.closeStore()
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return errors.Join(serveErr, closeErr)
	}
	return closeErr
}

// RunMTCLaboratoryService is a compatibility alias for RunMTCService.
func RunMTCLaboratoryService(ctx context.Context, path string,
	password []byte,
) error {
	return RunMTCService(ctx, path, password)
}

func openMTCLabService(cfg mtcLabConfig,
	password []byte,
) (*mtcLabService, error) {
	valid, err := cfg.validate()
	if err != nil || len(password) == 0 {
		return nil, errors.New("invalid MTC service configuration")
	}
	serverIdentity, err := loadMTCClientIdentity(cfg.ServerCert,
		cfg.ServerKey, password)
	if err != nil {
		return nil, err
	}
	if !mtcLabServerUsage(serverIdentity.Leaf) {
		return nil, errors.New("MTC service certificate cannot authenticate a server")
	}
	host, _, _ := net.SplitHostPort(cfg.Address)
	serverName := cfg.ServerName
	if serverName == "" {
		serverName = host
	}
	if serverIdentity.Leaf.VerifyHostname(serverName) != nil ||
		time.Now().Before(serverIdentity.Leaf.NotBefore) ||
		time.Now().After(serverIdentity.Leaf.NotAfter) {
		return nil, errors.New("MTC service certificate does not cover the listener")
	}
	encodedRoot, err := readMTCFile(cfg.ClientRoot, 4<<20)
	if err != nil {
		return nil, err
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(encodedRoot) {
		return nil, errors.New("MTC service has no client trust roots")
	}
	guardFingerprint, err := mtcLabClientFingerprint(cfg.GuardClientCert,
		clientRoots)
	if err != nil {
		return nil, err
	}
	mirrorFingerprint, err := mtcLabClientFingerprint(cfg.MirrorClientCert,
		clientRoots)
	if err != nil {
		return nil, err
	}
	roles := transport.RoleFingerprints{
		Guard:  guardFingerprint,
		Mirror: mirrorFingerprint,
	}
	if roles.Guard == roles.Mirror {
		return nil, errors.New("MTC service client roles share a certificate")
	}
	var handler http.Handler
	var closeStore func() error
	var publicReplica *mirror.Replica
	var publicServer *http.Server
	var publicListener net.Listener
	var publicDistribution *transport.PublicMirrorDistribution
	var familyPublic *transport.PublicMirrorFamilyDistribution
	switch cfg.Role {
	case "guard":
		if cfg.LastLogNumber != 0 {
			openFamily := guard.OpenFamily
			if cfg.FencedProtocol {
				openFamily = guard.OpenFencedFamily
			}
			family, openErr := openFamily(cfg.GuardPath, valid.origin, cfg.LastLogNumber, cfg.MaxEntries, cfg.MaxReservations)
			if openErr != nil {
				return nil, openErr
			}
			closeStore = family.Close
			if cfg.FencedProtocol {
				handler, err = transport.NewFencedGuardFamilyHandler(family, roles, valid.limits)
			} else {
				handler, err = transport.NewGuardFamilyHandler(family, roles, valid.limits)
			}
			break
		}
		store, openErr := guard.Open(cfg.GuardPath, valid.origin,
			cfg.MaxReservations)
		if openErr != nil {
			return nil, openErr
		}
		closeStore = store.Close
		if cfg.FencedProtocol {
			handler, err = transport.NewFencedGuardHandler(store, roles,
				valid.limits)
		} else {
			handler, err = transport.NewGuardHandler(store, roles,
				valid.limits)
		}
	case "mirror":
		var signer *cosign.Signer
		var closeSigner func() error
		signer, closeSigner, err = mtcLabMirrorSigner(cfg.MirrorSigningKey,
			password, valid.mirrorName, valid.mirrorPublic)
		if err != nil {
			return nil, err
		}
		if cfg.LastLogNumber != 0 {
			openFamily := mirror.OpenFamily
			if cfg.FencedProtocol {
				openFamily = mirror.OpenFencedFamily
			}
			family, openErr := openFamily(cfg.MirrorLogPath, cfg.MirrorStatePath,
				valid.origin, valid.caName, valid.caPublic, signer,
				cfg.LastLogNumber, cfg.MaxEntries, cfg.MaxBatch)
			if openErr != nil {
				if closeSigner != nil {
					openErr = errors.Join(openErr, closeSigner())
				}
				return nil, openErr
			}
			closeStore = func() error {
				storeErr := family.Close()
				if closeSigner != nil {
					return errors.Join(storeErr, closeSigner())
				}
				return storeErr
			}
			if cfg.Public != nil {
				publicServer, publicListener, familyPublic, err = openPublicMirrorFamilyService(
					cfg.Public, valid.public, family, password)
			}
			if err == nil {
				if cfg.FencedProtocol && familyPublic != nil {
					handler, err = transport.NewFencedMirrorFamilyHandler(family, roles, valid.limits, familyPublic)
				} else if cfg.FencedProtocol {
					handler, err = transport.NewFencedMirrorFamilyHandler(family, roles, valid.limits)
				} else {
					handler, err = transport.NewMirrorFamilyHandler(family, roles, valid.limits)
				}
			}
			break
		}
		var replica *mirror.Replica
		replica, err = mirror.Open(cfg.MirrorLogPath,
			cfg.MirrorStatePath, valid.origin, valid.caName,
			valid.caPublic, signer, cfg.MaxEntries, cfg.MaxBatch)
		if err != nil {
			if closeSigner != nil {
				err = errors.Join(err, closeSigner())
			}
			return nil, err
		}
		closeStore = func() error {
			storeErr := replica.Close()
			if closeSigner != nil {
				return errors.Join(storeErr, closeSigner())
			}
			return storeErr
		}
		publicReplica = replica
		if cfg.FencedProtocol {
			if cfg.Public != nil {
				publicServer, publicListener, publicDistribution, err =
					openPublicMirrorService(cfg.Public, valid.public,
						replica, password)
				if err != nil {
					return nil, errors.Join(err, closeStore())
				}
				handler, err = transport.NewFencedMirrorHandler(replica,
					roles, valid.limits, publicDistribution)
			} else {
				handler, err = transport.NewFencedMirrorHandler(replica,
					roles, valid.limits)
			}
		} else {
			handler, err = transport.NewMirrorHandler(replica, roles,
				valid.limits)
		}
	}
	if err != nil {
		if publicListener != nil {
			err = errors.Join(err, publicListener.Close())
		}
		return nil, errors.Join(err, closeStore())
	}
	listener, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		if publicListener != nil {
			err = errors.Join(err, publicListener.Close())
		}
		return nil, errors.Join(err, closeStore())
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: valid.readHeader,
		ReadTimeout:       valid.read,
		WriteTimeout:      valid.write,
		IdleTimeout:       valid.idle,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{serverIdentity},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientRoots,
		},
	}
	service := &mtcLabService{
		server:       server,
		listener:     listener,
		closeStore:   closeStore,
		shutdown:     valid.shutdown,
		fencedPublic: cfg.FencedProtocol && cfg.Public != nil,
	}
	if cfg.Public != nil {
		if publicDistribution == nil && familyPublic == nil {
			var publicErr error
			publicServer, publicListener, publicDistribution, publicErr =
				openPublicMirrorService(cfg.Public, valid.public,
					publicReplica, password)
			if publicErr != nil {
				return nil, errors.Join(publicErr, listener.Close(), closeStore())
			}
		}
		service.publicServer = publicServer
		service.publicListener = publicListener
		if familyPublic != nil {
			service.publicDistribution = familyPublic
		} else {
			service.publicDistribution = publicDistribution
		}
		service.promotionInterval = valid.public.interval
	}
	return service, nil
}

func openPublicMirrorService(source *mtcMirrorPublicConfig,
	valid *mtcPublicValidated, replica *mirror.Replica, password []byte,
) (*http.Server, net.Listener, *transport.PublicMirrorDistribution, error) {
	if source == nil || valid == nil || replica == nil {
		return nil, nil, nil, errors.New("public MTC mirror configuration is unavailable")
	}
	prefix, err := url.Parse(source.PrefixURL)
	if err != nil || prefix.Scheme != "https" || prefix.Host == "" {
		return nil, nil, nil, errors.New("public MTC mirror prefix URL is invalid")
	}
	distribution, err := transport.NewPublicMirrorDistribution(replica,
		source.MaxResponseBytes, source.MaxConcurrent, valid.checkpointAge,
		prefix.Path)
	if err != nil {
		return nil, nil, nil, err
	}
	server, listener, err := openPublicMirrorHTTP(source, valid, distribution.Handler(), password)
	return server, listener, distribution, err
}

func openPublicMirrorFamilyService(source *mtcMirrorPublicConfig,
	valid *mtcPublicValidated, family *mirror.Family, password []byte,
) (*http.Server, net.Listener, *transport.PublicMirrorFamilyDistribution, error) {
	if source == nil || valid == nil || family == nil {
		return nil, nil, nil, errors.New("public MTC mirror family configuration is unavailable")
	}
	prefix, err := url.Parse(source.PrefixURL)
	if err != nil || prefix.Scheme != "https" || prefix.Host == "" {
		return nil, nil, nil, errors.New("public MTC mirror prefix URL is invalid")
	}
	distribution, err := transport.NewPublicMirrorFamilyDistribution(family,
		source.MaxResponseBytes, source.MaxConcurrent, valid.checkpointAge, prefix.Path)
	if err != nil {
		return nil, nil, nil, err
	}
	server, listener, err := openPublicMirrorHTTP(source, valid, distribution.Handler(), password)
	return server, listener, distribution, err
}

func openPublicMirrorHTTP(source *mtcMirrorPublicConfig, valid *mtcPublicValidated,
	handler http.Handler, password []byte,
) (*http.Server, net.Listener, error) {
	identity, err := loadMTCClientIdentity(source.ServerCert,
		source.ServerKey, password)
	if err != nil || !mtcLabServerUsage(identity.Leaf) {
		return nil, nil, errors.New("public MTC mirror server identity is invalid")
	}
	host, _, err := net.SplitHostPort(source.Address)
	serverName := source.ServerName
	if serverName == "" {
		serverName = host
	}
	if err != nil || identity.Leaf.VerifyHostname(serverName) != nil ||
		time.Now().Before(identity.Leaf.NotBefore) ||
		time.Now().After(identity.Leaf.NotAfter) {
		return nil, nil, errors.New("public MTC mirror certificate does not cover the listener")
	}
	listener, err := net.Listen("tcp", source.Address)
	if err != nil {
		return nil, nil, err
	}
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: valid.readHeader,
		ReadTimeout:       valid.read,
		WriteTimeout:      valid.write,
		IdleTimeout:       valid.idle,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{identity},
			ClientAuth:   tls.NoClientCert,
		},
	}, listener, nil
}

func mtcLabServerUsage(cert *x509.Certificate) bool {
	if cert == nil || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageServerAuth {
			return true
		}
	}
	return false
}

func mtcLabMirrorSigner(path string, password []byte, name string,
	expected crypto.PublicKey,
) (*cosign.Signer, func() error, error) {
	if len(path) >= len("pkcs11:") &&
		strings.EqualFold(path[:len("pkcs11:")], "pkcs11:") {
		public, ok := expected.(*mldsa.PublicKey)
		if !ok || public == nil || public.Parameters().String() != "ML-DSA-44" {
			return nil, nil, errors.New("MTC mirror requires an ML-DSA-44 public key")
		}
		parsed, err := uri.ParseWithScheme(string(kmsapi.PKCS11), path)
		if err != nil || parsed.Has("pin-value") ||
			!filepath.IsAbs(parsed.Get("pin-source")) ||
			!filepath.IsAbs(parsed.Get("module-path")) ||
			parsed.Get("module-sha256") == "" ||
			len(parsed.GetEncoded("id")) == 0 || parsed.Get("object") == "" {
			return nil, nil, errors.New("MTC mirror PKCS #11 URI requires an absolute PIN source, pinned module, ID and label")
		}
		if timeout, timeoutErr := time.ParseDuration(parsed.Get("sign-timeout")); timeoutErr != nil || timeout <= 0 {
			return nil, nil, errors.New("MTC mirror PKCS #11 URI requires a positive sign-timeout")
		}
		manager, err := pkcs11.New(context.Background(), kmsapi.Options{URI: path})
		if err != nil {
			return nil, nil, err
		}
		closeManager := func() error {
			if err := manager.Close(); err != nil {
				return errors.New("MTC mirror PKCS #11 close failed")
			}
			return nil
		}
		signer, err := kms.CreateSignerForPublicKey(manager,
			&kmsapi.CreateSignerRequest{
				SigningKey: path, SignatureProfile: "ML-DSA-44",
			}, public)
		if err != nil {
			return nil, nil, errors.Join(err, closeManager())
		}
		cosigner, err := cosign.NewSigner(name, signer)
		if err != nil {
			return nil, nil, errors.Join(err, closeManager())
		}
		return cosigner, closeManager, nil
	}
	encoded, err := readMTCFile(path, 4<<20)
	if err != nil {
		return nil, nil, err
	}
	defer clear(encoded)
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("MTC mirror key must be encrypted PKCS#8")
	}
	key, err := pemutil.ParseKey(encoded, pemutil.WithPassword(password))
	if err != nil {
		return nil, nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok || keyutil.VerifyPair(expected, signer) != nil {
		return nil, nil, errors.New("MTC mirror signing key differs from its public key")
	}
	cosigner, err := cosign.NewSigner(name, signer)
	return cosigner, nil, err
}
