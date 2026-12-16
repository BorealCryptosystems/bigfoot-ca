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
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/cosign"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/guard"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/mirror"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

type mtcLabService struct {
	server             *http.Server
	listener           net.Listener
	publicServer       *http.Server
	publicListener     net.Listener
	publicDistribution *transport.PublicMirrorDistribution
	promotionInterval  time.Duration
	closeStore         func() error
	shutdown           time.Duration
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
		if service.publicDistribution == nil {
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
	switch cfg.Role {
	case "guard":
		store, openErr := guard.Open(cfg.GuardPath, valid.origin,
			cfg.MaxReservations)
		if openErr != nil {
			return nil, openErr
		}
		closeStore = store.Close
		handler, err = transport.NewGuardHandler(store, roles, valid.limits)
	case "mirror":
		var signer *cosign.Signer
		signer, err = mtcLabMirrorSigner(cfg.MirrorSigningKey,
			password, valid.mirrorName, valid.mirrorPublic)
		if err != nil {
			return nil, err
		}
		var replica *mirror.Replica
		replica, err = mirror.Open(cfg.MirrorLogPath,
			cfg.MirrorStatePath, valid.origin, valid.caName,
			valid.caPublic, signer, cfg.MaxEntries, cfg.MaxBatch)
		if err != nil {
			return nil, err
		}
		closeStore = replica.Close
		publicReplica = replica
		handler, err = transport.NewMirrorHandler(replica, roles,
			valid.limits)
	}
	if err != nil {
		_ = closeStore()
		return nil, err
	}
	listener, err := net.Listen("tcp", cfg.Address)
	if err != nil {
		_ = closeStore()
		return nil, err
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
		server:     server,
		listener:   listener,
		closeStore: closeStore,
		shutdown:   valid.shutdown,
	}
	if cfg.Public != nil {
		publicServer, publicListener, distribution, publicErr :=
			openPublicMirrorService(cfg.Public, valid.public,
				publicReplica, password)
		if publicErr != nil {
			_ = listener.Close()
			_ = closeStore()
			return nil, publicErr
		}
		service.publicServer = publicServer
		service.publicListener = publicListener
		service.publicDistribution = distribution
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
	identity, err := loadMTCClientIdentity(source.ServerCert,
		source.ServerKey, password)
	if err != nil || !mtcLabServerUsage(identity.Leaf) {
		return nil, nil, nil, errors.New("public MTC mirror server identity is invalid")
	}
	host, _, err := net.SplitHostPort(source.Address)
	serverName := source.ServerName
	if serverName == "" {
		serverName = host
	}
	if err != nil || identity.Leaf.VerifyHostname(serverName) != nil ||
		time.Now().Before(identity.Leaf.NotBefore) ||
		time.Now().After(identity.Leaf.NotAfter) {
		return nil, nil, nil, errors.New("public MTC mirror certificate does not cover the listener")
	}
	distribution, err := transport.NewPublicMirrorDistribution(replica,
		source.MaxResponseBytes, source.MaxConcurrent, valid.checkpointAge,
		prefix.Path)
	if err != nil {
		return nil, nil, nil, err
	}
	listener, err := net.Listen("tcp", source.Address)
	if err != nil {
		return nil, nil, nil, err
	}
	return &http.Server{
		Handler:           distribution.Handler(),
		ReadHeaderTimeout: valid.readHeader,
		ReadTimeout:       valid.read,
		WriteTimeout:      valid.write,
		IdleTimeout:       valid.idle,
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{identity},
			ClientAuth:   tls.NoClientCert,
		},
	}, listener, distribution, nil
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
) (*cosign.Signer, error) {
	encoded, err := readMTCFile(path, 4<<20)
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	block, rest := pem.Decode(encoded)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" ||
		len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("MTC mirror key must be encrypted PKCS#8")
	}
	key, err := pemutil.ParseKey(encoded, pemutil.WithPassword(password))
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok || keyutil.VerifyPair(expected, signer) != nil {
		return nil, errors.New("MTC mirror signing key differs from its public key")
	}
	return cosign.NewSigner(name, signer)
}
