// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/server"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func budgetAuthorityConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.LoadConfiguration("testdata/ca.json")
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	cfg.DB = &db.Config{Type: "bbolt", DataSource: filepath.Join(dir, "ca.db")}
	return cfg
}

func budgetACMEAuthority(t *testing.T) (*CA, net.Listener, string) {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	listener := budgetListener(t)
	cfg.ACMEAddress = listener.Addr().String()
	cfg.ACMEPublicURL = "https://" + cfg.ACMEAddress
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.ACME{
		Type: "ACME",
		Name: "budget",
	})
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true))
	require.NoError(t, err)
	return instance, listener, cfg.ACMEPublicURL + "/acme/budget/directory"
}

func budgetListener(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	return listener
}

func serveBudgetListener(t *testing.T, instance *CA, srv *server.Server, listener net.Listener) *x509.CertPool {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- srv.Serve(listener) }()
	select {
	case <-srv.ServeReady():
		t.Cleanup(func() {
			if err := instance.Stop(); err != nil {
				t.Error(err)
			}
			if err := <-done; !errors.Is(err, http.ErrServerClosed) {
				t.Error(err)
			}
		})
	case err := <-done:
		t.Fatal(errors.Join(err, instance.Stop()))
	}
	roots := x509.NewCertPool()
	for _, root := range instance.auth.GetRootCertificates() {
		roots.AddCert(root)
	}
	return roots
}

// Only scheduling is controlled. The actual issuer key signs the original
// digest, and SoftCAS, the CA and bbolt perform their normal work.
type timedIssuer struct {
	crypto.Signer
	delay atomic.Int64
	calls atomic.Int32
}

func (s *timedIssuer) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if delay := time.Duration(s.delay.Load()); delay > 0 {
		s.calls.Add(1)
		time.Sleep(delay)
	}
	return s.Signer.Sign(random, digest, opts)
}

func TestSlowIssuerRequestBudget(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	listener := budgetListener(t)
	cfg.Address = listener.Addr().String()
	endpoint := "https://" + cfg.Address
	key, err := newACMEAccountKey("ES256")
	require.NoError(t, err)
	public := key.Public()
	cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.JWK{
		Type: "JWK",
		Name: "budget",
		Key:  &public,
	})
	issuer, err := pemutil.ReadCertificate(cfg.IntermediateCert)
	require.NoError(t, err)
	private, err := pemutil.Read(cfg.IntermediateKey, pemutil.WithPassword([]byte(cfg.Password)))
	require.NoError(t, err)
	signer := &timedIssuer{Signer: private.(crypto.Signer)}
	service, err := softcas.New(t.Context(), apiv1.Options{
		CertificateChain: []*x509.Certificate{issuer},
		Signer:           signer,
	})
	require.NoError(t, err)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithX509CAService(service))
	require.NoError(t, err)
	handler := instance.srv.Handler
	var requests atomic.Int32
	finished := make(chan struct{}, 2)
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sign" {
			requests.Add(1)
			defer func() {
				select {
				case finished <- struct{}{}:
				default:
				}
			}()
		}
		handler.ServeHTTP(w, r)
	})
	serveBudgetListener(t, instance, instance.srv, listener)
	client, err := NewClient(endpoint, WithNoDefaultIdentity(), WithRootFile(cfg.Root[0]))
	require.NoError(t, err)
	defer client.CloseIdleConnections()
	provision := &Provisioner{
		name:     "budget",
		kid:      key.KeyID,
		audience: endpoint + "/sign",
		jwk:      key,
	}
	issue := func(ctx context.Context) (*api.SignResponse, error) {
		_, subject, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		csr, err := getCSR(subject)
		require.NoError(t, err)
		token, err := provision.Token(csr.Subject.CommonName)
		require.NoError(t, err)
		return client.SignWithContext(ctx, &api.SignRequest{
			CsrPEM: api.CertificateRequest{CertificateRequest: csr},
			OTT:    token,
		})
	}
	store := instance.auth.GetDatabase().(*db.DB)
	certificateCount := func() int {
		rows, err := store.List([]byte("x509_certs"))
		require.NoError(t, err)
		return len(rows)
	}
	before := certificateCount()
	// Exercise the former 15 s failure boundary on the default CA listener.
	const delay = 16 * time.Second
	signer.delay.Store(int64(delay))
	started := time.Now()
	response, err := issue(t.Context())
	elapsed := time.Since(started)
	require.NoError(t, err)
	require.GreaterOrEqual(t, elapsed, delay)
	waitContextTestSignal(t, finished)
	leaf := response.ServerPEM.Certificate
	require.NoError(t, leaf.CheckSignatureFrom(issuer))
	stored, err := store.GetCertificate(leaf.SerialNumber.String())
	require.NoError(t, err)
	require.Equal(t, leaf.Raw, stored.Raw)
	require.Equal(t, before+1, certificateCount())
	require.Equal(t, int32(1), requests.Load())
	require.Equal(t, int32(1), signer.calls.Load())
	t.Logf("verified /sign and durable certificate: issuer delay=%s elapsed=%s", delay, elapsed)

	// The client deadline can win after the signer starts. A timeout cannot
	// be treated as proof of non-issuance and must not trigger a second POST.
	signer.delay.Store(int64(3 * time.Second))
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	started = time.Now()
	response, err = issue(ctx)
	elapsed = time.Since(started)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Nil(t, response)
	require.Equal(t, int32(2), signer.calls.Load())
	waitContextTestSignal(t, finished)
	require.Equal(t, int32(2), requests.Load())
	require.Equal(t, int32(2), signer.calls.Load())
	require.Equal(t, before+2, certificateCount())
	t.Logf("short client deadline elapsed=%s server completed=%s durable delta=1 requests=1", elapsed, time.Since(started))
}

func TestManagedListenerRestoresHeaderDeadline(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	listener := budgetListener(t)
	cfg.Address = listener.Addr().String()
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true))
	require.NoError(t, err)
	roots := serveBudgetListener(t, instance, instance.srv, listener)
	headerBudget := instance.srv.ReadHeaderTimeout
	require.Equal(t, 15*time.Second, headerBudget)
	require.Equal(t, 300*time.Second, instance.srv.WriteTimeout)
	// The CA sends CertificateRequest after processing ClientHello. Delay
	// the optional client response past the original header deadline.
	delay := headerBudget + time.Second
	var resumed time.Time
	dialer := tls.Dialer{Config: &tls.Config{
		RootCAs: roots, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			time.Sleep(delay)
			resumed = time.Now()
			return &tls.Certificate{}, nil
		},
	}}
	ctx, cancel := context.WithTimeout(t.Context(), defaultRequestTimeout)
	defer cancel()
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp4", cfg.Address)
	require.NoError(t, err)
	defer conn.Close()
	handshake := time.Since(start)
	require.False(t, resumed.IsZero())
	require.GreaterOrEqual(t, handshake, delay)
	// An incomplete HTTP header must be closed by the listener. The local
	// guard permits two header intervals but is far below the signing budget.
	require.NoError(t, conn.SetDeadline(time.Now().Add(2*headerBudget)))
	_, err = io.WriteString(conn, "GET /health HTTP/1.1\r\nHost: "+cfg.Address+"\r\n")
	require.NoError(t, err)
	var b [1]byte
	n, err := conn.Read(b[:])
	closed := time.Since(resumed)
	require.Zero(t, n)
	require.ErrorIs(t, err, io.EOF)
	require.GreaterOrEqual(t, closed, headerBudget)
	require.Less(t, closed, 2*headerBudget)
	t.Logf("managed TLS handshake=%s partial header closed after=%s budget=%s", handshake, closed, headerBudget)
}

func TestBootstrapRootRequestBudget(t *testing.T) {
	cfg := budgetAuthorityConfig(t)
	listener := budgetListener(t)
	cfg.Address = listener.Addr().String()
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true))
	require.NoError(t, err)
	root := instance.auth.GetRootCertificates()[0]
	digest := sha256.Sum256(root.Raw)
	fingerprint := hex.EncodeToString(digest[:])
	handler := instance.srv.Handler
	var requests atomic.Int32
	release := make(chan struct{})
	stopped := make(chan struct{})
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/root/") && requests.Add(1) == 1 {
			select {
			case <-r.Context().Done():
				close(stopped)
			case <-release:
			}
			return
		}
		handler.ServeHTTP(w, r)
	})
	serveBudgetListener(t, instance, instance.srv, listener)
	defer close(release)
	endpoint := "https://" + cfg.Address
	start := time.Now()
	timedOut, err := NewClient(endpoint, WithNoDefaultIdentity(), WithRootSHA256(fingerprint), WithTimeout(2*time.Second))
	require.Nil(t, timedOut)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	waitContextTestSignal(t, stopped)
	require.Equal(t, int32(1), requests.Load())
	t.Logf("bootstrap timed out after %s without retry", time.Since(start))
	client, err := NewClient(endpoint, WithNoDefaultIdentity(), WithRootSHA256(fingerprint))
	require.NoError(t, err)
	defer client.CloseIdleConnections()
	health, err := client.HealthWithContext(t.Context())
	require.NoError(t, err)
	require.Equal(t, "ok", health.Status)
	require.Equal(t, int32(2), requests.Load())
}

func TestAuxiliaryRequestBudgets(t *testing.T) {
	for _, scep := range []bool{false, true} {
		cfg := budgetAuthorityConfig(t)
		cfg.InsecureAddress = "127.0.0.1:0"
		cfg.MetricsAddress = "127.0.0.1:0"
		cfg.CRL = &config.CRLConfig{Enabled: true}
		want := 15 * time.Second
		if scep {
			cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.SCEP{
				Type: "SCEP",
				Name: "budget-scep",
			})
			want = 300 * time.Second
		}
		instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true))
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, instance.Stop()) })
		require.NotNil(t, instance.insecureSrv)
		require.Equal(t, want, instance.insecureSrv.WriteTimeout)
		require.NotNil(t, instance.metricsSrv)
		require.Equal(t, 15*time.Second, instance.metricsSrv.WriteTimeout)
		for _, srv := range []*server.Server{instance.insecureSrv, instance.metricsSrv} {
			require.Equal(t, 15*time.Second, srv.ReadHeaderTimeout)
			require.Equal(t, 15*time.Second, srv.ReadTimeout)
			require.Equal(t, 15*time.Second, srv.IdleTimeout)
		}
		t.Logf("SCEP=%t HTTP write=%s metrics write=%s", scep, want, instance.metricsSrv.WriteTimeout)
	}
}
