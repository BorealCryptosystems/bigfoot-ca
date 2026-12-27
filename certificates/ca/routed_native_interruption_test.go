// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

//go:build bigfoot_ra_faults

package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/racut"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

func TestRoutedSDKInterruption(t *testing.T) {
	exerciseNativeInterruption(t, "")
}

func TestRoutedCLIInterruption(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	exerciseNativeInterruption(t, binary)
}

// The probe cancels a real server request at a durable boundary. It neither
// replaces the signer/store nor fabricates a response. Each client is allowed
// exactly one POST; subsequent assertions read the local durable result.
func exerciseNativeInterruption(t *testing.T, binary string) {
	t.Helper()
	cfg := budgetAuthorityConfig(t)
	cfg.AuthorityConfig.Template = &config.ASN1DN{}
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer, private := transitionSignerWithKey(t, cfg)
	pairName, err := composite.MLDSA44Ed25519.Name()
	require.NoError(t, err)
	const slhName = "SLH-DSA-SHA2-128f"
	p := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.JWK)
	p.SignaturePolicy.AllowedProfiles = append(p.SignaturePolicy.AllowedProfiles, pairName, slhName)
	passwordPath := ""
	if binary != "" {
		passwordPath = prepareSelectionProvisioner(t, p, private)
	}
	issuer := makeTransitionIssuer(t, "interruption", cfg.InsecureAddress, false)
	f := transitionSite(t, issuer)
	guard := f.openTransition(t, cfg, nil)
	issuer.register(t, f.store)
	f.transitionRights(t, []transitionIssuer{issuer}, issuer.spec.CRLScope, decision.Rights{Issue: decision.Allow},
		decision.Algorithm{Name: "ML-DSA-65"}, decision.Algorithm{Name: pairName}, decision.Algorithm{Name: slhName})
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	var point atomic.Value
	point.Store(racut.Point(""))
	var posts, cuts atomic.Int64
	handler := instance.srv.Handler
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || !strings.HasSuffix(r.URL.Path, "/sign") {
			handler.ServeHTTP(w, r)
			return
		}
		posts.Add(1)
		ctx, cancel := context.WithCancel(r.Context())
		defer cancel()
		ctx = racut.With(ctx, func(at racut.Point) error {
			if at == point.Load().(racut.Point) {
				cuts.Add(1)
				cancel()
			}
			return nil
		})
		handler.ServeHTTP(w, r.WithContext(ctx))
	})
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	transport := newTransitionClient(t, cfg, roots, signer)
	client, err := NewClient("https://"+cfg.Address, WithTransport(transport.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	limits := composite.DERLimits{MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000}
	const subject = "interrupted.example"
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: subject}, DNSNames: []string{subject}}
	for _, profile := range []string{"ECDSA", "ML-DSA-65", pairName, slhName} {
		t.Run(profile, func(t *testing.T) {
			var der []byte
			send := client.SignWithContext
			switch profile {
			case pairName:
				key, err := composite.Generate(composite.MLDSA44Ed25519)
				require.NoError(t, err)
				defer key.Destroy()
				der, err = composite.CreateCertificateRequest(template, key, limits)
				require.NoError(t, err)
				send = func(ctx context.Context, req *api.SignRequest) (*api.SignResponse, error) {
					return client.SignCompositeWithLimit(ctx, req, 1<<20)
				}
			case slhName:
				algorithm, err := slhdsa.ProfileFor(slhdsa.SHA2_128f, slhdsa.Pure)
				require.NoError(t, err)
				key, err := slhdsa.GenerateKey(rand.Reader, algorithm)
				require.NoError(t, err)
				der, err = composite.CreateSLHCertificateRequest(template, key, limits)
				require.NoError(t, err)
				send = func(ctx context.Context, req *api.SignRequest) (*api.SignResponse, error) {
					return client.SignSLHWithLimit(ctx, req, 1<<20)
				}
			default:
				der, err = x509.CreateCertificateRequest(rand.Reader, template, transitionKey(t, profile == "ML-DSA-65"))
				require.NoError(t, err)
			}
			for _, boundary := range []racut.Point{racut.NativeAllocated, racut.NativeIssued} {
				t.Run(string(boundary), func(t *testing.T) {
					point.Store(boundary)
					beforePosts, beforeCuts := posts.Load(), cuts.Load()
					var reference string
					if binary == "" {
						request := &api.SignRequest{CsrPEM: api.NewCertificateRequest(&x509.CertificateRequest{Raw: der}),
							OTT: sdkSelectionToken(t, signer, subject, der, nil)}
						response, err := send(t.Context(), request)
						require.Nil(t, response)
						var interrupted *IssuanceError
						require.ErrorAs(t, err, &interrupted)
						var apiErr *errs.Error
						require.ErrorAs(t, err, &apiErr)
						require.Equal(t, http.StatusServiceUnavailable, apiErr.StatusCode())
						require.NotContains(t, err.Error(), request.OTT)
						require.Contains(t, err.Error(), "Do not resubmit")
						reference = interrupted.IssuanceID
					} else {
						reference = interruptedNativeCLI(t, binary, cfg, instance, issuer, passwordPath, der)
					}
					require.Equal(t, beforePosts+1, posts.Load(), "mutation was repeated")
					require.Equal(t, beforeCuts+1, cuts.Load(), "durable interruption was not reached exactly once")
					id, err := uuid.Parse(reference)
					require.NoError(t, err)
					require.NotEqual(t, uuid.Nil, id)
					reservation, err := f.store.Issuance(id)
					require.NoError(t, err)
					require.Equal(t, sha256.Sum256(der), reservation.Request.CSRHash)
					require.Equal(t, issuer.spec.Path, reservation.Request.Path)
					observation, err := guard.Observe(f.store, id)
					require.NoError(t, err)
					result, err := f.store.Receipt(id)
					if boundary == racut.NativeAllocated {
						require.Equal(t, registry.EffectReserved, observation.State)
						require.ErrorIs(t, err, registry.ErrMissing)
					} else {
						require.NoError(t, err)
						require.Equal(t, registry.EffectIssued, observation.State)
						require.Equal(t, registry.DeliveryPending, observation.Delivery)
						require.Equal(t, id, result.ID)
						require.NoError(t, composite.CheckMixedIssuer(result.Leaf, issuer.cert.Raw, limits))
						require.Equal(t, sha256.Sum256(result.Leaf), result.Fingerprint)
					}
				})
			}
			t.Run("independent request", func(t *testing.T) {
				point.Store(racut.Point(""))
				beforePosts := posts.Load()
				response, err := send(t.Context(), &api.SignRequest{
					CsrPEM: api.NewCertificateRequest(&x509.CertificateRequest{Raw: der}),
					OTT:    sdkSelectionToken(t, signer, subject, der, nil),
				})
				require.NoError(t, err)
				require.Equal(t, beforePosts+1, posts.Load())
				require.NoError(t, composite.CheckMixedIssuer(response.ServerPEM.Raw, issuer.cert.Raw, limits))
				stored, err := f.store.ByLeaf(response.ServerPEM.Raw)
				require.NoError(t, err)
				require.Equal(t, stored.ID.String(), response.IssuanceID)
			})
		})
	}
}

func interruptedNativeCLI(t *testing.T, binary string, cfg *config.Config, instance *CA,
	issuer transitionIssuer, passwordPath string, csr []byte,
) string {
	t.Helper()
	dir := t.TempDir()
	csrPath, certPath := filepath.Join(dir, "subject.csr"), filepath.Join(dir, "subject.crt")
	rootPath, anchorPath := filepath.Join(dir, "service-root.pem"), filepath.Join(dir, "issuer-root.pem")
	var roots []byte
	for _, root := range instance.auth.GetRootCertificates() {
		roots = append(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
	}
	require.NoError(t, os.WriteFile(rootPath, roots, 0600))
	require.NoError(t, os.WriteFile(anchorPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.parent.Raw}), 0600))
	require.NoError(t, os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), 0600))
	args := []string{"ca", "sign", "--ca-url=https://" + cfg.Address, "--root=" + rootPath, "--ca-root=" + anchorPath,
		"--provisioner=witness", "--provisioner-password-file=" + passwordPath, csrPath, certPath}
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, args...)
	command.Dir = dir
	command.Env = append(os.Environ(), "BIGFOOTPATH="+filepath.Join(dir, "bigfoot"), "STEPPATH="+filepath.Join(dir, "step"))
	output, err := command.CombinedOutput()
	require.Error(t, err)
	password, err := os.ReadFile(passwordPath)
	require.NoError(t, err)
	require.False(t, bytes.Contains(output, password), "credential leaked by CLI")
	clear(password)
	require.Contains(t, string(output), "Do not resubmit")
	match := regexp.MustCompile(`issuanceId=([0-9a-f-]{36})`).FindAllSubmatch(output, -1)
	require.Len(t, match, 1, "missing or ambiguous issuance diagnostic: %s", output)
	_, err = os.Stat(certPath)
	require.ErrorIs(t, err, os.ErrNotExist)
	return string(match[0][1])
}
