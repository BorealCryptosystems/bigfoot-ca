// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/issuers"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner/decision"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/identity"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

type revocationClientFixture struct {
	client         transitionClient
	store          *registry.Store
	posts          *atomic.Int64
	renewPosts     *atomic.Int64
	issuancePosts  *atomic.Int64
	root           string
	holderRoot     string
	password       string
	config         *config.Config
	replyStatus    *atomic.Int64
	crlGets        *atomic.Int64
	crlCredentials *atomic.Bool
}

func newRevocationClientFixture(t *testing.T, allowRenewal ...bool) revocationClientFixture {
	return newRevocationProfileFixture(t, "", len(allowRenewal) == 1 && allowRenewal[0])
}

type revocationFixtureOptions struct {
	DenySelf          bool
	AllowRekey        bool
	X5C               bool
	X5CRoots          []byte
	UnboundX5C        bool
	CompositeIssuer   composite.Profile
	SigningContext    func(context.Context) (context.Context, context.CancelFunc)
	SubjectTemplate   *config.ASN1DN
	Publish           bool
	LoseResponse      bool
	TruncateResponse  bool
	PublicationTLS    bool
	LegacyPublication bool
	RedirectCRL       bool
}

func newRevocationProfileFixture(t *testing.T, subjectProfile string, allowRenewal bool, options ...revocationFixtureOptions) revocationClientFixture {
	t.Helper()
	var option revocationFixtureOptions
	if len(options) != 0 {
		require.Len(t, options, 1)
		option = options[0]
	}
	cfg := budgetAuthorityConfig(t)
	if option.SubjectTemplate != nil {
		cfg.AuthorityConfig.Template = option.SubjectTemplate
	}
	native, acme, public := budgetListener(t), budgetListener(t), budgetListener(t)
	cfg.Address = native.Addr().String()
	cfg.InsecureAddress = public.Addr().String()
	cfg.CRL = &config.CRLConfig{Enabled: true, CacheDuration: &provisioner.Duration{Duration: time.Hour}}
	cfg.CRL.GenerateOnRevoke = option.Publish
	require.Equal(t, boundProvisioner, enableBoundOrders(t, cfg, acme))
	signer, private := transitionSignerWithKey(t, cfg)
	prov := cfg.AuthorityConfig.Provisioners[len(cfg.AuthorityConfig.Provisioners)-1].(*provisioner.JWK)
	if subjectProfile != "" {
		cfg.AuthorityConfig.AuthorityID = uuid.NewString()
		cfg.AuthorityConfig.SLHProof = &config.SLHProofOptions{Enabled: true}
		if !slices.Contains(prov.SignaturePolicy.AllowedProfiles, subjectProfile) {
			prov.SignaturePolicy.AllowedProfiles = append(prov.SignaturePolicy.AllowedProfiles, subjectProfile)
		}
	}
	password := prepareSelectionProvisioner(t, prov, private)
	e := makeTransitionIssuer(t, "revocation-client", cfg.InsecureAddress, false)
	if option.CompositeIssuer != 0 {
		e = makeCompositeTransitionIssuer(t, "revocation-client", cfg.InsecureAddress, option.CompositeIssuer)
	}
	if option.PublicationTLS {
		e.url = "https://" + cfg.Address + "/crl/revocation-client"
	}
	if option.LegacyPublication {
		e.url = strings.TrimSuffix(e.url, "/revocation-client")
	}
	root := filepath.Join(t.TempDir(), "holder-root.pem")
	require.NoError(t, os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.parent.Raw}), 0600))
	cfg.Root = append(cfg.Root, root)
	const proofProvisioner = "routed-x5c"
	if option.X5C {
		proofRoots := option.X5CRoots
		if len(proofRoots) == 0 {
			proofRoots = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: e.parent.Raw})
		}
		cfg.AuthorityConfig.Provisioners = append(cfg.AuthorityConfig.Provisioners, &provisioner.X5C{
			ID:              proofProvisioner,
			Name:            "proof-witness",
			Type:            "X5C",
			Roots:           proofRoots,
			SignaturePolicy: &provisioner.SignaturePolicy{AllowedProfiles: []string{subjectProfile}},
		})
	}
	f := transitionSite(t, e)
	f.openTransition(t, cfg, nil)
	e.register(t, f.store)
	spec := registry.RevisionSpec{
		Issuers: []registry.IssuerSpec{e.spec},
		Bindings: []registry.IssuerBinding{
			{Protocol: registry.Native, Provisioner: transitionID, Fixed: e.spec.Path.Generation},
			{Protocol: registry.ACME, Provisioner: boundProvisioner, Fixed: e.spec.Path.Generation},
		},
	}
	rules := listenerRules(spec.Issuers)
	mask, ok := decision.ExtendedUsages([]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	require.True(t, ok)
	scope := decision.Scope{
		Generation: e.spec.Path.Generation,
		Signer:     e.spec.Profile, Protocol: decision.Native, Provisioner: transitionID, Population: "all",
		Subject: decision.Profile{Algorithm: e.spec.Profile, Usage: x509.KeyUsageDigitalSignature, Extended: mask},
	}
	if subjectProfile != "" {
		scope.Subject.Algorithm = decision.Algorithm{Name: subjectProfile}
	}
	rules.Certificates = []decision.Policy{{Scope: scope, Global: decision.Rights{Issue: decision.Allow}, CertificateSigning: decision.Permitted}}
	if allowRenewal {
		rules.Certificates[0].Global.Renew = decision.Allow
	}
	if option.AllowRekey {
		rules.Certificates[0].Global.Rekey = decision.Allow
	}
	if option.X5C && !option.UnboundX5C {
		spec.Bindings = append(spec.Bindings, registry.IssuerBinding{
			Protocol:    registry.Native,
			Provisioner: proofProvisioner,
			Fixed:       e.spec.Path.Generation,
		})
		proofScope := scope
		proofScope.Provisioner = proofProvisioner
		proofPolicy := rules.Certificates[0]
		proofPolicy.Scope = proofScope
		rules.Certificates = append(rules.Certificates, proofPolicy)
	}
	rules.Revocation = []authority.RevocationGrant{{Self: !option.DenySelf, Token: true,
		Policy: decision.Policy{Scope: scope, Global: decision.Rights{Revoke: decision.Allow, Issue: decision.Deny}},
	}}
	if option.X5C && !option.UnboundX5C {
		proofGrant := rules.Revocation[0]
		proofGrant.Policy.Scope.Provisioner = proofProvisioner
		rules.Revocation = append(rules.Revocation, proofGrant)
	}
	f.changeListener(t, spec, rules, []issuers.Source{e.source}, e.spec.CRLScope)
	instance, err := New(cfg, WithQuiet(true), WithLocalStoreInitialization(true), WithIssuerService(f.service))
	require.NoError(t, err)
	posts := new(atomic.Int64)
	renewPosts := new(atomic.Int64)
	issuancePosts := new(atomic.Int64)
	replyStatus := new(atomic.Int64)
	crlGets := new(atomic.Int64)
	crlCredentials := new(atomic.Bool)
	observeCRL := func(r *http.Request) {
		if r.Method == http.MethodGet && (r.URL.Path == "/crl" || strings.HasPrefix(r.URL.Path, "/crl/")) {
			crlGets.Add(1)
			if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.TLS != nil && len(r.TLS.PeerCertificates) != 0 {
				crlCredentials.Store(true)
			}
		}
	}
	handler := instance.srv.Handler
	instance.srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if option.SigningContext != nil && r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/sign") {
			ctx, cancel := option.SigningContext(r.Context())
			defer cancel()
			r = r.WithContext(ctx)
		}
		if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/sign") || strings.HasSuffix(r.URL.Path, "/renew") || strings.HasSuffix(r.URL.Path, "/rekey")) {
			issuancePosts.Add(1)
		}
		observeCRL(r)
		if option.RedirectCRL && strings.HasPrefix(r.URL.Path, "/crl/") {
			w = redirectCRLResponse{ResponseWriter: w, location: e.url + "/redirected"}
		}
		if r.Method == http.MethodPost && (r.URL.Path == "/revoke" || r.URL.Path == "/1.0/revoke") {
			posts.Add(1)
			if option.LoseResponse {
				capture := &lostRevocationResponse{ResponseWriter: w}
				handler.ServeHTTP(capture, r)
				replyStatus.Store(int64(capture.status))
				connection, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("failed to inject response loss")
					return
				}
				if err := connection.Close(); err != nil {
					t.Error("failed to close response-loss connection")
				}
				return
			}
			if option.TruncateResponse {
				capture := &truncatedRevocationResponse{ResponseWriter: w}
				handler.ServeHTTP(capture, r)
				replyStatus.Store(int64(capture.status))
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Error("failed to flush partial response")
					return
				}
				connection, _, err := http.NewResponseController(w).Hijack()
				if err != nil {
					t.Error("failed to inject partial response loss")
					return
				}
				if err := connection.Close(); err != nil {
					t.Error("failed to close partial response connection")
				}
				return
			}
		}
		if r.Method == http.MethodPost && (r.URL.Path == "/renew" || r.URL.Path == "/1.0/renew") {
			renewPosts.Add(1)
		}
		handler.ServeHTTP(w, r)
	})
	publicHandler := instance.insecureSrv.Handler
	instance.insecureSrv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observeCRL(r)
		if option.RedirectCRL && strings.HasPrefix(r.URL.Path, "/crl/") {
			w = redirectCRLResponse{ResponseWriter: w, location: e.url + "/redirected"}
		}
		publicHandler.ServeHTTP(w, r)
	})
	roots := serveBudgetListener(t, instance, instance.srv, native)
	serveBudgetListener(t, instance, instance.acmeSrv, acme)
	serveBudgetListener(t, instance, instance.insecureSrv, public)
	// Token generation pins one service root. The extra holder root belongs
	// to the server's mTLS client trust and is not part of this CLI input.
	serviceAnchor, err := pemutil.ReadCertificate(cfg.Root[0])
	require.NoError(t, err)
	trust := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serviceAnchor.Raw})
	serviceRoot := filepath.Join(t.TempDir(), "service-root.pem")
	require.NoError(t, os.WriteFile(serviceRoot, trust, 0600))
	return revocationClientFixture{
		client: newTransitionClient(t, cfg, roots, signer), store: f.store,
		posts: posts, renewPosts: renewPosts, issuancePosts: issuancePosts, root: serviceRoot, holderRoot: root, password: password,
		config:         cfg,
		replyStatus:    replyStatus,
		crlGets:        crlGets,
		crlCredentials: crlCredentials,
	}
}

func (f revocationClientFixture) token(t *testing.T, subject string) string {
	t.Helper()
	now := time.Now().Unix()
	payload, err := json.Marshal(map[string]any{
		"jti": uuid.NewString(), "iss": "witness", "sub": subject,
		"aud": "https://127.0.0.1/1.0/revoke", "iat": now, "nbf": now - 1, "exp": now + 120,
	})
	require.NoError(t, err)
	signed, err := f.client.signer.Sign(payload)
	require.NoError(t, err)
	value, err := signed.CompactSerialize()
	require.NoError(t, err)
	return value
}

func TestRoutedSDKRevocation(t *testing.T) {
	f := newRevocationClientFixture(t)
	for _, mode := range []string{"token", "token-id-only", "mtls"} {
		t.Run(mode, func(t *testing.T) {
			key := transitionKey(t, false)
			leaf := f.client.issueWithKey(t, mode+".example", key, uuid.Nil, http.StatusCreated)
			transport := f.client.http.Transport
			request := &api.RevokeRequest{
				IssuanceID: leaf.id.String(), Serial: leaf.cert.SerialNumber.String(), Passive: true, ReasonCode: 5,
			}
			if mode == "mtls" {
				transport = f.client.holder(t, leaf, key).http.Transport
			} else {
				request.OTT = f.token(t, leaf.id.String())
				if mode == "token-id-only" {
					request.Serial = ""
				}
			}
			client, err := NewClient(f.client.base, WithTransport(transport), WithTimeout(300*time.Second))
			require.NoError(t, err)
			before := f.posts.Load()
			response, err := client.RevokeWithContext(t.Context(), request, transport)
			require.Equal(t, before+1, f.posts.Load())
			require.NoError(t, err)
			raw, err := json.Marshal(response)
			require.NoError(t, err)
			var fields map[string]any
			require.NoError(t, json.Unmarshal(raw, &fields))
			require.Equal(t, "ok", fields["status"])
			require.Equal(t, leaf.id.String(), fields["issuanceId"])
			require.Equal(t, false, fields["published"])
			_, err = f.store.Revocation(leaf.id)
			require.NoError(t, err)
		})
	}
}

func TestRoutedSDKRevocationRefusals(t *testing.T) {
	f := newRevocationClientFixture(t)
	leaf := f.client.issue(t, "denied-revoke.example", false, uuid.Nil, http.StatusCreated)
	client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	for _, mode := range []string{"serial-mismatch", "foreign-subject", "missing-credential"} {
		t.Run(mode, func(t *testing.T) {
			request := &api.RevokeRequest{
				IssuanceID: leaf.id.String(), Serial: leaf.cert.SerialNumber.String(),
				Passive: true, OTT: f.token(t, leaf.id.String()),
			}
			want := http.StatusConflict
			switch mode {
			case "serial-mismatch":
				request.Serial = "1"
				require.NotEqual(t, "1", leaf.cert.SerialNumber.String())
			case "foreign-subject":
				request.OTT = f.token(t, uuid.NewString())
				want = http.StatusNotFound
			case "missing-credential":
				request.OTT = ""
				want = http.StatusUnauthorized
			}
			before := f.posts.Load()
			result, err := client.RevokeWithContext(t.Context(), request, nil)
			require.Equal(t, before+1, f.posts.Load())
			require.Nil(t, result)
			var status *errs.Error
			require.ErrorAs(t, err, &status)
			require.Equal(t, want, status.StatusCode())
			if request.OTT != "" {
				require.NotContains(t, err.Error(), request.OTT)
			}
			_, err = f.store.Revocation(leaf.id)
			require.ErrorIs(t, err, registry.ErrMissing)
		})
	}
}

func TestRoutedRevocationProtectsCAKey(t *testing.T) {
	f := newRevocationClientFixture(t)
	leaf := f.client.issue(t, "compromised.example", false, uuid.Nil, http.StatusCreated)
	key, err := identity.ParseSPKI(leaf.issuer.RawSubjectPublicKeyInfo)
	require.NoError(t, err)
	before, err := f.store.CAKeyStatus(key)
	require.NoError(t, err)
	require.False(t, before.Blocked)
	client, err := NewClient(f.client.base, WithTransport(f.client.http.Transport), WithTimeout(300*time.Second))
	require.NoError(t, err)
	request := &api.RevokeRequest{
		IssuanceID: leaf.id.String(), Serial: leaf.issuer.SerialNumber.String(),
		Passive: true, ReasonCode: 1, OTT: f.token(t, leaf.id.String()),
	}
	require.NotEqual(t, leaf.cert.SerialNumber.String(), request.Serial)
	result, err := client.RevokeWithContext(t.Context(), request, nil)
	var status *errs.Error
	require.ErrorAs(t, err, &status)
	require.Equal(t, http.StatusConflict, status.StatusCode())
	require.Nil(t, result)
	_, err = f.store.Revocation(leaf.id)
	require.ErrorIs(t, err, registry.ErrMissing)
	request.Serial = leaf.cert.SerialNumber.String()
	request.OTT = f.token(t, leaf.id.String())
	_, err = client.RevokeWithContext(t.Context(), request, nil)
	require.NoError(t, err)
	after, err := f.store.CAKeyStatus(key)
	require.NoError(t, err)
	require.Equal(t, before, after, "subject revocation must not block the issuer key")
}

func TestRoutedCLIRevocation(t *testing.T) {
	binary := os.Getenv("BIGFOOT_CLI_BIN")
	if binary == "" {
		t.Skip("requires the real CLI binary")
	}
	f := newRevocationClientFixture(t)
	for _, mode := range []string{"token", "automatic-token", "mtls", "wrong-reference", "invalid-reference", "repeated-reference"} {
		t.Run(mode, func(t *testing.T) {
			key := transitionKey(t, false)
			leaf := f.client.issueWithKey(t, mode+".example", key, uuid.Nil, http.StatusCreated)
			id := leaf.id.String()
			if mode == "wrong-reference" {
				id = uuid.NewString()
			}
			if mode == "invalid-reference" {
				id = "not-a-canonical-reference"
			}
			args := []string{"ca", "revoke", "--ca-url=" + f.client.base, "--root=" + f.root,
				"--issuance-id=" + id, "--reasonCode=CessationOfOperation"}
			if mode == "repeated-reference" {
				args = append(args, "--issuance-id="+id)
			}
			if mode == "mtls" {
				cert := filepath.Join(t.TempDir(), "holder.pem")
				private := filepath.Join(t.TempDir(), "holder.key")
				chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.cert.Raw})
				chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.issuer.Raw})...)
				require.NoError(t, os.WriteFile(cert, chain, 0600))
				_, err := pemutil.Serialize(key, pemutil.ToFile(private, 0600))
				require.NoError(t, err)
				args = append(args, "--cert="+cert, "--key="+private)
			} else if mode == "automatic-token" {
				args = append(args, "--provisioner=witness", "--provisioner-password-file="+f.password, leaf.cert.SerialNumber.String())
			} else {
				args = append(args, "--token="+f.token(t, id), leaf.cert.SerialNumber.String())
			}
			ctx, cancel := context.WithTimeout(t.Context(), 300*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, binary, args...)
			before := f.posts.Load()
			output, err := command.CombinedOutput()
			secret, readErr := os.ReadFile(f.password)
			require.NoError(t, readErr)
			diagnostic := strings.ReplaceAll(string(output), string(secret), "[redacted]")
			clear(secret)
			diagnostic = regexp.MustCompile(`eyJ[A-Za-z0-9_.-]+`).ReplaceAllString(diagnostic, "[redacted]")
			require.NoError(t, ctx.Err())
			if mode == "invalid-reference" || mode == "repeated-reference" {
				require.Error(t, err)
				require.Equal(t, before, f.posts.Load(), "invalid selector reached the server")
				_, err = f.store.Revocation(leaf.id)
				require.ErrorIs(t, err, registry.ErrMissing)
				return
			}
			require.Equal(t, before+1, f.posts.Load(), "CLI: %s", diagnostic)
			if mode == "wrong-reference" {
				require.Error(t, err)
				require.Contains(t, string(output), "HTTP 404")
				_, err = f.store.Revocation(leaf.id)
				require.ErrorIs(t, err, registry.ErrMissing)
			} else {
				require.NoError(t, err, diagnostic)
				require.Contains(t, string(output), "Issuance "+id+". Server reports CRL publication: false.")
				require.Contains(t, string(output), "Revocation recorded for serial "+leaf.cert.SerialNumber.String())
				_, err = f.store.Revocation(leaf.id)
				require.NoError(t, err)
			}
		})
	}
}
