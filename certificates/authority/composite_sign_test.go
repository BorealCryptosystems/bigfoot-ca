package authority

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/config"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/internal/constraints"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/softcas"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	gojose "github.com/go-jose/go-jose/v4"
)

type compositeRenewTestSigner struct {
	key *composite.PrivateKey
	alg gojose.SignatureAlgorithm
}

func (signer compositeRenewTestSigner) Public() *gojose.JSONWebKey { return nil }
func (signer compositeRenewTestSigner) Algs() []gojose.SignatureAlgorithm {
	return []gojose.SignatureAlgorithm{signer.alg}
}
func (signer compositeRenewTestSigner) SignPayload(payload []byte, alg gojose.SignatureAlgorithm) ([]byte, error) {
	if alg != signer.alg {
		return nil, errors.New("wrong composite test algorithm")
	}
	return signer.key.Sign(payload, nil)
}

func TestSignCompositeWithContext(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("composite issuance requires Go 1.27")
	}
	for _, profile := range []composite.Profile{
		composite.MLDSA44Ed25519,
		composite.MLDSA65P256,
		composite.MLDSA87P384,
	} {
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			a := testAuthority(t)
			a.config.AuthorityConfig.X509Profile = name
			password := make([]byte, 32)
			if _, err := rand.Read(password); err != nil {
				t.Fatal(err)
			}
			defer clear(password)
			limits := composite.DERLimits{MaxBytes: 1 << 20, MaxDepth: 32, MaxElements: 10000}
			path := filepath.Join(t.TempDir(), "issuer.key")
			spki, err := localkey.CreateEncrypted(path, profile, password)
			if err != nil {
				t.Fatal(err)
			}
			issuerKey, err := localkey.OpenEncrypted(path, profile, spki, password)
			if err != nil {
				t.Fatal(err)
			}
			rootDER, err := issuerKey.CreateCertificate(&x509.Certificate{
				SerialNumber: big.NewInt(1),
				Subject:      pkix.Name{CommonName: "composite root"},
				NotBefore:    time.Now().Add(-time.Minute),
				NotAfter:     time.Now().Add(48 * time.Hour),
				IsCA:         true, BasicConstraintsValid: true,
				KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, issuerKey.PublicKey(), limits)
			if err != nil {
				t.Fatal(err)
			}
			root, err := casapi.ParseCompositeCertificate(rootDER, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			service, err := softcas.New(context.Background(), casapi.Options{
				CompositeCertificateChain: []casapi.X509Certificate{root},
				CompositeSigner:           issuerKey, CompositeDERLimits: limits,
			})
			if err != nil {
				t.Fatal(err)
			}
			a.x509CAService = service
			a.intermediateX509Certs, err = compositeConstraintCertificates([]casapi.X509Certificate{root})
			if err != nil {
				t.Fatal(err)
			}
			a.constraintsEngine = constraints.New(a.intermediateX509Certs...)
			if err := a.db.Shutdown(); err != nil {
				t.Fatal(err)
			}
			store, err := db.New(&db.Config{
				Type: "bbolt", DataSource: filepath.Join(t.TempDir(), "step.db"),
			})
			if err != nil {
				t.Fatal(err)
			}
			defer store.Shutdown()
			a.db = store
			key, err := jose.ReadKey("testdata/secrets/step_cli_key_priv.jwk", jose.WithPassword([]byte("pass")))
			if err != nil {
				t.Fatal(err)
			}
			ott, err := generateToken("smallstep test", "step-cli", testAudiences.Sign[0],
				[]string{"test.smallstep.com"}, time.Now(), key)
			if err != nil {
				t.Fatal(err)
			}
			ctx := provisioner.NewContextWithMethod(context.Background(), provisioner.SignMethod)
			signOptions, err := a.Authorize(ctx, ott)
			if err != nil {
				t.Fatal(err)
			}
			subjectKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			csrDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject:  pkix.Name{CommonName: "smallstep test"},
				DNSNames: []string{"test.smallstep.com"},
			}, subjectKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := casapi.ParseCompositeRequest(csrDER, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.SignCompositeWithContext(ctx, casapi.X509Request{},
				provisioner.SignOptions{}, signOptions...); err == nil {
				t.Fatal("missing composite CSR accepted")
			}
			if _, err := a.SignCompositeWithContext(ctx, csr,
				provisioner.SignOptions{}); err == nil {
				t.Fatal("missing provisioner accepted")
			}
			// The fixture still trusts the unrelated default authority.
			if _, err := a.SignCompositeWithContext(ctx, csr, provisioner.SignOptions{}, signOptions...); err == nil {
				t.Fatal("issuer outside the configured trust anchors accepted")
			}
			rootProjection, err := x509.ParseCertificate(rootDER)
			if err != nil {
				t.Fatal(err)
			}
			a.rootX509Certs = []*x509.Certificate{rootProjection}
			stale := append([]provisioner.SignOption(nil), signOptions...)
			replaced := false
			for i, option := range stale {
				if p, ok := option.(*provisioner.JWK); ok {
					copy := *p
					stale[i] = &copy
					replaced = true
				}
			}
			if !replaced {
				t.Fatal("expected a JWK provisioner")
			}
			if _, err := a.SignCompositeWithContext(ctx, csr, provisioner.SignOptions{}, stale...); err == nil {
				t.Fatal("inactive provisioner with the correct ID accepted")
			}
			chain, err := a.SignCompositeWithContext(ctx, csr,
				provisioner.SignOptions{}, signOptions...)
			if err != nil {
				t.Fatal(err)
			}
			if len(chain) != 2 || !bytes.Equal(chain[1].RawDER(), rootDER) {
				t.Fatal("issuer chain lost")
			}
			issued, err := chain[0].Composite()
			if err != nil || issued.VerifySignature(issuerKey.PublicKey()) != nil {
				t.Fatalf("composite signature invalid: %v", err)
			}
			projection, err := x509.ParseCertificate(issued.RawDER())
			if err != nil || len(projection.DNSNames) != 1 || projection.DNSNames[0] != "test.smallstep.com" {
				t.Fatalf("issued metadata invalid: %v", err)
			}
			loaded, err := store.(db.CompositeCertificateStorer).GetCompositeCertificate(
				projection.SerialNumber.String(), profile, limits,
			)
			if err != nil || !bytes.Equal(loaded.RawDER(), issued.RawDER()) {
				t.Fatalf("composite DER persistence: %v", err)
			}
			algorithm, err := jose.CompositeSignatureAlgorithm(profile)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := gojose.NewSigner(gojose.SigningKey{
				Algorithm: algorithm,
				Key:       compositeRenewTestSigner{key: subjectKey, alg: algorithm},
			}, new(gojose.SignerOptions).WithHeader(gojose.HeaderKey(jose.X5cInsecureKey),
				[]string{base64.StdEncoding.EncodeToString(issued.RawDER())}))
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC()
			makeToken := func(id string, csrDER ...[]byte) string {
				t.Helper()
				claims := compositeRenewClaims{
					Claims: jose.Claims{
						ID: id, Subject: projection.Subject.CommonName,
						Issuer:    "step-ca-client/1.0",
						Audience:  []string{a.config.GetAudiences().Renew[0]},
						IssuedAt:  jose.NewNumericDate(now),
						NotBefore: jose.NewNumericDate(now.Add(-time.Second)),
						Expiry:    jose.NewNumericDate(now.Add(time.Minute)),
					},
					Operation: "renew",
				}
				if len(csrDER) != 0 {
					digest := sha256.Sum256(csrDER[0])
					claims.Operation = "rekey"
					claims.CSRHash = base64.RawURLEncoding.EncodeToString(digest[:])
					claims.Audience = a.config.Audience("/1.0/rekey")[:1]
				}
				payload, err := json.Marshal(claims)
				if err != nil {
					t.Fatal(err)
				}
				signed, err := signer.Sign(payload)
				if err != nil {
					t.Fatal(err)
				}
				token, err := signed.CompactSerialize()
				if err != nil {
					t.Fatal(err)
				}
				return token
			}
			token := makeToken("composite-renew-proof")
			var tokenClaims jose.Claims
			_, directPathErr := composite.VerifyChainWithoutRevocation(rootDER,
				[][]byte{issued.RawDER()}, composite.ChainOptions{
					Time:            projection.NotAfter.Add(-time.Minute),
					Purpose:         x509.ExtKeyUsageClientAuth,
					DERLimits:       issuerDERLimits,
					MaxCertificates: maxCompositeIssuerCertificates,
					MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
				})
			if directPathErr != nil {
				t.Fatalf("signed renewal path rejected, eku=%v: %v",
					projection.ExtKeyUsage, directPathErr)
			}
			if _, err := jose.ParseCompositeX5cInsecure(token, profile,
				[][]byte{rootDER}, composite.ChainOptions{
					DERLimits:       issuerDERLimits,
					MaxCertificates: maxCompositeIssuerCertificates,
					MaxCRLs:         1, MaxPolicyWork: 10000, MaxNameWork: 10000,
				}, &tokenClaims); err != nil {
				t.Fatalf("composite token path: %v", err)
			}
			renewContext := provisioner.NewContextWithMethod(ctx, provisioner.RenewMethod)
			tokenParts := strings.Split(token, ".")
			altered := []byte(tokenParts[2])
			if altered[0] == 'A' {
				altered[0] = 'B'
			} else {
				altered[0] = 'A'
			}
			tokenParts[2] = string(altered)
			if _, err := a.AuthorizeCompositeRenewToken(renewContext,
				strings.Join(tokenParts, ".")); err == nil {
				t.Fatal("altered old-key proof accepted")
			}
			old, err := a.AuthorizeCompositeRenewToken(renewContext, token)
			if err != nil || !bytes.Equal(old.RawDER(), issued.RawDER()) {
				t.Fatalf("composite renewal proof: %v", err)
			}
			if _, err := a.AuthorizeCompositeRenewToken(renewContext, token); err == nil {
				t.Fatal("reused composite renewal token accepted")
			}
			renewedChain, err := a.RenewCompositeWithToken(renewContext,
				makeToken("composite-renew-second"), nil)
			if err != nil || len(renewedChain) != 2 {
				t.Fatalf("composite renewal: %v", err)
			}
			renewed, err := renewedChain[0].Composite()
			if err != nil || !bytes.Equal(renewed.SubjectPublicKey().Bytes(), issued.SubjectPublicKey().Bytes()) ||
				bytes.Equal(renewed.RawDER(), issued.RawDER()) {
				t.Fatalf("composite renewal key or DER: %v", err)
			}
			newKey, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			newCSRDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "smallstep test"},
			}, newKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			newCSR, err := casapi.ParseCompositeRequest(newCSRDER, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			rekeyToken := makeToken("composite-rekey-third", newCSRDER)
			if _, err := a.RenewCompositeWithToken(renewContext,
				rekeyToken, &casapi.X509Request{}); err == nil {
				t.Fatal("invalid new CSR accepted")
			}
			rekeyedChain, err := a.RenewCompositeWithToken(renewContext,
				rekeyToken, &newCSR)
			if err != nil || len(rekeyedChain) != 2 {
				t.Fatalf("composite rekey: %v", err)
			}
			rekeyed, err := rekeyedChain[0].Composite()
			newPublic, publicErr := newKey.PublicKey()
			if err != nil || publicErr != nil ||
				!bytes.Equal(rekeyed.SubjectPublicKey().Bytes(), newPublic.Bytes()) {
				t.Fatalf("composite rekey key: %v, %v", err, publicErr)
			}
			sameKeyCSRDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "smallstep test"},
			}, subjectKey, limits)
			if err != nil {
				t.Fatal(err)
			}
			sameKeyCSR, err := casapi.ParseCompositeRequest(sameKeyCSRDER, profile, limits)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := a.RenewCompositeWithToken(renewContext,
				makeToken("composite-same-key-fourth", sameKeyCSRDER), &sameKeyCSR); err == nil {
				t.Fatal("unchanged composite rekey key accepted")
			}
			if err := store.Revoke(&db.RevokedCertificateInfo{
				Serial: projection.SerialNumber.String(), RevokedAt: time.Now().UTC(),
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := a.RenewCompositeWithToken(renewContext,
				makeToken("composite-revoked-fifth"), nil); err == nil {
				t.Fatal("revoked composite certificate renewed")
			}
			a.config.CRL = &config.CRLConfig{
				Enabled:       true,
				IDPurl:        "https://ca.example.invalid/1.0/crl",
				CacheDuration: &provisioner.Duration{Duration: time.Hour},
			}
			if err := a.GenerateCertificateRevocationList(); err != nil {
				t.Fatalf("composite authority CRL: %v", err)
			}
			storedCRL, err := a.GetCertificateRevocationList()
			if err != nil {
				t.Fatal(err)
			}
			list, err := composite.ParseRevocationList(storedCRL.Data, issuerDERLimits)
			if err != nil || list.VerifySignature(issuerKey.PublicKey()) != nil ||
				len(list.RevokedEntries()) != 1 {
				t.Fatalf("stored composite CRL signature or entries: %v", err)
			}
		})
	}
}
