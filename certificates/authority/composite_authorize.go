package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"time"

	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
)

const compositeRenewTokenLifetime = 5 * time.Minute

type compositeRenewClaims struct {
	jose.Claims
	Operation string `json:"operation"`
	CSRHash   string `json:"csr_sha256,omitempty"`
}

// AuthorizeCompositeRenewToken verifies the old-key JWS and its configured
// trust path. Renewal rights and revocation are checked by the subsequent
// renewal operation, using the same database as classical Step-CA.
func (a *Authority) AuthorizeCompositeRenewToken(
	ctx context.Context,
	token string,
) (casapi.X509Certificate, error) {
	return a.authorizeCompositeRenewToken(ctx, token, nil)
}

func (a *Authority) authorizeCompositeRenewToken(
	ctx context.Context,
	token string,
	replacement *casapi.X509Request,
) (casapi.X509Certificate, error) {
	name, selected := a.CompositeX509Profile()
	if a == nil || a.mtcRole || a.config == nil || a.config.RAOperations != nil || token == "" {
		return casapi.X509Certificate{}, errs.Unauthorized("composite renewal token is unavailable")
	}
	profile, err := composite.ProfileFromName(name)
	if selected && err != nil {
		return casapi.X509Certificate{}, errs.Unauthorized("composite renewal profile is invalid")
	}
	roots := make([][]byte, 0, len(a.rootX509Certs))
	for _, root := range a.rootX509Certs {
		if root != nil {
			roots = append(roots, root.Raw)
		}
	}
	var claims compositeRenewClaims
	options := composite.ChainOptions{
		DERLimits:       issuerDERLimits,
		MaxCertificates: maxCompositeIssuerCertificates + 1,
		MaxCRLs:         1,
		MaxPolicyWork:   10000,
		MaxNameWork:     10000,
	}
	var leaf *composite.Certificate
	if selected {
		leaf, err = jose.ParseCompositeX5cInsecureWithLimit(token, profile, roots, options, &claims, a.MaxCompositeLifecycleBytes())
	} else {
		leaf, err = jose.ParseMixedSubjectProof(token, roots, options, &claims, a.MaxCompositeLifecycleBytes())
	}
	if err != nil || len(a.intermediateX509Certs) == 0 || a.intermediateX509Certs[0] == nil || composite.CheckMixedIssuer(leaf.RawDER(), a.intermediateX509Certs[0].Raw, issuerDERLimits) != nil {
		return casapi.X509Certificate{}, errs.Unauthorized("invalid composite renewal token")
	}
	metadata, err := x509.ParseCertificate(leaf.RawDER())
	if err != nil {
		return casapi.X509Certificate{}, errs.Unauthorized("invalid composite renewal certificate")
	}
	subjectName, err := leaf.SubjectPublicKey().Profile().Name()
	if err != nil {
		return casapi.X509Certificate{}, errs.Unauthorized("invalid certificate key")
	}
	prov, err := a.LoadProvisionerByCertificate(metadata)
	if err != nil || validateRenewalProvisionerProfile(name, prov) != nil ||
		!a.permitsSignatureSubject(prov, name, subjectName) {
		return casapi.X509Certificate{}, errs.Unauthorized("composite renewal provisioner is invalid")
	}
	now := time.Now().UTC()
	if claims.ID == "" || claims.IssuedAt == nil || claims.NotBefore == nil ||
		claims.Expiry == nil ||
		!claims.Expiry.Time().After(claims.IssuedAt.Time()) ||
		claims.Expiry.Time().Sub(claims.IssuedAt.Time()) > compositeRenewTokenLifetime ||
		claims.NotBefore.Time().After(claims.Expiry.Time()) ||
		claims.IssuedAt.Time().After(now) ||
		claims.ValidateWithLeeway(jose.Expected{
			Subject: metadata.Subject.CommonName,
			Time:    now,
		}, 0) != nil ||
		claims.Issuer != "step-ca-client/1.0" && claims.Issuer != prov.GetName() {
		return casapi.X509Certificate{}, errs.Unauthorized("invalid composite renewal claims")
	}
	renewAudiences := a.config.GetAudiences().Renew
	rekeyAudiences := append(
		hostAudiences(a.config.Audience("/1.0/rekey")),
		hostAudiences(a.config.Audience("/rekey"))...,
	)
	if replacement == nil {
		if claims.Operation != "renew" || claims.CSRHash != "" ||
			!matchesAudience(claims.Audience, renewAudiences) ||
			matchesAudience(claims.Audience, rekeyAudiences) {
			return casapi.X509Certificate{}, errs.Unauthorized("invalid composite renewal operation")
		}
	} else {
		digest := sha256.Sum256(replacement.RawDER())
		if claims.Operation != "rekey" ||
			claims.CSRHash != base64.RawURLEncoding.EncodeToString(digest[:]) ||
			!matchesAudience(claims.Audience, rekeyAudiences) ||
			matchesAudience(claims.Audience, renewAudiences) {
			return casapi.X509Certificate{}, errs.Unauthorized("invalid composite rekey claims")
		}
		request, err := replacement.Composite()
		if err != nil || !request.SubjectPublicKey().Replaces(leaf.SubjectPublicKey()) {
			return casapi.X509Certificate{}, errs.Unauthorized("invalid composite replacement key")
		}
		csr, err := x509.ParseCertificateRequest(replacement.RawDER())
		if err != nil || !bytes.Equal(csr.RawSubject, metadata.RawSubject) {
			return casapi.X509Certificate{}, errs.Unauthorized("invalid composite rekey subject")
		}
	}
	if a.db == nil {
		return casapi.X509Certificate{}, errs.InternalServer("composite renewal database is unavailable")
	}
	used, err := a.db.UseToken(claims.ID, token)
	if err != nil {
		return casapi.X509Certificate{}, errs.InternalServerErr(err)
	}
	if !used {
		return casapi.X509Certificate{}, errs.Unauthorized("composite renewal token already used")
	}
	if !selected {
		return casapi.ParseMixedCertificate(leaf.RawDER(), issuerDERLimits)
	}
	return casapi.ParseCompositeCertificate(leaf.RawDER(), profile, issuerDERLimits)
}

func hostAudiences(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		if strings.HasPrefix(value, "https://") {
			result = append(result, value)
		}
	}
	return result
}
