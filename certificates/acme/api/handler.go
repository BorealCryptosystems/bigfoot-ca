package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/issuer"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/transport"
)

func link(url, typ string) string {
	return fmt.Sprintf("<%s>;rel=%q", url, typ)
}

// Clock that returns time in UTC rounded to seconds.
type Clock struct{}

// Now returns the UTC time rounded to seconds.
func (c *Clock) Now() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

var clock Clock

type payloadInfo struct {
	value       []byte
	isPostAsGet bool
	isEmptyJSON bool
}

// HandlerOptions required to create a new ACME API request handler.
type HandlerOptions struct {
	// DB storage backend that implements the acme.DB interface.
	//
	// Deprecated: use acme.NewContex(context.Context, acme.DB)
	DB acme.DB

	// CA is the certificate authority interface.
	//
	// Deprecated: use authority.NewContext(context.Context, *authority.Authority)
	CA acme.CertificateAuthority

	// Backdate is the duration that the CA will subtract from the current time
	// to set the NotBefore in the certificate.
	Backdate provisioner.Duration

	// DNS the host used to generate accurate ACME links. By default the authority
	// will use the Host from the request, so this value will only be used if
	// request.Host is empty.
	DNS string

	// Prefix is a URL path prefix under which the ACME api is served. This
	// prefix is required to generate accurate ACME links.
	// E.g. https://ca.example.invalid/acme/my-acme-provisioner/new-account --
	// "acme" is the prefix from which the ACME api is accessed.
	Prefix string

	// PrerequisitesChecker checks if all prerequisites for serving ACME are
	// met by the CA configuration.
	PrerequisitesChecker func(ctx context.Context) (bool, error)
}

var mustAuthority = func(ctx context.Context) acme.CertificateAuthority {
	return authority.MustFromContext(ctx)
}

// handler is the ACME API request handler.
type handler struct {
	opts *HandlerOptions
}

type legacyClassicCAContextKey struct{}

func handlerAuthorityContext(ctx context.Context, ca acme.CertificateAuthority) context.Context {
	if concrete, ok := ca.(*authority.Authority); ok {
		if concrete != nil {
			return authority.NewContext(ctx, concrete)
		}
		return ctx
	}
	if ca == nil {
		return ctx
	}
	if composite, ok := ca.(acme.CompositeCertificateAuthority); ok {
		if _, selected := composite.CompositeX509Profile(); selected {
			return ctx
		}
	}
	// The deprecated adapter accepted custom classical CAs before composite
	// support. Only this path may keep the classical, unbounded JWS reader.
	return context.WithValue(ctx, legacyClassicCAContextKey{}, true)
}

// Route traffic and implement the Router interface. For backward compatibility
// this route adds will add a new middleware that will set the ACME components
// on the context.
//
// Note: this method is deprecated in step-ca, other applications can still use
// this to support ACME, but the recommendation is to use use
// api.Route(api.Router) and acme.NewContext() instead.
func (h *handler) Route(r api.Router) {
	client := acme.NewClient()
	linker := acme.NewLinker(h.opts.DNS, h.opts.Prefix)
	route(r, func(next nextHTTP) nextHTTP {
		return func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			ctx = handlerAuthorityContext(ctx, h.opts.CA)
			ctx = acme.NewContext(ctx, h.opts.DB, client, linker, h.opts.PrerequisitesChecker)
			next(w, r.WithContext(ctx))
		}
	})
}

// NewHandler returns a new ACME API handler.
//
// Note: this method is deprecated in step-ca, other applications can still use
// this to support ACME, but the recommendation is to use use
// api.Route(api.Router) and acme.NewContext() instead.
func NewHandler(opts HandlerOptions) api.RouterHandler {
	return &handler{
		opts: &opts,
	}
}

// Route traffic and implement the Router interface. This method requires that
// all the acme components, authority, db, client, linker, and prerequisite
// checker to be present in the context.
func Route(r api.Router) {
	route(r, nil)
}

func route(r api.Router, middleware func(next nextHTTP) nextHTTP) {
	commonMiddleware := func(next nextHTTP) nextHTTP {
		handler := func(w http.ResponseWriter, r *http.Request) {
			// Linker middleware gets the provisioner and current url from the
			// request and sets them in the context.
			linker := acme.MustLinkerFromContext(r.Context())
			linker.Middleware(http.HandlerFunc(checkPrerequisites(next))).ServeHTTP(w, r)
		}
		if middleware != nil {
			handler = middleware(handler)
		}
		return handler
	}
	validatingMiddleware := func(next nextHTTP) nextHTTP {
		return commonMiddleware(addNonce(addDirLink(verifyContentType(parseJWS(validateJWS(next))))))
	}
	extractPayloadByJWK := func(next nextHTTP) nextHTTP {
		return validatingMiddleware(extractJWK(verifyAndExtractJWSPayload(next)))
	}
	extractPayloadByKid := func(next nextHTTP) nextHTTP {
		return validatingMiddleware(lookupJWK(verifyAndExtractJWSPayload(next)))
	}
	extractOrdersByKid := func(next nextHTTP) nextHTTP {
		return commonMiddleware(addNonce(addDirLink(verifyContentType(
			parseJWS(validateJWSForOrders(
				lookupJWK(verifyAndExtractJWSPayload(next))))))))
	}
	extractPayloadByKidOrJWK := func(next nextHTTP) nextHTTP {
		return validatingMiddleware(extractOrLookupJWK(verifyAndExtractJWSPayload(next)))
	}

	getPath := acme.GetUnescapedPathSuffix

	// Standard ACME API
	r.MethodFunc("GET", getPath(acme.NewNonceLinkType, "{provisionerID}"),
		commonMiddleware(addNonce(addDirLink(GetNonce))))
	r.MethodFunc("HEAD", getPath(acme.NewNonceLinkType, "{provisionerID}"),
		commonMiddleware(addNonce(addDirLink(GetNonce))))
	r.MethodFunc("GET", getPath(acme.DirectoryLinkType, "{provisionerID}"),
		commonMiddleware(GetDirectory))
	r.MethodFunc("HEAD", getPath(acme.DirectoryLinkType, "{provisionerID}"),
		commonMiddleware(GetDirectory))
	r.MethodFunc("GET", getPath(acme.RenewalInfoLinkType, "{provisionerID}", "{certID}"),
		commonMiddleware(GetRenewalInfo))

	r.MethodFunc("POST", getPath(acme.NewAccountLinkType, "{provisionerID}"),
		extractPayloadByJWK(NewAccount))
	r.MethodFunc("POST", getPath(acme.AccountLinkType, "{provisionerID}", "{accID}"),
		extractPayloadByKid(GetOrUpdateAccount))
	r.MethodFunc("POST", getPath(acme.KeyChangeLinkType, "{provisionerID}"),
		extractPayloadByKid(KeyChange))
	r.MethodFunc("POST", getPath(acme.NewOrderLinkType, "{provisionerID}"),
		extractPayloadByKid(NewOrder))
	r.MethodFunc("POST", getPath(acme.OrderLinkType, "{provisionerID}", "{ordID}"),
		extractPayloadByKid(isPostAsGet(GetOrder)))
	r.MethodFunc("POST", getPath(acme.OrdersByAccountLinkType, "{provisionerID}", "{accID}"),
		extractOrdersByKid(isPostAsGet(GetOrdersByAccountID)))
	r.MethodFunc("GET", getPath(acme.OrdersByAccountLinkType, "{provisionerID}", "{accID}"),
		func(w http.ResponseWriter, r *http.Request) {
			problem := acme.NewError(acme.ErrorMalformedType,
				"account orders require POST-as-GET")
			problem.Status = http.StatusMethodNotAllowed
			render.Error(w, r, problem)
		})
	r.MethodFunc("POST", getPath(acme.FinalizeLinkType, "{provisionerID}", "{ordID}"),
		extractPayloadByKid(FinalizeOrder))
	r.MethodFunc("POST", getPath(acme.AuthzLinkType, "{provisionerID}", "{authzID}"),
		extractPayloadByKid(GetOrDeactivateAuthorization))
	r.MethodFunc("POST", getPath(acme.ChallengeLinkType, "{provisionerID}", "{authzID}", "{chID}"),
		extractPayloadByKid(GetChallenge))
	r.MethodFunc("POST", getPath(acme.CertificateLinkType, "{provisionerID}", "{certID}"),
		extractPayloadByKid(isPostAsGet(GetCertificate)))
	r.MethodFunc("POST", getPath(acme.MTCLandmarkCertificateLinkType, "{provisionerID}", "{certID}"),
		extractPayloadByKid(isPostAsGet(GetLandmarkCertificate)))
	r.MethodFunc("POST", getPath(acme.RevokeCertLinkType, "{provisionerID}"),
		extractPayloadByKidOrJWK(RevokeCert))
}

// GetNonce just sets the right header since a Nonce is added to each response
// by middleware by default.
func GetNonce(w http.ResponseWriter, r *http.Request) {
	if r.Method == "HEAD" {
		w.WriteHeader(http.StatusOK)
	} else {
		w.WriteHeader(http.StatusNoContent)
	}
}

type Meta struct {
	PopSupported            bool                    `json:"popSupported,omitempty"`
	TermsOfService          string                  `json:"termsOfService,omitempty"`
	Website                 string                  `json:"website,omitempty"`
	CaaIdentities           []string                `json:"caaIdentities,omitempty"`
	ExternalAccountRequired bool                    `json:"externalAccountRequired,omitempty"`
	Profiles                map[string]string       `json:"profiles,omitempty"`
	BigfootMTCLifecycle     *MTCLifecycleCapability `json:"bigfootMtcLifecycle,omitempty"`
}

// MTCLifecycleCapability advertises the experimental Bigfoot CA ACME
// extension only while the selected issuer can validate its old-key proof.
type MTCLifecycleCapability struct {
	Version    int      `json:"version"`
	Operations []string `json:"operations"`
}

// Directory represents an ACME directory for configuring clients.
type Directory struct {
	NewNonce    string `json:"newNonce"`
	NewAccount  string `json:"newAccount"`
	NewOrder    string `json:"newOrder"`
	NewAuthz    string `json:"newAuthz,omitempty"`
	RevokeCert  string `json:"revokeCert"`
	KeyChange   string `json:"keyChange"`
	RenewalInfo string `json:"renewalInfo,omitempty"`
	Meta        *Meta  `json:"meta,omitempty"`
}

// ToLog enables response logging for the Directory type.
func (d *Directory) ToLog() (any, error) {
	b, err := json.Marshal(d)
	if err != nil {
		return nil, acme.WrapErrorISE(err, "error marshaling directory for logging")
	}
	return string(b), nil
}

// GetDirectory is the ACME resource for returning a directory configuration
// for client configuration.
func GetDirectory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	acmeProv, err := acmeProvisionerFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	linker := acme.MustLinkerFromContext(ctx)

	meta := createMetaObject(acmeProv)
	if issuer, found := acme.MTCOrderIssuerFromContext(ctx); found &&
		issuer.ProvisionerID() == acmeProv.GetID() {
		if meta == nil {
			meta = &Meta{}
		}
		meta.Profiles = map[string]string{
			acme.MTCShortLivedProfile: "data:text/plain;charset=utf-8,Short-lived%20MTC%20certificate%20with%20provisioner-configured%20validity",
		}
		if lifecycle, ok := issuer.(acme.MTCLifecycleIssuer); ok {
			if _, enabled := lifecycle.MTCLifecycleProofPolicy(); enabled {
				if meta == nil {
					meta = &Meta{}
				}
				meta.BigfootMTCLifecycle = &MTCLifecycleCapability{
					Version: 1, Operations: []string{"renew", "rekey"},
				}
			}
		}
	}
	if acmeProv.PoPEnabled() {
		issuer, mtc := acme.MTCOrderIssuerFromContext(ctx)
		db, _ := acme.DatabaseFromContext(ctx)
		ready, supported := db.(interface{ PoPReady() bool })
		_, canStore := db.(acme.PoPOrderStore)
		if (!mtc || issuer.ProvisionerID() != acmeProv.GetID()) &&
			canStore && supported && ready.PoPReady() {
			if _, canIssue := mustAuthority(ctx).(acme.KEMCertificateAuthority); canIssue {
				if meta == nil {
					meta = &Meta{}
				}
				meta.PopSupported = true
			}
		}
	}
	var renewalInfo string
	if db, ok := acme.DatabaseFromContext(ctx); ok {
		if _, supported := db.(acme.ReplacementOrderStore); supported {
			renewalInfo = linker.GetLink(ctx, acme.RenewalInfoLinkType)
		}
	}
	render.JSON(w, r, &Directory{
		NewNonce:    linker.GetLink(ctx, acme.NewNonceLinkType),
		NewAccount:  linker.GetLink(ctx, acme.NewAccountLinkType),
		NewOrder:    linker.GetLink(ctx, acme.NewOrderLinkType),
		RevokeCert:  linker.GetLink(ctx, acme.RevokeCertLinkType),
		KeyChange:   linker.GetLink(ctx, acme.KeyChangeLinkType),
		RenewalInfo: renewalInfo,
		Meta:        meta,
	})
}

// createMetaObject creates a Meta object if the ACME provisioner
// has one or more properties that are written in the ACME directory output.
// It returns nil if none of the properties are set.
func createMetaObject(p *provisioner.ACME) *Meta {
	if shouldAddMetaObject(p) {
		return &Meta{
			TermsOfService:          p.TermsOfService,
			Website:                 p.Website,
			CaaIdentities:           p.CaaIdentities,
			ExternalAccountRequired: p.RequireEAB,
		}
	}
	return nil
}

// shouldAddMetaObject returns whether or not the ACME provisioner
// has properties configured that must be added to the ACME directory object.
func shouldAddMetaObject(p *provisioner.ACME) bool {
	switch {
	case p.TermsOfService != "":
		return true
	case p.Website != "":
		return true
	case len(p.CaaIdentities) > 0:
		return true
	case p.RequireEAB:
		return true
	default:
		return false
	}
}

// NotImplemented returns a 501 and is generally a placeholder for functionality which
// MAY be added at some point in the future but is not in any way a guarantee of such.
func NotImplemented(w http.ResponseWriter, r *http.Request) {
	render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType, "this API is not implemented"))
}

// GetAuthorization ACME api for retrieving an Authz.
func GetAuthorization(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	az, err := db.GetAuthorization(ctx, chi.URLParam(r, "authzID"))
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving authorization"))
		return
	}
	if acc.ID != az.AccountID {
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
			"account '%s' does not own authorization '%s'", acc.ID, az.ID))
		return
	}
	if err = az.UpdateStatus(ctx, db); err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error updating authorization status"))
		return
	}

	linker.LinkAuthorization(ctx, az)

	w.Header().Set("Location", linker.GetLink(ctx, acme.AuthzLinkType, az.ID))
	render.JSON(w, r, az)
}

// GetChallenge ACME api for retrieving a Challenge.
func GetChallenge(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	payload, err := payloadFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	// NOTE: We should be checking that the request is either a POST-as-GET, or
	// that for all challenges except for device-attest-01, the payload is an
	// empty JSON block ({}). However, older ACME clients still send a vestigial
	// body (rather than an empty JSON block) and strict enforcement would
	// render these clients broken.

	azID := chi.URLParam(r, "authzID")
	ch, err := db.GetChallenge(ctx, chi.URLParam(r, "chID"), azID)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving challenge"))
		return
	}
	if ch == nil {
		render.Error(w, r, acme.NewErrorISE("challenge lookup returned no challenge"))
		return
	}
	ch.AuthorizationID = azID
	if acc.ID != ch.AccountID {
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
			"account '%s' does not own challenge '%s'", acc.ID, ch.ID))
		return
	}
	if !payload.isPostAsGet {
		az, err := db.GetAuthorization(ctx, azID)
		if err != nil {
			render.Error(w, r, acme.WrapErrorISE(err,
				"error retrieving challenge authorization"))
			return
		}
		if az == nil {
			render.Error(w, r, acme.NewErrorISE("authorization lookup returned no authorization"))
			return
		}
		if az.AccountID != acc.ID || ch.AccountID != az.AccountID {
			render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
				"account does not own challenge authorization"))
			return
		}
		if az.Status != acme.StatusPending {
			render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
				"authorization is not pending"))
			return
		}
	}
	if ch.Type == acme.POP01 {
		prov, err := provisionerFromContext(ctx)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		// POST-as-GET checks ownership with an empty payload, without
		// validating a proof or changing the challenge.
		ch, err = validatePoPChallenge(ctx, db, acc, prov.GetID(), azID, ch, payload.value)
		if err != nil {
			render.Error(w, r, err)
			return
		}
	} else if !payload.isPostAsGet {
		jwk, err := jwkFromContext(ctx)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		ap, err := acmeProvisionerFromContext(ctx)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		if ap.PublicDNSOnly {
			if !ap.IsChallengeEnabled(ctx, provisioner.ACMEChallenge(ch.Type)) ||
				!acme.PublicDNSName(strings.TrimPrefix(ch.Value, "*.")) {
				render.Error(w, r, acme.NewError(acme.ErrorRejectedIdentifierType, "public DNS challenge required"))
				return
			}
			ctx = acme.NewClientContext(ctx, acme.NewPublicValidationClient(ctx))
		}
		if err = ch.Validate(ctx, db, jwk, payload.value); err != nil {
			render.Error(w, r, acme.WrapErrorISE(err, "error validating challenge"))
			return
		}
	}

	linker.LinkChallenge(ctx, ch, azID)

	w.Header().Add("Link", link(linker.GetLink(ctx, acme.AuthzLinkType, azID), "up"))
	w.Header().Set("Location", linker.GetLink(ctx, acme.ChallengeLinkType, azID, ch.ID))
	render.JSON(w, r, ch)
}

// GetCertificate ACME api for retrieving a Certificate.
func GetCertificate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	certID := chi.URLParam(r, "certID")
	cert, err := db.GetCertificate(ctx, certID)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving certificate"))
		return
	}
	if cert.AccountID != acc.ID {
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
			"account '%s' does not own certificate '%s'", acc.ID, certID))
		return
	}

	if strings.HasPrefix(certID, "pop-") {
		prov, err := provisionerFromContext(ctx)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		order, err := loadOwnedOrder(ctx, db, cert.OrderID, acc, prov)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		if order.PoP == nil || order.Status != acme.StatusValid ||
			certID != "pop-"+order.ID || order.CertificateID != certID || cert.ID != certID {
			render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
				"PoP certificate order does not match account"))
			return
		}
	}
	intermediates := cert.Intermediates
	var certBytes []byte
	contentType := "application/pem-certificate-chain"
	if strings.HasPrefix(certID, "mtc-") {
		_, mtcIssuer, err := ownedMTCOrder(ctx, db, acc, cert)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		intermediates, err = mtcResponseChain(cert, mtcIssuer)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		linker, ok := acme.LinkerFromContext(ctx)
		if !ok {
			render.Error(w, r, acme.NewErrorISE("MTC certificate linker is unavailable"))
			return
		}
		w.Header().Add("Link", link(linker.GetLink(ctx,
			acme.MTCLandmarkCertificateLinkType, certID), acme.MTCOptionalAlternateRelation))
		if acceptsMTCProperties(r.Header.Values("Accept")) {
			certBytes = mtcIssuer.CertificatePropertiesPEM()
			if len(certBytes) == 0 {
				render.Error(w, r, acme.NewErrorISE("MTC certificate properties are unavailable"))
				return
			}
			contentType = transport.CertificatePropertiesMediaType
		}
	}
	for _, c := range append([]*x509.Certificate{cert.Leaf}, intermediates...) {
		certBytes = append(certBytes, pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: c.Raw,
		})...)
	}

	api.LogCertificate(w, cert.Leaf)
	w.Header().Set("Content-Type", contentType)
	w.Write(certBytes)
}

// A direct-key log can persist only the leaf even when the public CA has
// an X.509 identity. Both ACME representations must carry the same path.
// Never derive the issuer from a request or modify the stored issuance.
func mtcResponseChain(cert *acme.Certificate, issuer acme.MTCOrderIssuer) ([]*x509.Certificate, error) {
	source, ok := issuer.(interface{ MTCIssuerDER() []byte })
	if !ok {
		return cert.Intermediates, nil
	}
	return configuredMTCChain(cert, source.MTCIssuerDER())
}

func configuredMTCChain(cert *acme.Certificate, der []byte) ([]*x509.Certificate, error) {
	if len(der) == 0 {
		return cert.Intermediates, nil
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil || !ca.IsCA || cert.Leaf == nil || !bytes.Equal(cert.Leaf.RawIssuer, ca.RawSubject) {
		return nil, acme.NewErrorISE("MTC issuer does not match the certificate")
	}
	if len(cert.Intermediates) == 0 {
		return []*x509.Certificate{ca}, nil
	}
	if cert.Intermediates[0] == nil || !bytes.Equal(cert.Intermediates[0].Raw, der) {
		return nil, acme.NewErrorISE("stored MTC issuer differs from configuration")
	}
	return cert.Intermediates, nil
}

func ownedMTCOrder(ctx context.Context, db acme.DB, acc *acme.Account,
	cert *acme.Certificate,
) (*acme.Order, acme.MTCOrderIssuer, error) {
	if cert == nil || acc == nil || cert.AccountID != acc.ID ||
		!strings.HasPrefix(cert.ID, "mtc-") {
		return nil, nil, acme.NewError(acme.ErrorUnauthorizedType,
			"MTC certificate does not belong to account")
	}
	order, err := db.GetOrder(ctx, cert.OrderID)
	if err != nil {
		return nil, nil, acme.WrapErrorISE(err, "error retrieving MTC certificate order")
	}
	if order.AccountID != acc.ID || order.CertificateID != cert.ID ||
		order.Status != acme.StatusValid || order.MTC == nil || !order.MTC.Valid() {
		return nil, nil, acme.NewError(acme.ErrorUnauthorizedType,
			"MTC certificate order does not match account")
	}
	provider, providerOK := acme.ProvisionerFromContext(ctx)
	mtcIssuer, issuerOK := acme.MTCOrderIssuerFromContext(ctx)
	if !providerOK || !issuerOK || provider.GetID() != order.ProvisionerID ||
		mtcIssuer.ProvisionerID() != order.ProvisionerID {
		return nil, nil, acme.NewErrorISE("MTC issuer is unavailable for certificate")
	}
	mtcIssuer, err = order.SelectMTCIssuer(ctx, mtcIssuer)
	if err != nil {
		return nil, nil, err
	}
	return order, mtcIssuer, nil
}

// GetLandmarkCertificate serves the optional compact form of the same ACME
// issuance. It never appends a new entry or changes the order's valid state.
func GetLandmarkCertificate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	certID := chi.URLParam(r, "certID")
	if !strings.HasPrefix(certID, "mtc-") {
		http.NotFound(w, r)
		return
	}
	db := acme.MustDatabaseFromContext(ctx)
	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	cert, err := db.GetCertificate(ctx, certID)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving MTC certificate"))
		return
	}
	order, mtcIssuer, err := ownedMTCOrder(ctx, db, acc, cert)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	der, properties, err := mtcIssuer.CompleteLandmarkRelative(ctx,
		order.MTC.RequestID)
	if errors.Is(err, issuer.ErrPending) {
		delay := mtcIssuer.LandmarkRetryAfter()
		if delay < time.Second {
			render.Error(w, r, acme.NewErrorISE("MTC landmark retry policy is unavailable"))
			return
		}
		seconds := int64(delay / time.Second)
		if delay%time.Second != 0 {
			seconds++
		}
		w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error constructing MTC landmark certificate"))
		return
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || cert.Leaf == nil ||
		!bytes.Equal(leaf.RawTBSCertificate, cert.Leaf.RawTBSCertificate) {
		render.Error(w, r, acme.NewErrorISE("MTC landmark differs from standalone issuance"))
		return
	}
	contentType := "application/pem-certificate-chain"
	var response []byte
	if acceptsMTCProperties(r.Header.Values("Accept")) {
		if len(properties) == 0 {
			render.Error(w, r, acme.NewErrorISE("MTC landmark properties are unavailable"))
			return
		}
		response = append(response, properties...)
		contentType = transport.CertificatePropertiesMediaType
	}
	intermediates, err := mtcResponseChain(cert, mtcIssuer)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	for _, item := range append([]*x509.Certificate{leaf}, intermediates...) {
		response = append(response, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: item.Raw,
		})...)
	}
	w.Header().Set("Content-Type", contentType)
	w.Write(response)
}

func acceptsMTCProperties(values []string) bool {
	for _, value := range values {
		for _, item := range strings.Split(value, ",") {
			mediaType, parameters, err := mime.ParseMediaType(strings.TrimSpace(item))
			if err != nil || mediaType != transport.CertificatePropertiesMediaType {
				continue
			}
			if quality, ok := parameters["q"]; ok {
				weight, err := strconv.ParseFloat(quality, 64)
				if err != nil || !(weight > 0 && weight <= 1) {
					continue
				}
			}
			return true
		}
	}
	return false
}
