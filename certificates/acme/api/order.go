package api

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/randutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/popkem"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/policy"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
)

// NewOrderRequest represents the body for a NewOrder request.
type NewOrderRequest struct {
	Identifiers  []acme.Identifier `json:"identifiers"`
	NotBefore    time.Time         `json:"notBefore,omitzero"`
	NotAfter     time.Time         `json:"notAfter,omitzero"`
	Replaces     *string           `json:"replaces,omitempty"`
	Profile      json.RawMessage   `json:"profile,omitempty"`
	PopKey       string            `json:"popKey,omitempty"`
	popPublicKey *mlkem.PublicKey
	popSPKI      []byte
}

// Validate validates a new-order request body.
func (n *NewOrderRequest) Validate() error {
	if n.Replaces != nil {
		if _, _, err := acme.ParseARIIdentifier(*n.Replaces); err != nil {
			return acme.NewError(acme.ErrorMalformedType, "invalid replaces identifier")
		}
	}
	if len(n.Identifiers) == 0 {
		return acme.NewError(acme.ErrorMalformedType, "identifiers list cannot be empty")
	}
	if len(n.Identifiers) > acme.MaxOrderIdentifiers {
		return acme.NewError(acme.ErrorMalformedType,
			"ACME order has too many identifiers (maximum 128)")
	}
	popCount := 0
	for _, id := range n.Identifiers {
		switch id.Type {
		case acme.PoP:
			if id.Value != "" {
				return acme.NewError(acme.ErrorMalformedType,
					"PoP identifier value must be empty")
			}
			popCount++
		case acme.IP:
			if net.ParseIP(id.Value) == nil {
				return acme.NewError(acme.ErrorMalformedType, "invalid IP address: %s", id.Value)
			}
		case acme.DNS:
			value, _ := trimIfWildcard(id.Value)
			if _, err := x509util.SanitizeName(value); err != nil {
				return acme.NewError(acme.ErrorMalformedType, "invalid DNS name: %s", id.Value)
			}
		case acme.PermanentIdentifier:
			if id.Value == "" {
				return acme.NewError(acme.ErrorMalformedType, "permanent identifier cannot be empty")
			}
		case acme.WireUser, acme.WireDevice:
			// validation of Wire identifiers is performed in `validateWireIdentifiers`, but
			// marked here as known and supported types.
			continue
		default:
			return acme.NewError(acme.ErrorMalformedType, "identifier type unsupported: %s", id.Type)
		}
	}
	if popCount > 0 || n.PopKey != "" {
		if popCount != 1 || len(n.Identifiers) < 2 || n.PopKey == "" {
			return acme.NewError(acme.ErrorMalformedType,
				"ML-KEM orders require one PoP identifier and popKey")
		}
		for _, id := range n.Identifiers {
			if id.Type != acme.PoP && id.Type != acme.DNS &&
				id.Type != acme.IP {
				return acme.NewError(acme.ErrorMalformedType,
					"ML-KEM PoP orders support DNS and IP identifiers")
			}
		}
		// All supported KEM public keys, including composite keys,
		// fit in 4 KiB DER. Enforce a bound before base64 allocation.
		const maxPoPSPKIBytes = 4 << 10
		if len(n.PopKey) > base64.RawURLEncoding.EncodedLen(maxPoPSPKIBytes) ||
			strings.ContainsAny(n.PopKey, "\r\n") {
			return acme.NewError(acme.ErrorBadPopKeyType, "invalid PoP subject key")
		}
		var err error
		n.popSPKI, err = base64.RawURLEncoding.Strict().DecodeString(n.PopKey)
		if err != nil {
			return acme.NewError(acme.ErrorBadPopKeyType, "invalid PoP subject key encoding")
		}
		n.popPublicKey, err = mlkem.ParseSPKI(n.popSPKI)
		if err != nil {
			return acme.NewError(acme.ErrorBadPopKeyType, "invalid PoP subject key")
		}
	}

	if err := n.validateWireIdentifiers(); err != nil {
		return acme.WrapError(acme.ErrorMalformedType, err, "failed validating Wire identifiers")
	}

	// TODO(hs): add some validations for DNS domains?
	// TODO(hs): combine the errors from this with allow/deny policy, like example error in https://datatracker.ietf.org/doc/html/rfc8555#section-6.7.1

	return nil
}

func (n *NewOrderRequest) validateWireIdentifiers() error {
	if !n.hasWireIdentifiers() {
		return nil
	}

	userIdentifiers := identifiersOfType(acme.WireUser, n.Identifiers)
	deviceIdentifiers := identifiersOfType(acme.WireDevice, n.Identifiers)

	if len(userIdentifiers) != 1 {
		return fmt.Errorf("expected exactly one Wire UserID identifier; got %d", len(userIdentifiers))
	}
	if len(deviceIdentifiers) != 1 {
		return fmt.Errorf("expected exactly one Wire DeviceID identifier, got %d", len(deviceIdentifiers))
	}

	wireUserID, err := wire.ParseUserID(userIdentifiers[0].Value)
	if err != nil {
		return fmt.Errorf("failed parsing Wire UserID: %w", err)
	}

	wireDeviceID, err := wire.ParseDeviceID(deviceIdentifiers[0].Value)
	if err != nil {
		return fmt.Errorf("failed parsing Wire DeviceID: %w", err)
	}
	if _, err := wire.ParseClientID(wireDeviceID.ClientID); err != nil {
		return fmt.Errorf("invalid Wire client ID %q: %w", wireDeviceID.ClientID, err)
	}

	switch {
	case wireUserID.Domain != wireDeviceID.Domain:
		return fmt.Errorf("UserID domain %q does not match DeviceID domain %q", wireUserID.Domain, wireDeviceID.Domain)
	case wireUserID.Name != wireDeviceID.Name:
		return fmt.Errorf("UserID name %q does not match DeviceID name %q", wireUserID.Name, wireDeviceID.Name)
	case wireUserID.Handle != wireDeviceID.Handle:
		return fmt.Errorf("UserID handle %q does not match DeviceID handle %q", wireUserID.Handle, wireDeviceID.Handle)
	}

	return nil
}

// hasWireIdentifiers returns whether the [NewOrderRequest] contains
// Wire identifiers.
func (n *NewOrderRequest) hasWireIdentifiers() bool {
	for _, i := range n.Identifiers {
		if i.Type == acme.WireUser || i.Type == acme.WireDevice {
			return true
		}
	}
	return false
}

// identifiersOfType returns the Identifiers that are of type typ.
func identifiersOfType(typ acme.IdentifierType, ids []acme.Identifier) (result []acme.Identifier) {
	for _, id := range ids {
		if id.Type == typ {
			result = append(result, id)
		}
	}
	return
}

// FinalizeRequest captures the body for a Finalize order request.
type FinalizeRequest struct {
	CSR              string          `json:"csr"`
	MTCLifecycle     json.RawMessage `json:"mtcLifecycle,omitempty"`
	csr              *x509.CertificateRequest
	signatureRequest casapi.X509Request
}

// Validate validates a finalize request body.
func (f *FinalizeRequest) Validate() error {
	if f == nil {
		return acme.NewError(acme.ErrorMalformedType, "finalize request is absent")
	}
	f.csr = nil
	f.signatureRequest = casapi.X509Request{}
	var err error
	// RFC 8555 isn't 100% conclusive about using raw base64-url encoding for the
	// CSR specifically, instead of "normal" base64-url encoding (incl. padding).
	// By trimming the padding from CSRs submitted by ACME clients that use
	// base64-url encoding instead of raw base64-url encoding, these are also
	// supported. This was reported in https://github.com/smallstep/certificates/issues/939
	// to be the case for a Synology DSM NAS system.
	csrBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(f.CSR, "="))
	if err != nil {
		return acme.WrapError(acme.ErrorMalformedType, err, "error base64url decoding csr")
	}
	projection, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		return acme.WrapError(acme.ErrorMalformedType, err, "unable to parse csr")
	}
	if err = projection.CheckSignature(); err != nil {
		return acme.WrapError(acme.ErrorMalformedType, err, "csr failed signature check")
	}
	f.csr = projection
	return nil
}

// ValidateComposite verifies both signature components and retains the signed
// DER for the composite CA. The X.509 projection is used only by ACME's
// existing identifier and template checks.
func (f *FinalizeRequest) ValidateComposite(profile composite.Profile) error {
	return f.validateCompositePolicy(profile, nil)
}

func (f *FinalizeRequest) validateCompositePolicy(issuer composite.Profile, policy *provisioner.SignaturePolicy) error {
	if f == nil {
		return acme.NewError(acme.ErrorMalformedType, "finalize request is absent")
	}
	f.csr = nil
	f.signatureRequest = casapi.X509Request{}
	csrBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(f.CSR, "="))
	if err != nil {
		return acme.WrapError(acme.ErrorMalformedType, err, "error base64url decoding csr")
	}
	request, err := casapi.ParseCompositeSubjectRequest(csrBytes, composite.DERLimits{
		MaxBytes:    composite.MaxTransportChainDERBytes,
		MaxDepth:    32,
		MaxElements: 10000,
	})
	if err != nil {
		return acme.WrapError(acme.ErrorBadCSRType, err, "invalid composite csr")
	}
	typedCSR, err := request.Composite()
	if err != nil {
		return acme.WrapError(acme.ErrorBadCSRType, err, "invalid composite csr")
	}
	if !policy.Allows(issuer, typedCSR.Profile()) {
		return acme.NewError(acme.ErrorBadCSRType, "composite subject profile is not authorized")
	}
	projection, err := typedCSR.Metadata()
	if err != nil {
		return acme.WrapError(acme.ErrorBadCSRType, err, "invalid composite csr metadata")
	}
	projection.PublicKey = typedCSR.SubjectPublicKey()
	f.csr = projection
	f.signatureRequest = request
	return nil
}

var defaultOrderExpiry = time.Hour * 24
var defaultOrderBackdate = time.Minute

type orderSelector interface {
	UsesIssuerRuntime() bool
	AssignAuthenticatedACMEOrder(context.Context, string, string, func(registry.Assignment) error) error
}

type replacementOrderSelector interface {
	AssignAuthenticatedACMEReplacement(context.Context, string, string, []byte, func(registry.Assignment) error) error
}

var _ orderSelector = (*authority.Authority)(nil)
var _ replacementOrderSelector = (*authority.Authority)(nil)

type boundOrderStore interface {
	CreateBoundOrder(context.Context, *acme.Order, []*acme.Authorization) error
}

func renderOrderSelectionError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, registry.ErrNoOrderBinding):
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType, "issuer assignment unavailable"))
	case errors.Is(err, registry.ErrStaleOrderRevision):
		// Signal the smallest positive whole-second delay. Only pre-insertion
		// revision changes are safe to retry with a fresh ACME nonce.
		w.Header().Set("Retry-After", "1")
		problem := acme.NewErrorISE("issuer revision changed before order creation")
		problem.Status = http.StatusServiceUnavailable
		render.Error(w, r, problem)
	default:
		return false
	}
	return true
}

// NewOrder ACME api for creating a new order.
func NewOrder(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ca := mustAuthority(ctx)
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	prov, err := provisionerFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	payload, err := payloadFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	nor, err := DecodeNewOrderRequest(payload.value)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	if err := nor.Validate(); err != nil {
		render.Error(w, r, err)
		return
	}
	if nor.popPublicKey != nil {
		if !poPAccountScope(acc, prov.GetID()) {
			render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
				"PoP account does not belong to this provisioner"))
			return
		}
		if issuer, ok := acme.MTCOrderIssuerFromContext(ctx); ok &&
			issuer.ProvisionerID() == prov.GetID() {
			render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType,
				"ML-KEM PoP is unavailable on an MTC provisioner"))
			return
		}
	}
	// TODO(hs): gather all errors, so that we can build one response with ACME subproblems
	// include the nor.Validate() error here too, like in the example in the ACME RFC?

	acmeProv, err := acmeProvisionerFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	if nor.popPublicKey != nil {
		if acc.Key == nil || !acc.Key.Valid() || !acc.Key.IsPublic() {
			render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType, "missing authenticated account key"))
			return
		}
		if nor.popPublicKey.ContainsPublicKey(acc.Key.Key) {
			render.Error(w, r, acme.NewError(acme.ErrorBadPopKeyType, "PoP key reuses the account key"))
			return
		}
		if !acmeProv.PoPEnabled() || !acmeProv.AllowsPoPProfile(string(nor.popPublicKey.Profile())) {
			render.Error(w, r, acme.NewError(acme.ErrorPopKeyRejectedByPolicyType, "PoP is not allowed for this key"))
			return
		}
	}
	selectedProfile, profileErr := selectOrderProfile(ctx, acmeProv.GetID(),
		nor.Profile, payload.value)
	if profileErr != nil {
		render.Error(w, r, profileErr)
		return
	}

	var eak *acme.ExternalAccountKey
	if acmeProv.RequireEAB {
		if eak, err = db.GetExternalAccountKeyByAccountID(ctx, prov.GetID(), acc.ID); err != nil {
			render.Error(w, r, acme.WrapErrorISE(err, "error retrieving external account binding key"))
			return
		}
		if eak == nil {
			render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
				"account has no verified external account binding"))
			return
		}
	}

	acmePolicy, err := newACMEPolicyEngine(eak)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error creating ACME policy engine"))
		return
	}

	for _, identifier := range nor.Identifiers {
		if identifier.Type == acme.PoP {
			continue
		}
		if acmeProv.PublicDNSOnly && (identifier.Type != acme.DNS ||
			!acme.PublicDNSName(strings.TrimPrefix(identifier.Value, "*."))) {
			render.Error(w, r, acme.NewError(acme.ErrorRejectedIdentifierType, "public DNS identifier required"))
			return
		}
		// evaluate the ACME account level policy
		if err = isIdentifierAllowed(acmePolicy, identifier); err != nil {
			render.Error(w, r, acme.WrapError(acme.ErrorRejectedIdentifierType, err, "not authorized"))
			return
		}
		// evaluate the provisioner level policy
		orderIdentifier := provisioner.ACMEIdentifier{Type: provisioner.ACMEIdentifierType(identifier.Type), Value: identifier.Value}
		if err = prov.AuthorizeOrderIdentifier(ctx, orderIdentifier); err != nil {
			render.Error(w, r, acme.WrapError(acme.ErrorRejectedIdentifierType, err, "not authorized"))
			return
		}
		// evaluate the authority level policy
		if err = ca.AreSANsAllowed(ctx, []string{identifier.Value}); err != nil {
			render.Error(w, r, acme.WrapError(acme.ErrorRejectedIdentifierType, err, "not authorized"))
			return
		}
	}
	var replacesID string
	var predecessor *acme.Certificate
	if nor.Replaces != nil {
		replacesID = *nor.Replaces
		predecessor, err = validateReplacement(ctx, db, acc, prov,
			nor.Identifiers, replacesID)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		if _, ok := db.(acme.ReplacementOrderStore); !ok {
			render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType,
				"ACME replacement order storage is unavailable"))
			return
		}
	}

	now := clock.Now()
	// New order.
	o := &acme.Order{
		AccountID:          acc.ID,
		ProvisionerID:      prov.GetID(),
		Status:             acme.StatusPending,
		Identifiers:        nor.Identifiers,
		ExpiresAt:          now.Add(defaultOrderExpiry),
		AuthorizationIDs:   make([]string, len(nor.Identifiers)),
		NotBefore:          nor.NotBefore,
		NotAfter:           nor.NotAfter,
		Replaces:           replacesID,
		ReplacementOverlap: replacesID != "" && acme.ReplacementOverlapAllowed(prov),
		Profile:            selectedProfile,
	}

	if o.NotBefore.IsZero() {
		o.NotBefore = now
	}
	if o.NotAfter.IsZero() {
		o.NotAfter = o.NotBefore.Add(prov.DefaultTLSCertDuration())
	}

	// if request NotBefore was empty, then backdate the order.NotBefore (now)
	// to avoid timing issues.
	if nor.NotBefore.IsZero() {
		backdate := defaultOrderBackdate
		if bd := ca.GetBackdate(); bd != nil {
			backdate = *bd
		}
		o.NotBefore = o.NotBefore.Add(-backdate)
	}

	if issuer, ok := acme.MTCOrderIssuerFromContext(ctx); ok && issuer.ProvisionerID() == prov.GetID() {
		if policy, ok := issuer.(interface{ MTCCalendarValidity() (int, time.Time) }); ok {
			months, expiry := policy.MTCCalendarValidity()
			if months != 0 {
				if err := setMTCCalendarValidity(o, nor.NotAfter, months, expiry); err != nil {
					render.Error(w, r, err)
					return
				}
			}
		}
	}

	runtime, hasRuntime := ca.(interface{ UsesIssuerRuntime() bool })
	bound := hasRuntime && runtime.UsesIssuerRuntime()
	if bound && !acme.ValidOrderIdentifiers(o.Identifiers) {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType, "invalid or duplicate order identifiers"))
		return
	}
	selector, selectable := ca.(orderSelector)
	if bound && !selectable {
		render.Error(w, r, acme.NewErrorISE("ACME order selection is unavailable"))
		return
	}
	authorizations := make([]*acme.Authorization, 0, len(o.Identifiers))
	var poPVerifier [sha256.Size]byte
	var poPCiphertext []byte
	if nor.popPublicKey != nil {
		fingerprint, err := acme.KeyToID(acc.Key)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		challenge, err := popkem.NewChallenge(nor.popPublicKey, payload.value)
		if err != nil {
			render.Error(w, r, acme.WrapErrorISE(err, "error creating PoP challenge"))
			return
		}
		poPVerifier = challenge.Verifier
		poPCiphertext = challenge.Ciphertext
		o.PoP = &acme.PoPOrderBinding{
			AccountKeyID:         fingerprint,
			AccountKeyGeneration: acc.KeyGeneration,
			SubjectSPKI:          nor.popSPKI,
			Profile:              nor.popPublicKey.Profile(),
			ProvisionerName:      prov.GetName(),
			OrderPayload:         sha256.Sum256(payload.value),
		}
		o.PopKey = nor.PopKey
	}
	for i, identifier := range o.Identifiers {
		az := &acme.Authorization{
			AccountID:  acc.ID,
			Identifier: identifier,
			ExpiresAt:  o.ExpiresAt,
			Status:     acme.StatusPending,
		}
		if identifier.Type == acme.PoP {
			az.Token, err = randutil.Alphanumeric(32)
			if err == nil {
				az.Challenges = []*acme.Challenge{{
					AccountID:           acc.ID,
					Type:                acme.POP01,
					Token:               az.Token,
					Status:              acme.StatusPending,
					Key:                 nor.PopKey,
					ChallengeCiphertext: base64.RawURLEncoding.EncodeToString(poPCiphertext),
				}}
			}
		} else {
			err = buildAuthorization(ctx, az,
				nor.popPublicKey == nil && nor.Replaces == nil && !bound)
		}
		if err != nil {
			render.Error(w, r, err)
			return
		}
		if nor.popPublicKey != nil || nor.Replaces != nil || bound {
			authorizations = append(authorizations, az)
		} else {
			o.AuthorizationIDs[i] = az.ID
		}
	}

	// Build challenges without side effects before acquiring the revision
	// lease. Retain it only through the single atomic order insertion.
	create := func(selection registry.Assignment) error {
		if bound {
			if !selection.Valid() {
				return acme.NewErrorISE("invalid ACME issuer assignment")
			}
			capture, ok := prov.(interface{ CaptureOrderPolicy() ([]byte, error) })
			if !ok {
				return acme.NewErrorISE("ACME provisioner policy snapshot is unavailable")
			}
			raw, err := capture.CaptureOrderPolicy()
			if err != nil {
				return acme.WrapErrorISE(err, "ACME provisioner policy snapshot failed")
			}
			o.InitialPolicyJSON = raw
			o.Assignment = &selection
		}
		if nor.Replaces != nil {
			store := db.(acme.ReplacementOrderStore)
			if nor.popPublicKey != nil {
				return store.CreatePoPOrderReplacing(ctx, o, authorizations, poPVerifier, replacesID)
			}
			return store.CreateOrderReplacing(ctx, o, authorizations, replacesID)
		}
		if nor.popPublicKey != nil {
			store, ok := db.(acme.PoPOrderStore)
			if !ok {
				return acme.NewError(acme.ErrorNotImplementedType, "ACME PoP storage is unavailable")
			}
			return store.CreatePoPOrder(ctx, o, authorizations, poPVerifier)
		}
		if bound {
			store, ok := db.(boundOrderStore)
			if !ok {
				return acme.NewErrorISE("transactional ACME order storage is unavailable")
			}
			return store.CreateBoundOrder(ctx, o, authorizations)
		}
		return db.CreateOrder(ctx, o)
	}
	if bound {
		if predecessor != nil {
			replacement, ok := ca.(replacementOrderSelector)
			if !ok {
				render.Error(w, r, acme.NewErrorISE("ACME replacement selection is unavailable"))
				return
			}
			err = replacement.AssignAuthenticatedACMEReplacement(ctx, o.ProvisionerID, o.AccountID, predecessor.Leaf.Raw, create)
		} else {
			err = selector.AssignAuthenticatedACMEOrder(ctx, o.ProvisionerID, o.AccountID, create)
		}
		// Only the pre-insertion refusal is definitive. Storage failures
		// after the callback starts retain their original semantics.
		if o.Assignment == nil && renderOrderSelectionError(w, r, err) {
			return
		}
	} else {
		err = create(registry.Assignment{})
	}
	if err != nil {
		var retryAfter interface{ RetryAfter() time.Duration }
		if errors.As(err, &retryAfter) {
			delay := retryAfter.RetryAfter()
			if delay > 0 {
				seconds := int64(delay / time.Second)
				if delay%time.Second != 0 {
					seconds++
				}
				w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
			}
		}
		var acmeErr *acme.Error
		if errors.As(err, &acmeErr) {
			render.Error(w, r, acmeErr)
		} else {
			render.Error(w, r, acme.WrapErrorISE(err, "error creating order"))
		}
		return
	}

	linker.LinkOrder(ctx, o)

	w.Header().Set("Location", linker.GetLink(ctx, acme.OrderLinkType, o.ID))
	render.JSONStatus(w, r, o, http.StatusCreated)
}

func isIdentifierAllowed(acmePolicy policy.X509Policy, identifier acme.Identifier) error {
	if acmePolicy == nil {
		return nil
	}
	return acmePolicy.AreSANsAllowed([]string{identifier.Value})
}

func newACMEPolicyEngine(eak *acme.ExternalAccountKey) (policy.X509Policy, error) {
	if eak == nil {
		//nolint:nilnil,nolintlint // expected values
		return nil, nil
	}
	return policy.NewX509PolicyEngine(eak.Policy)
}

func trimIfWildcard(value string) (string, bool) {
	if after, ok := strings.CutPrefix(value, "*."); ok {
		return after, true
	}
	return value, false
}

func newAuthorization(ctx context.Context, az *acme.Authorization) error {
	return buildAuthorization(ctx, az, true)
}

func buildAuthorization(ctx context.Context, az *acme.Authorization, persist bool) error {
	value, isWildcard := trimIfWildcard(az.Identifier.Value)
	az.Wildcard = isWildcard
	az.Identifier = acme.Identifier{
		Value: value,
		Type:  az.Identifier.Type,
	}

	chTypes := challengeTypes(az)

	var err error
	az.Token, err = randutil.Alphanumeric(32)
	if err != nil {
		return acme.WrapErrorISE(err, "error generating random alphanumeric ID")
	}

	db := acme.MustDatabaseFromContext(ctx)
	prov := acme.MustProvisionerFromContext(ctx)
	az.Challenges = make([]*acme.Challenge, 0, len(chTypes))
	for _, typ := range chTypes {
		if !prov.IsChallengeEnabled(ctx, provisioner.ACMEChallenge(typ)) {
			continue
		}

		var target string
		switch az.Identifier.Type {
		case acme.WireUser:
			wireOptions, err := prov.GetOptions().GetWireOptions()
			if err != nil {
				return acme.WrapErrorISE(err, "failed getting Wire options")
			}
			target, err = wireOptions.GetOIDCOptions().EvaluateTarget("") // TODO(hs): determine if required by Wire
			if err != nil {
				return acme.WrapError(acme.ErrorMalformedType, err, "invalid Go template registered for 'target'")
			}
		case acme.WireDevice:
			wireID, err := wire.ParseDeviceID(az.Identifier.Value)
			if err != nil {
				return acme.WrapError(acme.ErrorMalformedType, err, "failed parsing WireDevice")
			}
			clientID, err := wire.ParseClientID(wireID.ClientID)
			if err != nil {
				return acme.WrapError(acme.ErrorMalformedType, err, "failed parsing ClientID")
			}
			wireOptions, err := prov.GetOptions().GetWireOptions()
			if err != nil {
				return acme.WrapErrorISE(err, "failed getting Wire options")
			}
			target, err = wireOptions.GetDPOPOptions().EvaluateTarget(clientID.DeviceID)
			if err != nil {
				return acme.WrapError(acme.ErrorMalformedType, err, "invalid Go template registered for 'target'")
			}
		}

		ch := &acme.Challenge{
			AccountID: az.AccountID,
			Value:     az.Identifier.Value,
			Type:      typ,
			Token:     az.Token,
			Status:    acme.StatusPending,
			Target:    target,
		}
		if persist {
			if err := db.CreateChallenge(ctx, ch); err != nil {
				return acme.WrapErrorISE(err, "error creating challenge")
			}
		}
		az.Challenges = append(az.Challenges, ch)
	}
	if persist {
		if err = db.CreateAuthorization(ctx, az); err != nil {
			return acme.WrapErrorISE(err, "error creating authorization")
		}
	}
	return nil
}

// GetOrder ACME api for retrieving an order.
func GetOrder(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	prov, err := provisionerFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}

	o, err := db.GetOrder(ctx, chi.URLParam(r, "ordID"))
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving order"))
		return
	}
	if acc.ID != o.AccountID {
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
			"account '%s' does not own order '%s'", acc.ID, o.ID))
		return
	}
	if prov.GetID() != o.ProvisionerID || o.PoP != nil && !poPAccountScope(acc, o.ProvisionerID) {
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
			"provisioner '%s' does not own order '%s'", prov.GetID(), o.ID))
		return
	}
	if err = o.UpdateStatus(ctx, db); err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error updating order status"))
		return
	}

	if o.Assignment != nil && o.Status == acme.StatusProcessing {
		if err = o.ReconcileBoundFinalization(ctx, db, mustAuthority(ctx), prov); err != nil {
			render.Error(w, r, err)
			return
		}
	}

	linker.LinkOrder(ctx, o)

	w.Header().Set("Location", linker.GetLink(ctx, acme.OrderLinkType, o.ID))
	render.JSON(w, r, o)
}

// FinalizeOrder attempts to finalize an order and create a certificate.
func FinalizeOrder(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	prov, err := provisionerFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	payload, err := payloadFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	ca := mustAuthority(ctx)
	mtcIssuer, mtcAvailable := acme.MTCOrderIssuerFromContext(ctx)
	mtcSelected := mtcAvailable && mtcIssuer.ProvisionerID() == prov.GetID()
	// The authenticated order determines its finalization grammar. Do not
	// interpret a CSR or a client-supplied marker as a method selector.
	var o *acme.Order
	if _, supportsPoP := db.(acme.PoPOrderStore); supportsPoP && !mtcSelected {
		o, err = loadOwnedOrder(ctx, db, chi.URLParam(r, "ordID"), acc, prov)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		if o.Assignment == nil {
			if err := o.CheckSingleIssuerFinalization(ca); err != nil {
				render.Error(w, r, err)
				return
			}
		}
		if o.PoP != nil {
			finalizePoP(w, r, db, o, prov, payload.value)
			return
		}
	}
	var fr FinalizeRequest
	if mtcSelected {
		fr, err = parseMTCFinalizePayload(payload.value)
	} else {
		err = parseCSRFinalizePayload(payload.value, &fr)
	}
	if err != nil {
		render.Error(w, r, acme.WrapError(acme.ErrorMalformedType, err,
			"failed to parse finalize-order request payload"))
		return
	}
	if fr.MTCLifecycle != nil && !mtcSelected {
		render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType,
			"mtcLifecycle requires the selected MTC provisioner"))
		return
	}
	compositeAuthority, compositeCapable := ca.(acme.CompositeCertificateAuthority)
	compositeSelected := false
	slhAuthority, slhCapable := ca.(acme.SLHCertificateAuthority)
	slhSelected := false
	if o == nil && (mtcSelected || compositeCapable || slhCapable) {
		o, err = loadOwnedOrder(ctx, db, chi.URLParam(r, "ordID"), acc, prov)
		if err != nil {
			render.Error(w, r, err)
			return
		}
	}
	if o != nil && o.Assignment != nil && !mtcSelected {
		err = fr.validateBoundRequest()
	} else if !mtcSelected && (compositeCapable || slhCapable) {
		configured, configErr := acmeProvisionerFromContext(ctx)
		if configErr != nil {
			render.Error(w, r, configErr)
			return
		}
		if compositeCapable {
			issuer, selected := compositeAuthority.CompositeX509Profile()
			compositeSelected, err = fr.validateCompositeRoute(issuer, selected, configured)
		}
		if err == nil && !compositeSelected {
			if slhCapable {
				issuer, _ := slhAuthority.SLHX509Profile()
				slhSelected, err = fr.validateNativeOrSLH(issuer, configured)
			} else {
				err = fr.Validate()
			}
		}
	} else {
		err = fr.Validate()
	}
	if err != nil {
		render.Error(w, r, err)
		return
	}

	if o == nil {
		o, err = loadOwnedOrder(ctx, db, chi.URLParam(r, "ordID"), acc, prov)
		if err != nil {
			render.Error(w, r, err)
			return
		}
	}
	if o.Assignment == nil {
		if err := o.CheckSingleIssuerFinalization(ca); err != nil {
			render.Error(w, r, err)
			return
		}
	}
	if o.Profile != "" &&
		(o.Profile != acme.MTCShortLivedProfile || !mtcSelected) {
		render.Error(w, r, acme.NewError(acme.ErrorInvalidProfileType,
			"order profile is unavailable for this provisioner"))
		return
	}
	if o.PoP != nil {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
			"ML-KEM PoP finalize does not accept a CSR"))
		return
	}
	if err := validateFinalizationPolicies(ctx, db, prov, o); err != nil {
		render.Error(w, r, err)
		return
	}
	if err := validateAccountKeySeparation(acc, fr.csr); err != nil {
		render.Error(w, r, err)
		return
	}

	if mtcSelected {
		mtcIssuer, err = o.SelectMTCIssuer(ctx, mtcIssuer)
		if err != nil {
			render.Error(w, r, err)
			return
		}
	}

	if mtcSelected && fr.MTCLifecycle != nil {
		lifecycleIssuer, ok := mtcIssuer.(acme.MTCLifecycleIssuer)
		if !ok {
			render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType,
				"MTC lifecycle is unavailable"))
			return
		}
		binding, jti, expiry, proofErr := prepareMTCLifecycle(ctx,
			fr.MTCLifecycle, fr.csr, lifecycleIssuer, ca, prov,
			acc.ID, o.ID)
		if proofErr != nil {
			render.Error(w, r, proofErr)
			return
		}
		err = o.FinalizeMTCLifecycle(ctx, db, fr.csr, ca, mtcIssuer,
			prov, binding, jti, expiry)
	} else if mtcSelected {
		err = o.FinalizeMTC(ctx, db, fr.csr, ca, mtcIssuer, prov)
	} else if o.Assignment != nil {
		err = o.FinalizeBound(ctx, db, fr.signatureRequest, ca, prov)
	} else if compositeSelected {
		err = o.FinalizeComposite(ctx, db, fr.csr, fr.signatureRequest, compositeAuthority, prov)
	} else if slhSelected {
		err = o.FinalizeSLH(ctx, db, fr.csr, fr.signatureRequest, slhAuthority, prov)
	} else {
		err = o.Finalize(ctx, db, fr.csr, ca, prov)
	}
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error finalizing order"))
		return
	}

	linker.LinkOrder(ctx, o)

	w.Header().Set("Location", linker.GetLink(ctx, acme.OrderLinkType, o.ID))
	render.JSON(w, r, o)
}

func loadOwnedOrder(ctx context.Context, db acme.DB, orderID string,
	account *acme.Account, prov acme.Provisioner,
) (*acme.Order, error) {
	order, err := db.GetOrder(ctx, orderID)
	if err != nil {
		return nil, acme.WrapErrorISE(err, "error retrieving order")
	}
	if account.ID != order.AccountID {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"account '%s' does not own order '%s'", account.ID, order.ID)
	}
	if prov.GetID() != order.ProvisionerID || order.PoP != nil && !poPAccountScope(account, order.ProvisionerID) {
		return nil, acme.NewError(acme.ErrorUnauthorizedType,
			"provisioner '%s' does not own order '%s'", prov.GetID(), order.ID)
	}
	return order, nil
}

// challengeTypes determines the types of challenges that should be used
// for the ACME authorization request.
func challengeTypes(az *acme.Authorization) []acme.ChallengeType {
	var chTypes []acme.ChallengeType

	switch az.Identifier.Type {
	case acme.IP:
		chTypes = []acme.ChallengeType{acme.HTTP01, acme.TLSALPN01}
	case acme.DNS:
		chTypes = []acme.ChallengeType{acme.DNS01}
		// HTTP and TLS challenges can only be used for identifiers without wildcards.
		if !az.Wildcard {
			chTypes = append(chTypes, []acme.ChallengeType{acme.HTTP01, acme.TLSALPN01}...)
		}
	case acme.PermanentIdentifier:
		chTypes = []acme.ChallengeType{acme.DEVICEATTEST01}
	case acme.WireUser:
		chTypes = []acme.ChallengeType{acme.WIREOIDC01}
	case acme.WireDevice:
		chTypes = []acme.ChallengeType{acme.WIREDPOP01}
	default:
		chTypes = []acme.ChallengeType{}
	}

	return chTypes
}
