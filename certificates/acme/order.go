package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/wire"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db/registry"
)

// CheckSingleIssuerFinalization refuses issuer-bound orders,
// even when an authority is reopened without its issuer registry.
// Conversely, an existing unbound core is not a selection instruction.
func (o *Order) CheckSingleIssuerFinalization(ca CertificateAuthority) error {
	runtime, ok := ca.(interface{ UsesIssuerRuntime() bool })
	if o != nil && o.Assignment != nil || ok && runtime.UsesIssuerRuntime() {
		return NewError(ErrorOrderNotReadyType, "issuer-bound finalization is unavailable")
	}
	return nil
}

type IdentifierType string

const (
	// IP is the ACME ip identifier type
	IP IdentifierType = "ip"
	// DNS is the ACME dns identifier type
	DNS IdentifierType = "dns"
	// PermanentIdentifier is the ACME permanent-identifier identifier type
	// defined in https://datatracker.ietf.org/doc/html/draft-bweeks-acme-device-attest-00
	PermanentIdentifier IdentifierType = "permanent-identifier"
	// WireUser is the Wire user identifier type
	WireUser IdentifierType = "wireapp-user"
	// WireDevice is the Wire device identifier type
	WireDevice IdentifierType = "wireapp-device"
	// PoP identifies the possession authorization in an ML-KEM order.
	PoP IdentifierType = "pop"
)

// Identifier encodes the type that an order pertains to.
type Identifier struct {
	Type  IdentifierType `json:"type"`
	Value string         `json:"value"`
}

// Order contains order metadata for the ACME protocol order type.
type Order struct {
	ID                 string       `json:"id"`
	AccountID          string       `json:"-"`
	ProvisionerID      string       `json:"-"`
	Status             Status       `json:"status"`
	ExpiresAt          time.Time    `json:"expires"`
	Identifiers        []Identifier `json:"identifiers"`
	NotBefore          time.Time    `json:"notBefore"`
	NotAfter           time.Time    `json:"notAfter"`
	Error              *Error       `json:"error,omitempty"`
	AuthorizationIDs   []string     `json:"-"`
	AuthorizationURLs  []string     `json:"authorizations"`
	FinalizeURL        string       `json:"finalize"`
	CertificateID      string       `json:"-"`
	CertificateURL     string       `json:"certificate,omitempty"`
	Replaces           string       `json:"replaces,omitempty"`
	ReplacementOverlap bool         `json:"-"`
	Profile            string       `json:"profile,omitempty"`
	// Assignment is the immutable issuer chosen at acceptance. It is
	// private to the authority. A missing assignment cannot be filled
	// from the current issuer of a later revision.
	Assignment *registry.Assignment `json:"-"`
	// InitialPolicyJSON is the canonical public provisioner policy captured
	// atomically with the order. It is never accepted from a client.
	InitialPolicyJSON []byte `json:"-"`
	// MTC binds a deferred issuance to this order. It is never sent to ACME clients.
	MTC *MTCOrderBinding `json:"-"`
	// MTCLifecycle binds a proved renew or rekey to the canonical prior log
	// entry. It is internal and cannot be supplied by an ACME response body.
	MTCLifecycle *MTCLifecycleBinding `json:"-"`
	// PoP fixes an ML-KEM subject key for one ACME PoP-01 order.
	PoP *PoPOrderBinding `json:"-"`
	// PopKey is the base64url DER SPKI echoed to ACME PoP-01 clients.
	PopKey string `json:"popKey,omitempty"`
}

// MTCShortLivedProfile selects the MTC issuer and its provisioner-defined
// validity. A missing profile retains the provisioner's existing behavior.
const MTCShortLivedProfile = "mtcshortlived"

// ValidOrderProfile bounds the profiles persisted with ACME orders.
func ValidOrderProfile(profile string) bool {
	return profile == "" || profile == MTCShortLivedProfile
}

// MTCOrderBinding identifies one authorized, deferred issuance. Neither value
// is an authorization credential; the account and provisioner still own the order.
type MTCOrderBinding struct {
	// Origin is immutable. Empty is supported only by a single-log store.
	Origin    string   `json:"origin,omitempty"`
	RequestID [32]byte `json:"requestID"`
	CSRHash   [32]byte `json:"csrHash"`
}

// MaxOrderIdentifiers is the product limit for one ACME newOrder request.
// It is a resource bound, not a limit imposed by RFC 8555.
const MaxOrderIdentifiers = 128

// Valid reports whether both hashes identify a concrete request and CSR.
func (b *MTCOrderBinding) Valid() bool {
	return b != nil && b.RequestID != [32]byte{} && b.CSRHash != [32]byte{}
}

// UpdateStatus updates the ACME Order Status if necessary.
// Changes to the order are saved using the database interface.
func (o *Order) UpdateStatus(ctx context.Context, db DB) error {
	if o.PoP != nil {
		store, ok := db.(PoPOrderStore)
		if !ok {
			return NewErrorISE("ACME PoP order storage is unavailable")
		}
		fresh, err := store.RefreshPoPOrder(ctx, o.AccountID,
			o.ProvisionerID, o.ID)
		if err != nil {
			return err
		}
		*o = *fresh
		return releaseInvalidReplacement(ctx, db, o)
	}
	var now time.Time
	if o.Status == StatusPending || o.Status == StatusReady {
		var err error
		now, err = acmeDecisionNow(ctx, db)
		if err != nil {
			return err
		}
	}
	expired := false
	becameReady := false

	switch o.Status {
	case StatusInvalid:
		return releaseInvalidReplacement(ctx, db, o)
	case StatusValid:
		return nil
	case StatusProcessing:
		if o.MTC == nil {
			if slhStore, ok := db.(SLHFinalizationStore); ok {
				err := slhStore.CheckSLHFinalization(ctx, o.ID,
					o.AccountID, [32]byte{})
				if err == nil {
					return nil
				}
				if err != ErrNotFound {
					return err
				}
			}
			if handled, err := o.refreshClassicProcessing(ctx, db); handled {
				return err
			}
			if classicStore, ok := db.(interface {
				CheckClassicProcessingV3(context.Context, string, string) error
			}); ok {
				err := classicStore.CheckClassicProcessingV3(ctx,
					o.ID, o.AccountID)
				if err == nil {
					return nil
				}
				if !errors.Is(err, ErrNotFound) {
					return err
				}
			}
			store, ok := db.(SQLFinalizationStore)
			if !ok || !store.SQLSharedFinalization() {
				return NewErrorISE("invalid processing order %s", o.ID)
			}
			return store.CheckClassicFinalization(ctx, o.ID,
				o.AccountID, [32]byte{})
		}
		if !o.MTC.Valid() || o.CertificateID != "" {
			return NewErrorISE("invalid processing order %s", o.ID)
		}
		if store, ok := db.(MTCFamilyOrderStore); ok {
			updated, err := store.RefreshMTCFamilyOrder(ctx, o.ID, o.AccountID, o.ProvisionerID)
			if err != nil {
				return err
			}
			if updated == nil {
				return NewErrorISE("MTC order refresh is unavailable")
			}
			*o = *updated
			if o.Status == StatusInvalid {
				return releaseInvalidReplacement(ctx, db, o)
			}
		}
		// The reserved request may already have reached the journal. Expiry
		// stops new issuance but cannot erase an uncertain external effect.
		return nil
	case StatusReady:
		if !now.Before(o.ExpiresAt) {
			o.Status = StatusInvalid
			o.Error = NewError(ErrorMalformedType, "order has expired")
			expired = true
			break
		}
		for _, azID := range o.AuthorizationIDs {
			az, err := db.GetAuthorization(ctx, azID)
			if err != nil {
				return WrapErrorISE(err,
					"error getting authorization ID %s", azID)
			}
			if err := az.UpdateStatus(ctx, db); err != nil {
				return WrapErrorISE(err,
					"error updating authorization ID %s", azID)
			}
			if az.Status != StatusValid {
				o.Status = StatusInvalid
				o.Error = NewError(ErrorUnauthorizedType,
					"order authorization is no longer valid")
				break
			}
		}
		if o.Status == StatusInvalid {
			break
		}
		return nil
	case StatusPending:
		// Check expiry
		if !now.Before(o.ExpiresAt) {
			o.Status = StatusInvalid
			o.Error = NewError(ErrorMalformedType, "order has expired")
			expired = true
			break
		}

		var count = map[Status]int{
			StatusValid:       0,
			StatusInvalid:     0,
			StatusDeactivated: 0,
			StatusPending:     0,
		}
		for _, azID := range o.AuthorizationIDs {
			az, err := db.GetAuthorization(ctx, azID)
			if err != nil {
				return WrapErrorISE(err, "error getting authorization ID %s", azID)
			}
			if err = az.UpdateStatus(ctx, db); err != nil {
				return WrapErrorISE(err, "error updating authorization ID %s", azID)
			}
			st := az.Status
			count[st]++
		}
		switch {
		case count[StatusInvalid] > 0 || count[StatusDeactivated] > 0:
			o.Status = StatusInvalid

		// No change in the order status, so just return the order as is -
		// without writing any changes.
		case count[StatusPending] > 0:
			return nil

		case count[StatusValid] == len(o.AuthorizationIDs):
			o.Status = StatusReady
			becameReady = true

		default:
			return NewErrorISE("unexpected authz status")
		}
	default:
		return NewErrorISE("unrecognized order status: %s", o.Status)
	}

	var err error
	if expired {
		if updater, ok := db.(interface {
			UpdateExpiredOrder(context.Context, *Order) error
		}); ok {
			err = updater.UpdateExpiredOrder(ctx, o)
		} else if acmeSharedSQL(db) {
			err = NewErrorISE("ACME SQL expiry transition is unavailable")
		} else {
			err = db.UpdateOrder(ctx, o)
		}
	} else if becameReady {
		if updater, ok := db.(interface {
			UpdateReadyOrder(context.Context, *Order) error
		}); ok {
			err = updater.UpdateReadyOrder(ctx, o)
		} else if acmeSharedSQL(db) {
			err = NewErrorISE("ACME SQL ready transition is unavailable")
		} else {
			err = db.UpdateOrder(ctx, o)
		}
	} else {
		err = db.UpdateOrder(ctx, o)
	}
	if err != nil {
		return WrapErrorISE(err, "error updating order")
	}

	return releaseInvalidReplacement(ctx, db, o)
}

// getAuthorizationFingerprint returns a fingerprint from the list of authorizations. This
// fingerprint is used on the device-attest-01 flow to verify the attestation
// certificate public key with the CSR public key.
//
// There's no point on reading all the authorizations as there will be only one
// for a permanent identifier.
func (o *Order) getAuthorizationFingerprint(ctx context.Context, db DB) (string, error) {
	for _, azID := range o.AuthorizationIDs {
		az, err := db.GetAuthorization(ctx, azID)
		if err != nil {
			return "", WrapErrorISE(err, "error getting authorization %q", azID)
		}
		// There's no point on reading all the authorizations as there will
		// be only one for a permanent identifier.
		if az.Fingerprint != "" {
			return az.Fingerprint, nil
		}
	}
	return "", nil
}

// Finalize signs a certificate if the necessary conditions for Order completion
// have been met.
//
// TODO(mariano): Here or in the challenge validation we should perform some
// external validation using the identifier value and the attestation data. From
// a validation service we can get the list of SANs to set in the final
// certificate.
func (o *Order) Finalize(ctx context.Context, db DB, csr *x509.CertificateRequest, auth CertificateAuthority, p Provisioner) error {
	return o.finalize(ctx, db, csr, auth, nil, nil, nil, nil,
		casapi.X509Request{}, p)
}

// FinalizeComposite keeps ACME's account, identifier, template and order
// checks while signing a verified composite request through the typed CA path.
func (o *Order) FinalizeComposite(ctx context.Context, db DB, csr *x509.CertificateRequest,
	request casapi.X509Request, auth CompositeCertificateAuthority, p Provisioner,
) error {
	return o.finalize(ctx, db, csr, auth, auth, nil, nil, nil, request, p)
}

// FinalizeMTC reuses ACME's authorization and template checks before
// submitting one deferred MTC issuance. A durable processing reservation
// precedes the journal append so an uncertain append is never retried blind.
func (o *Order) FinalizeMTC(ctx context.Context, db DB,
	csr *x509.CertificateRequest, auth CertificateAuthority,
	issuer MTCOrderIssuer, p Provisioner,
) error {
	if o == nil || csr == nil || issuer == nil || issuer.Origin() == "" ||
		issuer.ProvisionerID() != o.ProvisionerID {
		return NewErrorISE("MTC issuer or CSR is unavailable")
	}
	var err error
	issuer, err = o.SelectMTCIssuer(ctx, issuer)
	if err != nil {
		return err
	}
	if o.MTCLifecycle != nil {
		return NewError(ErrorOrderNotReadyType,
			"MTC lifecycle order requires its signed proof")
	}
	return o.finalize(ctx, db, csr, auth, nil, nil, issuer, nil,
		casapi.X509Request{}, p)
}

type mtcLifecycleIntent struct {
	binding   MTCLifecycleBinding
	jti       string
	expiresAt time.Time
}

func (o *Order) matchesMTCLifecycle(intent *mtcLifecycleIntent) bool {
	if o == nil {
		return false
	}
	if intent == nil {
		return o.MTCLifecycle == nil
	}
	if o.MTCLifecycle == nil {
		return o.Status == StatusReady && o.MTC == nil
	}
	return *o.MTCLifecycle == intent.binding
}

// FinalizeMTCLifecycle applies the ordinary ACME identifier and template
// checks, then atomically reserves the already verified proof identifier with
// the order intent. The caller must validate the old MTC certificate, proof
// signature, current revocation state and provisioner policy first.
func (o *Order) FinalizeMTCLifecycle(ctx context.Context, db DB,
	csr *x509.CertificateRequest, auth CertificateAuthority,
	issuer MTCOrderIssuer, p Provisioner,
	binding MTCLifecycleBinding, jti string, expiresAt time.Time,
) error {
	if o == nil || ctx == nil || ctx.Err() != nil || db == nil ||
		csr == nil || auth == nil || p == nil || issuer == nil ||
		issuer.Origin() == "" || issuer.ProvisionerID() != o.ProvisionerID ||
		!binding.Valid() || binding.CSRHash != sha256.Sum256(csr.Raw) ||
		jti == "" || expiresAt.IsZero() {
		return NewError(ErrorMalformedType, "invalid MTC lifecycle proof context")
	}
	var err error
	issuer, err = o.SelectMTCIssuer(ctx, issuer)
	if err != nil {
		return err
	}
	return o.finalize(ctx, db, csr, auth, nil, nil, issuer,
		&mtcLifecycleIntent{binding, jti, expiresAt},
		casapi.X509Request{}, p)
}

func (o *Order) finalize(ctx context.Context, db DB, csr *x509.CertificateRequest,
	auth CertificateAuthority, compositeAuth CompositeCertificateAuthority,
	slhAuth SLHCertificateAuthority,
	mtcIssuer MTCOrderIssuer, lifecycle *mtcLifecycleIntent,
	request casapi.X509Request, p Provisioner,
) error {
	if mtcIssuer != nil && o.MTC != nil && o.MTC.Origin != "" && o.MTC.Origin != mtcIssuer.Origin() {
		return NewError(ErrorOrderNotReadyType, "MTC order belongs to another journal")
	}
	if err := o.checkFinalizationAuthority(auth); err != nil {
		return err
	}
	if csr == nil {
		return NewError(ErrorBadCSRType, "certificate request is absent")
	}
	csrDER := csr.Raw
	if typedDER := request.RawDER(); len(typedDER) != 0 {
		csrDER = typedDER
	}
	csrHash := sha256.Sum256(csrDER)
	if err := o.UpdateStatus(ctx, db); err != nil {
		return err
	}

	switch o.Status {
	case StatusInvalid:
		if o.Assignment != nil {
			return abandonedBoundOrder()
		}
		return NewError(ErrorOrderNotReadyType, "order %s has been abandoned", o.ID)
	case StatusValid:
		if o.Assignment != nil {
			return o.checkBoundCompletedCSR(ctx, db, csrHash)
		}
		if mtcIssuer != nil && !o.matchesMTCLifecycle(lifecycle) {
			return NewError(ErrorOrderNotReadyType,
				"MTC lifecycle order has another proof intent")
		}
		return nil
	case StatusPending:
		return NewError(ErrorOrderNotReadyType, "order %s is not ready", o.ID)
	case StatusProcessing:
		if o.Assignment != nil {
			if err := o.reconcileBoundFinalization(ctx, db, auth, p, &csrHash); err != nil {
				return err
			}
			if o.Status == StatusValid {
				return nil
			}
			if o.Status == StatusInvalid {
				return abandonedBoundOrder()
			}
			return NewError(ErrorOrderNotReadyType, "bound signing outcome remains uncertain")
		}
		if slhAuth != nil {
			store, ok := db.(SLHFinalizationStore)
			if !ok || store.CheckSLHFinalization(ctx, o.ID,
				o.AccountID, csrHash) != nil {
				return NewError(ErrorOrderNotReadyType,
					"order %s is processing another issuance", o.ID)
			}
			return nil
		}
		if mtcIssuer == nil {
			store, ok := db.(SQLFinalizationStore)
			if !ok || !store.SQLSharedFinalization() || csr == nil {
				return NewError(ErrorOrderNotReadyType,
					"order %s is processing issuance", o.ID)
			}
			if err := store.CheckClassicFinalization(ctx, o.ID,
				o.AccountID, csrHash); err != nil {
				if errors.Is(err, ErrClassicFinalizationUncertain) {
					return NewError(ErrorOrderNotReadyType,
						"classic signing outcome is uncertain; operator reconciliation is required")
				}
				return NewError(ErrorBadCSRType,
					"order %s is processing another CSR", o.ID)
			}
			return nil
		}
		if mtcIssuer != nil && !o.matchesMTCLifecycle(lifecycle) {
			return NewError(ErrorOrderNotReadyType,
				"MTC lifecycle order has another proof intent")
		}
		if o.MTC == nil || csr == nil || sha256.Sum256(csr.Raw) != o.MTC.CSRHash {
			return NewError(ErrorBadCSRType, "order %s is processing a different CSR", o.ID)
		}
		if mtcIssuer == nil {
			return NewError(ErrorOrderNotReadyType,
				"order %s is processing MTC issuance", o.ID)
		}
		return nil
	case StatusReady:
		if mtcIssuer != nil && !o.matchesMTCLifecycle(lifecycle) {
			return NewError(ErrorOrderNotReadyType,
				"MTC lifecycle order has another proof intent")
		}
		if o.MTC != nil && mtcIssuer == nil {
			return NewError(ErrorOrderNotReadyType,
				"order %s is reserved for MTC issuance", o.ID)
		}
		break
	default:
		return NewErrorISE("unexpected status %s for order %s", o.Status, o.ID)
	}

	// Get key fingerprint if any. And then compare it with the CSR fingerprint.
	//
	// In device-attest-01 challenges we should check that the keys in the CSR
	// and the attestation certificate are the same.
	fingerprint, err := o.getAuthorizationFingerprint(ctx, db)
	if err != nil {
		return err
	}
	if fingerprint != "" {
		fp, err := keyutil.Fingerprint(csr.PublicKey)
		if err != nil {
			return WrapErrorISE(err, "error calculating key fingerprint")
		}
		if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(fp)) == 0 {
			return NewError(ErrorUnauthorizedType, "order %s csr does not match the attested key", o.ID)
		}
	}

	if o.Replaces != "" {
		if _, _, err := o.verifyFinalMandate(ctx, db, p, csr); err != nil {
			return err
		}
	}
	// canonicalize the CSR to allow for comparison
	csr = canonicalize(csr)

	// Template data
	data := x509util.NewTemplateData()
	if o.containsWireIdentifiers() {
		wireDB, ok := db.(WireDB)
		if !ok {
			return fmt.Errorf("db %T is not a WireDB", db)
		}
		subject, err := createWireSubject(o, csr)
		if err != nil {
			return fmt.Errorf("failed creating Wire subject: %w", err)
		}
		data.SetSubject(subject)

		// Inject Wire's custom challenges into the template once they have been validated
		dpop, err := wireDB.GetDpopToken(ctx, o.ID)
		if err != nil {
			return fmt.Errorf("failed getting Wire DPoP token: %w", err)
		}
		data.Set("Dpop", dpop)

		oidc, err := wireDB.GetOidcToken(ctx, o.ID)
		if err != nil {
			return fmt.Errorf("failed getting Wire OIDC token: %w", err)
		}
		data.Set("Oidc", oidc)
	} else {
		data.SetCommonName(csr.Subject.CommonName)
	}

	// Custom sign options passed to authority.Sign
	var extraOptions []provisioner.SignOption

	// TODO: support for multiple identifiers?
	var permanentIdentifier string
	for i := range o.Identifiers {
		if o.Identifiers[i].Type == PermanentIdentifier {
			permanentIdentifier = o.Identifiers[i].Value
			// the first (and only) Permanent Identifier that gets added to the certificate
			// should be equal to the Subject Common Name if it's set. If not equal, the CSR
			// is rejected, because the Common Name hasn't been challenged in that case. This
			// could result in unauthorized access if a relying system relies on the Common
			// Name in its authorization logic.
			if csr.Subject.CommonName != "" && csr.Subject.CommonName != permanentIdentifier {
				return NewError(ErrorBadCSRType, "CSR Subject Common Name does not match identifiers exactly: "+
					"CSR Subject Common Name = %s, Order Permanent Identifier = %s", csr.Subject.CommonName, permanentIdentifier)
			}
			break
		}
	}

	var defaultTemplate string
	if permanentIdentifier != "" {
		defaultTemplate = x509util.DefaultAttestedLeafTemplate
		data.SetSubjectAlternativeNames(x509util.SubjectAlternativeName{
			Type:  x509util.PermanentIdentifierType,
			Value: permanentIdentifier,
		})
		extraOptions = append(extraOptions, provisioner.AttestationData{
			PermanentIdentifier: permanentIdentifier,
		})
	} else {
		defaultTemplate = x509util.DefaultLeafTemplate
		sans, err := o.sans(csr)
		if err != nil {
			return err
		}
		data.SetSubjectAlternativeNames(sans...)
	}

	// Get authorizations from the ACME provisioner.
	ctx = provisioner.NewContextWithMethod(ctx, provisioner.SignMethod)
	signOps, err := p.AuthorizeSign(ctx, "")
	if err != nil {
		return WrapErrorISE(err, "error retrieving authorization options from ACME provisioner")
	}
	// Unlike most of the provisioners, ACME's AuthorizeSign method doesn't
	// define the templates, and the template data used in WebHooks is not
	// available.
	for _, signOp := range signOps {
		if wc, ok := signOp.(*provisioner.WebhookController); ok {
			wc.TemplateData = data
		}
	}

	templateOptions, err := provisioner.CustomTemplateOptions(p.GetOptions(), data, defaultTemplate)
	if err != nil {
		return WrapErrorISE(err, "error creating template options from ACME provisioner")
	}

	// Build extra signing options.
	signOps = append(signOps, templateOptions)
	signOps = append(signOps, extraOptions...)

	// Sign a new certificate.
	if err := checkOrderCAA(ctx, o.Identifiers, p); err != nil {
		return err
	}
	signOptions := provisioner.SignOptions{
		NotBefore: provisioner.NewTimeDuration(o.NotBefore),
		NotAfter:  provisioner.NewTimeDuration(o.NotAfter),
	}
	account, err := db.GetAccount(ctx, o.AccountID)
	if err != nil || account == nil || account.Status != StatusValid ||
		account.ProvisionerID != o.ProvisionerID {
		return NewError(ErrorUnauthorizedType,
			"ACME account is not active for this order")
	}
	if o.Assignment != nil {
		return o.finalizeBoundLocal(ctx, db, csr, auth, p, signOptions, signOps)
	}
	if mtcIssuer != nil {
		store, ok := db.(MTCOrderStore)
		if !ok {
			return NewErrorISE("ACME database does not support MTC orders")
		}
		binding, err := o.mtcBinding(mtcIssuer.Origin(), csr.Raw)
		if err != nil {
			return WrapErrorISE(err, "invalid MTC order binding")
		}
		var reserved *Order
		if lifecycle == nil {
			reserved, err = store.ReserveMTCOrder(ctx, o.ID,
				o.AccountID, o.ProvisionerID, binding)
		} else {
			lifecycleStore, ok := db.(MTCLifecycleOrderStore)
			if !ok {
				return NewErrorISE("ACME database cannot reserve MTC lifecycle proofs")
			}
			reserved, err = lifecycleStore.ReserveMTCLifecycleOrder(ctx,
				o.ID, o.AccountID, o.ProvisionerID, binding,
				lifecycle.binding, lifecycle.jti, lifecycle.expiresAt)
		}
		if err != nil {
			return err
		}
		if reserved.MTC == nil || *reserved.MTC != binding ||
			lifecycle != nil && (reserved.MTCLifecycle == nil ||
				*reserved.MTCLifecycle != lifecycle.binding) {
			return NewErrorISE("MTC order reservation changed")
		}
		*o = *reserved
		if err := mtcIssuer.BindMTCOrder(ctx, o.ID, o.AccountID,
			binding.RequestID, binding.CSRHash); err != nil {
			return o.mtcSubmissionError(ctx, db, err, "recording")
		}
		if _, err := mtcIssuer.SubmitACMEMTCWithContext(ctx,
			binding.RequestID, o.ProvisionerID, csr, signOptions,
			signOps...); err != nil {
			return o.mtcSubmissionError(ctx, db, err, "submitting")
		}
		processing, err := store.MarkMTCOrderProcessing(ctx, o.ID,
			o.AccountID, o.ProvisionerID, binding)
		if err != nil {
			return err
		}
		*o = *processing
		return nil
	}
	if slhAuth != nil {
		return o.finalizeSLHPrepared(ctx, db, request, slhAuth,
			csrHash, signOptions, signOps)
	}
	if mtcIssuer == nil {
		handled, err := o.finalizeClassicExternalV3(ctx, db, csr,
			auth, compositeAuth, signOptions, signOps)
		if handled {
			return err
		}
		handled, err = o.finalizeClassicSQLV3(ctx, db, csr, request,
			auth, compositeAuth, signOptions, signOps)
		if handled {
			return err
		}
		handled, err = o.finalizeClassicLocalV3(ctx, db, csr, request,
			auth, compositeAuth, signOptions, signOps)
		if handled {
			return err
		}
		return NewErrorISE("ACME order v3 finalization is unavailable")
	}
	return NewErrorISE("ACME order has no supported finalization strategy")
}

// containsWireIdentifiers checks if [Order] contains ACME
// identifiers for the WireUser or WireDevice types.
func (o *Order) containsWireIdentifiers() bool {
	for _, i := range o.Identifiers {
		if i.Type == WireUser || i.Type == WireDevice {
			return true
		}
	}
	return false
}

// createWireSubject creates the subject for an [Order] with WireUser identifiers.
func createWireSubject(o *Order, csr *x509.CertificateRequest) (subject x509util.Subject, err error) {
	wireUserIDs, wireDeviceIDs, otherIDs := 0, 0, 0
	for _, identifier := range o.Identifiers {
		switch identifier.Type {
		case WireUser:
			wireID, err := wire.ParseUserID(identifier.Value)
			if err != nil {
				return subject, NewErrorISE("unmarshal wireID: %s", err)
			}

			// TODO: temporarily using a custom OIDC for carrying the display name without having it listed as a DNS SAN.
			// reusing LDAP's OID for display name see http://oid-info.com/get/2.16.840.1.113730.3.1.241
			displayNameOid := asn1.ObjectIdentifier{2, 16, 840, 1, 113730, 3, 1, 241}
			var foundDisplayName = false
			for _, entry := range csr.Subject.Names {
				if entry.Type.Equal(displayNameOid) {
					foundDisplayName = true
					displayName := entry.Value.(string)
					if displayName != wireID.Name {
						return subject, NewErrorISE("expected displayName %v, found %v", wireID.Name, displayName)
					}
				}
			}
			if !foundDisplayName {
				return subject, NewErrorISE("CSR must contain the display name in '2.16.840.1.113730.3.1.241' OID")
			}

			if len(csr.Subject.Organization) == 0 || !strings.EqualFold(csr.Subject.Organization[0], wireID.Domain) {
				return subject, NewErrorISE("expected Organization [%s], found %v", wireID.Domain, csr.Subject.Organization)
			}
			subject.CommonName = wireID.Name
			subject.Organization = []string{wireID.Domain}
			wireUserIDs++
		case WireDevice:
			wireDeviceIDs++
		default:
			otherIDs++
		}
	}

	if otherIDs > 0 || wireUserIDs != 1 || wireDeviceIDs != 1 {
		return subject, NewErrorISE("order must have exactly one WireUser and WireDevice identifier")
	}

	return
}

func (o *Order) sans(csr *x509.CertificateRequest) ([]x509util.SubjectAlternativeName, error) {
	var sans []x509util.SubjectAlternativeName
	if len(csr.EmailAddresses) > 0 {
		return sans, NewError(ErrorBadCSRType, "Only DNS names and IP addresses are allowed")
	}

	// order the DNS names and IP addresses, so that they can be compared against the canonicalized CSR
	orderNames := make([]string, numberOfIdentifierType(DNS, o.Identifiers))
	orderIPs := make([]net.IP, numberOfIdentifierType(IP, o.Identifiers))
	orderPIDs := make([]string, numberOfIdentifierType(PermanentIdentifier, o.Identifiers))
	tmpOrderURIs := make([]*url.URL, numberOfIdentifierType(WireUser, o.Identifiers)+numberOfIdentifierType(WireDevice, o.Identifiers))
	indexDNS, indexIP, indexPID, indexURI := 0, 0, 0, 0
	for _, n := range o.Identifiers {
		switch n.Type {
		case DNS:
			orderNames[indexDNS] = n.Value
			indexDNS++
		case IP:
			orderIPs[indexIP] = net.ParseIP(n.Value) // NOTE: this assumes are all valid IPs at this time; or will result in nil entries
			indexIP++
		case PermanentIdentifier:
			orderPIDs[indexPID] = n.Value
			indexPID++
		case WireUser:
			wireID, err := wire.ParseUserID(n.Value)
			if err != nil {
				return sans, NewErrorISE("unsupported identifier value in order: %s", n.Value)
			}
			handle, err := url.Parse(wireID.Handle)
			if err != nil {
				return sans, NewErrorISE("handle must be a URI: %s", wireID.Handle)
			}
			tmpOrderURIs[indexURI] = handle
			indexURI++
		case WireDevice:
			wireID, err := wire.ParseDeviceID(n.Value)
			if err != nil {
				return sans, NewErrorISE("unsupported identifier value in order: %s", n.Value)
			}
			clientID, err := url.Parse(wireID.ClientID)
			if err != nil {
				return sans, NewErrorISE("clientId must be a URI: %s", wireID.ClientID)
			}
			tmpOrderURIs[indexURI] = clientID
			indexURI++
		default:
			return sans, NewErrorISE("unsupported identifier type in order: %s", n.Type)
		}
	}
	orderNames = uniqueSortedLowerNames(orderNames)
	orderIPs = uniqueSortedIPs(orderIPs)
	orderURIs := uniqueSortedURIStrings(tmpOrderURIs)

	totalNumberOfSANs := len(csr.DNSNames) + len(csr.IPAddresses) + len(csr.URIs)
	sans = make([]x509util.SubjectAlternativeName, totalNumberOfSANs)
	index := 0

	// Validate identifier names against CSR alternative names.
	//
	// Note that with certificate templates we are not going to check for the
	// absence of other SANs as they will only be set if the template allows
	// them.
	if len(csr.DNSNames) != len(orderNames) {
		return sans, NewError(ErrorBadCSRType, "CSR names do not match identifiers exactly: "+
			"CSR names = %v, Order names = %v", csr.DNSNames, orderNames)
	}

	for i := range csr.DNSNames {
		if csr.DNSNames[i] != orderNames[i] {
			return sans, NewError(ErrorBadCSRType, "CSR names do not match identifiers exactly: "+
				"CSR names = %v, Order names = %v", csr.DNSNames, orderNames)
		}
		sans[index] = x509util.SubjectAlternativeName{
			Type:  x509util.DNSType,
			Value: csr.DNSNames[i],
		}
		index++
	}

	if len(csr.IPAddresses) != len(orderIPs) {
		return sans, NewError(ErrorBadCSRType, "CSR IPs do not match identifiers exactly: "+
			"CSR IPs = %v, Order IPs = %v", csr.IPAddresses, orderIPs)
	}

	for i := range csr.IPAddresses {
		if !ipsAreEqual(csr.IPAddresses[i], orderIPs[i]) {
			return sans, NewError(ErrorBadCSRType, "CSR IPs do not match identifiers exactly: "+
				"CSR IPs = %v, Order IPs = %v", csr.IPAddresses, orderIPs)
		}
		sans[index] = x509util.SubjectAlternativeName{
			Type:  x509util.IPType,
			Value: csr.IPAddresses[i].String(),
		}
		index++
	}

	if len(csr.URIs) != len(tmpOrderURIs) {
		return sans, NewError(ErrorBadCSRType, "CSR URIs do not match identifiers exactly: "+
			"CSR URIs = %v, Order URIs = %v", csr.URIs, tmpOrderURIs)
	}

	// sort URI list
	csrURIs := uniqueSortedURIStrings(csr.URIs)

	for i := range csrURIs {
		if csrURIs[i] != orderURIs[i] {
			return sans, NewError(ErrorBadCSRType, "CSR URIs do not match identifiers exactly: "+
				"CSR URIs = %v, Order URIs = %v", csr.URIs, tmpOrderURIs)
		}
		sans[index] = x509util.SubjectAlternativeName{
			Type:  x509util.URIType,
			Value: orderURIs[i],
		}
		index++
	}

	return sans, nil
}

// numberOfIdentifierType returns the number of Identifiers that
// are of type typ.
func numberOfIdentifierType(typ IdentifierType, ids []Identifier) int {
	c := 0
	for _, id := range ids {
		if id.Type == typ {
			c++
		}
	}
	return c
}

// canonicalize canonicalizes a CSR so that it can be compared against an Order
// NOTE: this effectively changes the order of SANs in the CSR, which may be OK,
// but may not be expected. It also adds a Subject Common Name to either the IP
// addresses or DNS names slice, depending on whether it can be parsed as an IP
// or not. This might result in an additional SAN in the final certificate.
func canonicalize(csr *x509.CertificateRequest) (canonicalized *x509.CertificateRequest) {
	// for clarity only; we're operating on the same object by pointer
	canonicalized = csr

	// RFC8555: The CSR MUST indicate the exact same set of requested
	// identifiers as the initial newOrder request. Identifiers of type "dns"
	// MUST appear either in the commonName portion of the requested subject
	// name or in an extensionRequest attribute [RFC2985] requesting a
	// subjectAltName extension, or both. Subject Common Names that can be
	// parsed as an IP are included as an IP address for the equality check.
	// If these were excluded, a certificate could contain an IP as the
	// common name without having been challenged.
	if csr.Subject.CommonName != "" {
		if ip := net.ParseIP(csr.Subject.CommonName); ip != nil {
			canonicalized.IPAddresses = append(canonicalized.IPAddresses, ip)
		} else {
			canonicalized.DNSNames = append(canonicalized.DNSNames, csr.Subject.CommonName)
		}
	}

	canonicalized.DNSNames = uniqueSortedLowerNames(canonicalized.DNSNames)
	canonicalized.IPAddresses = uniqueSortedIPs(canonicalized.IPAddresses)

	return canonicalized
}

// ipsAreEqual compares IPs to be equal. Nil values (i.e. invalid IPs) are
// not considered equal. IPv6 representations of IPv4 addresses are
// considered equal to the IPv4 address in this implementation, which is
// standard Go behavior. An example is "::ffff:192.168.42.42", which
// is equal to "192.168.42.42". This is considered a known issue within
// step and is tracked here too: https://github.com/golang/go/issues/37921.
func ipsAreEqual(x, y net.IP) bool {
	if x == nil || y == nil {
		return false
	}
	return x.Equal(y)
}

// uniqueSortedLowerNames returns the set of all unique names in the input after all
// of them are lowercased. The returned names will be in their lowercased form
// and sorted alphabetically.
func uniqueSortedLowerNames(names []string) (unique []string) {
	nameMap := make(map[string]int, len(names))
	for _, name := range names {
		nameMap[strings.ToLower(name)] = 1
	}
	unique = make([]string, 0, len(nameMap))
	for name := range nameMap {
		if name != "" {
			unique = append(unique, name)
		}
	}
	sort.Strings(unique)
	return
}

func uniqueSortedURIStrings(uris []*url.URL) (unique []string) {
	uriMap := make(map[string]struct{}, len(uris))
	for _, name := range uris {
		uriMap[name.String()] = struct{}{}
	}
	unique = make([]string, 0, len(uriMap))
	for name := range uriMap {
		unique = append(unique, name)
	}
	sort.Strings(unique)
	return
}

// uniqueSortedIPs returns the set of all unique net.IPs in the input. They
// are sorted by their bytes (octet) representation.
func uniqueSortedIPs(ips []net.IP) (unique []net.IP) {
	type entry struct {
		ip net.IP
	}
	ipEntryMap := make(map[string]entry, len(ips))
	for _, ip := range ips {
		// reparsing the IP results in the IP being represented using 16 bytes
		// for both IPv4 as well as IPv6, even when the ips slice contains IPs that
		// are represented by 4 bytes. This ensures a fair comparison and thus ordering.
		ipEntryMap[ip.String()] = entry{ip: net.ParseIP(ip.String())}
	}
	unique = make([]net.IP, 0, len(ipEntryMap))
	for _, entry := range ipEntryMap {
		unique = append(unique, entry.ip)
	}
	sort.Slice(unique, func(i, j int) bool {
		return bytes.Compare(unique[i], unique[j]) < 0
	})
	return
}
