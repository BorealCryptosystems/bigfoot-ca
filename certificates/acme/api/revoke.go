package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"golang.org/x/crypto/ocsp"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	casapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/cas/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/acmerevoke"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/logging"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

type revokePayload struct {
	Certificate string `json:"certificate"`
	ReasonCode  *int   `json:"reason,omitempty"`
}

// RevokeCert attempts to revoke a certificate.
func RevokeCert(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	linker := acme.MustLinkerFromContext(ctx)

	jws, err := jwsFromContext(ctx)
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

	var p revokePayload
	err = json.Unmarshal(payload.value, &p)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error unmarshaling payload"))
		return
	}
	if len(p.Certificate) > base64.RawURLEncoding.EncodedLen(
		composite.MaxTransportChainDERBytes) {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
			"certificate exceeds ACME DER limit"))
		return
	}

	certBytes, err := base64.RawURLEncoding.DecodeString(p.Certificate)
	if err != nil {
		// in this case the most likely cause is a client that didn't properly encode the certificate
		render.Error(w, r, acme.WrapError(acme.ErrorMalformedType, err, "error base64url decoding payload certificate property"))
		return
	}

	certToBeRevoked, err := parseACMERevocationCertificate(certBytes)
	if err != nil {
		// in this case a client may have encoded something different than a certificate
		render.Error(w, r, acme.WrapError(acme.ErrorMalformedType, err, "error parsing certificate"))
		return
	}

	serial := certToBeRevoked.SerialNumber.String()
	dbCert, err := db.GetCertificateBySerial(ctx, serial)
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving certificate by serial"))
		return
	}

	if dbCert == nil || dbCert.Leaf == nil {
		render.Error(w, r, acme.NewErrorISE("stored certificate is unavailable"))
		return
	}
	relativeMTC := !bytes.Equal(dbCert.Leaf.Raw, certToBeRevoked.Raw)
	if relativeMTC {
		if !strings.HasPrefix(dbCert.ID, "mtc-") && !mtccert.HasMTCProofAlgorithm(certBytes) {
			render.Error(w, r, acme.NewErrorISE("certificate raw bytes are not equal"))
			return
		}
		if !sameMTCRevocationTBS(dbCert, certToBeRevoked) {
			render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
				"certificate does not match a completed MTC issuance"))
			return
		}
	}

	var authorizedAccount string
	proof := acmerevoke.CertificateKeyProof
	if shouldCheckAccountFrom(jws) {
		account, err := accountFromContext(ctx)
		if err != nil {
			render.Error(w, r, err)
			return
		}
		if account.ID == "" {
			render.Error(w, r, acme.NewErrorISE("authenticated account identity is unavailable"))
			return
		}
		authorizedAccount = account.ID
		proof = acmerevoke.AccountProof
		acmeErr := isAccountAuthorized(ctx, dbCert, certToBeRevoked, account)
		if acmeErr != nil && account.IsValid() {
			if _, profileErr := mlkem.ParseSPKI(
				certToBeRevoked.RawSubjectPublicKeyInfo); profileErr == nil {
				acmeErr = kemNameRevocationAuthorization(ctx, db,
					dbCert, certToBeRevoked, account, acmeErr)
			} else {
				acmeErr = nameRevocationAuthorization(ctx, db,
					certToBeRevoked, account, acmeErr)
			}
		}
		if acmeErr != nil {
			render.Error(w, r, acmeErr)
			return
		}
	} else {
		if _, slhSubject := certToBeRevoked.PublicKey.(*slhdsa.PublicKey); slhSubject {
			render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType,
				"SLH certificate key JWS is unavailable; use the issuing account"))
			return
		}
		if err := compositeCertificateKeyRevocationError(certBytes); err != nil {
			render.Error(w, r, err)
			return
		}
		// if account doesn't need to be checked, the JWS should be verified to be signed by the
		// private key that belongs to the public key in the certificate to be revoked.
		_, err := jws.Verify(certToBeRevoked.PublicKey)
		if err != nil {
			// TODO(hs): possible to determine an error vs. unauthorized and thus provide an ISE vs. Unauthorized?
			render.Error(w, r, wrapUnauthorizedError(certToBeRevoked, nil, "verification of jws using certificate public key failed", err))
			return
		}
	}

	// Resolve the journal only after account/name or certificate-key
	// authorization. The JWS still covers the original supplied alternate.
	if relativeMTC {
		if problem := verifyRelativeRevocation(ctx, db, dbCert, certToBeRevoked, prov.GetID()); problem != nil {
			render.Error(w, r, problem)
			return
		}
		certToBeRevoked = dbCert.Leaf
	}
	ca := mustAuthority(ctx)
	// Managed registries distinguish identical serials under different issuers.
	// Query the exact authenticated leaf when the authority supports it.
	var hasBeenRevokedBefore bool
	if exact, ok := ca.(interface {
		IsCertificateRevoked(context.Context, *x509.Certificate) (bool, error)
	}); ok {
		hasBeenRevokedBefore, err = exact.IsCertificateRevoked(ctx, certToBeRevoked)
	} else {
		hasBeenRevokedBefore, err = ca.IsRevoked(serial)
	}
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error retrieving revocation status of certificate"))
		return
	}

	if hasBeenRevokedBefore {
		render.Error(w, r, acme.NewError(acme.ErrorAlreadyRevokedType, "certificate was already revoked"))
		return
	}

	reasonCode := p.ReasonCode
	acmeErr := validateReasonCode(reasonCode)
	if acmeErr != nil {
		render.Error(w, r, acmeErr)
		return
	}
	mtcOrderIssuer, mtcRole := acme.MTCOrderIssuerFromContext(ctx)
	mtcCertificate := strings.HasPrefix(dbCert.ID, "mtc-") ||
		mtccert.HasMTCProofAlgorithm(certBytes)
	if mtcRole != mtcCertificate {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType,
			"certificate does not belong to this authority role"))
		return
	}

	// Authorize revocation by ACME provisioner
	ctx = provisioner.NewContextWithMethod(ctx, provisioner.RevokeMethod)
	err = prov.AuthorizeRevoke(ctx, "")
	if err != nil {
		render.Error(w, r, acme.WrapErrorISE(err, "error authorizing revocation on provisioner"))
		return
	}

	options := revokeOptions(serial, certToBeRevoked, reasonCode)
	if mtcCertificate {
		mtcOrderIssuer, _, err = selectMTCRevocationIssuer(ctx, db, dbCert, prov.GetID())
		if err != nil {
			render.Error(w, r, err)
			return
		}
		mtcIssuer, qualified := mtcOrderIssuer.(acme.MTCRevocationIssuer)
		if !qualified ||
			mtcIssuer.ProvisionerID() != prov.GetID() {
			render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType,
				"MTC revocation issuer is unavailable"))
			return
		}
		err = mtcIssuer.RevokeMTC(ctx, options)
	} else {
		// ACME records revocation of an existing certificate; it never requests
		// an active replacement operation from the issuer.
		options.PassiveOnly = true
		ctx = acmerevoke.Bind(ctx, proof, prov.GetID(), authorizedAccount, certToBeRevoked.Raw)
		err = ca.Revoke(ctx, options)
	}
	if err != nil {
		render.Error(w, r, wrapRevokeErr(err))
		return
	}

	logRevoke(w, options)
	w.Header().Add("Link", link(linker.GetLink(ctx, acme.DirectoryLinkType), "index"))
	w.Write(nil)
}

func parseACMERevocationCertificate(der []byte) (*x509.Certificate, error) {
	if len(der) == 0 || len(der) > composite.MaxTransportChainDERBytes {
		return nil, fmt.Errorf("certificate DER exceeds ACME limit")
	}
	parsed, err := casapi.ParseSLHCertificate(der, composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes,
		MaxDepth: 32, MaxElements: 10000,
	})
	if err == nil {
		slh, slhErr := parsed.SLH()
		if slhErr != nil {
			return nil, slhErr
		}
		return slh.Metadata()
	}
	return x509.ParseCertificate(der)
}

func kemNameRevocationAuthorization(ctx context.Context, db acme.DB,
	stored *acme.Certificate, certificate *x509.Certificate,
	account *acme.Account, denied *acme.Error,
) *acme.Error {
	if stored == nil || account == nil {
		return denied
	}
	if stored.OrderID == "" || db == nil {
		return acme.NewErrorISE("ACME issuance order is unavailable")
	}
	order, err := db.GetOrder(ctx, stored.OrderID)
	if err != nil || order == nil || order.ID != stored.OrderID {
		return acme.NewErrorISE("ACME issuance order is unavailable")
	}
	if order.AccountID == "" || order.AccountID != stored.AccountID ||
		order.ProvisionerID == "" || order.ProvisionerID != account.ProvisionerID {
		return denied
	}
	return nameRevocationAuthorization(ctx, db, certificate, account, denied)
}

// A composite certificate has no compatible certificate-key JWK revocation path.
func compositeCertificateKeyRevocationError(certBytes []byte) *acme.Error {
	_, subjectErr := composite.ParseCompositeSubject(certBytes, composite.DERLimits{
		MaxBytes: composite.MaxTransportChainDERBytes, MaxDepth: 32, MaxElements: 10000,
	})
	if subjectErr == nil || composite.HasRFC10073CertificateSignature(certBytes) {
		return acme.NewError(acme.ErrorUnauthorizedType,
			"certificate-key revocation is unavailable for composite certificates")
	}
	return nil
}

// isAccountAuthorized checks the issuing-account path. Authorization by all
// certificate identifiers is checked separately with bounded index reads.
func isAccountAuthorized(_ context.Context, dbCert *acme.Certificate, certToBeRevoked *x509.Certificate, account *acme.Account) *acme.Error {
	if !account.IsValid() {
		return wrapUnauthorizedError(certToBeRevoked, nil, fmt.Sprintf("account '%s' has status '%s'", account.ID, account.Status), nil)
	}
	certificateBelongsToAccount := dbCert.AccountID == account.ID
	if certificateBelongsToAccount {
		return nil // return early
	}

	return wrapUnauthorizedError(certToBeRevoked, nil, fmt.Sprintf("account '%s' is not authorized", account.ID), nil)
}

// wrapRevokeErr is a best effort implementation to transform an error during
// revocation into an ACME error, so that clients can understand the error.
func wrapRevokeErr(err error) *acme.Error {
	if errors.Is(err, authority.ErrRevocationDenied) {
		problem := acme.WrapError(acme.ErrorUnauthorizedType, err, "revocation permission denied")
		problem.Status = http.StatusForbidden
		return problem
	}
	if errors.Is(err, authority.ErrMTCRevocationPersisted) {
		problem := acme.WrapErrorISE(err, "MTC CRL publication failed after revocation")
		problem.Detail = authority.ErrMTCRevocationPersisted.Error()
		return problem
	}
	t := err.Error()
	if strings.Contains(t, "is already revoked") {
		return acme.NewError(acme.ErrorAlreadyRevokedType, "%s", t)
	}
	return acme.WrapErrorISE(err, "error when revoking certificate")
}

// unauthorizedError returns an ACME error indicating the request was
// not authorized to revoke the certificate.
func wrapUnauthorizedError(cert *x509.Certificate, unauthorizedIdentifiers []acme.Identifier, msg string, err error) *acme.Error {
	var acmeErr *acme.Error
	if err == nil {
		acmeErr = acme.NewError(acme.ErrorUnauthorizedType, "%s", msg)
	} else {
		acmeErr = acme.WrapError(acme.ErrorUnauthorizedType, err, "%s", msg)
	}
	acmeErr.Status = http.StatusForbidden // RFC8555 7.6 shows example with 403

	switch {
	case len(unauthorizedIdentifiers) > 0:
		identifier := unauthorizedIdentifiers[0] // picking the first; compound may be an option too?
		acmeErr.Detail = fmt.Sprintf("No authorization provided for name %s", identifier.Value)
	case cert.Subject.String() != "":
		acmeErr.Detail = fmt.Sprintf("No authorization provided for name %s", cert.Subject.CommonName)
	default:
		acmeErr.Detail = "No authorization provided"
	}

	return acmeErr
}

// logRevoke logs successful revocation of certificate
func logRevoke(w http.ResponseWriter, ri *authority.RevokeOptions) {
	if rl, ok := w.(logging.ResponseLogger); ok {
		rl.WithFields(map[string]any{
			"serial":      ri.Serial,
			"reasonCode":  ri.ReasonCode,
			"reason":      ri.Reason,
			"passiveOnly": ri.PassiveOnly,
			"ACME":        ri.ACME,
		})
	}
}

// validateReasonCode validates the revocation reason
func validateReasonCode(reasonCode *int) *acme.Error {
	if reasonCode != nil && ((*reasonCode < ocsp.Unspecified || *reasonCode > ocsp.AACompromise) || *reasonCode == 7) {
		return acme.NewError(acme.ErrorBadRevocationReasonType, "reasonCode out of bounds")
	}
	// NOTE: it's possible to add additional requirements to the reason code:
	//		The server MAY disallow a subset of reasonCodes from being
	//		used by the user. If a request contains a disallowed reasonCode,
	//		then the server MUST reject it with the error type
	//		"urn:ietf:params:acme:error:badRevocationReason"
	// No additional checks have been implemented so far.
	return nil
}

// revokeOptions determines the RevokeOptions for the Authority to use in revocation
func revokeOptions(serial string, certToBeRevoked *x509.Certificate, reasonCode *int) *authority.RevokeOptions {
	opts := &authority.RevokeOptions{
		Serial: serial,
		ACME:   true,
		Crt:    certToBeRevoked,
	}
	if reasonCode != nil { // NOTE: when implementing CRL and/or OCSP, and reason code is missing, CRL entry extension should be omitted
		opts.Reason = reason(*reasonCode)
		opts.ReasonCode = *reasonCode
	}
	return opts
}

// reason transforms an integer reason code to a
// textual description of the revocation reason.
func reason(reasonCode int) string {
	switch reasonCode {
	case ocsp.Unspecified:
		return "unspecified reason"
	case ocsp.KeyCompromise:
		return "key compromised"
	case ocsp.CACompromise:
		return "ca compromised"
	case ocsp.AffiliationChanged:
		return "affiliation changed"
	case ocsp.Superseded:
		return "superseded"
	case ocsp.CessationOfOperation:
		return "cessation of operation"
	case ocsp.CertificateHold:
		return "certificate hold"
	case ocsp.RemoveFromCRL:
		return "remove from crl"
	case ocsp.PrivilegeWithdrawn:
		return "privilege withdrawn"
	case ocsp.AACompromise:
		return "aa compromised"
	default:
		return "unspecified reason"
	}
}

// shouldCheckAccountFrom indicates whether an account should be
// retrieved from the context, so that it can be used for
// additional checks. This should only be done when no JWK
// can be extracted from the request, as that would indicate
// that the revocation request was signed with a certificate
// key pair (and not an account key pair). Looking up such
// a JWK would result in no Account being found.
func shouldCheckAccountFrom(jws *jose.JSONWebSignature) bool {
	return !canExtractJWKFrom(jws)
}
