// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package authority

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/db"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/smallstep/linkedca"
)

// SLHProofV1AdminTarget identifies a registered administrative route. Route
// is a stable server pattern, not an untrusted proxy path. Parameters contain
// canonical path variables and query. Request is the exact business JSON for
// mutations, and empty for GET/DELETE. The caller retains all slices and maps.
type SLHProofV1AdminTarget struct {
	Method     string
	Route      string
	Parameters map[string]string
	Request    []byte
}

type verifiedSLHProofV1Admin struct {
	leaf         *x509.Certificate
	leafDER      []byte
	issuerDER    [][]byte
	admin        *linkedca.Admin
	claims       jose.SLHProofV1Claims
	firstPresent bool
}

// AuthorizeAdminWithSLHProofV1 verifies a direct mutation proof and current
// administrative role before reserving its replay identifier. The existing
// route middleware and business checks must still run after this method.
func (a *Authority) AuthorizeAdminWithSLHProofV1(ctx context.Context,
	input SLHProofV1RenewRequest, target SLHProofV1AdminTarget,
) (*linkedca.Admin, error) {
	if target.Method != http.MethodPost && target.Method != http.MethodPut &&
		target.Method != http.MethodPatch {
		return nil, errs.BadRequest("invalid SLH administrative target")
	}
	if a == nil || a.config == nil {
		return nil, errs.Unauthorized("SLH administrative proof is unavailable")
	}
	if _, err := slhProofDecodedJSONBytes(input.Request,
		a.config.EffectiveSLHProofPolicy().ApplicationBytes); err != nil {
		return nil, errs.BadRequest("SLH administrative application exceeds its limit")
	}
	verified, err := a.verifySLHProofV1Admin(ctx, input)
	if err != nil {
		return nil, err
	}
	if err := verified.claims.CheckRequest(input.Request, "admin",
		target.Method, target.Route, target.Parameters); err != nil ||
		!bytes.Equal(input.Request, target.Request) ||
		!slhProofV1AdminTargetValid(target) ||
		!slhProofV1AdminRoleAllows(verified.admin, target) {
		return nil, errs.Unauthorized("SLH administrative proof target is invalid")
	}
	if err := a.reserveSLHProofV1Admin(ctx, input, verified); err != nil {
		return nil, err
	}
	return verified.admin, nil
}

// IssueAdminSLHProofV1Handle exchanges one verified proof for a single-use
// bearer tied to a GET or DELETE route. The handle never outlives the proof.
func (a *Authority) IssueAdminSLHProofV1Handle(ctx context.Context,
	input SLHProofV1RenewRequest,
) (string, time.Time, error) {
	verified, err := a.verifySLHProofV1Admin(ctx, input)
	if err != nil {
		return "", time.Time{}, err
	}
	target := SLHProofV1AdminTarget{
		Method:     verified.claims.Method,
		Route:      verified.claims.Route,
		Parameters: verified.claims.Parameters,
	}
	if (target.Method != http.MethodGet && target.Method != http.MethodDelete) ||
		!bytes.Equal(input.Request, []byte("{}")) ||
		verified.claims.CheckRequest(input.Request, "admin", target.Method,
			target.Route, target.Parameters) != nil ||
		!slhProofV1AdminTargetValid(target) ||
		!slhProofV1AdminRoleAllows(verified.admin, target) {
		return "", time.Time{}, errs.Unauthorized("SLH administrative handle target is invalid")
	}
	if err := a.reserveSLHProofV1Admin(ctx, input, verified); err != nil {
		return "", time.Time{}, err
	}
	store, ok := a.db.(interface {
		CreateSLHProofHandle(context.Context, db.SLHProofHandleRecord) (string, error)
	})
	if !ok {
		return "", time.Time{}, errs.InternalServer("SLH administrative handle store is unavailable")
	}
	expiry := time.Unix(verified.claims.Expiry, 0).UTC()
	if !expiry.After(time.Now().UTC()) {
		return "", time.Time{}, errs.Unauthorized("SLH administrative proof has expired")
	}
	record := db.SLHProofHandleRecord{
		AuthorityID: a.config.AuthorityConfig.AuthorityID,
		LeafThumb:   sha256.Sum256(verified.leafDER),
		AdminID:     verified.admin.GetId(),
		Method:      target.Method, Route: target.Route,
		Parameters:    target.Parameters,
		RequestSHA256: sha256.Sum256(nil),
		Expires:       expiry.Unix(),
	}
	handle, err := store.CreateSLHProofHandle(ctx, record)
	if err != nil {
		return "", time.Time{}, errs.InternalServer("SLH administrative handle store is unavailable")
	}
	return handle, expiry, nil
}

// RedeemAdminSLHProofV1Handle revalidates the current certificate path,
// administrator record and role before atomically consuming a route-bound
// handle. A failed authorization leaves the handle unconsumed.
func (a *Authority) RedeemAdminSLHProofV1Handle(ctx context.Context,
	handle string, target SLHProofV1AdminTarget,
) (*linkedca.Admin, error) {
	invalid := errs.Unauthorized("SLH administrative handle is invalid")
	if a == nil || a.config == nil || a.adminDB == nil ||
		!a.IsAdminAPIEnabled() ||
		(target.Method != http.MethodGet && target.Method != http.MethodDelete) ||
		ctx == nil || ctx.Err() != nil || len(target.Request) != 0 {
		return nil, invalid
	}
	store, ok := a.db.(interface {
		LookupSLHProofHandle(context.Context, string, int64) (db.SLHProofHandleRecord, error)
		ConsumeSLHProofHandle(context.Context, string,
			db.SLHProofHandleRecord) (bool, error)
		GetSLHProofCertificateContext(context.Context, [sha256.Size]byte,
			int64) (*db.SLHProofCertificateRecord, error)
	})
	if !ok {
		return nil, errs.InternalServer("SLH administrative handle store is unavailable")
	}
	policy := a.config.EffectiveSLHProofPolicy()
	record, err := store.LookupSLHProofHandle(ctx, handle, policy.BodyBytes)
	if err != nil || record.AuthorityID != a.config.AuthorityConfig.AuthorityID ||
		record.Method != target.Method || record.Route != target.Route ||
		record.RequestSHA256 != sha256.Sum256(nil) ||
		!slhProofV1AdminTargetValid(target) ||
		!slhProofV1ParametersEqual(record.Parameters, target.Parameters) {
		return nil, invalid
	}
	release, err := a.acquireSLHProofValidation(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	certificate, err := store.GetSLHProofCertificateContext(ctx,
		record.LeafThumb, policy.ResolutionBytes)
	if err != nil || certificate == nil ||
		sha256.Sum256(certificate.LeafDER) != record.LeafThumb {
		return nil, invalid
	}
	leaf, provisionerID, err := a.validateSLHAdminCertificate(certificate,
		policy)
	if err != nil || provisionerID == "" {
		return nil, invalid
	}
	provider, err := a.loadSLHAdminProvisioner(leaf, provisionerID, true)
	if err != nil || provider == nil || provider.GetID() != provisionerID {
		return nil, invalid
	}
	admin, err := a.adminDB.GetAdmin(ctx, record.AdminID)
	if err != nil || admin == nil || admin.GetProvisionerId() != provisionerID ||
		!slhProofV1AdminMatchesCertificate(admin, leaf) ||
		!slhProofV1AdminRoleAllows(admin, target) {
		return nil, invalid
	}
	used, err := store.ConsumeSLHProofHandle(ctx, handle, record)
	if err != nil {
		return nil, errs.InternalServer("SLH administrative handle store is unavailable")
	}
	if !used {
		return nil, invalid
	}
	return admin, nil
}

func slhProofV1AdminTargetValid(target SLHProofV1AdminTarget) bool {
	prefix := "admin:" + strings.ToLower(target.Method) + ":"
	if !strings.HasPrefix(target.Route, prefix+"/") ||
		target.Parameters == nil {
		return false
	}
	pattern := strings.TrimPrefix(target.Route, prefix)
	remaining := pattern
	want := map[string]bool{"query": true}
	for {
		_, after, found := strings.Cut(remaining, "{")
		if !found {
			break
		}
		name, rest, closed := strings.Cut(after, "}")
		if !closed || name == "" || want["path:"+name] {
			return false
		}
		want["path:"+name] = true
		remaining = rest
	}
	if len(target.Parameters) != len(want) {
		return false
	}
	for key := range want {
		if _, exists := target.Parameters[key]; !exists {
			return false
		}
	}
	query, err := url.ParseQuery(target.Parameters["query"])
	if err != nil || query.Encode() != target.Parameters["query"] {
		return false
	}
	for _, values := range query {
		if len(values) != 1 {
			return false
		}
	}
	return true
}

func slhProofV1ParametersEqual(first, second map[string]string) bool {
	if len(first) != len(second) {
		return false
	}
	for key, value := range first {
		actual, exists := second[key]
		if !exists || actual != value {
			return false
		}
	}
	return true
}

func slhProofV1AdminRoleAllows(admin *linkedca.Admin,
	target SLHProofV1AdminTarget,
) bool {
	if admin == nil || !strings.HasPrefix(target.Route,
		"admin:"+strings.ToLower(target.Method)+":/") {
		return false
	}
	if strings.HasPrefix(target.Route,
		"admin:"+strings.ToLower(target.Method)+":/admins") &&
		target.Method != http.MethodGet {
		return admin.GetType() == linkedca.Admin_SUPER_ADMIN
	}
	return true
}

func slhProofV1AdminMatchesCertificate(admin *linkedca.Admin,
	leaf *x509.Certificate,
) bool {
	if admin == nil || leaf == nil || admin.GetSubject() == "" {
		return false
	}
	for _, name := range append(append([]string{leaf.Subject.CommonName},
		leaf.DNSNames...), leaf.EmailAddresses...) {
		if name == admin.GetSubject() {
			return true
		}
	}
	return false
}
