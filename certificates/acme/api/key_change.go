package api

import (
	"bytes"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api/render"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/jose"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

// A valid nested JWS contains two public account keys and one signature.
// This ceiling bounds the additional parsing done by the key-change route.
const maxKeyChangeJWSBytes = 128 * 1024

// KeyChange implements RFC 8555 section 7.3.5 after the outer JWS has been
// authenticated with the current account key and its nonce consumed.
func KeyChange(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	db := acme.MustDatabaseFromContext(ctx)
	acc, err := accountFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	outer, err := jwsFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	payload, err := payloadFromContext(ctx)
	if err != nil {
		render.Error(w, r, err)
		return
	}
	if len(outer.Signatures) != 1 || !acc.IsValid() {
		render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType, "account is not active"))
		return
	}
	outerHeader := outer.Signatures[0].Protected
	endpoint, ok := outerHeader.ExtraHeaders["url"].(string)
	if !ok {
		render.Error(w, r, acme.NewError(acme.ErrorMalformedType, "key-change URL is missing"))
		return
	}
	newKey, err := parseKeyChangeRequest(payload.value, endpoint, outerHeader.KeyID, acc.Key)
	if err != nil {
		render.Error(w, r, acme.WrapError(acme.ErrorMalformedType, err, "invalid key-change request"))
		return
	}
	updater, ok := db.(acme.AccountKeyUpdater)
	if !ok {
		render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType, "account key rollover is unavailable for this database"))
		return
	}
	if err := updater.UpdateAccountKey(ctx, acc.ID, acc.Key, newKey); err != nil {
		var conflict *acme.AccountKeyConflictError
		switch {
		case errors.As(err, &conflict):
			if conflict.Location != "" {
				w.Header().Set("Location", conflict.Location)
			}
			problem := acme.NewError(acme.ErrorMalformedType, "new account key is already registered")
			problem.Status = http.StatusConflict
			render.Error(w, r, problem)
		case errors.Is(err, acme.ErrAccountKeyInactive),
			errors.Is(err, acme.ErrAccountKeyChanged):
			render.Error(w, r, acme.NewError(acme.ErrorUnauthorizedType, "account key is no longer active"))
		case errors.Is(err, acme.ErrAccountKeyRolloverUnsupported):
			render.Error(w, r, acme.NewError(acme.ErrorNotImplementedType, "account key rollover is unavailable for this database"))
		default:
			render.Error(w, r, acme.WrapErrorISE(err, "error changing account key"))
		}
		return
	}
	acc.Key = newKey
	linker := acme.MustLinkerFromContext(ctx)
	linker.LinkAccount(ctx, acc)
	w.Header().Set("Location", linker.GetLink(ctx, acme.AccountLinkType, acc.ID))
	render.JSON(w, r, acc)
}

func parseKeyChangeRequest(data []byte, endpoint, accountURL string, oldAccountKey *jose.JSONWebKey) (*jose.JSONWebKey, error) {
	if len(data) > maxKeyChangeJWSBytes {
		return nil, errors.New("inner key-change JWS is too large")
	}
	if oldAccountKey == nil || !oldAccountKey.Valid() {
		return nil, errors.New("current account key is invalid")
	}
	envelope, err := decodeUniqueJSONObject(data)
	if err != nil {
		return nil, err
	}
	protected := envelope["protected"]
	if len(protected) == 0 {
		var signatures []json.RawMessage
		if err := json.Unmarshal(envelope["signatures"], &signatures); err != nil || len(signatures) != 1 {
			return nil, errors.New("inner JWS must contain exactly one signature")
		}
		fields, err := decodeUniqueJSONObject(signatures[0])
		if err != nil {
			return nil, err
		}
		protected = fields["protected"]
	}
	var protectedBase64 string
	if err := json.Unmarshal(protected, &protectedBase64); err != nil || protectedBase64 == "" {
		return nil, errors.New("inner JWS protected header is missing")
	}
	protectedJSON, err := base64.RawURLEncoding.DecodeString(protectedBase64)
	if err != nil {
		return nil, errors.New("inner JWS protected header is malformed")
	}
	protectedFields, err := decodeUniqueJSONObject(protectedJSON)
	if err != nil {
		return nil, err
	}
	if _, hasNonce := protectedFields["nonce"]; hasNonce {
		return nil, errors.New("inner JWS must omit nonce")
	}
	if _, err := decodeUniqueJSONObject(protectedFields["jwk"]); err != nil {
		return nil, errors.New("inner JWS must contain a unique public JWK")
	}
	inner, err := jose.ParseJWS(string(data))
	if err != nil || len(inner.Signatures) != 1 {
		return nil, errors.New("inner JWS is malformed")
	}
	sig := inner.Signatures[0]
	if sig.Unprotected.KeyID != "" || sig.Unprotected.JSONWebKey != nil ||
		sig.Unprotected.Algorithm != "" || sig.Unprotected.Nonce != "" ||
		len(sig.Unprotected.ExtraHeaders) != 0 {
		return nil, errors.New("inner JWS has an unprotected header")
	}
	header := sig.Protected
	newKey := header.JSONWebKey
	if header.KeyID != "" || newKey == nil || !newKey.Valid() || !newKey.IsPublic() ||
		header.Nonce != "" || header.ExtraHeaders["url"] != endpoint ||
		!validRolloverAlgorithm(header.Algorithm, newKey) {
		return nil, errors.New("inner JWS header is invalid")
	}
	innerPayload, err := inner.Verify(newKey)
	if err != nil {
		return nil, errors.New("inner JWS signature is invalid")
	}
	fields, err := decodeUniqueJSONObject(innerPayload)
	if err != nil {
		return nil, err
	}
	var referencedAccount string
	if err := json.Unmarshal(fields["account"], &referencedAccount); err != nil || referencedAccount != accountURL {
		return nil, errors.New("inner JWS account does not match outer account")
	}
	if _, err := decodeUniqueJSONObject(fields["oldKey"]); err != nil {
		return nil, errors.New("inner JWS oldKey is malformed")
	}
	var referencedOldKey jose.JSONWebKey
	if err := json.Unmarshal(fields["oldKey"], &referencedOldKey); err != nil ||
		!referencedOldKey.Valid() || !referencedOldKey.IsPublic() {
		return nil, errors.New("inner JWS oldKey is invalid")
	}
	referencedID, err := acme.KeyToID(&referencedOldKey)
	if err != nil {
		return nil, err
	}
	currentID, err := acme.KeyToID(oldAccountKey)
	if err != nil {
		return nil, err
	}
	newID, err := acme.KeyToID(newKey)
	if err != nil {
		return nil, err
	}
	if referencedID != currentID || newID == currentID {
		return nil, errors.New("inner JWS key binding is invalid")
	}
	return newKey, nil
}

func validRolloverAlgorithm(algorithm string, key *jose.JSONWebKey) bool {
	if key == nil || !key.Valid() || !key.IsPublic() {
		return false
	}
	switch algorithm {
	case jose.RS256, jose.RS384, jose.RS512, jose.PS256, jose.PS384, jose.PS512:
		rsaKey, ok := key.Key.(*rsa.PublicKey)
		return ok && rsaKey != nil && rsaKey.Size() >= keyutil.MinRSAKeyBytes &&
			(key.Algorithm == "" || key.Algorithm == algorithm)
	case jose.ES256, jose.ES384, jose.ES512, jose.EdDSA:
		return key.Algorithm == "" || key.Algorithm == algorithm
	case jose.MLDSA44, jose.MLDSA65, jose.MLDSA87:
		return mldsa.Supported && validMLDSAJWSKey(algorithm, key)
	default:
		return false
	}
}

func decodeUniqueJSONObject(data []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("JSON object is required")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, errors.New("JSON object is malformed")
		}
		name, ok := token.(string)
		if !ok {
			return nil, errors.New("JSON member name is invalid")
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, fmt.Errorf("duplicate JSON member %q", name)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, errors.New("JSON member value is malformed")
		}
		fields[name] = value
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, errors.New("JSON object is malformed")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return nil, errors.New("data follows JSON object")
	}
	return fields, nil
}
