package kms

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"reflect"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/keyutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/pkcs11"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/softkms"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
)

// CreateSignerForPublicKey loads a signer with manager and verifies that its
// public key matches expected before returning it. The caller owns manager and
// remains responsible for closing it. Neither the request nor the signer is
// retained by this function. An absent argument or a mismatch is refused
// without including key material in the error. ML-DSA keys require softkms or
// PKCS #11 with an exact signature profile and a verified challenge signature.
// Errors from manager are passed through and
// can retain its existing diagnostic behavior.
func CreateSignerForPublicKey(manager KeyManager, request *apiv1.CreateSignerRequest, expected crypto.PublicKey) (crypto.Signer, error) {
	if missingKMSValue(manager) || request == nil || missingKMSValue(expected) {
		return nil, errors.New("key manager, signer request and expected public key are required")
	}
	mlDSAPublic, isMLDSA := expected.(*mldsa.PublicKey)
	_, isPKCS11 := manager.(*pkcs11.PKCS11)
	boundRequest := *request
	if isMLDSA {
		if !mldsa.Supported {
			return nil, capability.ToolchainUnavailable()
		}
		if _, ok := manager.(*softkms.SoftKMS); !ok && !isPKCS11 {
			return nil, &capability.Error{Code: capability.ProviderUnknownCode, Reason: capability.KeyProviderReason}
		}
		if isPKCS11 {
			profile := mlDSAPublic.Parameters().String()
			if boundRequest.SignatureProfile != "" && boundRequest.SignatureProfile != profile {
				return nil, errors.New("signing key profile does not match expected public key")
			}
			boundRequest.SignatureProfile = profile
		}
	}
	slhPublic, isSLH := expected.(*slhdsa.PublicKey)
	if isSLH && isPKCS11 {
		profile := slhPublic.Profile().String()
		if boundRequest.SignatureProfile != "" && boundRequest.SignatureProfile != profile {
			return nil, errors.New("signing key profile does not match expected public key")
		}
		boundRequest.SignatureProfile = profile
	}
	if edPublic, isEd25519 := expected.(ed25519.PublicKey); isEd25519 && isPKCS11 {
		if len(edPublic) != ed25519.PublicKeySize ||
			boundRequest.SignatureProfile != "" && boundRequest.SignatureProfile != "Ed25519" {
			return nil, errors.New("signing key profile does not match expected public key")
		}
		boundRequest.SignatureProfile = "Ed25519"
	}
	signer, err := manager.CreateSigner(&boundRequest)
	if err != nil {
		return nil, err
	}
	if missingKMSValue(signer) || keyutil.VerifyPair(expected, signer) != nil {
		return nil, errors.New("signing key does not match expected public key")
	}
	if isMLDSA {
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			return nil, errors.New("cannot verify signing key")
		}
		signature, err := signer.Sign(rand.Reader, challenge[:], crypto.Hash(0))
		if err != nil || mldsa.Verify(mlDSAPublic, challenge[:], signature, nil) != nil {
			return nil, errors.New("cannot verify signing key")
		}
	}
	if isSLH {
		var challenge [32]byte
		if _, err := rand.Read(challenge[:]); err != nil {
			return nil, errors.New("cannot verify signing key")
		}
		profile := slhPublic.Profile()
		signature, err := signer.Sign(rand.Reader, challenge[:],
			slhdsa.SigningOptions{Profile: profile})
		if err != nil || slhdsa.Verify(slhPublic, profile,
			challenge[:], signature) != nil {
			return nil, errors.New("cannot verify signing key")
		}
	}
	return signer, nil
}

func missingKMSValue(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}
