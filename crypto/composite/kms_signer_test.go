package composite

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"testing"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/kms/apiv1"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

type unitKMS struct {
	signers map[string]crypto.Signer
	creates int
	gets    int
}

func (*unitKMS) Close() error { return nil }

func (*unitKMS) CreateKey(*apiv1.CreateKeyRequest) (*apiv1.CreateKeyResponse, error) {
	return nil, errors.New("not used")
}

func (manager *unitKMS) GetPublicKey(*apiv1.GetPublicKeyRequest) (crypto.PublicKey, error) {
	manager.gets++
	return nil, errors.New("not used")
}

func (manager *unitKMS) CreateSigner(request *apiv1.CreateSignerRequest) (crypto.Signer, error) {
	manager.creates++
	if request.Signer != nil || request.SigningKeyPEM != nil || request.PublicKeyPEM != nil ||
		request.PasswordPrompter == nil && len(request.Password) == 0 {
		return nil, errors.New("unexpected signer request")
	}
	signer, ok := manager.signers[request.SigningKey]
	if !ok {
		return nil, errors.New("key absent")
	}
	return signer, nil
}

type unitSigner struct {
	underlying  crypto.Signer
	signs       int
	fail        bool
	corrupt     bool
	dropContext bool
	empty       bool
	truncate    bool
}

type unitPublicOverride struct {
	crypto.Signer
	public crypto.PublicKey
}

func (signer unitPublicOverride) Public() crypto.PublicKey { return signer.public }

func (signer *unitSigner) Public() crypto.PublicKey { return signer.underlying.Public() }

func (signer *unitSigner) Sign(random io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	signer.signs++
	if signer.fail {
		return nil, errors.New("unit KMS failure")
	}
	if signer.empty {
		return nil, nil
	}
	if signer.dropContext {
		opts = &mldsa.Options{}
	}
	signature, err := signer.underlying.Sign(random, message, opts)
	if err == nil && signer.corrupt && len(signature) != 0 {
		signature[0] ^= 1
	}
	if err == nil && signer.truncate && len(signature) != 0 {
		signature = signature[:len(signature)-1]
	}
	return signature, err
}

func unitKMSKeys(t *testing.T, profile Profile) (*unitKMS, *unitSigner, *unitSigner) {
	t.Helper()
	spec, err := profile.spec()
	if err != nil {
		t.Fatal(err)
	}
	pq, err := mldsa.GenerateKey(spec.parameters)
	if err != nil {
		t.Fatal(err)
	}
	var traditional crypto.Signer
	switch profile {
	case MLDSA44Ed25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		traditional = key
	case MLDSA65P256, MLDSA87P384:
		curve := elliptic.P256()
		if profile == MLDSA87P384 {
			curve = elliptic.P384()
		}
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		traditional = key
	}
	pqSigner := &unitSigner{underlying: pq}
	traditionalSigner := &unitSigner{underlying: traditional}
	manager := &unitKMS{signers: map[string]crypto.Signer{
		"pq":          pqSigner,
		"traditional": traditionalSigner,
	}}
	return manager, pqSigner, traditionalSigner
}

var unitPQReference = KMSKeyReference{Name: "pq"}
var unitTraditionalReference = KMSKeyReference{Name: "traditional"}

func TestKMSEnrollmentUsesPublicKeysWithoutSigning(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	manager, pq, traditional := unitKMSKeys(t, MLDSA44Ed25519)
	spki, err := EnrollKMSPublicKey(manager, MLDSA44Ed25519, unitPQReference, unitTraditionalReference, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	if manager.creates != 2 || manager.gets != 0 || pq.signs != 0 || traditional.signs != 0 {
		t.Fatal("enrollment contacted unexpected KMS methods")
	}
	signer, err := OpenKMSSigner(manager, MLDSA44Ed25519, unitPQReference, unitTraditionalReference, spki, testDERLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signer.Sign([]byte("message"), nil); err != nil {
		t.Fatal(err)
	}
	if pq.signs != 1 || traditional.signs != 1 {
		t.Fatal("component signing was not performed exactly once")
	}
}

func TestKMSRejectsInvalidReferencesBeforeManager(t *testing.T) {
	manager := &unitKMS{}
	for _, references := range [][2]KMSKeyReference{
		{{Name: ""}, {Name: "traditional"}},
		{{Name: "pq"}, {Name: ""}},
		{{Name: "pq"}, {Name: "pq"}},
	} {
		if _, err := EnrollKMSPublicKey(manager, MLDSA44Ed25519, references[0], references[1], testDERLimits); err == nil {
			t.Fatal("invalid references accepted")
		}
	}
	if manager.creates != 0 {
		t.Fatal("manager called for invalid references")
	}
}

func TestKMSGo126RefusesBeforeManager(t *testing.T) {
	if mldsa.Supported {
		t.Skip("Go 1.26 refusal only")
	}
	manager := &unitKMS{}
	_, enrollmentError := EnrollKMSPublicKey(manager, MLDSA44Ed25519, unitPQReference, unitTraditionalReference, testDERLimits)
	_, openingError := OpenKMSSigner(manager, MLDSA44Ed25519, unitPQReference, unitTraditionalReference, []byte{1}, testDERLimits)
	for _, err := range []error{enrollmentError, openingError} {
		var unavailable *capability.Error
		if !errors.As(err, &unavailable) || unavailable.Code != capability.ToolchainCode {
			t.Fatalf("unexpected Go 1.26 refusal: %v", err)
		}
	}
	if manager.creates != 0 || manager.gets != 0 {
		t.Fatal("Go 1.26 contacted KMS before refusing")
	}
}

func TestKMSSignatureFailuresReturnNoPartialResult(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		for _, scenario := range []struct {
			name      string
			component string
			behavior  string
		}{
			{"pq error", "pq", "error"},
			{"pq corruption", "pq", "corrupt"},
			{"pq empty", "pq", "empty"},
			{"pq truncated", "pq", "truncate"},
			{"traditional error", "traditional", "error"},
			{"traditional corruption", "traditional", "corrupt"},
			{"traditional empty", "traditional", "empty"},
			{"traditional truncated", "traditional", "truncate"},
		} {
			name, _ := profile.Name()
			t.Run(name+"/"+scenario.name, func(t *testing.T) {
				manager, pq, traditional := unitKMSKeys(t, profile)
				spki, err := EnrollKMSPublicKey(manager, profile, unitPQReference, unitTraditionalReference, testDERLimits)
				if err != nil {
					t.Fatal(err)
				}
				signer, err := OpenKMSSigner(manager, profile, unitPQReference, unitTraditionalReference, spki, testDERLimits)
				if err != nil {
					t.Fatal(err)
				}
				target := pq
				if scenario.component == "traditional" {
					target = traditional
				}
				target.fail = scenario.behavior == "error"
				target.corrupt = scenario.behavior == "corrupt"
				target.empty = scenario.behavior == "empty"
				target.truncate = scenario.behavior == "truncate"
				signature, err := signer.Sign([]byte("message"), nil)
				if !errors.Is(err, ErrSignature) || signature != nil {
					t.Fatalf("partial signature or wrong error: %v, %d bytes", err, len(signature))
				}
				if scenario.component == "pq" && traditional.signs != 0 {
					t.Fatal("traditional KMS called after invalid PQ signature")
				}
			})
		}
	}
}

func TestKMSRefusesDroppedContextAndChangedKey(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	for _, profile := range []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384} {
		for _, scenario := range []string{"dropped context", "changed key"} {
			name, _ := profile.Name()
			t.Run(name+"/"+scenario, func(t *testing.T) {
				manager, pq, traditional := unitKMSKeys(t, profile)
				spki, err := EnrollKMSPublicKey(manager, profile, unitPQReference, unitTraditionalReference, testDERLimits)
				if err != nil {
					t.Fatal(err)
				}
				signer, err := OpenKMSSigner(manager, profile, unitPQReference, unitTraditionalReference, spki, testDERLimits)
				if err != nil {
					t.Fatal(err)
				}
				if scenario == "dropped context" {
					pq.dropContext = true
				} else {
					spec, _ := profile.spec()
					replacement, err := mldsa.GenerateKey(spec.parameters)
					if err != nil {
						t.Fatal(err)
					}
					pq.underlying = replacement
				}
				signature, err := signer.Sign([]byte("message"), nil)
				if !errors.Is(err, ErrSignature) || signature != nil || traditional.signs != 0 {
					t.Fatalf("invalid first component was not refused: %v, %d bytes", err, len(signature))
				}
			})
		}
	}
}

func TestKMSRejectsWrongComponentTypes(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	manager, _, _ := unitKMSKeys(t, MLDSA44Ed25519)
	wrongCurve, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manager.signers["traditional"] = wrongCurve
	if _, err := EnrollKMSPublicKey(manager, MLDSA44Ed25519, unitPQReference, unitTraditionalReference, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("wrong traditional type: %v", err)
	}
	wrongPQ, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	manager.signers["pq"] = wrongPQ
	if _, err := EnrollKMSPublicKey(manager, MLDSA44Ed25519, unitPQReference, unitTraditionalReference, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("wrong PQ parameters: %v", err)
	}
	manager, _, _ = unitKMSKeys(t, MLDSA44Ed25519)
	manager.signers["pq"] = unitPublicOverride{
		Signer: manager.signers["pq"],
		public: (*mldsa.PublicKey)(nil),
	}
	if _, err := EnrollKMSPublicKey(manager, MLDSA44Ed25519, unitPQReference, unitTraditionalReference, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("typed nil PQ public key: %v", err)
	}
	manager, _, _ = unitKMSKeys(t, MLDSA44Ed25519)
	manager.signers["pq"] = (*unitSigner)(nil)
	if _, err := EnrollKMSPublicKey(manager, MLDSA44Ed25519, unitPQReference, unitTraditionalReference, testDERLimits); !errors.Is(err, ErrKMSMLDSAOpen) {
		t.Fatalf("typed nil signer: %v", err)
	}
}

func TestKMSRejectsWrongCurveAfterCreateSigner(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.27 required")
	}
	pq, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	wrongCurve, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	manager := &unitKMS{signers: map[string]crypto.Signer{
		"pq":          pq,
		"traditional": wrongCurve,
	}}
	if _, err := EnrollKMSPublicKey(manager, MLDSA65P256, unitPQReference, unitTraditionalReference, testDERLimits); !errors.Is(err, ErrKey) {
		t.Fatalf("wrong curve: %v", err)
	}
	if manager.creates != 2 {
		t.Fatalf("wrong curve was not checked after CreateSigner: %d", manager.creates)
	}
}
