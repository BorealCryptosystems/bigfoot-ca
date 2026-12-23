package composite

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"filippo.io/edwards25519"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/capability"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
)

var profiles = []Profile{MLDSA44Ed25519, MLDSA65P256, MLDSA87P384}

func TestProfiles(t *testing.T) {
	for _, profile := range Profiles() {
		name, err := profile.Name()
		if err != nil || name == "" {
			t.Fatalf("profile %d name: %v", profile, err)
		}
		fromName, err := ProfileFromName(name)
		if err != nil || fromName != profile {
			t.Fatalf("name lookup: %d, %v", fromName, err)
		}
		oid, err := profile.OID()
		if err != nil || oid.String() != "1.3.6.1.5.5.7.6."+decimal(profile) {
			t.Fatalf("profile %d OID: %v, %v", profile, oid, err)
		}
		got, err := ProfileFromOID(oid)
		if err != nil || got != profile {
			t.Fatalf("OID lookup: %d, %v", got, err)
		}
		oid[0] = 9
		again, _ := profile.OID()
		if again[0] != 1 {
			t.Fatal("mutable OID registry")
		}
	}
	if _, err := ProfileFromOID(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 55}); !errors.Is(err, ErrProfile) {
		t.Fatalf("unsupported OID: %v", err)
	}
	if _, err := ProfileFromName("id-MLDSA44-Ed25519-SHA512 "); !errors.Is(err, ErrProfile) {
		t.Fatalf("ambiguous profile name: %v", err)
	}
	if _, err := Generate(0); !errors.Is(err, ErrProfile) {
		t.Fatalf("zero profile: %v", err)
	}
}

func decimal(profile Profile) string {
	return string([]byte{'0' + byte(profile)/10, '0' + byte(profile)%10})
}

func TestGenerateSignVerify(t *testing.T) {
	if !mldsa.Supported {
		for _, profile := range profiles {
			key, err := Generate(profile)
			if key != nil {
				t.Fatalf("Go 1.26 generated profile %d", profile)
			}
			requireToolchainError(t, err)
			_, err = ParsePublicKey(profile, nil)
			requireToolchainError(t, err)
			err = Verify(nil, nil, nil, nil)
			requireToolchainError(t, err)
			_, err = (&PrivateKey{}).Sign(nil, nil)
			requireToolchainError(t, err)
		}
		return
	}
	message := []byte("C02 composite signature")
	for _, profile := range Profiles() {
		if !profile.Available() {
			if key, err := Generate(profile); key != nil || err == nil {
				t.Fatal("unavailable provider accepted")
			}
			continue
		}
		t.Run(decimal(profile), func(t *testing.T) {
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			other, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			otherPublic, err := other.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(public.Bytes(), otherPublic.Bytes()) {
				t.Fatal("key generation reused a public key")
			}
			if !otherPublic.Replaces(public) || public.Replaces(public) || public.Replaces(nil) {
				t.Fatal("replacement did not require two new key components")
			}
			spec, err := profile.spec()
			if err != nil {
				t.Fatal(err)
			}
			for _, mixed := range [][]byte{
				append(public.Bytes()[:spec.publicSize], otherPublic.Bytes()[spec.publicSize:]...),
				append(otherPublic.Bytes()[:spec.publicSize], public.Bytes()[spec.publicSize:]...),
			} {
				hybrid, err := ParsePublicKey(profile, mixed)
				if err != nil || hybrid.Replaces(public) {
					t.Fatalf("partial replacement was not rejected: %v", err)
				}
			}
			encoded := public.Bytes()
			parsed, err := ParsePublicKey(profile, encoded)
			if err != nil {
				t.Fatal(err)
			}
			encoded[0] ^= 1
			if bytes.Equal(parsed.Bytes(), encoded) {
				t.Fatal("public key retained caller-owned bytes")
			}
			for _, context := range [][]byte{nil, []byte("X.509"), bytes.Repeat([]byte{'c'}, 255)} {
				sig, err := key.Sign(message, context)
				if err != nil {
					t.Fatal(err)
				}
				if err := Verify(parsed, message, sig, context); err != nil {
					t.Fatalf("valid signature rejected: %v", err)
				}
				if err := Verify(otherPublic, message, sig, context); !errors.Is(err, ErrSignature) {
					t.Fatalf("wrong key accepted: %v", err)
				}
				if err := Verify(parsed, []byte("other"), sig, context); !errors.Is(err, ErrSignature) {
					t.Fatalf("wrong message accepted: %v", err)
				}
				wrongContext := append(append([]byte(nil), context...), 'x')
				if len(wrongContext) <= 255 {
					if err := Verify(parsed, message, sig, wrongContext); !errors.Is(err, ErrSignature) {
						t.Fatalf("wrong context accepted: %v", err)
					}
				}
				spec, _ := profile.spec()
				for _, offset := range []int{0, spec.sigSize} {
					altered := append([]byte(nil), sig...)
					altered[offset] ^= 1
					if err := Verify(parsed, message, altered, context); !errors.Is(err, ErrSignature) {
						t.Fatalf("component at %d accepted: %v", offset, err)
					}
				}
				otherSignature, err := other.Sign(message, context)
				if err != nil {
					t.Fatal(err)
				}
				mixed := append(append([]byte(nil), sig[:spec.sigSize]...), otherSignature[spec.sigSize:]...)
				if err := Verify(parsed, message, mixed, context); !errors.Is(err, ErrSignature) {
					t.Fatalf("validly encoded signature from wrong traditional key accepted: %v", err)
				}
				for _, truncated := range [][]byte{nil, sig[:spec.sigSize], sig[:len(sig)-1]} {
					if err := Verify(parsed, message, truncated, context); !errors.Is(err, ErrSignature) {
						t.Fatalf("truncated signature accepted: %v", err)
					}
				}
			}
			tooLong := bytes.Repeat([]byte{'c'}, 256)
			if sig, err := key.Sign(message, tooLong); sig != nil || !errors.Is(err, ErrContext) {
				t.Fatalf("oversized context signed: %v", err)
			}
			if err := Verify(parsed, message, nil, tooLong); !errors.Is(err, ErrContext) {
				t.Fatalf("oversized context verified: %v", err)
			}
			badKey := append(public.Bytes(), 0)
			if _, err := ParsePublicKey(profile, badKey); !errors.Is(err, ErrKey) {
				t.Fatalf("oversized public key: %v", err)
			}
			badKey = public.Bytes()
			switch spec.kind {
			case tradEd448:
				clear(badKey[spec.publicSize:])
				if _, err := ParsePublicKey(profile, badKey); !errors.Is(err, ErrKey) {
					t.Fatalf("small-order Ed448 key: %v", err)
				}
			case tradPSS, tradPKCS15:
				badKey[len(badKey)-1] ^= 2
				if _, err := ParsePublicKey(profile, badKey); !errors.Is(err, ErrKey) {
					t.Fatalf("noncanonical RSA exponent: %v", err)
				}
			case tradEd25519:
				for _, point := range [][]byte{
					append([]byte{1}, bytes.Repeat([]byte{0}, 31)...),
					bytes.Repeat([]byte{0}, 32),
					append([]byte{0xee}, append(bytes.Repeat([]byte{0xff}, 30), 0x7f)...),
				} {
					copy(badKey[spec.publicSize:], point)
					if _, err := ParsePublicKey(profile, badKey); !errors.Is(err, ErrKey) {
						t.Fatalf("small-order or non-canonical Ed25519 key accepted: %v", err)
					}
				}
			case tradBrainpool, tradECDSA:
				badKey[spec.publicSize] = 0x05
				if _, err := ParsePublicKey(profile, badKey); !errors.Is(err, ErrKey) {
					t.Fatalf("malformed elliptic public key: %v", err)
				}
				badKey[spec.publicSize] = 0x04
				clear(badKey[spec.publicSize+1:])
				if _, err := ParsePublicKey(profile, badKey); !errors.Is(err, ErrKey) {
					t.Fatalf("off-curve public key: %v", err)
				}
			}
		})
	}
}

func requireToolchainError(t *testing.T, err error) {
	t.Helper()
	var unavailable *capability.Error
	if !errors.As(err, &unavailable) || unavailable.Code != capability.ToolchainCode {
		t.Fatalf("wanted toolchain_unavailable, got %v", err)
	}
}

func TestEd25519MalformedPoints(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.26 has no ML-DSA primitive")
	}
	key, err := Generate(MLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spec, _ := MLDSA44Ed25519.spec()

	var nonCanonical []byte
	for y := 2; y < 19; y++ {
		canonical := make([]byte, 32)
		canonical[0] = byte(y)
		point, err := new(edwards25519.Point).SetBytes(canonical)
		if err != nil || new(edwards25519.Point).MultByCofactor(point).Equal(edwards25519.NewIdentityPoint()) == 1 {
			continue
		}
		alias := bytes.Repeat([]byte{0xff}, 32)
		alias[0] = byte(256 - (19 - y))
		alias[31] = 0x7f
		decoded, err := new(edwards25519.Point).SetBytes(alias)
		if err == nil && decoded.Equal(point) == 1 && !bytes.Equal(decoded.Bytes(), alias) {
			nonCanonical = alias
			break
		}
	}
	if nonCanonical == nil {
		t.Fatal("failed to construct non-canonical large-order Ed25519 point")
	}
	encoded := public.Bytes()
	copy(encoded[spec.publicSize:], nonCanonical)
	if _, err := ParsePublicKey(MLDSA44Ed25519, encoded); !errors.Is(err, ErrKey) {
		t.Fatalf("non-canonical large-order point accepted: %v", err)
	}

	var offCurve []byte
	for y := 0; y < 256; y++ {
		candidate := make([]byte, 32)
		candidate[0] = byte(y)
		if _, err := new(edwards25519.Point).SetBytes(candidate); err != nil {
			offCurve = candidate
			break
		}
	}
	if offCurve == nil {
		t.Fatal("failed to construct an undecodable Ed25519 point")
	}
	copy(encoded[spec.publicSize:], offCurve)
	if _, err := ParsePublicKey(MLDSA44Ed25519, encoded); !errors.Is(err, ErrKey) {
		t.Fatalf("undecodable Ed25519 point accepted: %v", err)
	}
}

func TestRFC10073PublicVectors(t *testing.T) {
	if !mldsa.Supported {
		t.Skip("Go 1.26 has no ML-DSA primitive")
	}
	raw, err := os.ReadFile("testdata/rfc10073-public.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Message string `json:"m"`
		Context string `json:"ctx"`
		Tests   []struct {
			ID                   string `json:"tcId"`
			Public               string `json:"pk"`
			Signature            string `json:"s"`
			SignatureWithContext string `json:"sWithContext"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	profiles := Profiles()
	if len(vectors.Tests) != 18 || len(vectors.Tests) != len(profiles) {
		t.Fatalf("vector count = %d", len(vectors.Tests))
	}
	message, err := base64.StdEncoding.DecodeString(vectors.Message)
	if err != nil {
		t.Fatal(err)
	}
	context, err := base64.StdEncoding.DecodeString(vectors.Context)
	if err != nil {
		t.Fatal(err)
	}
	for i, vector := range vectors.Tests {
		profile := profiles[i]
		name, _ := profile.Name()
		if vector.ID != name {
			t.Fatalf("vector %d name %q", i, vector.ID)
		}
		publicBytes, err := base64.StdEncoding.DecodeString(vector.Public)
		if err != nil {
			t.Fatal(err)
		}
		if !profile.Available() {
			if _, err := ParsePublicKey(profile, publicBytes); err == nil {
				t.Fatal("unavailable group accepted")
			}
			t.Logf("provider unavailable for %s, refusal verified", vector.ID)
			continue
		}
		public, err := ParsePublicKey(profile, publicBytes)
		if err != nil {
			t.Fatal(err)
		}
		for _, item := range []struct {
			signature string
			context   []byte
		}{
			{vector.Signature, nil},
			{vector.SignatureWithContext, context},
		} {
			sig, err := base64.StdEncoding.DecodeString(item.signature)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(public, message, sig, item.context); err != nil {
				t.Fatalf("RFC vector %s: %v", vector.ID, err)
			}
			spec, err := profile.spec()
			if err != nil {
				t.Fatal(err)
			}
			for _, offset := range []int{0, spec.sigSize} {
				broken := bytes.Clone(sig)
				broken[offset] ^= 1
				if !errors.Is(Verify(public, message, broken, item.context), ErrSignature) {
					t.Fatalf("component %d accepted for %s", offset, vector.ID)
				}
			}
			for _, other := range profiles {
				if other == profile || !other.Available() {
					continue
				}
				substitute, err := ParsePublicKey(other, publicBytes)
				if err == nil && Verify(substitute, message, sig, item.context) == nil {
					t.Fatalf("profile %s accepted under %d", vector.ID, other)
				}
			}
			if err := Verify(public, message, sig, []byte("wrong")); !errors.Is(err, ErrSignature) {
				t.Fatalf("RFC vector wrong context %s: %v", vector.ID, err)
			}
		}
	}
}
