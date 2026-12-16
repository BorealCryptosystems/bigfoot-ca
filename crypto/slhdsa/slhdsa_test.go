package slhdsa

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"io"
	"testing"

	slhcore "github.com/BorealCryptosystems/bigfoot-ca/crypto/internal/slhcore"
	circl "github.com/cloudflare/circl/sign/slhdsa"
	"github.com/cloudflare/circl/xof"
)

func TestRFCProfiles(t *testing.T) {
	expected := map[ParameterSet]struct{ public, private, signature int }{
		SHA2_128s:  {32, 64, 7856},
		SHA2_128f:  {32, 64, 17088},
		SHAKE_128s: {32, 64, 7856},
		SHAKE_128f: {32, 64, 17088},
		SHA2_192s:  {48, 96, 16224},
		SHA2_192f:  {48, 96, 35664},
		SHAKE_192s: {48, 96, 16224},
		SHAKE_192f: {48, 96, 35664},
		SHA2_256s:  {64, 128, 29792},
		SHA2_256f:  {64, 128, 49856},
		SHAKE_256s: {64, 128, 29792},
		SHAKE_256f: {64, 128, 49856},
	}
	if len(Profiles()) != 24 {
		t.Fatalf("profile count = %d", len(Profiles()))
	}
	seen := make(map[string]bool)
	for _, profile := range Profiles() {
		want, ok := expected[profile.ParameterSet()]
		if !ok {
			t.Fatalf("unexpected set %v", profile.ParameterSet())
		}
		if profile.PublicKeySize() != want.public || profile.PrivateKeySize() != want.private ||
			profile.SignatureSize() != want.signature {
			t.Errorf("%s: sizes %d/%d/%d", profile, profile.PublicKeySize(),
				profile.PrivateKeySize(), profile.SignatureSize())
		}
		oid, err := profile.OID()
		if err != nil {
			t.Fatal(err)
		}
		if seen[oid.String()] {
			t.Errorf("duplicate OID %s", oid)
		}
		seen[oid.String()] = true
		got, err := ProfileByOID(oid)
		if err != nil || got != profile {
			t.Errorf("OID roundtrip %s: %v", profile, err)
		}
		got, err = ProfileFor(profile.ParameterSet(), profile.Mode())
		if err != nil || got != profile {
			t.Errorf("profile roundtrip %s: %v", profile, err)
		}
	}
	for _, oid := range []asn1.ObjectIdentifier{
		{2, 16, 840, 1, 101, 3, 4, 3, 19},
		{2, 16, 840, 1, 101, 3, 4, 3, 32},
		{2, 16, 840, 1, 101, 3, 4, 3, 47},
		{2, 16, 840, 1, 101, 3, 4, 4, 20},
	} {
		if _, err := ProfileByOID(oid); !errors.Is(err, ErrProfile) {
			t.Errorf("accepted unknown OID %s", oid)
		}
	}
}

func TestAllProfilesSignAndFormats(t *testing.T) {
	message := []byte("SLH-DSA RFC 9909 full-message test")
	for _, profile := range Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			key, err := GenerateKey(nil, profile)
			if err != nil {
				t.Fatal(err)
			}
			privateDER, err := MarshalPKCS8(key)
			if err != nil {
				t.Fatal(err)
			}
			originalPrivateDER := sha256.Sum256(privateDER)
			parsedPrivate, err := ParsePKCS8(privateDER)
			if err != nil || parsedPrivate.Profile() != profile {
				t.Fatalf("private key roundtrip: %v", err)
			}
			if sha256.Sum256(privateDER) != originalPrivateDER {
				t.Fatal("ParsePKCS8 modified caller input")
			}
			publicDER, err := MarshalSPKI(parsedPrivate.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			public, err := ParseSPKI(publicDER)
			if err != nil || public.Profile() != profile {
				t.Fatalf("public key roundtrip: %v", err)
			}
			signature, err := parsedPrivate.Sign(nil, message, SigningOptions{Profile: profile})
			if err != nil || len(signature) != profile.SignatureSize() {
				t.Fatalf("sign: length %d, error %v", len(signature), err)
			}
			if err := Verify(public, profile, message, signature); err != nil {
				t.Fatalf("valid signature: %v", err)
			}
			var contextSignature slhcore.Signature
			if profile.mode == Pure {
				contextSignature, err = slhcore.SLHSign(nil, message, []byte{1}, parsedPrivate.key)
			} else {
				contextSignature, err = slhcore.HashSLHSign(nil, message, []byte{1}, profile.prehash(), parsedPrivate.key)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(public, profile, message, contextSignature.Bytes()); !errors.Is(err, ErrSignature) {
				t.Errorf("nonempty context: %v", err)
			}
			if !parsedPrivate.Equal(key) || !public.Equal(key.PublicKey()) {
				t.Error("equal keys rejected")
			}
			if len(public.Bytes()) != profile.PublicKeySize() {
				t.Error("raw public key length")
			}
			if err := Verify(public, profile, []byte("changed"), signature); !errors.Is(err, ErrSignature) {
				t.Errorf("changed message: %v", err)
			}
			altered := bytes.Clone(signature)
			altered[len(altered)-1] ^= 1
			if err := Verify(public, profile, message, altered); !errors.Is(err, ErrSignature) {
				t.Errorf("altered signature: %v", err)
			}
			badPublic := append([]byte(nil), publicDER...)
			badPublic[len(badPublic)-1] ^= 1
			other, err := ParseSPKI(badPublic)
			if err != nil {
				t.Fatalf("wrong public key fixture: %v", err)
			}
			if err := Verify(other, profile, message, signature); !errors.Is(err, ErrSignature) {
				t.Errorf("wrong public key: %v", err)
			}
			otherMode := Hash
			if profile.Mode() == Hash {
				otherMode = Pure
			}
			wrongProfile, _ := ProfileFor(profile.ParameterSet(), otherMode)
			wrongModePrivate := *parsedPrivate
			wrongModePrivate.profile = wrongProfile
			wrongModePublic := *public
			wrongModePublic.profile = wrongProfile
			if parsedPrivate.Equal(&wrongModePrivate) || public.Equal(&wrongModePublic) {
				t.Error("equal accepted a different mode")
			}
			if public.Equal(other) {
				t.Error("equal accepted different public bytes")
			}
			if err := Verify(public, wrongProfile, message, signature); !errors.Is(err, ErrProfile) {
				t.Errorf("wrong mode: %v", err)
			}
			wrongSet := Profiles()[0]
			if wrongSet.ParameterSet() == profile.ParameterSet() {
				wrongSet = Profiles()[2]
			}
			if err := Verify(public, wrongSet, message, signature); !errors.Is(err, ErrProfile) {
				t.Errorf("wrong parameter set: %v", err)
			}
			if _, err := parsedPrivate.Sign(nil, message, SigningOptions{Profile: wrongProfile}); !errors.Is(err, ErrOptions) {
				t.Errorf("sign with wrong mode: %v", err)
			}
			if _, err := parsedPrivate.Sign(nil, message, &SigningOptions{Profile: profile}); err != nil {
				t.Errorf("pointer signing options: %v", err)
			}
			if _, err := parsedPrivate.Sign(nil, message, crypto.Hash(0)); !errors.Is(err, ErrOptions) {
				t.Errorf("untyped signing options: %v", err)
			}
			var nilOptions *SigningOptions
			if _, err := parsedPrivate.Sign(nil, message, nilOptions); !errors.Is(err, ErrOptions) {
				t.Errorf("nil signing options: %v", err)
			}
			if err := Verify(public, profile, message, signature[:len(signature)-1]); !errors.Is(err, ErrSignature) {
				t.Errorf("truncated signature: %v", err)
			}
			if err := Verify(public, profile, message, append(signature, 0)); !errors.Is(err, ErrSignature) {
				t.Errorf("extended signature: %v", err)
			}
		})
	}
}

func TestPrivateKeyConsistencyAllProfiles(t *testing.T) {
	for _, profile := range Profiles() {
		t.Run(profile.String(), func(t *testing.T) {
			key, err := GenerateKey(nil, profile)
			if err != nil {
				t.Fatal(err)
			}
			der, err := MarshalPKCS8(key)
			if err != nil {
				t.Fatal(err)
			}
			var info privateKeyInfo
			if _, err := asn1.Unmarshal(der, &info); err != nil {
				t.Fatal(err)
			}
			n := profile.PrivateKeySize() / 4
			for _, index := range []int{0, 2 * n, len(info.PrivateKey) - 1} {
				changed := info
				changed.PrivateKey = bytes.Clone(info.PrivateKey)
				changed.PrivateKey[index] ^= 1
				badDER, err := asn1.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				before := sha256.Sum256(badDER)
				if _, err := ParsePKCS8(badDER); !errors.Is(err, ErrKey) {
					t.Errorf("inconsistent key byte %d: %v", index, err)
				}
				if sha256.Sum256(badDER) != before {
					t.Errorf("ParsePKCS8 modified rejected input at byte %d", index)
				}
				clear(changed.PrivateKey)
				clear(badDER)
			}
			clear(info.PrivateKey)
			clear(der)
		})
	}
}

type failedRandom struct{}

func (failedRandom) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestRandomFailure(t *testing.T) {
	profile := Profiles()[0]
	if _, err := GenerateKey(failedRandom{}, profile); err == nil {
		t.Fatal("key generation accepted failed entropy")
	}
	key, err := GenerateKey(nil, profile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := key.SignMessage(failedRandom{}, []byte("message")); err == nil {
		t.Fatal("signing accepted failed entropy")
	}
}

func TestPrivateEqualDifferentKey(t *testing.T) {
	profile := Profiles()[0]
	first, err := GenerateKey(nil, profile)
	if err != nil {
		t.Fatal(err)
	}
	second, err := GenerateKey(nil, profile)
	if err != nil {
		t.Fatal(err)
	}
	if first.Equal(second) {
		t.Fatal("different private keys compare equal")
	}
}

func TestInvalidReceivers(t *testing.T) {
	var private *PrivateKey
	var public *PublicKey
	if private.Public() != nil || private.PublicKey() != nil || public.Bytes() != nil {
		t.Error("nil receiver exposed a key")
	}
	if _, err := private.SignMessage(nil, nil); !errors.Is(err, ErrKey) {
		t.Errorf("nil private sign: %v", err)
	}
	if err := Verify(public, Profiles()[0], nil, nil); !errors.Is(err, ErrKey) {
		t.Errorf("nil public verify: %v", err)
	}
	if _, err := MarshalPKCS8(private); !errors.Is(err, ErrKey) {
		t.Errorf("nil private marshal: %v", err)
	}
	if _, err := MarshalSPKI(public); !errors.Is(err, ErrKey) {
		t.Errorf("nil public marshal: %v", err)
	}
	if _, err := GenerateKey(nil, Profile{}); !errors.Is(err, ErrProfile) {
		t.Errorf("invalid profile generation: %v", err)
	}
}

func TestDERRejections(t *testing.T) {
	profile := Profiles()[0]
	key, err := GenerateKey(nil, profile)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, _ := MarshalSPKI(key.PublicKey())
	privateDER, _ := MarshalPKCS8(key)
	var pub subjectPublicKeyInfo
	if _, err := asn1.Unmarshal(publicDER, &pub); err != nil {
		t.Fatal(err)
	}
	var priv privateKeyInfo
	if _, err := asn1.Unmarshal(privateDER, &priv); err != nil {
		t.Fatal(err)
	}
	null := asn1.RawValue{Class: 0, Tag: 5, FullBytes: []byte{5, 0}}
	pubWithParams := pub
	pubWithParams.Algorithm.Parameters = null
	privWithParams := priv
	privWithParams.Algorithm.Parameters = null
	pubWrongOID := pub
	pubWrongOID.Algorithm.Algorithm = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 47}
	privWrongOID := priv
	privWrongOID.Algorithm.Algorithm = pubWrongOID.Algorithm.Algorithm
	pubShort := pub
	pubShort.PublicKey.Bytes = pubShort.PublicKey.Bytes[:len(pubShort.PublicKey.Bytes)-1]
	pubShort.PublicKey.BitLength -= 8
	pubLong := pub
	pubLong.PublicKey.Bytes = append(bytes.Clone(pubLong.PublicKey.Bytes), 0)
	pubLong.PublicKey.BitLength += 8
	pubPartialBit := pub
	pubPartialBit.PublicKey.BitLength--
	privShort := priv
	privShort.PrivateKey = privShort.PrivateKey[:len(privShort.PrivateKey)-1]
	privLong := priv
	privLong.PrivateKey = append(bytes.Clone(privLong.PrivateKey), 0)
	privBadRoot := priv
	privBadRoot.PrivateKey = append([]byte(nil), priv.PrivateKey...)
	privBadRoot.PrivateKey[len(privBadRoot.PrivateKey)-1] ^= 1
	pubCases := map[string][]byte{
		"parameters":    mustASN1(t, pubWithParams),
		"unknown OID":   mustASN1(t, pubWrongOID),
		"short key":     mustASN1(t, pubShort),
		"long key":      mustASN1(t, pubLong),
		"partial bit":   mustASN1(t, pubPartialBit),
		"trailing data": append(bytes.Clone(publicDER), 0),
		"truncated DER": publicDER[:len(publicDER)-1],
		"oversize":      make([]byte, 257),
	}
	privCases := map[string][]byte{
		"parameters":               mustASN1(t, privWithParams),
		"unknown OID":              mustASN1(t, privWrongOID),
		"short key":                mustASN1(t, privShort),
		"long key":                 mustASN1(t, privLong),
		"inconsistent public root": mustASN1(t, privBadRoot),
		"trailing data":            append(bytes.Clone(privateDER), 0),
		"truncated DER":            privateDER[:len(privateDER)-1],
		"oversize":                 make([]byte, 513),
	}
	for name, der := range pubCases {
		if _, err := ParseSPKI(der); err == nil {
			t.Errorf("accepted public %s", name)
		}
	}
	for name, der := range privCases {
		if _, err := ParsePKCS8(der); err == nil {
			t.Errorf("accepted private %s", name)
		}
	}
	// A long-form length for a short value is noncanonical DER.
	if publicDER[1] < 128 {
		noncanonical := append([]byte{publicDER[0], 0x81, publicDER[1]}, publicDER[2:]...)
		if _, err := ParseSPKI(noncanonical); err == nil {
			t.Error("accepted noncanonical public DER")
		}
	}
	if privateDER[1] < 128 {
		noncanonical := append([]byte{privateDER[0], 0x81, privateDER[1]}, privateDER[2:]...)
		if _, err := ParsePKCS8(noncanonical); err == nil {
			t.Error("accepted noncanonical private DER")
		}
	}
}

func TestHashPrehashSelection(t *testing.T) {
	message := []byte("SLH-DSA prehash selection")
	for _, profile := range Profiles() {
		if profile.Mode() != Hash {
			continue
		}
		t.Run(profile.String(), func(t *testing.T) {
			key, err := GenerateKey(nil, profile)
			if err != nil {
				t.Fatal(err)
			}
			signature, err := key.SignMessage(nil, message)
			if err != nil {
				t.Fatal(err)
			}
			var prehash *circl.PreHash
			switch profile.ParameterSet() {
			case SHA2_128s, SHA2_128f:
				prehash, err = circl.NewPreHashWithHash(crypto.SHA256)
			case SHA2_192s, SHA2_192f, SHA2_256s, SHA2_256f:
				prehash, err = circl.NewPreHashWithHash(crypto.SHA512)
			case SHAKE_128s, SHAKE_128f:
				prehash, err = circl.NewPreHashWithXof(xof.SHAKE128)
			case SHAKE_192s, SHAKE_192f, SHAKE_256s, SHAKE_256f:
				prehash, err = circl.NewPreHashWithXof(xof.SHAKE256)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := prehash.Write(message); err != nil {
				t.Fatal(err)
			}
			expected, err := prehash.BuildMessage()
			if err != nil {
				t.Fatal(err)
			}
			public := circl.PublicKey{ID: circlProfileID(profile.set)}
			if err := public.UnmarshalBinary(key.PublicKey().Bytes()); err != nil {
				t.Fatal(err)
			}
			if !circl.Verify(&public, expected, signature, nil) {
				t.Error("signature did not use RFC 9909 prehash")
			}
			if circl.Verify(&public, circl.NewMessage(message), signature, nil) {
				t.Error("Hash signature verified as Pure")
			}
		})
	}
}

func circlProfileID(set ParameterSet) circl.ID {
	switch set {
	case SHA2_128s:
		return circl.SHA2_128s
	case SHA2_128f:
		return circl.SHA2_128f
	case SHA2_192s:
		return circl.SHA2_192s
	case SHA2_192f:
		return circl.SHA2_192f
	case SHA2_256s:
		return circl.SHA2_256s
	case SHA2_256f:
		return circl.SHA2_256f
	case SHAKE_128s:
		return circl.SHAKE_128s
	case SHAKE_128f:
		return circl.SHAKE_128f
	case SHAKE_192s:
		return circl.SHAKE_192s
	case SHAKE_192f:
		return circl.SHAKE_192f
	case SHAKE_256s:
		return circl.SHAKE_256s
	case SHAKE_256f:
		return circl.SHAKE_256f
	default:
		panic("invalid test parameter set")
	}
}

func mustASN1(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
