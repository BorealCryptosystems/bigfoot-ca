// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package compositekem

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
)

// Public test data only, draft-ietf-lamps-pq-composite-kem-24 Appendix F.
// These are the three published combiner examples, not generated locally.
func TestPublishedCombiner(t *testing.T) {
	for _, tc := range []struct {
		profile                Profile
		pq, trad, ct, pk, want string
	}{
		{
			MLKEM768P256,
			"6d3276357ad978c1bd5e29a8685485054050f9e1053d7069c5f4835268a6c491",
			"ceafe405ce8f90f9c63f46bd8d1a1957198a30158086d6fef9c79ed5554f71da",
			"049eac6c0971e46b8f372467a80888796fc2d73e7c3791c883e7faacf22a238ee6f30e25fb794f857bb922190b53451e1870768894482ae1947c3b598df79035a8",
			"049fff7dd66e18dc54735c554d3c8d224e21a4356836e9cb09037a305649c99532b741da10e1e954e67a9177513019f7d805943bcc8accf41b36345120243c79b7",
			"16e8fab0756916e3ca976caf5ac4c64503e3f16ad616e2a8454c4377774454f4",
		},
		{
			MLKEM768X25519,
			"7cfeecea076323d6bf08a046a483eec9500fac17cd34e6a73ffd21126e054e34",
			"99701e0007aa3fc6259b219b4c321895597cecdb6676f9bcd1f038eb137fa070",
			"e0923e7f074df8b5abb70b5180df48d6c35a226b649d6b5b02db2d48fe003d19",
			"deb4ff2116d137d59143e69eb413b9050b279b83e0c1c21f8f257ef8293ad726",
			"7cbf305947d0a755ba3b618ec4553c28f1931258c42e097f8924bb2f6eda4970",
		},
		{
			MLKEM1024P384,
			"a1bf0978dd52244153fffb43f9fb9c53f241ff9a2e9fb3472abda461065cfa17",
			"474ebc8a04cda8a1c4e4cfbf0ff2f80d63838d40c593f58e9d634f1c24cc4615ee515090dab100cc132f870b8155adc9",
			"04bef5ac801a13490f6d742bce6b11b4e2473ef33eba106396d146dba25a48767420e50b09e9248ea37bab38ef5a7462a7ced760aefdd9be61052750acdc18a7e51d77f278b1d0c276aa1cd1feeea5c4323b9c04835867d68945d37d9fdef4f1c0",
			"0433d7799c45c83c8d960cd40f8879b32f2fa1f644eee907bf428d17351cffb91f75bc680d10ab3dd0e93b0b38e485f25bd2e8a1a6a63baeb94d31a92b6473d1b77589de7ea75afe5e15015de9c75124e58198163b06d1b21261e215f198a0be3a",
			"e54a6e0b0f9ed8f94aeed36c06999ef9fc6af4882cba019eb6b6d650132b880b",
		},
	} {
		decode := func(s string) []byte {
			b, err := hex.DecodeString(s)
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		p, err := tc.profile.params()
		if err != nil {
			t.Fatal(err)
		}
		pk := PublicKey{params: p, traditional: decode(tc.pk)}
		if !bytes.Equal(pk.combine(decode(tc.pq), decode(tc.trad), decode(tc.ct)), decode(tc.want)) {
			t.Fatalf("combiner mismatch for %s", tc.profile)
		}
	}
}

func TestProfiles(t *testing.T) {
	expected := [][3]int{
		{1454, 0, 1344}, {1582, 0, 1472}, {1710, 0, 1600},
		{1216, 96, 1120}, {1249, 115, 1153}, {1281, 128, 1185},
		{1249, 116, 1153}, {1966, 0, 1952}, {1665, 128, 1665},
		{1665, 132, 1665}, {1624, 120, 1624}, {1701, 146, 1701},
	}
	if len(Profiles()) != len(expected) {
		t.Fatal("registry length")
	}
	for i, profile := range Profiles() {
		t.Run(string(profile), func(t *testing.T) {
			oid, err := profile.OID()
			if err != nil || !oid.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, i + 55}) {
				t.Fatal("OID")
			}
			if got, err := ProfileByOID(oid); err != nil || got != profile {
				t.Fatal("OID lookup")
			}
			if !profile.Available() {
				if i != 6 && i != 9 {
					t.Fatal("unexpected unavailable profile")
				}
				if _, err := Generate(profile); !errors.Is(err, ErrProfile) {
					t.Fatal("missing backend allowed")
				}
				t.Log("verified refusal without the optional OpenSSL software provider")
				return
			}
			key, err := Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			defer key.Destroy()
			pub, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := pub.Bytes()
			if err != nil || len(raw) != expected[i][0] || (expected[i][1] != 0 && len(key.raw) != expected[i][1]) {
				t.Fatal("key size")
			}
			spki, err := MarshalSPKI(pub)
			if err != nil {
				t.Fatal(err)
			}
			imported, err := ParseSPKI(spki)
			if err != nil {
				t.Fatal(err)
			}
			clear(spki)
			clear(raw)
			if !imported.SharesComponent(pub) || !pub.ContainsPublicKey(imported) {
				t.Fatal("ownership")
			}
			ct, want, err := Encapsulate(imported)
			defer clear(want)
			if err != nil || len(ct) != expected[i][2] || len(want) != 32 {
				t.Fatal("encapsulation", err)
			}
			for _, marshal := range []func(*PrivateKey) ([]byte, error){MarshalPKCS8, MarshalOneAsymmetricKey} {
				der, err := marshal(key)
				if err != nil {
					t.Fatal(err)
				}
				round, err := ParsePKCS8(der)
				if err != nil {
					t.Fatal(err)
				}
				encoded, err := marshal(round)
				if err != nil || !bytes.Equal(der, encoded) {
					t.Fatal("DER round trip")
				}
				clear(encoded)
				clear(der)
				ss, err := Decapsulate(round, ct)
				if err != nil || !bytes.Equal(ss, want) {
					t.Fatal("decapsulation", err)
				}
				clear(ss)
				round.Destroy()
				if _, err := Decapsulate(round, ct); !errors.Is(err, ErrKey) {
					t.Fatal("destroyed key")
				}
			}
			bad := bytes.Clone(ct)
			bad[0] ^= 1
			ss, err := Decapsulate(key, bad)
			if err != nil || len(ss) != 32 || bytes.Equal(ss, want) {
				t.Fatal("implicit rejection")
			}
			clear(ss)
			clear(bad[pub.params.pqCTSize():])
			for _, broken := range [][]byte{nil, ct[1:], append(bytes.Clone(ct), 0), bad} {
				if v, err := Decapsulate(key, broken); v != nil || !errors.Is(err, ErrCiphertext) {
					t.Fatal("malformed ciphertext accepted")
				}
			}
			if _, err := ParsePublicKey(profile, raw); err == nil {
				t.Fatal("invalid point or modulus")
			}
		})
	}
}

func TestRejectMalformed(t *testing.T) {
	k, err := Generate(MLKEM768P256)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	der, err := MarshalOneAsymmetricKey(k)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(der)
	var priv privateInfo
	if _, err = asn1.Unmarshal(der, &priv); err != nil {
		t.Fatal(err)
	}
	defer clear(priv.Key)
	for _, mutate := range []func(*privateInfo){
		func(i *privateInfo) { i.Version = 0 },
		func(i *privateInfo) { i.Version = 2 },
		func(i *privateInfo) { i.Public = asn1.BitString{} },
		func(i *privateInfo) { i.Public.Bytes[0] ^= 1 },
		func(i *privateInfo) { i.Key = i.Key[1:] },
		func(i *privateInfo) { i.Algorithm.Algorithm[8] = 61 },
		func(i *privateInfo) { i.Key[0] ^= 1 },
		func(i *privateInfo) { i.Key[len(i.Key)-1] ^= 1 },
	} {
		var input privateInfo
		if _, err := asn1.Unmarshal(der, &input); err != nil {
			t.Fatal(err)
		}
		mutate(&input)
		encoded, err := asn1.Marshal(input)
		clear(input.Key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePKCS8(encoded); err == nil {
			t.Fatal("private key accepted")
		}
		clear(encoded)
	}
	pub, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	spki, err := MarshalSPKI(pub)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{nil, spki[1:], append(bytes.Clone(spki), 0), der, make([]byte, maxSPKISize+1)} {
		if _, err := ParseSPKI(bad); err == nil {
			t.Fatal("malformed SPKI accepted")
		}
	}
	var info publicInfo
	if _, err := asn1.Unmarshal(spki, &info); err != nil {
		t.Fatal(err)
	}
	info.Key.Bytes[len(info.Key.Bytes)-1] &= 0xfe
	info.Key.BitLength--
	unused, err := asn1.Marshal(info)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSPKI(unused); err == nil {
		t.Fatal("accepted unused bits")
	}
	info.Key.BitLength++
	extra, err := asn1.Marshal(struct {
		Algorithm struct {
			OID  asn1.ObjectIdentifier
			Null asn1.RawValue
		}
		Key asn1.BitString
	}{struct {
		OID  asn1.ObjectIdentifier
		Null asn1.RawValue
	}{info.Algorithm.Algorithm, asn1.NullRawValue}, info.Key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseSPKI(extra); err == nil {
		t.Fatal("parameters present")
	}
	if _, err := Generate("UNKNOWN"); !errors.Is(err, ErrProfile) {
		t.Fatal("unknown profile")
	}
	if _, err := ProfileByOID(asn1.ObjectIdentifier{1, 2, 3, 4, 5, 6, 7, 8, 59}); !errors.Is(err, ErrProfile) {
		t.Fatal("wrong prefix")
	}
}

func TestReuseAndDestroy(t *testing.T) {
	k, err := Generate(MLKEM768P256)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	pub, err := k.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecdhKey, err := other.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	if pub.ContainsPublicKey(&other.PublicKey) {
		t.Fatal("unrelated account rejected")
	}
	mixed := &PublicKey{params: pub.params, pq: pub.pq, traditional: ecdhKey.Bytes()}
	if !mixed.SharesComponent(pub) || !mixed.ContainsPublicKey(&other.PublicKey) {
		t.Fatal("reuse not detected")
	}
	if mixed.ContainsPublicKey((*ecdh.PublicKey)(nil)) {
		t.Fatal("nil key")
	}
	ct, ss, err := Encapsulate(pub)
	clear(ss)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			secret, err := Decapsulate(k, ct)
			clear(secret)
			if err != nil && !errors.Is(err, ErrKey) {
				t.Error(err)
			}
		})
	}
	k.Destroy()
	wg.Wait()
	if _, err := MarshalPKCS8(k); !errors.Is(err, ErrKey) {
		t.Fatal("key not destroyed")
	}
	if _, err := k.PublicKey(); !errors.Is(err, ErrKey) {
		t.Fatal("public handle not invalidated")
	}
}
