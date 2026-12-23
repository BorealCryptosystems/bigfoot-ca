package brainpool

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"strconv"
	"testing"
)

func TestBackend(t *testing.T) {
	if key, err := GenerateKey(521); err == nil || key != nil {
		t.Fatal("unknown group")
	}
	for _, bits := range []int{256, 384} {
		t.Run(strconv.Itoa(bits), func(t *testing.T) {
			a, err := GenerateKey(bits)
			if !Available() {
				if !errors.Is(err, ErrUnavailable) || a != nil {
					t.Fatal("missing backend accepted key generation")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer a.Destroy()
			b, err := GenerateKey(bits)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Destroy()
			raw := a.Bytes()
			defer clear(raw)
			c, err := ParsePrivateKey(bits, raw)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Destroy()
			clear(raw)
			if _, err := ParsePrivateKey(bits, raw); err == nil {
				t.Fatal("zero scalar")
			}
			if !bytes.Equal(c.PublicKey().Bytes(), a.PublicKey().Bytes()) {
				t.Fatal("public key mismatch")
			}
			pub := b.PublicKey().Bytes()
			peer, err := ParsePublicKey(bits, pub)
			if err != nil {
				t.Fatal(err)
			}
			clear(pub[1:])
			if _, err := ParsePublicKey(bits, pub); err == nil {
				t.Fatal("off-curve point")
			}
			ab, err := c.ECDH(peer)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(ab)
			ba, err := b.ECDH(a.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer clear(ba)
			if len(ab) != bits/8 || !bytes.Equal(ab, ba) {
				t.Fatal("agreement mismatch")
			}
			pairing, err := GenerateKey(bits)
			if err != nil {
				t.Fatal(err)
			}
			defer pairing.Destroy()
			otherPeer, err := GenerateKey(bits)
			if err != nil {
				t.Fatal(err)
			}
			defer otherPeer.Destroy()
			cd, err := c.ECDH(otherPeer.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			defer clear(cd)
			if bytes.Equal(ab, cd) {
				t.Fatal("wrong peer")
			}
			h := sha256.New()
			if bits == 384 {
				h = sha512.New384()
			}
			digest := h.Sum(nil)
			sig, err := pairing.SignASN1(digest)
			if err != nil || !pairing.PublicKey().VerifyASN1(digest, sig) {
				t.Fatal("signature failed", err)
			}
			sig[len(sig)-1] ^= 1
			if pairing.PublicKey().VerifyASN1(digest, sig) {
				t.Fatal("corrupt signature")
			}
			c.Destroy()
			if _, err := c.ECDH(peer); err == nil || c.Bytes() != nil {
				t.Fatal("destroyed key usable")
			}
		})
	}
}
