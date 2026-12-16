// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package mlkem

import "testing"

func BenchmarkKEM(b *testing.B) {
	for _, profile := range profiles() {
		b.Run(string(profile), func(b *testing.B) {
			key, err := Generate(profile)
			if err != nil {
				b.Fatal(err)
			}
			defer key.Destroy()
			public, err := key.PublicKey()
			if err != nil {
				b.Fatal(err)
			}
			ciphertext, secret, err := Encapsulate(public)
			if err != nil {
				b.Fatal(err)
			}
			clear(secret)
			b.Run("generateAndDestroy", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					generated, err := Generate(profile)
					if err != nil {
						b.Fatal(err)
					}
					generated.Destroy()
				}
			})
			b.Run("encapsulate", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					_, secret, err := Encapsulate(public)
					if err != nil {
						b.Fatal(err)
					}
					clear(secret)
				}
			})
			b.Run("decapsulate", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					secret, err := Decapsulate(key, ciphertext)
					if err != nil {
						b.Fatal(err)
					}
					clear(secret)
				}
			})
			pkcs8, err := MarshalPKCS8(key)
			if err != nil {
				b.Fatal(err)
			}
			defer clear(pkcs8)
			b.Run("parseSeedAndDestroy", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					parsed, err := ParsePKCS8(pkcs8)
					if err != nil {
						b.Fatal(err)
					}
					parsed.Destroy()
				}
			})
			expanded, err := key.key.MarshalBinary()
			if err != nil {
				b.Fatal(err)
			}
			defer clear(expanded)
			withoutSeed, err := ParseExpandedPrivateKey(profile, expanded)
			if err != nil {
				b.Fatal(err)
			}
			defer withoutSeed.Destroy()
			expandedPKCS8, err := MarshalPKCS8(withoutSeed)
			if err != nil {
				b.Fatal(err)
			}
			defer clear(expandedPKCS8)
			b.Run("parseExpandedAndDestroy", func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					parsed, err := ParsePKCS8(expandedPKCS8)
					if err != nil {
						b.Fatal(err)
					}
					parsed.Destroy()
				}
			})
		})
	}
}
