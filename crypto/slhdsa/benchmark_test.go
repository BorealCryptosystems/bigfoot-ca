package slhdsa

import "testing"

func BenchmarkSignVerify(b *testing.B) {
	for _, parameter := range []struct {
		name string
		id   ParameterSet
		mode Mode
	}{
		{"SHA2-128s-Pure", SHA2_128s, Pure},
		{"SHA2-128s-Hash", SHA2_128s, Hash},
		{"SHAKE-256f-Pure", SHAKE_256f, Pure},
		{"SHAKE-256f-Hash", SHAKE_256f, Hash},
	} {
		b.Run(parameter.name, func(b *testing.B) {
			profile, err := ProfileFor(parameter.id, parameter.mode)
			if err != nil {
				b.Fatal(err)
			}
			key, err := GenerateKey(nil, profile)
			if err != nil {
				b.Fatal(err)
			}
			public := key.PublicKey()
			message := []byte("bigfoot-ca RFC 9909 complete sign and verify benchmark")
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				signature, err := key.SignMessage(nil, message)
				if err != nil {
					b.Fatal(err)
				}
				if err := Verify(public, profile, message, signature); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkParsePKCS8(b *testing.B) {
	for _, parameter := range []struct {
		name string
		set  ParameterSet
	}{
		{"SHA2-128s", SHA2_128s},
		{"SHAKE-192s", SHAKE_192s},
		{"SHAKE-256s", SHAKE_256s},
		{"SHAKE-256f", SHAKE_256f},
	} {
		b.Run(parameter.name, func(b *testing.B) {
			profile, err := ProfileFor(parameter.set, Pure)
			if err != nil {
				b.Fatal(err)
			}
			key, err := GenerateKey(nil, profile)
			if err != nil {
				b.Fatal(err)
			}
			der, err := MarshalPKCS8(key)
			if err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				parsed, err := ParsePKCS8(der)
				if err != nil || !parsed.Equal(key) {
					b.Fatalf("parse: %v", err)
				}
			}
		})
	}
}
