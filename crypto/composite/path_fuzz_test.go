package composite

import "testing"

func FuzzCompositePathNames(f *testing.F) {
	f.Add([]byte{0x30, 0x00})
	f.Add(wrapDER(0x30, wrapDER(0x82, []byte("example.test"))))
	f.Add(wrapDER(0x30, wrapDER(0xa0, append(
		append([]byte(nil), pathSmtpUTF8MailboxOID...),
		wrapDER(0xa0, wrapDER(0x0c, []byte("é@example.test")))...,
	))))
	limits := DERLimits{MaxBytes: 4096, MaxDepth: 16, MaxElements: 256}
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > limits.MaxBytes {
			return
		}
		_, _ = readPathNames(input, limits)
		_, _ = readPathNameConstraints(input, limits)
	})
}
