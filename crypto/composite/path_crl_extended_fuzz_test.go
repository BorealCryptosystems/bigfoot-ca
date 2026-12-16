package composite

import "testing"

// FuzzExtendedCRLScopes exercises untrusted DER boundaries shared by direct,
// delta, indirect and reason-partitioned revocation evidence.
func FuzzExtendedCRLScopes(f *testing.F) {
	point := wrapDER(0x30, wrapDER(0xa0,
		wrapDER(0xa0, wrapDER(0x86, []byte("https://ca.example.test/crl")))))
	f.Add(wrapDER(0x30, point))
	f.Add(wrapDER(0x30, wrapDER(0x83, []byte{1, 0x7e})))
	f.Add([]byte{0x30, 0x02, 0x83, 0x00})
	f.Add([]byte{0xff, 0xff, 0xff})
	limits := DERLimits{MaxBytes: 4096, MaxDepth: 16, MaxElements: 100}
	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > limits.MaxBytes {
			return
		}
		if points, err := readExtendedCRLDistributionPoints(der, limits); err == nil {
			if len(points) == 0 || len(points) > limits.MaxElements {
				t.Fatalf("accepted invalid distribution-point count: %d", len(points))
			}
			for _, point := range points {
				if point.reasons == 0 || point.reasons&^pathAllReasons != 0 {
					t.Fatalf("accepted invalid reason mask: %#x", point.reasons)
				}
			}
		}
		if point, err := readExtendedCRLIssuingPoint(der, limits); err == nil {
			if point.reasons == 0 || point.reasons&^pathAllReasons != 0 {
				t.Fatalf("accepted invalid issuing-point reason mask: %#x", point.reasons)
			}
		}
	})
}
