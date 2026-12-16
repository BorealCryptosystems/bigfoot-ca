package composite

import (
	"bytes"
	"encoding/asn1"
	"testing"
)

func FuzzCompositeDirectoryConstraint(f *testing.F) {
	oid, err := asn1.Marshal(asn1.ObjectIdentifier{2, 5, 4, 10})
	if err != nil {
		f.Fatal(err)
	}
	name := func(tag byte, value string) []byte {
		attribute := wrapDER(0x30, append(bytes.Clone(oid), wrapDER(tag, []byte(value))...))
		return wrapDER(0x30, wrapDER(0x31, attribute))
	}
	base := name(0x0c, "Blocked")
	f.Add(base, base)
	f.Add(base, name(0x13, "Blocked"))
	f.Add(base, name(0x14, "Blocked"))
	f.Add(base, name(0x1b, "Blocked"))
	f.Add(base, name(0x0c, "Allowed"))
	limits := DERLimits{MaxBytes: 4096, MaxDepth: 16, MaxElements: 256}
	f.Fuzz(func(t *testing.T, excluded, subject []byte) {
		if len(excluded) > limits.MaxBytes || len(subject) > limits.MaxBytes ||
			validateDER(excluded, limits) != nil || validateDER(subject, limits) != nil ||
			validateName(excluded) != nil || validateName(subject) != nil {
			return
		}
		issuer := pathCertificate{constraints: []pathNameConstraint{{
			pathName: pathName{tag: 0xa4, value: excluded},
		}}}
		child := pathCertificate{names: []pathName{{tag: 0xa4, value: subject}}}
		work := 1
		permitted := issuer.permitsNames(child, &work)
		if bytes.Equal(excluded, subject) && permitted {
			t.Fatal("identical excluded directoryName was accepted")
		}
		if work < 0 {
			t.Fatal("name comparison exceeded its work budget")
		}
	})
}
