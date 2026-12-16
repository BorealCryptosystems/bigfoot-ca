//go:build !go1.27

package certificate

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"flag"
	"strings"
	"testing"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestCompositeInspectionNeedsQualifiedToolchain(t *testing.T) {
	for _, tc := range []struct {
		name string
		oid  asn1.ObjectIdentifier
		want error
	}{
		{name: "supported profile", oid: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 39}},
		{name: "unsupported RFC profile", oid: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}, want: composite.ErrProfile},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spki, err := asn1.Marshal(struct {
				Algorithm pkix.AlgorithmIdentifier
				Key       asn1.BitString
			}{
				Algorithm: pkix.AlgorithmIdentifier{Algorithm: tc.oid},
				Key:       asn1.BitString{Bytes: []byte{1}},
			})
			if err != nil {
				t.Fatal(err)
			}
			cert := &x509.Certificate{RawSubjectPublicKeyInfo: spki}
			for _, format := range []string{"text", "json", "pem"} {
				set := flag.NewFlagSet("inspect", flag.ContinueOnError)
				set.String("format", format, "")
				ctx := cli.NewContext(cli.NewApp(), set, nil)
				var output bytes.Buffer
				err := inspectCertificates(ctx, []*x509.Certificate{cert}, &output)
				if output.Len() != 0 {
					t.Fatalf("%s wrote unsupported certificate", format)
				}
				if tc.want != nil {
					if !errors.Is(err, tc.want) {
						t.Fatalf("%s error = %v, want %v", format, err, tc.want)
					}
				} else if err == nil || !strings.Contains(err.Error(), "Go 1.27") {
					t.Fatalf("%s did not refuse toolchain: %v", format, err)
				}
			}
			csr := &x509.CertificateRequest{RawSubjectPublicKeyInfo: spki}
			for _, format := range []string{"text", "json", "pem"} {
				set := flag.NewFlagSet("inspect-csr", flag.ContinueOnError)
				set.String("format", format, "")
				ctx := cli.NewContext(cli.NewApp(), set, nil)
				var output bytes.Buffer
				err := inspectCertificateRequest(ctx, csr, &output)
				if output.Len() != 0 || err == nil {
					t.Fatalf("%s CSR accepted: output=%q, err=%v", format, output.String(), err)
				}
				if tc.want != nil && !errors.Is(err, tc.want) {
					t.Fatalf("%s CSR error = %v, want %v", format, err, tc.want)
				}
			}
		})
	}
}
