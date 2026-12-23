//go:build go1.27

package certificate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestLargeClassicalCertificateInputKeepsLegacyReader(t *testing.T) {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "classic"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
	if err != nil {
		t.Fatal(err)
	}
	encodedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	input := append(bytes.Clone(encodedPEM), []byte("extra data")...)
	path := filepath.Join(t.TempDir(), "classical.pem")
	if err := os.WriteFile(path, input, 0600); err != nil {
		t.Fatal(err)
	}
	got, err := readCertificateInputWithSLHLimit(path, int64(len(encodedPEM)+1), utils.DefaultSLHMaxBytes)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("classical file changed: bytes=%d, err=%v", len(got), err)
	}
}

func TestMalformedCompositeSPKIIsRefused(t *testing.T) {
	spki, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}},
		Key:       asn1.BitString{Bytes: []byte{1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{RawSubjectPublicKeyInfo: spki}
	if handled, _, err := compositeCertificateInspection(cert, utils.DefaultCompositeMaxBytes); !handled || !errors.Is(err, composite.ErrDER) {
		t.Fatalf("inspect selected=%v, err=%v", handled, err)
	}
	ctx := cli.NewContext(cli.NewApp(), flag.NewFlagSet("verify", flag.ContinueOnError), nil)
	if handled, err := verifyCompositeIfSelected(ctx, cert, nil); !handled || !errors.Is(err, composite.ErrDER) {
		t.Fatalf("verify selected=%v, err=%v", handled, err)
	}
	for _, format := range []string{"text", "json", "pem"} {
		set := flag.NewFlagSet("inspect", flag.ContinueOnError)
		set.String("format", format, "")
		inspectCtx := cli.NewContext(cli.NewApp(), set, nil)
		var output bytes.Buffer
		if err := inspectCertificates(inspectCtx, []*x509.Certificate{cert}, &output); !errors.Is(err, composite.ErrDER) || output.Len() != 0 {
			t.Fatalf("inspect %s fallback: output=%q, err=%v", format, output.String(), err)
		}
	}

	// A malformed classical SPKI and empty TBS must be refused even when
	// the envelope declares a supported RFC 10073 issuer signature.
	classicalSPKI, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		Key       asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 101, 112}},
		Key:       asn1.BitString{Bytes: []byte{1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		Signature pkix.AlgorithmIdentifier
		Value     asn1.BitString
	}{
		TBS:       asn1.RawValue{FullBytes: []byte{0x30, 0x00}},
		Signature: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}},
		Value:     asn1.BitString{Bytes: []byte{0}},
	})
	if err != nil {
		t.Fatal(err)
	}
	cert = &x509.Certificate{RawSubjectPublicKeyInfo: classicalSPKI, Raw: raw}
	if handled, _, err := compositeCertificateInspection(cert, utils.DefaultCompositeMaxBytes); !handled || !errors.Is(err, composite.ErrProfile) {
		t.Fatalf("inspect classical subject=%v, err=%v", handled, err)
	}
	if handled, err := verifyCompositeIfSelected(ctx, cert, nil); !handled || !errors.Is(err, composite.ErrProfile) {
		t.Fatalf("verify classical subject=%v, err=%v", handled, err)
	}
}

func TestInspectCompositeAlgorithms(t *testing.T) {
	for _, profile := range composite.Profiles() {
		if !profile.Available() {
			continue
		}
		name, _ := profile.Name()
		t.Run(name, func(t *testing.T) {
			key, err := composite.Generate(profile)
			if err != nil {
				t.Fatal(err)
			}
			public, err := key.PublicKey()
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now().UTC().Truncate(time.Second)
			der, err := composite.CreateCertificate(&x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "composite root"},
				NotBefore:             now.Add(-time.Minute),
				NotAfter:              now.Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
				KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			}, nil, public, key, inspectCompositeDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				t.Fatal(err)
			}
			encodedPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			oversizedPath := filepath.Join(t.TempDir(), "oversized.pem")
			if err := os.WriteFile(oversizedPath, append(bytes.Clone(encodedPEM), []byte("extra data")...), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := readCertificateInputWithSLHLimit(oversizedPath, int64(len(encodedPEM)+1), utils.DefaultSLHMaxBytes); err == nil || !strings.Contains(err.Error(), "exceeds") {
				t.Fatalf("oversized composite input accepted: %v", err)
			}
			handled, value, err := compositeCertificateInspection(cert, utils.DefaultCompositeMaxBytes)
			if !handled || err != nil {
				t.Fatalf("inspection = %v, %v", handled, err)
			}
			encoded, err := json.Marshal(value)
			if err != nil || !bytes.Contains(encoded, []byte(`"subject_key_info"`)) ||
				!bytes.Contains(encoded, []byte(`"signature_algorithm"`)) ||
				bytes.Count(encoded, []byte(name)) != 2 {
				t.Fatalf("algorithm fields = %s, %v", encoded, err)
			}
			var output bytes.Buffer
			handled, err = inspectCompositeCertificate(&output, cert, "text", false, utils.DefaultCompositeMaxBytes)
			if !handled || err != nil || !strings.Contains(output.String(), "signature not verified") ||
				!strings.Contains(output.String(), "Subject Key Algorithm") ||
				!strings.Contains(output.String(), "Signature Algorithm") {
				t.Fatalf("text inspection = %q, %v", output.String(), err)
			}
			bad := *cert
			bad.Raw = []byte{0x30, 0x00}
			if handled, _, err := compositeCertificateInspection(&bad, utils.DefaultCompositeMaxBytes); !handled || err == nil {
				t.Fatal("malformed composite certificate accepted")
			}
			csrDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
				Subject: pkix.Name{CommonName: "composite subject"},
			}, key, inspectCompositeDERLimits)
			if err != nil {
				t.Fatal(err)
			}
			csr, err := x509.ParseCertificateRequest(csrDER)
			if err != nil {
				t.Fatal(err)
			}
			output.Reset()
			if handled, err := inspectCompositeRequest(&output, csr, "json", false, utils.DefaultCompositeMaxBytes); !handled || err != nil ||
				bytes.Count(output.Bytes(), []byte(name)) != 2 {
				t.Fatalf("CSR inspection = %q, %v", output.String(), err)
			}
			badCSR := *csr
			badCSR.Raw = []byte{0x30, 0x00}
			if handled, err := inspectCompositeRequest(&output, &badCSR, "json", false, utils.DefaultCompositeMaxBytes); !handled || err == nil {
				t.Fatal("malformed composite CSR accepted")
			}
		})
	}
}
