package ca

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
)

func TestClassicalSubjectWithRFC10073SignatureDoesNotFallBack(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "classical"},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	var outer struct {
		TBS       asn1.RawValue
		Algorithm pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}
	rest, err := asn1.Unmarshal(raw, &outer)
	if err != nil || len(rest) != 0 {
		t.Fatalf("parse fixture: %v", err)
	}
	outer.Algorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 6, 40}
	var tbs asn1.RawValue
	if _, err := asn1.Unmarshal(outer.TBS.FullBytes, &tbs); err != nil {
		t.Fatal(err)
	}
	var parts [][]byte
	for remaining := tbs.Bytes; len(remaining) > 0; {
		var part asn1.RawValue
		remaining, err = asn1.Unmarshal(remaining, &part)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, part.FullBytes)
	}
	algorithmIndex := 1
	if len(parts) > 0 && parts[0][0] == 0xa0 {
		algorithmIndex = 2
	}
	if len(parts) <= algorithmIndex {
		t.Fatal("TBS signature algorithm not found")
	}
	parts[algorithmIndex], err = asn1.Marshal(outer.Algorithm)
	if err != nil {
		t.Fatal(err)
	}
	tbsEncoded, err := asn1.Marshal(asn1.RawValue{
		Tag:        asn1.TagSequence,
		IsCompound: true,
		Bytes:      bytes.Join(parts, nil),
	})
	if err != nil {
		t.Fatal(err)
	}
	outer.TBS = asn1.RawValue{FullBytes: tbsEncoded}
	raw, err = asn1.Marshal(outer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParseCertificate(raw); err != nil {
		t.Fatalf("standard parser rejected fixture before dispatch: %v", err)
	}
	path := filepath.Join(t.TempDir(), "certificate.pem")
	key := filepath.Join(t.TempDir(), "private.key")
	encoded := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	if err := os.WriteFile(path, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, []byte("key marker"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{1024, 208 << 20} {
		_, _, selected, err := compositeInputWithLimit(path, limit)
		if !selected || !errors.Is(err, composite.ErrProfile) {
			t.Fatalf("signature OID selected classic: limit=%d selected=%v err=%v", limit, selected, err)
		}
		for name, action := range map[string]func(*cli.Context) error{
			"renew": renewCertificateAction,
			"rekey": rekeyCertificateAction,
		} {
			set := flag.NewFlagSet(name, flag.ContinueOnError)
			set.Int64("composite-max-bytes", limit, "")
			if err := set.Parse([]string{path, key}); err != nil {
				t.Fatal(err)
			}
			if err := action(cli.NewContext(cli.NewApp(), set, nil)); !errors.Is(err, composite.ErrProfile) {
				t.Fatalf("%s selected classic: limit=%d err=%v", name, limit, err)
			}
		}
	}
	contents, err := os.ReadFile(key)
	if err != nil || string(contents) != "key marker" {
		t.Fatal("private key changed on refusal")
	}
}
