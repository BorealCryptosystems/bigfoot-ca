//go:build go1.27

package key

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mldsa"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
)

func TestExpandedMLDSAKeyFormatAndSign(t *testing.T) {
	for _, params := range []mldsa.Parameters{mldsa.MLDSA44(), mldsa.MLDSA65(), mldsa.MLDSA87()} {
		t.Run(params.String(), func(t *testing.T) {
			var seed [mldsa.PrivateKeySize]byte
			if _, err := rand.Read(seed[:]); err != nil {
				t.Fatal(err)
			}
			var expandedBytes []byte
			switch params.String() {
			case "ML-DSA-44":
				_, key := mldsa44.NewKeyFromSeed(&seed)
				expandedBytes = key.Bytes()
			case "ML-DSA-65":
				_, key := mldsa65.NewKeyFromSeed(&seed)
				expandedBytes = key.Bytes()
			case "ML-DSA-87":
				_, key := mldsa87.NewKeyFromSeed(&seed)
				expandedBytes = key.Bytes()
			}
			signer, err := mldsa.NewExpandedPrivateKey(params, expandedBytes)
			if err != nil {
				t.Fatal(err)
			}
			flags := flag.NewFlagSet("expanded-format", flag.ContinueOnError)
			flags.Bool("no-password", true, "")
			flags.Bool("pkcs8", true, "")
			ctx := cli.NewContext(&cli.App{}, flags, nil)
			der, err := convertToDER(ctx, signer)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err := pemutil.ParseDER(der)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := parsed.(*mldsa.ExpandedPrivateKey); !ok {
				t.Fatalf("DER round trip changed expanded key type to %T", parsed)
			}
			pemBytes, err := convertToPEM(ctx, signer)
			if err != nil {
				t.Fatal(err)
			}
			parsed, err = pemutil.Parse(pemBytes)
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := parsed.(*mldsa.ExpandedPrivateKey); !ok {
				t.Fatalf("PEM round trip changed expanded key type to %T", parsed)
			}

			dir := t.TempDir()
			keyPath := filepath.Join(dir, "key.pem")
			messagePath := filepath.Join(dir, "message.txt")
			message := []byte("Expanded ML-DSA CLI signature")
			if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(messagePath, message, 0o600); err != nil {
				t.Fatal(err)
			}
			signatureText, err := captureExpandedSign(t, keyPath, messagePath)
			if err != nil {
				t.Fatal(err)
			}
			signature, err := base64.StdEncoding.DecodeString(string(bytes.TrimSpace(signatureText)))
			if err != nil {
				t.Fatal(err)
			}
			if err := mldsa.Verify(signer.Public().(*mldsa.PublicKey), message, signature, nil); err != nil {
				t.Fatal(err)
			}

			corrupted := bytes.Clone(der)
			corrupted[len(corrupted)-1] ^= 0xff
			badPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: corrupted})
			if err := os.WriteFile(keyPath, badPEM, 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := captureExpandedSign(t, keyPath, messagePath); err == nil {
				t.Fatal("corrupted expanded key was accepted")
			}
		})
	}
}

func captureExpandedSign(t *testing.T, keyPath, messagePath string) ([]byte, error) {
	t.Helper()
	flags := flag.NewFlagSet("expanded-sign", flag.ContinueOnError)
	flags.String("key", keyPath, "")
	flags.Bool("raw", false, "")
	if err := flags.Parse([]string{messagePath}); err != nil {
		t.Fatal(err)
	}
	ctx := cli.NewContext(&cli.App{}, flags, nil)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	originalStdout := os.Stdout
	os.Stdout = writer
	defer func() {
		os.Stdout = originalStdout
		reader.Close()
	}()
	type captured struct {
		output []byte
		err    error
	}
	readResult := make(chan captured, 1)
	go func() {
		output, err := io.ReadAll(reader)
		readResult <- captured{output: output, err: err}
	}()
	signErr := signAction(ctx)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	result := <-readResult
	if result.err != nil {
		t.Fatal(result.err)
	}
	return result.output, signErr
}
