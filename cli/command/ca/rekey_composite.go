package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/api"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
)

func compositeRekey(ctx *cli.Context, certPath, keyPath string) (result error) {
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.CompositeDERLimits(maxBytes)
	if ctx.Bool("daemon") {
		return errors.New("composite rekey requires two new output paths and operator activation of the verified pair, daemon replacement is unsafe")
	}
	if ctx.String("kms") != "" ||
		ctx.String("private-key") != "" || ctx.IsSet("expires-in") ||
		ctx.IsSet("rekey-period") || ctx.IsSet("exec") ||
		ctx.IsSet("pid") || ctx.IsSet("pid-file") ||
		ctx.IsSet("curve") || ctx.IsSet("size") {
		return errors.New("composite rekey requires one local-key operation with the existing profile")
	}
	outCert := ctx.String("out-cert")
	if outCert == "" {
		outCert = certPath + ".new"
	}
	outKey := ctx.String("out-key")
	if outKey == "" {
		outKey = keyPath + ".new"
	}
	if sameCompositePath(outCert, outKey) ||
		sameCompositePath(outCert, keyPath) ||
		sameCompositePath(outKey, certPath) ||
		sameCompositePath(outKey, keyPath) ||
		sameCompositePath(outCert, certPath) {
		return errors.New("composite certificate and key output paths must differ")
	}
	if ctx.String("password-file") == "" {
		return errors.New("composite certificate requires --password-file")
	}
	for _, output := range []string{outCert, outKey} {
		if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
			return errors.New("composite rekey requires new output paths, even with --force")
		}
		dir, err := os.Stat(filepath.Dir(output))
		if err != nil || !dir.IsDir() {
			return errors.New("composite rekey requires existing output directories")
		}
	}
	if !ctx.Bool("offline") {
		if err := selectCompositeServiceRoot(ctx); err != nil {
			return err
		}
	}
	chain, profile, oldSigner, password, err := compositeLocalIdentity(ctx, certPath, keyPath)
	if err != nil {
		return err
	}
	defer clear(password)
	name, _ := profile.Name()
	if ctx.IsSet("kty") && ctx.String("kty") != name {
		return errors.New("composite rekey profile must match the existing certificate")
	}
	previous, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return err
	}
	if err := utils.PreserveExpectedEKUs(ctx, previous); err != nil {
		return err
	}
	if err := validateCompositeSignResponse(ctx, profile, oldSigner.PublicKey(),
		compositeAPIResponse(chain)); err != nil {
		return err
	}
	oldLeaf, err := composite.ParseCompositeSubject(chain[0], limits)
	if err != nil {
		return err
	}
	oldMetadata, err := oldLeaf.Metadata()
	if err != nil {
		return err
	}
	// Never replace either input. Persist and reopen the new encrypted key
	// before an irreversible request, so a lost response cannot lose the key.
	spki, err := localkey.CreateEncrypted(outKey, profile, password)
	if err != nil {
		return err
	}
	ui.PrintSelected("New encrypted private key", outKey)
	newKey, err := localkey.OpenEncrypted(outKey, profile, spki, password)
	if err != nil {
		return err
	}
	newPublic := newKey.PublicKey()
	csrDER, err := newKey.CreateCertificateRequest(&x509.CertificateRequest{
		Subject: oldMetadata.Subject, RawSubject: oldMetadata.RawSubject,
		DNSNames: oldMetadata.DNSNames, IPAddresses: oldMetadata.IPAddresses,
		EmailAddresses: oldMetadata.EmailAddresses, URIs: oldMetadata.URIs,
	}, limits)
	if err != nil {
		return err
	}
	parsedCSR, err := composite.ParseCertificateRequest(csrDER, limits)
	if err != nil || !newPublic.Replaces(oldLeaf.SubjectPublicKey()) ||
		parsedCSR.VerifySignature(parsedCSR.SubjectPublicKey()) != nil ||
		!bytes.Equal(parsedCSR.SubjectPublicKey().Bytes(), newPublic.Bytes()) {
		return errors.New("new composite CSR is invalid")
	}
	var audience string
	var offline *cautils.OfflineCA
	var caURL string
	if ctx.Bool("offline") {
		offline, err = compositeOfflineClient(ctx)
		if err == nil {
			audience, err = offline.CompositeAudience("/1.0/rekey")
		}
	} else {
		caURL, err = compositeCAURL(ctx)
		audience = caURL + "/1.0/rekey"
	}
	if err != nil {
		return err
	}
	proof, err := compositeProof(chain, profile,
		func(payload []byte) ([]byte, error) { return oldSigner.Sign(payload, nil) },
		oldMetadata.Subject.CommonName, audience, "rekey", csrDER)
	if err != nil {
		return err
	}
	var response *api.SignResponse
	if offline != nil {
		response, err = offline.RenewComposite(proof, csrDER)
	} else {
		response, err = compositePost(ctx, caURL, proof, csrDER)
	}
	if err != nil {
		return err
	}
	defer func() { result = cautils.ReportIssuanceResult(ctx.App.Writer, response, result) }()
	if err := validateCompositeSignResponse(ctx, profile, newPublic, response); err != nil {
		return err
	}
	if err := validateCompositeLifecycleIdentity(oldMetadata, response.CertChainPEM[0].Raw, limits); err != nil {
		return err
	}
	if err := installCompositeRekey(outCert, outKey, compositeBundle(response.CertChainPEM)); err != nil {
		return err
	}
	ui.Printf("Your certificate and key have been saved in %s and %s.\n", outCert, outKey)
	return nil
}

// A failed installation must never trigger another signing request. Try
// to retain the verified public chain next to the new encrypted key, without
// replacing an existing file, even if the selected certificate path was lost.
func installCompositeRekey(outCert, outKey string, chain []byte) error {
	installErr := writeSLHACMEOutput(outCert, chain)
	if installErr == nil {
		return nil
	}
	file, err := os.CreateTemp(filepath.Dir(outKey), ".bigfoot-rekey-*.crt")
	if err == nil {
		_, writeErr := file.Write(chain)
		err = errors.Join(writeErr, file.Sync(), file.Close())
		if err == nil {
			return fmt.Errorf("rekey issued, verified chain retained at %q, output installation failed: %w", file.Name(), installErr)
		}
	}
	return errors.Join(errors.New("rekey issued but certificate storage failed, retain the new key and original pair"), installErr, err)
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func equalIPs(a, b []net.IP) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].Equal(b[i]) {
			return false
		}
	}
	return true
}

func equalURIs(a, b []*url.URL) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] == nil || b[i] == nil || a[i].String() != b[i].String() {
			return false
		}
	}
	return true
}

func sameCompositePath(a, b string) bool {
	first, errA := filepath.Abs(a)
	second, errB := filepath.Abs(b)
	if errA == nil && errB == nil {
		if runtime.GOOS == "windows" {
			first = strings.ToLower(first)
			second = strings.ToLower(second)
		}
		if filepath.Clean(first) == filepath.Clean(second) {
			return true
		}
	}
	firstInfo, firstErr := os.Stat(a)
	secondInfo, secondErr := os.Stat(b)
	return firstErr == nil && secondErr == nil && os.SameFile(firstInfo, secondInfo)
}

func compositeOutputForce(path string, chain []api.Certificate) error {
	return fileutil.WriteFile(path, compositeBundle(chain), 0600)
}

func compositeBundle(chain []api.Certificate) []byte {
	var encoded []byte
	for _, certificate := range chain {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: certificate.Raw,
		})...)
	}
	return encoded
}
