package ca

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"errors"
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
)

func compositeRekey(ctx *cli.Context, certPath, keyPath string) error {
	maxBytes, err := utils.CompositeMaxBytes(ctx)
	if err != nil {
		return err
	}
	limits := utils.CompositeDERLimits(maxBytes)
	if ctx.Bool("daemon") || ctx.String("kms") != "" ||
		ctx.String("private-key") != "" || ctx.IsSet("expires-in") ||
		ctx.IsSet("rekey-period") || ctx.IsSet("exec") ||
		ctx.IsSet("pid") || ctx.IsSet("pid-file") ||
		ctx.IsSet("curve") || ctx.IsSet("size") {
		return errors.New("composite rekey requires one local-key operation with the existing profile")
	}
	outCert := ctx.String("out-cert")
	if outCert == "" {
		outCert = certPath
	}
	outKey := ctx.String("out-key")
	if outKey == "" {
		outKey = keyPath
	}
	if sameCompositePath(outCert, outKey) ||
		sameCompositePath(outCert, keyPath) ||
		sameCompositePath(outKey, certPath) {
		return errors.New("composite certificate and key output paths must differ")
	}
	if ctx.String("password-file") == "" {
		return errors.New("composite certificate requires --password-file")
	}
	if (sameCompositePath(outCert, certPath) || sameCompositePath(outKey, keyPath)) && !ctx.Bool("force") {
		confirmed, err := ui.PromptYesNo("Would you like to overwrite the certificate and key")
		if err != nil || !confirmed {
			return errors.New("composite certificate and key were not overwritten")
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
	if err := validateCompositeSignResponse(ctx, profile, oldSigner.PublicKey(),
		compositeAPIResponse(chain)); err != nil {
		return err
	}
	oldLeaf, err := composite.ParseCertificate(chain[0], limits)
	if err != nil {
		return err
	}
	oldMetadata, err := oldLeaf.Metadata()
	if err != nil {
		return err
	}
	newKey, err := composite.Generate(profile)
	if err != nil {
		return err
	}
	newPublic, err := newKey.PublicKey()
	if err != nil {
		return err
	}
	csrDER, err := composite.CreateCertificateRequest(&x509.CertificateRequest{
		Subject: oldMetadata.Subject, RawSubject: oldMetadata.RawSubject,
		DNSNames: oldMetadata.DNSNames, IPAddresses: oldMetadata.IPAddresses,
		EmailAddresses: oldMetadata.EmailAddresses, URIs: oldMetadata.URIs,
	}, newKey, limits)
	if err != nil {
		return err
	}
	parsedCSR, err := composite.ParseCertificateRequest(csrDER, limits)
	if err != nil || parsedCSR.VerifySignature(parsedCSR.SubjectPublicKey()) != nil ||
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
		csrPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER})
		response, err = compositePost(ctx, caURL, "/rekey", proof,
			map[string]any{"csr": string(csrPEM)})
	}
	if err != nil {
		return err
	}
	if err := validateCompositeSignResponse(ctx, profile, newPublic, response); err != nil {
		return err
	}
	newLeaf, err := composite.ParseCertificate(response.CertChainPEM[0].Raw, limits)
	if err != nil {
		return err
	}
	newMetadata, err := newLeaf.Metadata()
	if err != nil || !bytes.Equal(newMetadata.RawSubject, oldMetadata.RawSubject) ||
		!equalStrings(newMetadata.DNSNames, oldMetadata.DNSNames) ||
		!equalStrings(newMetadata.EmailAddresses, oldMetadata.EmailAddresses) ||
		!equalIPs(newMetadata.IPAddresses, oldMetadata.IPAddresses) ||
		!equalURIs(newMetadata.URIs, oldMetadata.URIs) {
		return errors.New("rekey response changed certificate identity")
	}
	newKeyPEM, err := compositeEncryptedKey(newKey, password)
	if err != nil {
		return err
	}
	if err := fileutil.WriteFile(outKey, newKeyPEM, 0600); err != nil {
		return err
	}
	if err := compositeOutputForce(outCert, response.CertChainPEM); err != nil {
		return err
	}
	ui.Printf("Your certificate and key have been saved in %s and %s.\n", outCert, outKey)
	return nil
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
	var encoded []byte
	for _, certificate := range chain {
		encoded = append(encoded, pem.EncodeToMemory(&pem.Block{
			Type: "CERTIFICATE", Bytes: certificate.Raw,
		})...)
	}
	return fileutil.WriteFile(path, encoded, 0600)
}
