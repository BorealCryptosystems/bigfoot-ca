package ca

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority/provisioner"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite/localkey"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/x509util"
)

func retrieveOrderAction(cmd *cli.Context) error {
	if _, kem := certificateKEMProfile(cmd.String("kty")); kem {
		return cautils.RetrieveKEMOrder(cmd)
	}
	if err := errs.NumberOfArguments(cmd, 3); err != nil {
		return err
	}
	for _, flag := range cmd.FlagNames() {
		if !cmd.IsSet(flag) {
			continue
		}
		switch flag {
		case "client-cert", "client-key", "client-key-password-file", "retrieve-order", "order-file", "order-json", "acme", "context", "root", "ca-root", "acme-account-file", "acme-account-password-file", "password-file", "san", "provisioner", "issuer", "kty", "expected-eku":
		default:
			return errors.New("incompatible option in signed order recovery")
		}
	}
	if _, err := utils.ExpectedEKUs(cmd); err != nil {
		return err
	}
	if p := cmd.String("provisioner"); p != "" && (strings.ContainsAny(p, "/%?#") || !strings.HasSuffix(cmd.String("acme"), "/"+p+"/directory")) {
		return errors.New("provisioner differs from the selected directory")
	}
	ref, err := cautils.ReadManagedOrderReference(cmd.String("order-file"))
	if err != nil {
		return errors.Join(cautils.OutcomeUnknown, errors.New("missing private order reference"))
	}
	limit, err := utils.CompositeMaxBytes(cmd)
	if err != nil {
		return err
	}
	limits := utils.CompositeDERLimits(limit)
	anchor, err := signingAnchor(cmd, limit, limits, time.Now())
	if err != nil {
		return err
	}
	ctx := context.Background()
	client, _, err := cautils.ManagedAccount(ctx, cmd)
	if err != nil {
		return errors.Join(cautils.OutcomeUnknown, errors.New("cannot authenticate the selected account"))
	}
	order, err := client.ReadManagedOrderContext(ctx, ref)
	if err != nil {
		return errors.Join(cautils.OutcomeUnknown, errors.New("cannot read the selected order"))
	}
	if order.Status != acme.StatusValid || order.PopKey != "" || order.Replaces != "" {
		return errors.Join(cautils.OutcomeUnknown, errors.New("order is not a completed signed issuance; no certificate installed"))
	}
	chain, err := client.GetSignedCertificateChainContext(ctx, order.CertificateURL, limit)
	if err != nil {
		return errors.Join(cautils.OutcomeUnknown, errors.New("cannot retrieve the issued chain; no certificate installed"))
	}
	leaf, err := verifySigningChain(cmd, anchor, chain, limits, time.Now())
	if err != nil {
		return err
	}
	if err := matchRecoveredSubject(cmd, order, leaf, limit, limits); err != nil {
		return err
	}
	data := compositeBundle(compositeAPIChain(chain))
	path := cmd.Args().Get(1)
	if err := installIssuedCertificate(path, data); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return cautils.InstallationFailure(cmd, leaf.SerialNumber.String())
		}
		installed, readErr := utils.ReadCompositeFile(path, limit)
		if readErr != nil || !bytes.Equal(installed, data) {
			return cautils.InstallationFailure(cmd, leaf.SerialNumber.String())
		}
	}
	if cmd.Bool("order-json") {
		return json.NewEncoder(cmd.App.Writer).Encode(map[string]any{"status": order.Status, "effect": "issued", "installed": true, "serial": leaf.SerialNumber.String()})
	}
	return nil
}

// The local intent may be an encrypted key or the original signed CSR.
// Reading it requires no new signature and never activates a challenge.
func matchRecoveredSubject(cmd *cli.Context, order *acme.Order, leaf *x509.Certificate, limit int64, limits composite.DERLimits) error {
	subject := cmd.Args().First()
	names := slices.Clone(cmd.StringSlice("san"))
	if !slices.Contains(names, subject) {
		names = append(names, subject)
	}
	dns, ips, emails, uris := x509util.SplitSANs(names)
	if subject == "" || len(emails)+len(uris) > 0 {
		return errors.New("signed recovery requires DNS or IP names")
	}
	expected := &x509.CertificateRequest{Subject: pkix.Name{CommonName: subject}, DNSNames: dns, IPAddresses: ips}
	if err := acme.ValidateIssuedOrderIdentifiers(order, leaf, expected); err != nil {
		return err
	}
	name := cmd.String("kty")
	profile, compositeErr := composite.ProfileFromName(name)
	if cmd.IsSet("kty") && compositeErr != nil {
		actual, err := provisioner.SignatureSubjectName(leaf.PublicKey)
		if err != nil || !(actual == name || name == "OKP" && actual == "Ed25519" || name == "EC" && strings.HasPrefix(actual, "ECDSA-") || name == "RSA" && strings.HasPrefix(actual, "RSA-")) {
			return errors.New("recovered subject profile differs from --kty")
		}
	}
	path := cmd.Args().Get(2)
	file, err := fileutil.OpenRegularReadOnly(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() > limit {
		return errors.New("invalid local recovery material")
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	defer clear(data)
	if err != nil || int64(len(data)) > limit || bytes.Count(data, []byte("-----BEGIN ")) != 1 {
		return errors.New("invalid local recovery material")
	}
	block, rest := pem.Decode(data)
	if block == nil || len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("invalid recovery PEM")
	}
	defer clear(block.Bytes)
	if block.Type == "CERTIFICATE REQUEST" {
		if cmd.IsSet("password-file") {
			return errors.New("a public CSR does not accept a key password")
		}
		request, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || !bytes.Equal(request.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) {
			return errors.New("certificate differs from recovery CSR")
		}
		if slh, err := composite.ParseSLHCertificateRequest(block.Bytes, limits); err == nil {
			if slh.VerifySignature() != nil {
				return errors.New("invalid SLH-DSA request signature")
			}
		} else {
			verified, err := verifySigningCSR(request, data, limit)
			if err != nil {
				return err
			}
			if compositeErr == nil && (verified == nil || verified.Profile() != profile) {
				return errors.New("CSR profile mismatch")
			}
		}
		return acme.ValidateIssuedOrderIdentifiers(order, leaf, request)
	}
	if (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) || (block.Type != "ENCRYPTED PRIVATE KEY" && !x509.IsEncryptedPEMBlock(block)) {
		return errors.New("a protected encrypted subject key or signed CSR is required")
	}
	password, err := utils.ReadPasswordFromFile(cmd.String("password-file"))
	if err != nil || len(password) == 0 {
		return errors.New("missing subject key password")
	}
	defer clear(password)
	if compositeErr == nil {
		_, err := localkey.OpenEncrypted(path, profile, leaf.RawSubjectPublicKeyInfo, password)
		return err
	}
	key, err := pemutil.ParseKey(data, pemutil.WithPassword(password))
	if err != nil {
		return errors.New("cannot decrypt recovery key")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return errors.New("subject key is not a signing key")
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(leaf.PublicKey) {
		return errors.New("certificate does not match local subject key")
	}
	return nil
}
