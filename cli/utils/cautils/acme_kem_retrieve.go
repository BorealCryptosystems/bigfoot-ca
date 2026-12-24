// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/fileutil"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/mlkem"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/pemutil"
	"github.com/urfave/cli"
)

// RetrieveKEMOrder is a read-only ACME operation. The CLI reads the reference
// from a private regular file and never sends a newOrder or finalize request.
func RetrieveKEMOrder(ctx *cli.Context) error {
	if ctx == nil || ctx.NArg() != 3 {
		return errors.New("KEM recovery requires subject, certificate and existing key paths")
	}
	for _, flag := range ctx.FlagNames() {
		if !ctx.IsSet(flag) {
			continue
		}
		switch flag {
		case "client-cert", "client-key", "client-key-password-file", "context", "retrieve-order", "order-file", "previous-certificate", "order-json", "acme", "root", "ca-root", "acme-account-file", "acme-account-password-file", "password-file", "san", "provisioner", "issuer", "kty":
		default:
			return errors.New("incompatible option in KEM order recovery")
		}
	}
	directory, prov := ctx.String("acme"), ctx.String("provisioner")
	profile := mlkem.Profile(ctx.String("kty"))
	if prov == "" || strings.ContainsAny(prov, "/?#%") || !strings.HasSuffix(directory, "/"+prov+"/directory") ||
		!profile.Available() || ctx.String("root") == "" || ctx.String("ca-root") == "" || ctx.String("password-file") == "" {
		return errors.New("KEM recovery needs an explicit directory, provisioner, profile, TLS root, CA root and key password")
	}
	ref, err := readOrderReference(ctx.String("order-file"))
	if err != nil || ca.ValidateKEMOrderURL(directory, ref) != nil {
		return errors.New("invalid protected KEM order reference")
	}
	roots, err := readKEMCertificateBundle(ctx.String("ca-root"))
	if err != nil {
		return err
	}
	password, err := utils.ReadPasswordFromFile(ctx.String("password-file"))
	if err != nil {
		return err
	}
	defer clear(password[:cap(password)])
	if len(password) == 0 {
		return errors.New("empty KEM key password")
	}
	parsed, err := readRecoveryKey(ctx.Args().Get(2), password)
	if err != nil {
		return errors.New("cannot open the local KEM key")
	}
	private, ok := parsed.(*mlkem.PrivateKey)
	if !ok {
		return errors.New("KEM private key required")
	}
	defer private.Destroy()
	if private.Profile() != profile {
		return errors.New("unexpected KEM profile")
	}
	pub, err := private.PublicKey()
	if err != nil {
		return err
	}
	spki, err := mlkem.MarshalSPKI(pub)
	if err != nil {
		return err
	}
	subject := ctx.Args().First()
	sans := ctx.StringSlice("san")
	if len(sans) == 0 {
		sans = []string{subject}
	}
	request, dns, ips, err := createNewOrderRequest(ctx, directory, subject, sans)
	if err != nil {
		return err
	}
	expected, ok := request.(acmeapi.NewOrderRequest)
	if !ok {
		return errors.New("unsupported KEM order type")
	}
	var previous *x509.Certificate
	var replaces string
	if file := ctx.String("previous-certificate"); file != "" {
		bundle, err := readKEMCertificateBundle(file)
		if err != nil {
			return err
		}
		previous = bundle[0]
		old, err := mlkem.ParseSPKI(previous.RawSubjectPublicKeyInfo)
		// Check the historical binding even when the prior leaf has since expired.
		if err != nil || old.Profile() != profile ||
			composite.VerifyKEMChain(bundle, roots, previous.NotBefore) != nil ||
			(!bytes.Equal(previous.RawSubjectPublicKeyInfo, spki) && pub.SharesComponent(old)) {
			return errors.New("invalid prior KEM certificate")
		}
		replaces, err = acme.ARIIdentifier(previous)
		if err != nil {
			return err
		}
	}
	credentialPassword, err := kemAccountPassword(ctx.String("acme-account-password-file"), false)
	if err != nil {
		return err
	}
	defer clear(credentialPassword[:cap(credentialPassword)])
	credential, err := readKEMAccountCredential(ctx.String("acme-account-file"), directory, credentialPassword)
	if err != nil {
		return err
	}
	operation := context.Background()
	opts, err := TransportOptions(ctx, directory, ca.WithNoDefaultIdentity(), ca.WithRootFile(ctx.String("root")))
	if err != nil {
		return err
	}
	reader, err := ca.NewKEMOrderReader(operation, directory, credential.AccountURL, credential.Key, opts...)
	if err != nil {
		return reportKEMResult(ctx, ref, nil, false)
	}
	order, chain, err := reader.Observe(operation, ref)
	if order == nil || err != nil || order.Status != acme.StatusValid || len(chain) == 0 {
		return reportKEMResult(ctx, ref, order, false)
	}
	if order.PopKey != base64.RawURLEncoding.EncodeToString(spki) || order.Replaces != replaces ||
		!sameOrderNames(order.Identifiers, expected.Identifiers) {
		return reportKEMResult(ctx, ref, order, false)
	}
	if previous != nil {
		if err := verifyKEMLifecycleCertificate(previous, chain[0], chain[1:], spki, roots); err != nil {
			return reportKEMResult(ctx, ref, order, false)
		}
	}
	if err := verifyKEMResult(chain[0], chain[1:], roots, spki, dns, ips); err != nil {
		return reportKEMResult(ctx, ref, order, false)
	}
	if err := installRetrievedKEM(ctx.Args().Get(1), chain); err != nil {
		return errors.Join(reportKEMResult(ctx, ref, order, false), errors.New("cannot install verified KEM certificate"))
	}
	return reportKEMResult(ctx, ref, order, true)
}

func sameOrderNames(got, want []acme.Identifier) bool {
	if len(got) != len(want)+1 || len(want) == 0 {
		return false
	}
	counts := map[acme.Identifier]int{{Type: acme.PoP}: 1}
	for _, id := range want {
		counts[id]++
	}
	for _, id := range got {
		if counts[id] != 1 {
			return false
		}
		delete(counts, id)
	}
	return len(counts) == 0
}

// Recovery operates only on an existing protected PKCS#8 object. A local
// private key is never loaded from a device or a plaintext fallback.
func readRecoveryKey(file string, password []byte) (any, error) {
	f, err := fileutil.OpenRegularReadOnly(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || runtime.GOOS != "windows" && stat.Mode().Perm()&0077 != 0 {
		return nil, errors.New("private KEM key required")
	}
	const limit = 1 << 20
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	defer clear(data)
	if err != nil || len(data) > limit || !bytes.HasPrefix(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
		return nil, errors.New("invalid encrypted KEM key")
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		bytes.Count(data, []byte("-----BEGIN")) != 1 {
		return nil, errors.New("invalid encrypted KEM key")
	}
	return pemutil.Parse(data, pemutil.WithPassword(password))
}

func readOrderReference(file string) (string, error) {
	f, err := fileutil.OpenRegularReadOnly(file)
	if err != nil {
		return "", err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || runtime.GOOS != "windows" && stat.Mode().Perm()&0077 != 0 {
		return "", errors.New("private order file required")
	}
	const limit = 4096
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return "", errors.New("cannot read order reference")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r"), nil
}

func installRetrievedKEM(file string, chain []*x509.Certificate) error {
	err := writeKEMCertificateExclusive(file, chain)
	if !errors.Is(err, os.ErrExist) {
		return err
	}
	installed, err := readKEMCertificateBundle(file)
	if err != nil || len(installed) != len(chain) {
		return errors.New("certificate output already exists")
	}
	for i, cert := range installed {
		if !bytes.Equal(cert.Raw, chain[i].Raw) {
			return errors.New("existing certificate differs from recovered result")
		}
	}
	return nil
}

// An order snapshot cannot prove that a signing claim was never made.
// Only a verified certificate can turn an unknown effect into an issued one.
func reportKEMResult(ctx *cli.Context, ref string, order *acme.Order, installed bool) error {
	hash := sha256.Sum256([]byte(ref))
	reference := hex.EncodeToString(hash[:])
	var status acme.Status
	var problem string
	if order != nil {
		status = order.Status
		if order.Error != nil {
			// Never render untrusted detail strings, account IDs or URLs.
			code, ok := strings.CutPrefix(order.Error.Type, "urn:ietf:params:acme:error:")
			if ok {
				switch code {
				case "badPoP", "orderNotReady", "unauthorized", "badPopKey", "popKeyRejectedByPolicy", "malformed", "rejectedIdentifier", "serverInternal":
					problem = code
				}
			}
		}
	}
	effect := "unknown"
	if installed {
		effect = "issued"
	}
	var err error
	if ctx.Bool("order-json") {
		err = json.NewEncoder(ctx.App.Writer).Encode(struct {
			Reference string      `json:"reference"`
			Status    acme.Status `json:"status,omitempty"`
			Effect    string      `json:"effect"`
			Problem   string      `json:"problem,omitempty"`
		}{reference, status, effect, problem})
	} else {
		outcome := "Issuance outcome unknown"
		if installed {
			outcome = "Certificate verified and installed"
		}
		_, err = fmt.Fprintf(ctx.App.Writer, "Order reference %s\n", reference)
		if err == nil && status != "" {
			_, err = fmt.Fprintln(ctx.App.Writer, "ACME", status)
		}
		if err == nil && problem != "" {
			_, err = fmt.Fprintln(ctx.App.Writer, "ACME error", problem)
		}
		if err == nil {
			_, err = fmt.Fprintln(ctx.App.Writer, outcome)
		}
	}
	if err != nil {
		return err
	}
	if !installed {
		return errors.New("KEM issuance outcome unknown, no certificate installed")
	}
	return nil
}
