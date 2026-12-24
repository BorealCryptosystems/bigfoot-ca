package ca

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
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
		case "client-cert", "client-key", "client-key-password-file", "retrieve-order", "order-file", "order-json", "acme", "context", "root", "ca-root", "acme-account-file", "acme-account-password-file", "password-file", "san", "provisioner", "issuer", "kty", "curve", "crv", "size", "previous-certificate", "expected-eku":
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
	ctx, stop := cautils.CommandContext()
	defer stop()
	client, _, err := cautils.ManagedAccount(ctx, cmd)
	if err != nil {
		return errors.Join(cautils.OutcomeUnknown, errors.New("cannot authenticate the selected account"))
	}
	order, err := client.ReadManagedOrderContext(ctx, ref)
	if err != nil {
		return errors.Join(cautils.OutcomeUnknown, errors.New("cannot read the selected order"))
	}
	switch order.Status {
	case acme.StatusInvalid:
		return errors.Join(cautils.Refused, errors.New("order rejected; no certificate installed"))
	case acme.StatusPending, acme.StatusReady, acme.StatusProcessing:
		return errors.Join(cautils.OutcomeUnknown, errors.New("order has not completed; no certificate installed"))
	case acme.StatusValid:
		if order.PopKey != "" {
			return errors.New("KEM recovery requires its explicit --kty")
		}
	default:
		return errors.Join(cautils.OutcomeUnknown, errors.New("unrecognized order status"))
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
	if err := verifySignedPredecessor(cmd, order, anchor, leaf, limit, limits); err != nil {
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
	if err := checkSignedOrderKey(cmd, leaf.PublicKey); err != nil {
		return err
	}
	compositeKey, isComposite := leaf.PublicKey.(*composite.PublicKey)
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
			if isComposite && (verified == nil || verified.Profile() != compositeKey.Profile()) {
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
	if isComposite {
		_, err := localkey.OpenEncrypted(path, compositeKey.Profile(), leaf.RawSubjectPublicKeyInfo, password)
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

// Compare only explicit operator constraints. A missing parameter never
// substitutes a generation default for the key in an existing order.
func checkSignedOrderKey(cmd *cli.Context, pub crypto.PublicKey) error {
	name, err := provisioner.SignatureSubjectName(pub)
	if err != nil {
		return err
	}
	var curve string
	var bits int
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		name = "EC"
		curve = key.Curve.Params().Name
	case *rsa.PublicKey:
		bits = key.N.BitLen()
	default:
		if name == "Ed25519" {
			name = "OKP"
			curve = "Ed25519"
		}
	}
	if cmd.IsSet("kty") && cmd.String("kty") != name {
		return errors.New("signed subject profile differs from --kty")
	}
	if (cmd.IsSet("curve") || cmd.IsSet("crv")) && (curve == "" || cmd.String("curve") != curve) {
		return errors.New("signed subject curve differs from --curve")
	}
	if cmd.IsSet("size") && (bits == 0 || cmd.Int("size") != bits) {
		return errors.New("signed subject modulus differs from --size")
	}
	return nil
}

// The authenticated order binds the account and provisioner. Verify the
// predecessor at issuance time so expiration since replacement is harmless.
// ARI binds the issuer key and serial, never the current TLS service identity.
func verifySignedPredecessor(cmd *cli.Context, order *acme.Order, anchor []byte,
	leaf *x509.Certificate, limit int64, limits composite.DERLimits,
) error {
	path := cmd.String("previous-certificate")
	if order.Replaces == "" {
		if cmd.IsSet("previous-certificate") {
			return errors.New("unexpected predecessor on an initial order")
		}
		return nil
	}
	if path == "" {
		return errors.New("replacement recovery requires --previous-certificate")
	}
	chain, err := slhProofV1ReadChainFile(path, limit)
	if err != nil {
		return errors.New("invalid predecessor certificate chain")
	}
	prior, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return errors.New("invalid predecessor leaf")
	}
	prior, err = verifySigningChain(cmd, anchor, chain, limits, prior.NotBefore)
	if err != nil {
		return errors.New("untrusted predecessor certificate chain")
	}
	id, err := acme.ARIIdentifier(prior)
	if err != nil || id != order.Replaces || bytes.Equal(leaf.Raw, prior.Raw) {
		return errors.New("replacement does not match the predecessor")
	}
	for _, identifier := range order.Identifiers {
		switch identifier.Type {
		case acme.DNS:
			for _, name := range prior.DNSNames {
				if strings.EqualFold(strings.TrimSuffix(name, "."), strings.TrimSuffix(identifier.Value, ".")) {
					return nil
				}
			}
		case acme.IP:
			for _, ip := range prior.IPAddresses {
				if ip.String() == identifier.Value {
					return nil
				}
			}
		}
	}
	return errors.New("replacement and predecessor have no common identifier")
}
