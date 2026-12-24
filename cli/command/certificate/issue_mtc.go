// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package certificate

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"

	"github.com/urfave/cli"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeAPI "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	mtccert "github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/cautils"
)

const mtcDefaultCSRMaxBytes int64 = 256 << 10

type mtcOrderReceipt struct {
	FormatVersion int    `json:"formatVersion"`
	DirectoryURL  string `json:"directoryURL"`
	AccountURL    string `json:"accountURL"`
	OrderURL      string `json:"orderURL"`
}

func issueMTCCommand() cli.Command {
	return cli.Command{
		Name:      "issue-mtc",
		Usage:     "authorize and submit a standalone MTC ACME order",
		UsageText: "bigfoot certificate issue-mtc <directory-url> <account-key-file> <csr-file> <receipt-file> --root <tls-root> [--webroot <dir>] [--proof-lifetime <duration>]",
		Description: `The account key is supplied by the caller; this command does not
persist a copy. Controlled decoding buffers are cleared after parsing.
The command creates or reuses the ACME account, creates an order, validates
HTTP-01, and finalizes the signed CSR. It writes the account and order URLs
to the receipt before the challenge; the receipt remains usable for diagnosis
if a later step fails. After publication, use retrieve-mtc with these URLs,
the same account key, and an independent MTC trust policy.`,
		Action: issueMTCAction,
		Flags: append(cautils.TransportFlags(), []cli.Flag{
			cli.StringFlag{Name: "root", Usage: "PEM root for the ACME service TLS connection"},
			cli.StringFlag{Name: "lifecycle-operation", Usage: "Experimental MTC renew or rekey with an old-key proof"},
			cli.DurationFlag{Name: "proof-lifetime", Value: 120 * time.Second, Usage: "Old-key proof lifetime; must match the CA policy"},
			cli.StringFlag{Name: "previous-certificate", Usage: "Exact previous MTC certificate bundle for a lifecycle operation"},
			cli.StringFlag{Name: "previous-key", Usage: "Signing key of the previous MTC certificate"},
			cli.StringFlag{Name: "previous-key-password-file", Usage: "Password file for the previous signing key"},
			cli.StringFlag{Name: "trust-policy", Usage: "Independent MTC trust policy for a lifecycle operation"},
			cli.StringFlag{Name: "representation", Value: "standalone", Usage: "Previous MTC certificate representation: standalone or landmark-relative"},
			cli.StringFlag{Name: "trust-state-config", Usage: "Durable MTC trust configuration state for landmark-relative validation"},
			cli.StringFlag{Name: "trust-state-anchor", Usage: "Separate antirollback state for landmark-relative validation"},
			cli.StringFlag{Name: "distribution-url", Usage: "Pinned private MTC distribution HTTPS origin"},
			cli.StringFlag{Name: "distribution-root", Usage: "TLS root PEM for private distribution"},
			cli.StringFlag{Name: "distribution-client-cert", Usage: "mTLS client certificate for private distribution"},
			cli.StringFlag{Name: "distribution-client-key", Usage: "mTLS client key for private distribution"},
			cli.StringFlag{Name: "distribution-timeout", Usage: "Maximum private distribution operation duration"},
			cli.StringFlag{Name: "max-checkpoint-age", Usage: "Maximum age of a signed checkpoint"},
			cli.StringFlag{Name: "max-future-skew", Usage: "Maximum future clock skew of a checkpoint"},
			cli.Int64Flag{Name: "max-checkpoint-bytes", Usage: "Maximum checkpoint response bytes"},
			cli.Int64Flag{Name: "max-landmark-bytes", Usage: "Maximum landmark response bytes"},
			cli.IntFlag{Name: "max-active-landmarks", Usage: "Maximum active landmarks"},
			cli.IntFlag{Name: "max-tile-requests", Usage: "Maximum tile requests per validation"},
			cli.Int64Flag{Name: "max-policy-bytes", Value: mtcDefaultPolicyMaxBytes, Usage: "Maximum trust policy file bytes"},
			cli.Int64Flag{Name: "max-previous-key-bytes", Value: mtcDefaultAccountKeyMaxBytes, Usage: "Maximum previous key file bytes"},
			cli.Int64Flag{Name: "max-previous-certificate-bytes", Usage: "Maximum previous certificate bundle bytes; zero derives a bound from trust policy"},
			cli.Int64Flag{Name: "max-proof-bytes", Value: 64 << 10, Usage: "Maximum encoded old-key JWS bytes"},
			cli.Int64Flag{Name: "max-proof-header-bytes", Value: 16 << 10, Usage: "Maximum old-key JWS protected header bytes"},
			cli.StringFlag{Name: "password-file", Usage: "Password file for an encrypted account key"},
			cli.StringFlag{Name: "webroot", Usage: "Serve HTTP-01 from an existing webroot instead of the standalone listener"},
			cli.BoolFlag{Name: "standalone", Usage: "Run a standalone HTTP-01 listener"},
			cli.StringFlag{Name: "http-listen", Value: ":80", Usage: "Address for the standalone HTTP-01 listener"},
			cli.Int64Flag{Name: "max-account-key-bytes", Value: mtcDefaultAccountKeyMaxBytes, Usage: "Maximum encoded account key file size in bytes"},
			cli.Int64Flag{Name: "max-csr-bytes", Value: mtcDefaultCSRMaxBytes, Usage: "Maximum CSR file size in bytes"},
			cli.Int64Flag{Name: "max-order-bytes", Value: mtcDefaultOrderMaxBytes, Usage: "Maximum encoded ACME order response size in bytes"},
		}...),
	}
}

func issueMTCAction(ctx *cli.Context) (result error) {
	if ctx.NArg() != 4 || ctx.String("root") == "" {
		return errors.New("issue-mtc requires four arguments and --root")
	}
	if !mtccert.StandaloneAvailable() {
		return mtccert.ErrToolchainUnavailable
	}
	operation, cancel := cautils.CommandContext()
	defer cancel()
	keyLimit := ctx.Int64("max-account-key-bytes")
	csrLimit := ctx.Int64("max-csr-bytes")
	orderLimit := ctx.Int64("max-order-bytes")
	if keyLimit <= 0 || keyLimit >= math.MaxInt ||
		csrLimit <= 0 || csrLimit >= math.MaxInt ||
		orderLimit <= 0 || orderLimit >= math.MaxInt {
		return errors.New("invalid MTC input size limit")
	}
	if ctx.Bool("standalone") && ctx.String("webroot") != "" {
		return errors.New("--standalone and --webroot are mutually exclusive")
	}
	if ctx.String("webroot") == "" {
		if err := ctx.Set("standalone", "true"); err != nil {
			return fmt.Errorf("select standalone challenge: %w", err)
		}
	}
	// Do not create an account or order if its recovery reference cannot be
	// installed. The exclusive write below still protects against races.
	if _, err := os.Lstat(ctx.Args().Get(3)); !errors.Is(err, os.ErrNotExist) {
		return errors.New("MTC receipt path must be new and accessible")
	}
	csr, err := readMTCIssueCSR(ctx.Args().Get(2), csrLimit)
	if err != nil {
		return err
	}
	lifecycle, err := readMTCIssueLifecycle(operation, ctx, csr)
	if err != nil {
		return err
	}
	if lifecycle != nil && lifecycle.relative != nil {
		defer func() { result = errors.Join(result, lifecycle.relative.close()) }()
	}
	accountKey, err := readMTCAccountKey(ctx.Args().Get(1),
		ctx.String("password-file"), keyLimit)
	if err != nil {
		return err
	}
	options, err := cautils.TransportOptions(ctx, ctx.Args().First(), ca.WithRootFile(ctx.String("root")))
	if err != nil {
		return err
	}
	client, err := ca.NewACMEClientWithAccountKeyContext(operation, ctx.Args().First(), nil,
		accountKey, options...)
	if err != nil {
		return fmt.Errorf("open ACME account: %w", err)
	}
	request, err := mtcNewOrderRequest(csr)
	if err != nil {
		return err
	}
	directory, err := client.GetDirectory()
	if err != nil || directory == nil {
		return errors.New("ACME directory is unavailable")
	}
	replacesID, err := mtcLifecycleReplacementID(directory, lifecycle)
	if err != nil {
		return err
	}
	if replacesID != "" {
		previous, err := x509.ParseCertificate(lifecycle.previousDER)
		if err != nil {
			return fmt.Errorf("parse verified previous MTC certificate: %w", err)
		}
		if time.Now().Before(previous.NotAfter) {
			info, err := client.GetRenewalInfo(operation, previous)
			if err := cautils.ShowManualRenewalInformation(ctx.App.Writer, info, err); err != nil {
				return fmt.Errorf("display ACME renewal information: %w", err)
			}
		}
		request.Replaces = &replacesID
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return fmt.Errorf("encode ACME order: %w", err)
	}
	saveReceipt := func(orderURL string) error {
		receipt, err := json.MarshalIndent(mtcOrderReceipt{
			FormatVersion: 1, DirectoryURL: ctx.Args().First(),
			AccountURL: client.AccountURL(), OrderURL: orderURL,
		}, "", "  ")
		if err != nil {
			return fmt.Errorf("encode MTC order receipt: %w", err)
		}
		if err := writeExclusiveMTCFile(ctx.Args().Get(3), append(receipt, '\n')); err != nil {
			return fmt.Errorf("write MTC order receipt: %w", err)
		}
		return nil
	}
	order, err := client.NewTrackedOrderContext(operation, payload)
	if err != nil {
		var uncertain *ca.ACMEOrderCreationUncertainError
		if errors.As(err, &uncertain) && uncertain.OrderURL != "" {
			err = errors.Join(err, saveReceipt(uncertain.OrderURL))
		}
		return fmt.Errorf("create ACME order: %w", err)
	}
	if err := saveReceipt(order.ID); err != nil {
		return err
	}
	if order.ID == "" || order.FinalizeURL == "" {
		return errors.New("ACME order did not provide its URLs")
	}
	if err := verifyMTCOrderReplacement(order, replacesID); err != nil {
		return err
	}
	visible, err := client.FetchMTCOrderContext(operation, order.ID, orderLimit)
	if err != nil {
		return fmt.Errorf("verify new ACME order: %w", err)
	}
	if visible.Status != acme.StatusPending {
		return fmt.Errorf("new ACME order has status %s", visible.Status)
	}
	if err := verifyMTCOrderReplacement(visible, replacesID); err != nil {
		return err
	}
	if err := cautils.AuthorizeMTCOrderContext(operation, ctx, client, order); err != nil {
		return fmt.Errorf("authorize MTC ACME order: %w", err)
	}
	ready, err := client.FetchMTCOrderContext(operation, order.ID, orderLimit)
	if err != nil {
		return fmt.Errorf("MTC ACME order is not ready after challenge: %w", err)
	}
	if ready.Status != acme.StatusReady {
		return fmt.Errorf("MTC ACME order has status %s after challenge", ready.Status)
	}
	if err := verifyMTCOrderReplacement(ready, replacesID); err != nil {
		return err
	}
	if lifecycle != nil {
		err = client.FinalizeMTCLifecycleOrderWithLifetimeContext(operation, order.FinalizeURL,
			order.ID, lifecycle.operation, csr, lifecycle.previousDER,
			lifecycle.oldSigner, lifecycle.caID,
			ctx.Int64("max-proof-bytes"),
			ctx.Int64("max-proof-header-bytes"), lifecycle.proofLifetime)
	} else {
		err = client.FinalizeMTCOrderContext(operation, order.FinalizeURL, csr)
	}
	if err != nil {
		return fmt.Errorf("finalize MTC ACME order: %w", err)
	}
	finalized, err := client.FetchMTCOrderContext(operation, order.ID, orderLimit)
	if err != nil {
		return fmt.Errorf("MTC finalization acknowledged, status unavailable; inspect the saved order: %w", err)
	}
	if finalized.Status != acme.StatusProcessing &&
		finalized.Status != acme.StatusValid {
		return fmt.Errorf("MTC ACME order has status %s after finalization",
			finalized.Status)
	}
	if err := verifyMTCOrderReplacement(finalized, replacesID); err != nil {
		return err
	}
	return nil
}

func mtcLifecycleReplacementID(directory *acmeAPI.Directory,
	lifecycle *mtcIssueLifecycle,
) (string, error) {
	if directory == nil {
		return "", errors.New("ACME directory is unavailable")
	}
	if lifecycle == nil {
		return "", nil
	}
	if directory.RenewalInfo == "" {
		return "", nil
	}
	previous, err := x509.ParseCertificate(lifecycle.previousDER)
	if err != nil {
		return "", fmt.Errorf("parse verified previous MTC certificate: %w", err)
	}
	return acme.ARIIdentifier(previous)
}

func verifyMTCOrderReplacement(order *acme.Order, expected string) error {
	if order == nil || order.Replaces != expected {
		return errors.New("MTC ACME order replacement differs from request")
	}
	return nil
}

func readMTCIssueCSR(path string, maxBytes int64) (*x509.CertificateRequest, error) {
	encoded, err := readBoundedMTCFile(path, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("read MTC CSR: %w", err)
	}
	if block, rest := pem.Decode(encoded); block != nil {
		if block.Type != "CERTIFICATE REQUEST" ||
			len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
			return nil, errors.New("invalid MTC CSR PEM")
		}
		encoded = block.Bytes
	}
	csr, err := x509.ParseCertificateRequest(encoded)
	if err != nil {
		return nil, fmt.Errorf("invalid MTC CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("invalid MTC CSR signature: %w", err)
	}
	return csr, nil
}

func mtcNewOrderRequest(csr *x509.CertificateRequest) (acmeAPI.NewOrderRequest, error) {
	if csr == nil || len(csr.EmailAddresses) != 0 || len(csr.URIs) != 0 {
		return acmeAPI.NewOrderRequest{}, errors.New("MTC ACME CSR has unsupported identifiers")
	}
	var identifiers []acme.Identifier
	for _, name := range csr.DNSNames {
		if strings.Contains(name, "*") {
			return acmeAPI.NewOrderRequest{}, errors.New("wildcard MTC ACME CSR requires DNS-01")
		}
		identifiers = append(identifiers, acme.Identifier{Type: acme.DNS, Value: name})
	}
	for _, address := range csr.IPAddresses {
		if address.To16() == nil {
			return acmeAPI.NewOrderRequest{}, errors.New("invalid MTC CSR IP address")
		}
		identifiers = append(identifiers, acme.Identifier{Type: acme.IP,
			Value: address.String()})
	}
	if len(identifiers) == 0 {
		return acmeAPI.NewOrderRequest{}, errors.New("MTC ACME CSR has no DNS or IP identifier")
	}
	return acmeAPI.NewOrderRequest{Identifiers: identifiers}, nil
}
