// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/ui"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/slhdsa"
	"github.com/urfave/cli"
)

// ACMESLHCertificate issues a certificate for a local SLH subject key.
// The account signs ACME requests independently. The returned leaf matches
// the signed CSR and requested identifiers. The caller must verify its path.
// serviceRoots contains the PEM trust anchors for HTTPS. maxBytes limits
// the response and DER processing. Inputs remain owned by the caller.
func ACMESLHCertificate(ctx *cli.Context, provisioner string, key *slhdsa.PrivateKey,
	serviceRoots []byte, maxBytes int64,
) ([][]byte, error) {
	if ctx == nil || key == nil || maxBytes <= 0 || len(serviceRoots) == 0 || int64(len(serviceRoots)) > maxBytes {
		return nil, errors.New("missing SLH ACME key, service root or input limit")
	}
	subject := ctx.Args().Get(0)
	flow, err := newACMEFlow(ctx, withSubjectSANs(subject, ctx.StringSlice("san")), withProvisionerName(provisioner))
	if err != nil {
		return nil, err
	}
	payload, dns, ips, err := createNewOrderRequest(ctx, flow.acmeDir, subject, flow.sans)
	if err != nil {
		return nil, err
	}
	orderRequest, ok := payload.(acmeapi.NewOrderRequest)
	if !ok || orderRequest.Validate() != nil {
		return nil, errors.New("invalid SLH ACME order identifiers")
	}
	template := &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: subject},
		DNSNames:    dns,
		IPAddresses: ips,
	}
	limits := utils.SLHDERLimits(maxBytes)
	der, err := composite.CreateSLHCertificateRequest(template, key, limits)
	if err != nil {
		return nil, err
	}
	if len(der) > 1<<20 {
		return nil, errors.New("SLH CSR exceeds the ACME DER limit")
	}
	request, err := composite.ParseSLHCertificateRequest(der, limits)
	if err != nil || request.VerifySignature() != nil || !key.PublicKey().Equal(request.PublicKey()) {
		return nil, errors.New("invalid generated SLH ACME CSR")
	}
	csr, err := request.Metadata()
	if err != nil {
		return nil, err
	}
	// FinalizeOrder sends csr.Raw. Never serialize the metadata projection.
	csr.Raw = der
	chain, err := requestSignedACMEChain(ctx, flow, orderRequest, csr, serviceRoots, maxBytes)
	if err != nil {
		return nil, err
	}
	if len(chain) == 0 || composite.CheckTransportChain(chain) != nil {
		return nil, errors.New("invalid ACME chain")
	}
	leaf, err := composite.ParseMixedCertificate(chain[0], limits)
	if err != nil || !bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) {
		return nil, errors.New("SLH ACME certificate does not match the signed CSR")
	}
	expected := &acme.Order{Identifiers: orderRequest.Identifiers}
	if err := acme.ValidateIssuedOrderIdentifiers(expected, leaf, csr); err != nil {
		return nil, err
	}
	return chain, nil
}

// SignedACMEOrderFile checks all private paths before creating a subject key
// or account. The two accepted argument sets are certificate and sign.
func SignedACMEOrderFile(ctx *cli.Context) (string, error) {
	if ctx == nil || (ctx.NArg() != 2 && ctx.NArg() != 3) || ctx.String("acme-account-file") == "" {
		return "", errors.New("signed ACME issuance requires --acme-account-file")
	}
	output := ctx.Args().Get(1)
	input := ctx.Args().Get(0)
	if ctx.NArg() == 3 {
		input = ctx.Args().Get(2)
	}
	account := ctx.String("acme-account-file")
	paths := []string{output, input, account, ctx.String("password-file"), ctx.String("acme-account-password-file")}
	for i, path := range paths {
		if path == "" {
			continue
		}
		for _, other := range paths[:i] {
			if other != "" && sameKEMPath(path, other) {
				return "", errors.New("signed ACME input, output, account and password paths must differ")
			}
		}
		for _, root := range []string{ctx.String("root"), ctx.String("ca-root")} {
			if root != "" && sameKEMPath(path, root) {
				return "", errors.New("signed ACME path conflicts with a trust anchor")
			}
		}
	}
	paths = append(paths, ctx.String("root"), ctx.String("ca-root"))
	ref, err := prepareOrderReference(ctx, output, paths...)
	if err != nil {
		return "", err
	}
	for _, file := range []string{account, ref, output} {
		dir, err := os.Stat(filepath.Dir(file))
		if err != nil || !dir.IsDir() {
			return "", errors.New("signed ACME output directories must already exist")
		}
	}
	return ref, nil
}

// Both signed-CSR families reuse the protected ACME account. Persist the
// validated URL before any authorization or submission of the raw CSR.
func requestSignedACMEChain(ctx *cli.Context, flow *acmeFlow, orderRequest acmeapi.NewOrderRequest,
	csr *x509.CertificateRequest, serviceRoots []byte, maxBytes int64,
) ([][]byte, error) {
	if err := utils.CheckCSRUsages(ctx, csr); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(orderRequest)
	if err != nil {
		return nil, err
	}
	algorithm := ctx.String("acme-account-algorithm")
	if algorithm == "" && !ctx.IsSet("acme-account-algorithm") {
		algorithm = "ES256"
	}
	ref, err := SignedACMEOrderFile(ctx)
	if err != nil {
		return nil, err
	}
	// Match the generic ACME client request ceiling, including signing time.
	opts, err := TransportOptions(ctx, flow.acmeDir, ca.WithNoDefaultIdentity(), ca.WithCABundle(serviceRoots), ca.WithTimeout(10*time.Minute))
	if err != nil {
		return nil, err
	}
	client, err := OpenOrCreateKEMACMEAccount(flow.acmeDir, ctx.String("acme-account-file"),
		ctx.String("acme-account-password-file"), algorithm, ctx.StringSlice("contact"),
		opts...)
	if err != nil {
		return nil, errors.New("could not open or persist the protected ACME account")
	}
	order, createErr := client.NewTrackedOrderContext(context.Background(), encoded)
	order, err = saveACMEOrderReference(ref, flow.acmeDir, order, createErr)
	if err != nil {
		return nil, err
	}
	ui.PrintSelected("Private ACME order file", ref)
	if err := authorizeSignedOrder(ctx, client, order, orderRequest.Identifiers); err != nil {
		return nil, fmt.Errorf("ACME authorization failed, order file %q", ref)
	}
	issued, err := finalizeOrder(client, order, csr)
	if err != nil {
		var problem *acme.Error
		if errors.As(err, &problem) && problem.Type == acme.NewError(acme.ErrorBadCSRType, "invalid CSR").Type {
			return nil, fmt.Errorf("ACME CSR is unacceptable, order file %q", ref)
		}
		return nil, fmt.Errorf("ACME issuance outcome unknown, order file %q", ref)
	}
	chain, err := client.GetSignedCertificateChain(issued.CertificateURL, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("ACME certificate unavailable, order file %q", ref)
	}
	if len(chain) == 0 {
		return nil, errors.New("ACME certificate issued, empty chain, not installed. Retain the order file and do not resubmit")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil || utils.CheckSigningLeaf(ctx, csr, leaf) != nil {
		return nil, errors.New("ACME certificate issued, usage or key validation failed, not installed. Retain the order file and do not resubmit")
	}
	return chain, nil
}

// Only expose challenges for identifiers requested by this invocation.
func authorizeSignedOrder(ctx *cli.Context, client *ca.ACMEClient, order *acme.Order, identifiers []acme.Identifier) error {
	pending := make(map[acme.Identifier]bool, len(identifiers))
	for _, id := range identifiers {
		pending[id] = true
	}
	if order == nil || len(pending) == 0 || len(order.AuthorizationURLs) != len(pending) {
		return errors.New("unexpected ACME authorization count")
	}
	for _, endpoint := range order.AuthorizationURLs {
		auth, err := client.GetAuthz(endpoint)
		if err != nil {
			return err
		}
		if auth == nil || auth.Wildcard || !pending[auth.Identifier] {
			return errors.New("unexpected ACME authorization")
		}
		delete(pending, auth.Identifier)
		if auth.Status == acme.StatusValid {
			continue
		}
		if auth.Status != acme.StatusPending {
			return errors.New("ACME authorization is not pending")
		}
		var selected *acme.Challenge
		for _, ch := range auth.Challenges {
			if ch != nil && ch.Type == "http-01" && ch.Status == acme.StatusPending {
				selected = ch
				break
			}
		}
		if selected == nil || selected.URL == "" || !validSLHACMEToken(selected.Token) {
			return errors.New("missing or invalid ACME HTTP-01 challenge")
		}
		if err := validateSLHHTTPChallenge(ctx, client, selected); err != nil {
			return err
		}
	}
	return nil
}

// RFC 8555 section 8.3 requires at least 128 bits and the base64url alphabet.
// Cap the filename at one component. Entropy remains the server's responsibility.
func validSLHACMEToken(token string) bool {
	if len(token) < 22 || len(token) > 255 {
		return false
	}
	return strings.Trim(token, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_") == ""
}

func validateSLHHTTPChallenge(ctx *cli.Context, client *ca.ACMEClient, ch *acme.Challenge) (result error) {
	answer, err := acme.KeyAuthorization(ch.Token, client.Key)
	if err != nil {
		return err
	}
	if dir := ctx.String("webroot"); dir != "" {
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Close()) }()
		parent := filepath.Join(".well-known", "acme-challenge")
		if err := root.MkdirAll(parent, 0755); err != nil {
			return err
		}
		path := filepath.Join(parent, ch.Token)
		// The web server may run as a different user. Never replace its files.
		file, err := root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			return err
		}
		defer func() { result = errors.Join(result, root.Remove(path)) }()
		_, writeErr := file.WriteString(answer)
		if err := errors.Join(writeErr, file.Close()); err != nil {
			return err
		}
	} else {
		listener, err := net.Listen("tcp", ctx.String("http-listen"))
		if err != nil {
			return err
		}
		mux := http.NewServeMux()
		mux.HandleFunc("GET /.well-known/acme-challenge/"+ch.Token, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte(answer))
		})
		server := &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 15 * time.Second,
			WriteTimeout:      15 * time.Second,
		}
		done := make(chan error, 1)
		go func() { done <- server.Serve(listener) }()
		defer func() {
			result = errors.Join(result, server.Close())
			if err := <-done; !errors.Is(err, http.ErrServerClosed) {
				result = errors.Join(result, err)
			}
		}()
	}
	if err := client.ValidateChallenge(ch.URL); err != nil {
		return err
	}
	return getChallengeStatus(client, ch, 5*time.Second)
}
