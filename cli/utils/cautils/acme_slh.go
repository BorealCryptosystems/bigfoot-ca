// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	acmeapi "github.com/BorealCryptosystems/bigfoot-ca/certificates/acme/api"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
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
	leaf, err := composite.ParseSLHCertificate(chain[0], limits)
	if err != nil || !bytes.Equal(leaf.SubjectPublicKeyInfoDER(), csr.RawSubjectPublicKeyInfo) {
		return nil, errors.New("SLH ACME certificate does not match the signed CSR")
	}
	metadata, err := leaf.Metadata()
	if err != nil {
		return nil, err
	}
	expected := &acme.Order{Identifiers: orderRequest.Identifiers}
	if err := acme.ValidateIssuedOrderIdentifiers(expected, metadata, csr); err != nil {
		return nil, err
	}
	return chain, nil
}

// Both signed-CSR families use the same bounded transport, fresh ACME
// account, validated authorization URLs and one finalization of the raw CSR.
func requestSignedACMEChain(ctx *cli.Context, flow *acmeFlow, orderRequest acmeapi.NewOrderRequest,
	csr *x509.CertificateRequest, serviceRoots []byte, maxBytes int64,
) ([][]byte, error) {
	encoded, err := json.Marshal(orderRequest)
	if err != nil {
		return nil, err
	}
	algorithm := ctx.String("acme-account-algorithm")
	if algorithm == "" && !ctx.IsSet("acme-account-algorithm") {
		algorithm = "ES256"
	}
	// Match the generic ACME client request ceiling, including signing time.
	client, err := ca.NewACMEClientWithAccountAlgorithm(flow.acmeDir, ctx.StringSlice("contact"), algorithm,
		ca.WithNoDefaultIdentity(), ca.WithCABundle(serviceRoots), ca.WithTimeout(10*time.Minute))
	if err != nil {
		return nil, err
	}
	order, err := client.NewOrder(encoded)
	if err != nil {
		return nil, err
	}
	if err := authorizeSignedOrder(ctx, client, order, orderRequest.Identifiers); err != nil {
		return nil, err
	}
	issued, err := finalizeOrder(client, order, csr)
	if err != nil {
		return nil, err
	}
	return client.GetSignedCertificateChain(issued.CertificateURL, maxBytes)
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
