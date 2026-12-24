// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package cautils

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/acme"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/ca"
	"github.com/BorealCryptosystems/bigfoot-ca/crypto/composite"
	"github.com/urfave/cli"
)

// Compare a multiset, so duplicates cannot hide a missing identifier.
func kemIdentity(dns []string, ips []net.IP) map[string]int {
	counts := make(map[string]int, len(dns)+len(ips))
	for _, s := range dns {
		counts["dns:"+strings.ToLower(s)]++
	}
	for _, ip := range ips {
		counts["ip:"+ip.String()]++
	}
	return counts
}

func verifyKEMResult(leaf *x509.Certificate, issuers, roots []*x509.Certificate, spki []byte, dns []string, ips []net.IP) error {
	if leaf == nil || len(roots) == 0 || len(dns)+len(ips) == 0 || len(leaf.Raw) > composite.MaxTransportChainDERBytes {
		return errors.New("incomplete KEM certificate result")
	}
	crt, err := x509.ParseCertificate(leaf.Raw)
	if err != nil || !bytes.Equal(crt.RawSubjectPublicKeyInfo, spki) || crt.KeyUsage != x509.KeyUsageKeyEncipherment ||
		crt.IsCA || len(crt.EmailAddresses) != 0 || len(crt.URIs) != 0 || len(crt.UnhandledCriticalExtensions) != 0 {
		return errors.New("invalid KEM certificate key, usage or extensions")
	}
	expected := kemIdentity(dns, ips)
	actual := kemIdentity(crt.DNSNames, crt.IPAddresses)
	if len(actual) != len(expected) {
		return errors.New("unexpected KEM certificate names")
	}
	for id, n := range expected {
		if n != 1 || actual[id] != n {
			return errors.New("KEM identifier mismatch")
		}
	}
	if cn := crt.Subject.CommonName; cn != "" {
		if ip := net.ParseIP(cn); ip != nil {
			if expected["ip:"+ip.String()] != 1 {
				return errors.New("unexpected KEM common name")
			}
		} else if expected["dns:"+strings.ToLower(cn)] != 1 {
			return errors.New("unexpected KEM common name")
		}
	}
	return composite.VerifyKEMChain(append([]*x509.Certificate{crt}, issuers...), roots, time.Now())
}

func prepareOrderReference(ctx *cli.Context, output string, protected ...string) (string, error) {
	file := ctx.String("order-file")
	if file == "" {
		file = output + ".order"
	}
	if sameKEMPath(file, output) {
		return "", errors.New("order reference conflicts with certificate path")
	}
	for _, path := range protected {
		if path != "" && sameKEMPath(file, path) {
			return "", errors.New("order reference conflicts with a protected path")
		}
	}
	if _, err := os.Lstat(file); !os.IsNotExist(err) {
		return "", errors.New("order file must be a new path")
	}
	return file, nil
}

func submitKEMOrder(operation context.Context, file string, client *ca.ACMEClient, directory string, payload []byte) (*acme.Order, error) {
	order, err := client.NewTrackedOrderContext(operation, payload)
	return saveACMEOrderReference(file, directory, order, err)
}

// Both CSR and PoP orders retain the validated Location before an
// authorization or finalization. Never expose a protected URL in diagnostics.
func saveACMEOrderReference(file, directory string, order *acme.Order, err error) (*acme.Order, error) {
	var ref string
	var uncertain *ca.ACMEOrderCreationUncertainError
	switch {
	case errors.As(err, &uncertain):
		ref = uncertain.OrderURL
	case err != nil:
		return nil, err
	case order != nil:
		ref = order.ID
	}
	if ca.ValidateKEMOrderURL(directory, ref) != nil {
		return nil, errors.New("ACME issuance outcome unknown, no verified order URL available")
	}
	fd, openErr := openEncryptedKEMKey(file)
	if openErr != nil {
		return nil, errors.New("order created but private reference file unavailable")
	}
	_, writeErr := fmt.Fprintln(fd, ref)
	if errors.Join(writeErr, fd.Sync(), fd.Close()) != nil {
		return nil, errors.New("order reference could not be saved")
	}
	if err != nil || order == nil || order.FinalizeURL != ref+"/finalize" {
		return nil, fmt.Errorf("ACME outcome unknown after order creation, order file %q", file)
	}
	return order, nil
}
