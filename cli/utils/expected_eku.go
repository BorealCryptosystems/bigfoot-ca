// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package utils

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
	"strings"

	"github.com/urfave/cli"
)

// ExpectedEKUFlag returns independent storage for each command.
func ExpectedEKUFlag() cli.StringSliceFlag {
	return cli.StringSliceFlag{
		Name:  "expected-eku",
		Usage: "Require this leaf usage on the same path. Repeat for all required usages. Values are serverAuth (default), clientAuth, codeSigning, emailProtection, timeStamping and ocspSigning. Renew and rekey preserve the existing usages.",
	}
}

type namedUsage struct {
	name  string
	usage x509.ExtKeyUsage
	oid   int
}

var signingUsages = [...]namedUsage{
	{"serverAuth", x509.ExtKeyUsageServerAuth, 1},
	{"clientAuth", x509.ExtKeyUsageClientAuth, 2},
	{"codeSigning", x509.ExtKeyUsageCodeSigning, 3},
	{"emailProtection", x509.ExtKeyUsageEmailProtection, 4},
	{"timeStamping", x509.ExtKeyUsageTimeStamping, 8},
	{"ocspSigning", x509.ExtKeyUsageOCSPSigning, 9},
}

// ExpectedEKUs is independent of the issuance response and HTTPS identity.
func ExpectedEKUs(ctx *cli.Context) ([]x509.ExtKeyUsage, error) {
	names := ctx.StringSlice("expected-eku")
	if len(names) == 0 {
		return []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, nil
	}
	if len(names) > len(signingUsages) {
		return nil, errors.New("too many --expected-eku values")
	}
	var usages []x509.ExtKeyUsage
	for _, name := range names {
		found := false
		for _, item := range signingUsages {
			if strings.EqualFold(name, item.name) {
				if slices.Contains(usages, item.usage) {
					return nil, errors.New("duplicate --expected-eku")
				}
				usages = append(usages, item.usage)
				found = true
				break
			}
		}
		if !found {
			return nil, errors.New("invalid --expected-eku value")
		}
	}
	if ctx.String("host") != "" && !slices.Contains(usages, x509.ExtKeyUsageServerAuth) {
		return nil, errors.New("--host requires serverAuth")
	}
	return usages, nil
}

// PreserveExpectedEKUs binds both validations of a lifecycle operation to
// the old leaf before sending the request. No reply can relax this set.
func PreserveExpectedEKUs(ctx *cli.Context, old *x509.Certificate) error {
	if old == nil || len(old.UnknownExtKeyUsage) != 0 {
		return errors.New("invalid previous certificate usages")
	}
	requested, err := ExpectedEKUs(ctx)
	if err != nil {
		return err
	}
	if len(old.ExtKeyUsage) == 0 {
		// Legacy certificates without EKU restrictions use the caller's
		// explicit context (serverAuth if omitted), never ExtKeyUsageAny.
		return nil
	}
	if len(ctx.StringSlice("expected-eku")) == 0 {
		requested = nil
	}
	for _, u := range requested {
		if !slices.Contains(old.ExtKeyUsage, u) {
			return errors.New("requested usage absent from previous certificate")
		}
	}
	for i, u := range old.ExtKeyUsage {
		if slices.Contains(old.ExtKeyUsage[:i], u) {
			return errors.New("duplicate previous certificate usage")
		}
		if slices.Contains(requested, u) {
			continue
		}
		idx := slices.IndexFunc(signingUsages[:], func(e namedUsage) bool { return e.usage == u })
		if idx < 0 {
			return errors.New("unsupported previous certificate usage")
		}
		if err := ctx.Set("expected-eku", signingUsages[idx].name); err != nil {
			return err
		}
	}
	return nil
}

// CheckCSRUsages rejects conflicting signed KU/EKU restrictions before an
// account, key or order is created. The original CSR is never re-encoded.
func CheckCSRUsages(ctx *cli.Context, csr *x509.CertificateRequest) error {
	requested, err := ExpectedEKUs(ctx)
	if err != nil {
		return err
	}
	if csr == nil {
		return errors.New("missing certificate request")
	}
	for _, ext := range csr.Extensions {
		switch {
		case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}):
			var ku asn1.BitString
			if rest, err := asn1.Unmarshal(ext.Value, &ku); err != nil || len(rest) != 0 || ku.BitLength > 9 || ku.At(0) != 1 || ku.At(5) != 0 || ku.At(6) != 0 {
				return errors.New("signed key usage conflicts with a signing leaf")
			}
		case ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}):
			var oids []asn1.ObjectIdentifier
			if rest, err := asn1.Unmarshal(ext.Value, &oids); err != nil || len(rest) != 0 || len(oids) == 0 || len(oids) > len(signingUsages) {
				return errors.New("invalid signed extended key usage")
			}
			var allowed []x509.ExtKeyUsage
			for _, oid := range oids {
				idx := slices.IndexFunc(signingUsages[:], func(e namedUsage) bool { return oid.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, e.oid}) })
				if idx < 0 || slices.Contains(allowed, signingUsages[idx].usage) {
					return errors.New("unsupported or duplicate signed extended key usage")
				}
				allowed = append(allowed, signingUsages[idx].usage)
			}
			for _, purpose := range requested {
				if !slices.Contains(allowed, purpose) {
					return errors.New("signed CSR conflicts with --expected-eku")
				}
			}
		}
	}
	return nil
}

// VerifyNativeUsages requires one identical path for every requested use.
// VerifyOptions.KeyUsages normally implements OR, not AND.
func VerifyNativeUsages(leaf *x509.Certificate, opts x509.VerifyOptions, usages []x509.ExtKeyUsage) error {
	if leaf == nil || len(usages) == 0 || len(usages) > len(signingUsages) {
		return errors.New("missing certificate or invalid purpose count")
	}
	var paths [][]*x509.Certificate
	for i, purpose := range usages {
		if purpose == x509.ExtKeyUsageAny {
			return errors.New("an explicit certificate purpose is required")
		}
		opts.KeyUsages = []x509.ExtKeyUsage{purpose}
		verified, err := leaf.Verify(opts)
		if err != nil {
			return err
		}
		if i == 0 {
			paths = verified
			continue
		}
		paths = slices.DeleteFunc(paths, func(path []*x509.Certificate) bool {
			return !slices.ContainsFunc(verified, func(other []*x509.Certificate) bool {
				return slices.EqualFunc(path, other, func(a, b *x509.Certificate) bool { return bytes.Equal(a.Raw, b.Raw) })
			})
		})
		if len(paths) == 0 {
			return errors.New("no common certificate path permits every required usage")
		}
	}
	return nil
}

// CheckSigningLeaf binds a received certificate to the signed request.
// The caller verifies the full path and protocol-specific subject and SAN.
func CheckSigningLeaf(ctx *cli.Context, csr *x509.CertificateRequest, leaf *x509.Certificate) error {
	expected, err := ExpectedEKUs(ctx)
	if err != nil {
		return err
	}
	if csr == nil || leaf == nil || leaf.IsCA || len(csr.RawSubjectPublicKeyInfo) == 0 || !bytes.Equal(csr.RawSubjectPublicKeyInfo, leaf.RawSubjectPublicKeyInfo) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 || leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 ||
		len(leaf.UnknownExtKeyUsage) != 0 || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return errors.New("invalid certificate signing key, SPKI or usage")
	}
	for _, usage := range expected {
		if !slices.Contains(leaf.ExtKeyUsage, usage) {
			return errors.New("missing required extended key usage")
		}
	}
	for i, usage := range leaf.ExtKeyUsage {
		if slices.Contains(leaf.ExtKeyUsage[:i], usage) {
			return errors.New("duplicate certificate extended key usage")
		}
	}
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 15}) && !ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			continue
		}
		actual := slices.IndexFunc(leaf.Extensions, func(e pkix.Extension) bool { return ext.Id.Equal(e.Id) })
		if actual < 0 || !bytes.Equal(leaf.Extensions[actual].Value, ext.Value) {
			return errors.New("certificate usages differ from the signed request")
		}
	}
	return nil
}
