// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"io"
	"net/http"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/certificate"
	"github.com/BorealCryptosystems/bigfoot-ca/certificates/mtc/truststate"
)

func (client *Client) readExact(ctx context.Context,
	maxBytes int64, contentType string,
) (der []byte, resultErr error) {
	if client == nil || client.http == nil || ctx == nil ||
		maxBytes <= 0 || maxBytes >= 1<<63-1 {
		return nil, errInput
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet,
		client.base, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.http.Do(request)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			resultErr = errors.Join(resultErr, err)
		}
	}()
	if response.StatusCode != http.StatusOK ||
		response.Header.Get("Content-Type") != contentType ||
		response.Header.Get("Content-Encoding") != "" {
		return nil, ErrRemote
	}
	der, err = io.ReadAll(io.LimitReader(response.Body, maxBytes+1))
	if err != nil {
		return nil, errors.Join(ErrRemote, err, ctx.Err())
	}
	if len(der) == 0 || int64(len(der)) > maxBytes {
		return nil, ErrRemote
	}
	return der, nil
}

// fetchPublicCRL verifies a complete direct MTC CRL before it can advance the
// relying party's durable high water or enter a certificate.Trust instance.
func fetchPublicCRL(ctx context.Context, client *Client,
	trust certificate.Trust, policy truststate.Snapshot,
) ([]byte, truststate.CRLHighWater, error) {
	if trust.MaxCRLBytes <= 0 || trust.MaxCRLEntries <= 0 ||
		policy.Version == 0 {
		return nil, truststate.CRLHighWater{}, errInput
	}
	der, err := client.readExact(ctx, int64(trust.MaxCRLBytes),
		"application/pkix-crl")
	if err != nil {
		return nil, truststate.CRLHighWater{}, err
	}
	issuer, err := certificate.ValidateRevocationIssuer(
		trust.CACertificateDER, trust.CAID, trust.CAPublic)
	if err != nil {
		return nil, truststate.CRLHighWater{}, ErrRemote
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil || list.Number == nil || list.Number.Sign() < 0 ||
		list.Number.BitLen() > 63 ||
		!bytes.Equal(list.RawIssuer, issuer.RawSubject) ||
		len(list.AuthorityKeyId) == 0 ||
		!bytes.Equal(list.AuthorityKeyId, issuer.SubjectKeyId) ||
		list.ThisUpdate.After(trust.Now) ||
		!list.NextUpdate.After(trust.Now) ||
		list.NextUpdate.After(issuer.NotAfter) ||
		len(list.RevokedCertificateEntries) > trust.MaxCRLEntries ||
		list.CheckSignatureFrom(issuer) != nil {
		return nil, truststate.CRLHighWater{}, ErrRemote
	}
	for _, extension := range list.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 28}) ||
			extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 27}) ||
			extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 46}) ||
			extension.Critical &&
				!extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 20}) &&
				!extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 35}) {
			return nil, truststate.CRLHighWater{}, ErrRemote
		}
	}
	for _, entry := range list.RevokedCertificateEntries {
		for _, extension := range entry.Extensions {
			if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 29}) ||
				extension.Critical &&
					!extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 21}) {
				return nil, truststate.CRLHighWater{}, ErrRemote
			}
		}
	}
	return der, truststate.CRLHighWater{
		PolicyVersion: policy.Version, PolicyDigest: policy.Digest,
		Number: list.Number.Int64(), DERHash: sha256.Sum256(der),
	}, nil
}
