// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ca

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"mime"
	"net/http"
	"net/url"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/authority"
)

func revocationPath(q authority.RevocationQuery) string {
	return "/admin/revocations/" + base64.RawURLEncoding.EncodeToString([]byte(q.AuthorityID)) + "/" + q.IssuerSHA256 + "/" + q.Serial
}

// RevocationStatus retrieves a single authority-scoped report. The signed
// path includes all three selectors. Redirects and automatic retry are off.
func (c *AdminClient) RevocationStatus(ctx context.Context, q authority.RevocationQuery) (*authority.RevocationReport, error) {
	if ctx == nil || c == nil || c.endpoint == nil || c.endpoint.Scheme != "https" || q.Validate() != nil {
		return nil, errors.New("invalid revocation status request")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	u := c.endpoint.ResolveReference(&url.URL{Path: revocationPath(q)})
	token, err := c.generateAdminToken(u)
	if err != nil {
		return nil, errors.New("cannot sign revocation status request")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), http.NoBody)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", token)
	}
	client := *c.client.Client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("revocation status request failed")
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if resp.StatusCode != http.StatusOK || err != nil || media != "application/json" || len(resp.Header.Values("Content-Type")) != 1 {
		return nil, errors.New("revocation status request refused")
	}
	// A single scoped report has no certificate, CRL or unbounded list.
	data, err := readLimitedClientBody(resp.Body, 16<<10)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var report authority.RevocationReport
	if err != nil || json.Unmarshal(data, &report) != nil || report.RevocationQuery != q || !validRevocationReport(&report) {
		return nil, errors.New("invalid revocation status response")
	}
	return &report, nil
}

func validRevocationReport(report *authority.RevocationReport) bool {
	p := report.Publication
	if p != nil {
		number, ok := new(big.Int).SetString(p.Number, 10)
		if !ok || number.Sign() < 0 || number.BitLen() > 159 || number.String() != p.Number || p.DistributionPoint == "" {
			return false
		}
	}
	switch report.State {
	case authority.RevocationUnknown, authority.RevocationNotFound:
		return p == nil
	case authority.RevocationNotRecorded, authority.RevocationRecorded:
		return p == nil || !p.Present
	case authority.RevocationPublished:
		return p != nil && p.Present
	default:
		return false
	}
}
