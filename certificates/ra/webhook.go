// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package ra

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/BorealCryptosystems/bigfoot-ca/certificates/internal/rajson"
)

// The authorization endpoint receives this explicit allowlist only. No
// template variables, CSR, transport credentials or token leave the CA.
type decisionRequest struct {
	ID          string `json:"operationID"`
	Digest      string `json:"requestSHA256"`
	Authority   string `json:"authority"`
	Owner       string `json:"owner"`
	Module      string `json:"module"`
	Provisioner string `json:"provisioner"`
	Action      string `json:"action"`
	Profile     string `json:"profile"`
	Issuer      string `json:"issuerSHA256"`
	CSR         string `json:"csrSHA256"`
	Approval    string `json:"approvalSHA256"`
}

type decision struct {
	ID     string `json:"operationID"`
	Digest string `json:"requestSHA256"`
	Allow  bool   `json:"allow"`
}

// Called outside any retriable transaction, after local validation and
// before engagement. Only an exact, timely affirmative answer grants consent.
func (s *Service) checkWebhook(ctx context.Context, rec record) error {
	hook := s.cfg.AuthorizationWebhook
	if hook == nil {
		return nil
	}
	root, e := hook.TrustRoot()
	if e != nil {
		return errDenied
	}
	r := rec.Receipt
	data, e := json.Marshal(decisionRequest{
		ID: r.ID, Digest: r.Digest, Authority: r.Authority,
		Owner: r.Owner, Module: r.Module, Provisioner: r.Provisioner,
		Action: r.Action, Profile: r.Profile, Issuer: r.Issuer,
		CSR: r.CSR, Approval: rec.ApprovalHash,
	})
	if e != nil {
		return errDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(hook.TimeoutSeconds)*time.Second)
	defer cancel()
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, hook.URL, bytes.NewReader(data))
	if e != nil {
		return errDenied
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.GetBody = nil
	roots := x509.NewCertPool()
	roots.AddCert(root)
	const limit = 1024
	transport := &http.Transport{
		DisableCompression:     true,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 8192,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots},
	}
	defer transport.CloseIdleConnections()
	resp, e := transport.RoundTrip(req)
	if e != nil {
		return errDenied
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > limit ||
		unique(resp.Header, "Content-Type") != "application/json" || len(resp.Header.Values("Content-Encoding")) != 0 {
		return errDenied
	}
	raw, e := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if e != nil || ctx.Err() != nil || len(raw) > limit || len(resp.Trailer) != 0 || !approved(raw, r.ID, r.Digest) {
		return errDenied
	}
	return nil
}

func approved(raw []byte, id, digest string) bool {
	var d decision
	return rajson.Decode(raw, &d) == nil && d.ID == id && d.Digest == digest && d.Allow
}
