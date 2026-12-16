// Copyright 2026 BorealCryptosystems
// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMonitorSaturationDoesNotBlockSubmission(t *testing.T) {
	certificate := &x509.Certificate{Raw: []byte("test client certificate")}
	a, err := newAdmission(sha256.Sum256(certificate.Raw), Limits{
		MaxBodyBytes: 1024, MaxConcurrent: 1, MaxMonitorConcurrent: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	monitor := httptest.NewRecorder()
	if !enterMonitor(monitor, a) {
		t.Fatal("first monitor request refused")
	}
	defer a.leaveMonitor()
	secondMonitor := httptest.NewRecorder()
	if enterMonitor(secondMonitor, a) || secondMonitor.Code != http.StatusServiceUnavailable {
		t.Fatalf("monitor limit not enforced: %d", secondMonitor.Code)
	}
	request := httptest.NewRequest(http.MethodPost, "/add-checkpoint", nil)
	request.TLS = &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{certificate},
		VerifiedChains:   [][]*x509.Certificate{{certificate}},
	}
	write := httptest.NewRecorder()
	if !a.enter(write, request) {
		t.Fatalf("monitor use blocked the write path: %d", write.Code)
	}
	a.leave()
}
